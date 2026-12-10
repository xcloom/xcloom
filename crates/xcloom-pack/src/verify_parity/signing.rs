//! Signing alignment state machine for `xcloom verify parity --full`.
//!
//! Ensures native `xcodebuild` LHS (`xb1`/`xb2`) and Direct Engine RHS outputs are always signed
//! identically before artifact diffing and `codesign --verify --deep --strict` comparison.

use anyhow::{bail, Context, Result};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use xcloom_core::config::ApplePlatform;
use xcloom_core::process_guard::output_within;

/// Signing alignment policy between native `xcodebuild` LHS (`xb1`/`xb2`) and Direct Engine RHS
/// during `xcloom verify parity --full`. Guarantees unsigned LHS outputs are never compared
/// against signed RHS outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullSigningAlignment {
    /// Simulator or non-archive macOS default native signing (no LHS post-signing required).
    NativeDefault,
    /// `--adhoc-inspect` (archive or non-archive): build LHS unsigned and sign deepest-first
    /// with Apple `/usr/bin/codesign --force --sign -`.
    AdhocAppleCodesign,
    /// Explicit `--p12` (or `--cert` + `--key`) with `--profile`: build LHS unsigned and sign
    /// with the exact same signing identity and provisioning profiles as Direct RHS.
    MatchedKeychainlessSigning,
}

impl FullSigningAlignment {
    pub fn disable_xcodebuild_codesign(self) -> bool {
        matches!(
            self,
            Self::AdhocAppleCodesign | Self::MatchedKeychainlessSigning
        )
    }

    pub fn verify_codesign(self) -> bool {
        match self {
            Self::NativeDefault | Self::AdhocAppleCodesign | Self::MatchedKeychainlessSigning => {
                true
            }
        }
    }
}

pub fn plan_full_signing_alignment(
    platform: ApplePlatform,
    archive: bool,
    adhoc_inspect: bool,
    has_direct_device_signing: bool,
    has_explicit_signing_and_profile: bool,
) -> std::result::Result<FullSigningAlignment, &'static str> {
    if platform == ApplePlatform::IosSimulator {
        return Ok(FullSigningAlignment::NativeDefault);
    }
    if adhoc_inspect {
        return Ok(FullSigningAlignment::AdhocAppleCodesign);
    }
    if platform == ApplePlatform::MacOs && !archive && !has_direct_device_signing {
        return Ok(FullSigningAlignment::NativeDefault);
    }
    if has_direct_device_signing {
        if has_explicit_signing_and_profile {
            return Ok(FullSigningAlignment::MatchedKeychainlessSigning);
        }
        return Err(
            "signed device/archive `--full` parity requires explicit `--p12` (or `--cert` + `--key`) and `--profile` so native xcodebuild LHS and Direct RHS can be signed identically, or pass `--adhoc-inspect`",
        );
    }
    Err(
        "device/archive `--full` parity requires `--adhoc-inspect` or explicit signing credentials (`--p12` or `--cert` + `--key` with `--profile`)",
    )
}

/// Inputs required to load a [`MatchedKeychainlessSigningContext`] for LHS/RHS parity signing.
pub struct MatchedSigningInput<'a> {
    pub p12: Option<&'a Path>,
    pub p12_password_env: &'a str,
    pub cert: Option<&'a Path>,
    pub key: Option<&'a Path>,
    pub chain: Option<&'a Path>,
    pub profile: Option<&'a Path>,
    pub extension_profiles: &'a [PathBuf],
    pub explicit_team_id: Option<&'a str>,
    pub config_team_id: Option<&'a str>,
}

pub struct MatchedKeychainlessSigningContext {
    pub team_id: String,
    pub material: xcloom_sign::SigningMaterial,
    pub profiles: Vec<xcloom_sign::ProvisioningProfileMeta>,
}

pub fn load_matched_keychainless_signing_context(
    input: &MatchedSigningInput<'_>,
) -> Result<MatchedKeychainlessSigningContext> {
    let material = if let Some(p12_path) = input.p12 {
        let pw = std::env::var(input.p12_password_env).unwrap_or_default();
        xcloom_sign::SigningMaterial::from_p12_file(p12_path, &pw, input.chain)
            .with_context(|| format!("loading --p12 {}", p12_path.display()))?
    } else if let (Some(cert_p), Some(key_p)) = (input.cert, input.key) {
        xcloom_sign::SigningMaterial::from_files(cert_p, key_p, input.chain)
            .with_context(|| format!("loading --cert {}", cert_p.display()))?
    } else {
        bail!("explicit --p12 or --cert + --key is required for matched LHS/RHS signing");
    };

    let mut profiles = Vec::new();
    for prof_path in input
        .profile
        .into_iter()
        .chain(input.extension_profiles.iter().map(PathBuf::as_path))
    {
        let raw =
            xcloom_core::fs_safe::read_bounded_regular_bytes(prof_path, 4 * 1024 * 1024, None)
                .map_err(|e| {
                    anyhow::anyhow!(
                        "reading provisioning profile {}: {}",
                        prof_path.display(),
                        e.short_reason()
                    )
                })?;
        let meta = xcloom_sign::ProvisioningProfileMeta::from_bytes(raw)
            .with_context(|| format!("parsing provisioning profile {}", prof_path.display()))?;
        profiles.push(meta);
    }
    if profiles.is_empty() {
        bail!("at least one explicit --profile is required for matched LHS/RHS signing");
    }

    let team_id = input
        .explicit_team_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            input
                .config_team_id
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .or_else(|| {
            profiles
                .iter()
                .map(|p| p.team_id.trim())
                .find(|t| !t.is_empty())
                .map(str::to_string)
        })
        .or_else(|| material.certificate_team_id())
        .unwrap_or_default();

    Ok(MatchedKeychainlessSigningContext {
        team_id,
        material,
        profiles,
    })
}

/// Load project-declared `CODE_SIGN_ENTITLEMENTS` dictionaries keyed by `PRODUCT_BUNDLE_IDENTIFIER`
/// (from `inspect.evaluated_settings_by_target`), bounded and confined to `repo_real`.
pub fn load_project_entitlements_by_bundle_id(
    repo_real: &Path,
    evaluated_settings_by_target: &BTreeMap<String, BTreeMap<String, String>>,
) -> BTreeMap<String, plist::Dictionary> {
    let mut out = BTreeMap::new();
    for settings in evaluated_settings_by_target.values() {
        let Some(bid) = settings
            .get("PRODUCT_BUNDLE_IDENTIFIER")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.contains("$("))
        else {
            continue;
        };
        let Some(rel_ent) = settings
            .get("CODE_SIGN_ENTITLEMENTS")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.contains("$("))
        else {
            continue;
        };
        let ent_path = Path::new(rel_ent);
        let resolved = if ent_path.is_absolute() {
            ent_path.to_path_buf()
        } else {
            repo_real.join(ent_path)
        };
        let Ok(raw) = xcloom_core::fs_safe::read_bounded_regular_bytes(
            &resolved,
            2 * 1024 * 1024,
            Some(repo_real),
        ) else {
            continue;
        };
        if let Ok(plist::Value::Dictionary(dict)) =
            plist::Value::from_reader(std::io::Cursor::new(&raw))
            && !dict.is_empty()
        {
            out.insert(bid.to_string(), dict);
        }
    }
    out
}

/// Load authoritative compiled entitlements for `bundle_path` matching `xcloom_worker`'s
/// `load_compiled_entitlements_for_bundle` precedence:
/// 1. `archived-expanded-entitlements.xcent` inside the bundle;
/// 2. `<bundle_name>.xcent` under `derived_data_dir/Build/Intermediates.noindex` for the active
///    `configuration` and `platform` (skipping sibling config/SDK directories);
/// 3. Project-declared `CODE_SIGN_ENTITLEMENTS` mapped by `bundle_id`;
/// 4. Embedded Mach-O entitlements already on the bundle, else empty dictionary.
pub(crate) fn load_compiled_entitlements_for_parity_bundle(
    bundle_path: &Path,
    bundle_id: &str,
    project_entitlements: &BTreeMap<String, plist::Dictionary>,
    derived_data_dir: Option<&Path>,
    configuration: &str,
    platform: ApplePlatform,
) -> plist::Dictionary {
    let archived_xcent = bundle_path.join("archived-expanded-entitlements.xcent");
    if archived_xcent.is_file()
        && let Ok(dict) = xcloom_sign::load_entitlements_plist_file(&archived_xcent)
        && !dict.is_empty()
    {
        return dict;
    }

    let cfg_trim = configuration.trim();
    if let Some(dd) = derived_data_dir
        && !cfg_trim.is_empty()
        && let Some(bundle_name) = bundle_path.file_name().and_then(|s| s.to_str())
    {
        let expected_cfg_dir = platform.products_dir_name(cfg_trim);
        let target_xcent = format!("{bundle_name}.xcent");
        let inter_root = dd.join("Build").join("Intermediates.noindex");
        if inter_root.is_dir() {
            let mut stack = vec![(inter_root, 0usize, false)];
            while let Some((dir, depth, in_expected_cfg)) = stack.pop() {
                if depth > 7 {
                    continue;
                }
                if let Ok(rd) = fs::read_dir(&dir) {
                    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                    entries.sort();
                    for p in entries {
                        if p.is_file()
                            && in_expected_cfg
                            && p.file_name().and_then(|s| s.to_str()) == Some(target_xcent.as_str())
                            && let Ok(dict) = xcloom_sign::load_entitlements_plist_file(&p)
                            && !dict.is_empty()
                        {
                            return dict;
                        }
                        if p.is_dir() {
                            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                            let child_in_cfg = in_expected_cfg || name == expected_cfg_dir;
                            // Skip sibling configuration/platform folders so unrelated `.xcent`
                            // files never leak across platforms or configurations.
                            if !in_expected_cfg
                                && (name.ends_with("-iphoneos")
                                    || name.ends_with("-iphonesimulator")
                                    || name.ends_with("-maccatalyst")
                                    || name.ends_with("-appletvos")
                                    || name.ends_with("-watchos")
                                    || name.ends_with("-xros"))
                                && name != expected_cfg_dir
                            {
                                continue;
                            }
                            stack.push((p, depth + 1, child_in_cfg));
                        }
                    }
                }
            }
        }
    }

    if let Some(ent) = project_entitlements.get(bundle_id)
        && !ent.is_empty()
    {
        return ent.clone();
    }

    let embedded = xcloom_sign::read_bundle_embedded_entitlements(bundle_path);
    if !embedded.is_empty() {
        return embedded;
    }

    plist::Dictionary::new()
}

fn expand_parity_entitlement_variables(
    dict: &plist::Dictionary,
    bundle_id: &str,
    team_id: &str,
) -> plist::Dictionary {
    fn expand_val(v: &plist::Value, bundle_id: &str, team_id: &str) -> plist::Value {
        match v {
            plist::Value::String(s) => {
                let mut out = s
                    .replace("$(PRODUCT_BUNDLE_IDENTIFIER)", bundle_id)
                    .replace("${PRODUCT_BUNDLE_IDENTIFIER}", bundle_id);
                if !team_id.is_empty() {
                    let prefix = format!("{team_id}.");
                    out = out
                        .replace("$(AppIdentifierPrefix)", &prefix)
                        .replace("${AppIdentifierPrefix}", &prefix);
                }
                plist::Value::String(out)
            }
            plist::Value::Array(items) => plist::Value::Array(
                items
                    .iter()
                    .map(|it| expand_val(it, bundle_id, team_id))
                    .collect(),
            ),
            plist::Value::Dictionary(sub) => plist::Value::Dictionary(
                expand_parity_entitlement_variables(sub, bundle_id, team_id),
            ),
            other => other.clone(),
        }
    }
    let mut out = plist::Dictionary::new();
    for (k, v) in dict {
        out.insert(k.clone(), expand_val(v, bundle_id, team_id));
    }
    out
}

fn bundle_matches_profile_pattern(bundle_id: &str, pattern: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        bundle_id.starts_with(prefix)
    } else {
        bundle_id == pattern
    }
}

fn read_bundle_id_from_info_plist(bundle_dir: &Path) -> Option<String> {
    let info_path = [
        bundle_dir.join("Info.plist"),
        bundle_dir.join("Contents/Info.plist"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    let raw =
        xcloom_core::fs_safe::read_bounded_regular_bytes(&info_path, 4 * 1024 * 1024, None).ok()?;
    let val = plist::Value::from_reader(std::io::Cursor::new(&raw)).ok()?;
    val.as_dictionary()?
        .get("CFBundleIdentifier")?
        .as_string()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn sign_app_tree_with_apple_codesign_adhoc(
    app_bundle: &Path,
    derived_data_dir: Option<&Path>,
    configuration: &str,
    platform: ApplePlatform,
    team_id: &str,
    project_entitlements: &BTreeMap<String, plist::Dictionary>,
) -> Result<()> {
    let mut loose_dylibs: Vec<PathBuf> = Vec::new();
    for fw_dir in [
        app_bundle.join("Frameworks"),
        app_bundle.join("Contents/Frameworks"),
    ] {
        if fw_dir.is_dir()
            && let Ok(rd) = fs::read_dir(&fw_dir)
        {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("dylib") {
                    loose_dylibs.push(p);
                }
            }
        }
    }
    loose_dylibs.sort();

    let mut bundles = crate::archive::discover_executable_bundles(app_bundle);
    if !bundles.iter().any(|b| b == app_bundle) {
        bundles.push(app_bundle.to_path_buf());
    }
    bundles.sort_by(|a, b| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });

    for dylib in loose_dylibs {
        let mut cmd = Command::new("/usr/bin/codesign");
        cmd.args(["--force", "--sign", "-"]).arg(&dylib);
        let out = output_within(
            cmd,
            Duration::from_secs(60),
            true,
            "codesign --force --sign -",
        )
        .with_context(|| format!("ad-hoc signing {} with /usr/bin/codesign", dylib.display()))?;
        if !out.status.success() {
            bail!(
                "/usr/bin/codesign --force --sign - failed on {}: {}",
                dylib.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }

    let eff_team = team_id.trim();
    let is_macos = platform == ApplePlatform::MacOs;
    for item in bundles {
        let ext = item.extension().and_then(|e| e.to_str()).unwrap_or("");
        let mut ent_tempfile: Option<tempfile::NamedTempFile> = None;
        if matches!(ext, "app" | "appex")
            && let Some(bid) = read_bundle_id_from_info_plist(&item)
        {
            let mut compiled = expand_parity_entitlement_variables(
                &load_compiled_entitlements_for_parity_bundle(
                    &item,
                    &bid,
                    project_entitlements,
                    derived_data_dir,
                    configuration,
                    platform,
                ),
                &bid,
                eff_team,
            );
            if !compiled.is_empty() {
                if platform != ApplePlatform::IosSimulator && !eff_team.is_empty() {
                    let app_id_key = if is_macos {
                        "com.apple.application-identifier"
                    } else {
                        "application-identifier"
                    };
                    if !compiled.contains_key(app_id_key) {
                        compiled.insert(
                            app_id_key.to_string(),
                            plist::Value::String(format!("{eff_team}.{bid}")),
                        );
                    }
                    if !compiled.contains_key("com.apple.developer.team-identifier") {
                        compiled.insert(
                            "com.apple.developer.team-identifier".to_string(),
                            plist::Value::String(eff_team.to_string()),
                        );
                    }
                }
                let mut xml = Vec::new();
                plist::to_writer_xml(&mut xml, &plist::Value::Dictionary(compiled))
                    .with_context(|| format!("serializing entitlements for {}", item.display()))?;
                let mut tmp = tempfile::NamedTempFile::new()
                    .context("creating temporary entitlements plist for codesign")?;
                tmp.write_all(&xml)?;
                tmp.flush()?;
                ent_tempfile = Some(tmp);
            }
        }
        let mut cmd = Command::new("/usr/bin/codesign");
        cmd.args(["--force", "--sign", "-"]);
        if let Some(ref tmp) = ent_tempfile {
            cmd.arg("--entitlements").arg(tmp.path());
        }
        cmd.arg(&item);
        let out = output_within(
            cmd,
            Duration::from_secs(60),
            true,
            "codesign --force --sign -",
        )
        .with_context(|| format!("ad-hoc signing {} with /usr/bin/codesign", item.display()))?;
        if !out.status.success() {
            bail!(
                "/usr/bin/codesign --force --sign - failed on {}: {}",
                item.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
    }
    Ok(())
}

pub(crate) fn sign_app_tree_with_matched_keychainless(
    app_bundle: &Path,
    ctx: &MatchedKeychainlessSigningContext,
    derived_data_dir: Option<&Path>,
    configuration: &str,
    platform: ApplePlatform,
    project_entitlements: &BTreeMap<String, plist::Dictionary>,
) -> Result<()> {
    let is_macos = platform == ApplePlatform::MacOs;
    let mut bundles = crate::archive::discover_executable_bundles(app_bundle);
    if !bundles.iter().any(|b| b == app_bundle) {
        bundles.push(app_bundle.to_path_buf());
    }
    let mut ent_map: BTreeMap<PathBuf, plist::Dictionary> = BTreeMap::new();
    for b in &bundles {
        let ext = b.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !matches!(ext, "app" | "appex") {
            continue;
        }
        let bid = read_bundle_id_from_info_plist(b).ok_or_else(|| {
            anyhow::anyhow!(
                "missing CFBundleIdentifier in {} while aligning LHS signing",
                b.display()
            )
        })?;
        let profile = ctx
            .profiles
            .iter()
            .find(|p| p.bundle_id_pattern == bid)
            .or_else(|| {
                ctx.profiles
                    .iter()
                    .find(|p| bundle_matches_profile_pattern(&bid, &p.bundle_id_pattern))
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "no explicit provisioning profile matches bundle '{}' ({}); pass --extension-profile for nested extensions",
                    bid,
                    b.display()
                )
            })?;
        let embedded = if is_macos {
            b.join("Contents/embedded.provisionprofile")
        } else {
            b.join("embedded.mobileprovision")
        };
        fs::write(&embedded, &profile.raw_bytes)
            .with_context(|| format!("writing {}", embedded.display()))?;
        let compiled_ent = expand_parity_entitlement_variables(
            &load_compiled_entitlements_for_parity_bundle(
                b,
                &bid,
                project_entitlements,
                derived_data_dir,
                configuration,
                platform,
            ),
            &bid,
            "",
        );
        let decided = xcloom_sign::signed_entitlements_for(&xcloom_sign::BundleEntitlementsInput {
            compiled: &compiled_ent,
            profile: Some(profile),
            policy: xcloom_sign::EntitlementsPolicy::Auto,
            bundle_id_suffix: "",
            team_id: &ctx.team_id,
            bundle_id: &bid,
            root_rename: None,
            is_macos,
        });
        ent_map.insert(b.clone(), decided.signed);
    }
    xcloom_sign::sign_app_tree_pure(app_bundle, &ctx.team_id, &ent_map, &ctx.material)?;
    Ok(())
}

/// Apply the planned LHS signing alignment to an `xcodebuild` output `.app` bundle.
pub struct LhsSigningRequest<'a> {
    pub alignment: FullSigningAlignment,
    pub matched_ctx: Option<&'a MatchedKeychainlessSigningContext>,
    pub derived_data_dir: &'a Path,
    pub configuration: &'a str,
    pub platform: ApplePlatform,
    pub adhoc_team_id: &'a str,
    pub project_entitlements: &'a BTreeMap<String, plist::Dictionary>,
}

pub fn apply_lhs_signing(app_bundle: &Path, req: &LhsSigningRequest<'_>) -> Result<()> {
    match req.alignment {
        FullSigningAlignment::NativeDefault => Ok(()),
        FullSigningAlignment::AdhocAppleCodesign => sign_app_tree_with_apple_codesign_adhoc(
            app_bundle,
            Some(req.derived_data_dir),
            req.configuration,
            req.platform,
            req.adhoc_team_id,
            req.project_entitlements,
        ),
        FullSigningAlignment::MatchedKeychainlessSigning => {
            let ctx = req
                .matched_ctx
                .context("matched signing context missing for MatchedKeychainlessSigning")?;
            sign_app_tree_with_matched_keychainless(
                app_bundle,
                ctx,
                Some(req.derived_data_dir),
                req.configuration,
                req.platform,
                req.project_entitlements,
            )
        }
    }
}
