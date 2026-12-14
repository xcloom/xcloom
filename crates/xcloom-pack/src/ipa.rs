use crate::archive::{read_archived_entitlements, read_codesign_meta};
use crate::zip_parallel::pack_directory_to_ipa_zip;
use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use rayon::prelude::*;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use xcloom_core::config::ExportMethod;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format, PlistFormat};
use xcloom_sign::profile::{select_best_profile, ProfileChannel, ProfileSelectionCriteria};
use xcloom_sign::{
    resign_app_tree_pure, ProvisioningProfileMeta, ResolvedSigning, SigningMaterial, SigningNeeds,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PackMethod {
    NativeRustPack,
    PureRustKeychainlessPack,
    XcodebuildCloudFallback,
}

#[derive(Debug, Clone)]
pub struct PackIpaOptions {
    pub archive_path: PathBuf,
    pub output_ipa: PathBuf,
    pub team_id: String,
    pub signing_identity: String,
    pub export_method: ExportMethod,
    pub internal_only: bool,
    pub upload_symbols: bool,
    pub profile_dirs: Vec<PathBuf>,
    pub allow_xcodebuild_fallback: bool,
    pub asc_auth_flags: Vec<String>,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub cert_chain_path: Option<PathBuf>,
    pub p12_path: Option<PathBuf>,
    pub p12_password: String,
    pub explicit_profile: Option<PathBuf>,
    /// Additional explicit provisioning profiles for embedded `.appex` extensions.
    pub extension_profiles: Vec<PathBuf>,
    pub pure_rust_sign: bool,
    /// Force `xcodebuild -exportArchive` (Xcode automatic signing) directly, skipping local
    /// Keychain/pure-Rust re-signing.
    pub force_xcodebuild_export: bool,
    /// Optional explicit provisioning cache directory override (avoids touching `~/.cache/xcloom/provisioning`).
    pub provisioning_cache_dir: Option<PathBuf>,
    /// Optional override for `/usr/bin/xcodebuild` in fallback/forced export paths (tests/custom toolchains).
    pub xcodebuild_bin_override: Option<PathBuf>,
}

impl Default for PackIpaOptions {
    fn default() -> Self {
        Self {
            archive_path: PathBuf::new(),
            output_ipa: PathBuf::new(),
            team_id: String::new(),
            signing_identity: String::new(),
            export_method: ExportMethod::default(),
            internal_only: false,
            upload_symbols: false,
            profile_dirs: Vec::new(),
            allow_xcodebuild_fallback: false,
            asc_auth_flags: Vec::new(),
            cert_path: None,
            key_path: None,
            cert_chain_path: None,
            p12_path: None,
            p12_password: String::new(),
            explicit_profile: None,
            extension_profiles: Vec::new(),
            pure_rust_sign: false,
            force_xcodebuild_export: false,
            provisioning_cache_dir: None,
            xcodebuild_bin_override: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackedIpaResult {
    pub ipa_path: PathBuf,
    pub ipa_bytes: u64,
    pub md5_hex: String,
    pub sha256_hex: String,
    pub method: PackMethod,
    pub elapsed_ms: u128,
}

fn is_sha1_hex_40(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn identity_prefixes_for_request(requested: &str) -> Vec<&str> {
    let mut prefixes = vec![requested];
    if requested == "Apple Distribution" {
        prefixes.extend([
            "iPhone Distribution",
            "iOS Distribution",
            "3rd Party Mac Developer Application",
        ]);
    } else if requested == "Apple Development" {
        prefixes.push("iPhone Developer");
    }
    prefixes
}

/// Select the exact 40-char uppercase SHA-1 hash of a local Keychain code-signing identity
/// matching `requested` (CN prefix or explicit 40-hex SHA-1), optional `team_id`, and optional
/// provisioning profile `DeveloperCertificates` SHA-256 fingerprints (`profile_cert_sha256s`).
///
/// Passing the exact 40-hex SHA-1 to `/usr/bin/codesign --sign` guarantees duplicate Common Name
/// certificates in Keychain never fail with `ambiguous`.
pub fn select_exact_codesign_identity_sha1(
    identities: &[xcloom_sign::LocalKeychainIdentity],
    requested: &str,
    team_id: Option<&str>,
    profile_cert_sha256s: &[String],
) -> Option<String> {
    let req = requested.trim();
    if req == "-" {
        return Some("-".to_string());
    }
    if req.is_empty() || identities.is_empty() {
        return None;
    }

    let wanted_team = team_id.map(str::trim).filter(|s| !s.is_empty());

    if is_sha1_hex_40(req) {
        if let Some(found) = identities
            .iter()
            .find(|id| id.sha1_hex.eq_ignore_ascii_case(req))
        {
            if !profile_cert_sha256s.is_empty()
                && let Some(ref fp) = found.cert_sha256_hex
                && !profile_cert_sha256s
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(fp))
            {
                return None;
            }
            return Some(found.sha1_hex.to_ascii_uppercase());
        }
        return None;
    }

    let prefixes = identity_prefixes_for_request(req);
    let mut ranked: Vec<((u8, u8, u8), &xcloom_sign::LocalKeychainIdentity)> = Vec::new();
    let any_enriched = identities.iter().any(|id| id.cert_sha256_hex.is_some());

    for id in identities {
        let Some(prefix_idx) = prefixes
            .iter()
            .position(|pref| id.common_name.contains(pref))
        else {
            continue;
        };
        let exact_prefix_score = if prefix_idx == 0 { 1u8 } else { 0u8 };

        let cert_score = if profile_cert_sha256s.is_empty() {
            1u8
        } else {
            match id.cert_sha256_hex.as_deref() {
                Some(fp)
                    if profile_cert_sha256s
                        .iter()
                        .any(|p| p.eq_ignore_ascii_case(fp)) =>
                {
                    2u8
                }
                Some(_) => continue,
                None if any_enriched => continue,
                None => 1u8,
            }
        };

        let team_score = match wanted_team {
            None => 1u8,
            Some(wt) => {
                let team_paren = format!("({wt})");
                if id.team_id.as_deref() == Some(wt) || id.common_name.contains(&team_paren) {
                    2u8
                } else if id.cert_sha256_hex.is_some() && id.team_id.is_some() {
                    // Authoritative X.509 OU belongs to a different team.
                    continue;
                } else {
                    0u8
                }
            }
        };

        ranked.push(((cert_score, team_score, exact_prefix_score), id));
    }

    ranked.sort_by(|(ka, a), (kb, b)| kb.cmp(ka).then_with(|| a.sha1_hex.cmp(&b.sha1_hex)));
    ranked
        .into_iter()
        .next()
        .map(|(_, id)| id.sha1_hex.to_ascii_uppercase())
}

/// Resolve the exact 40-hex SHA-1 Keychain codesign identity matching `requested`, `team_id`,
/// and `profile_cert_sha256s` (`DeveloperCertificates`).
pub fn resolve_local_codesign_identity_for_profile(
    requested: &str,
    team_id: Option<&str>,
    profile_cert_sha256s: &[String],
) -> Option<String> {
    if requested.trim() == "-" {
        return Some("-".to_string());
    }
    let identities = xcloom_sign::probe_macos_keychain_codesigning_identities();
    select_exact_codesign_identity_sha1(&identities, requested, team_id, profile_cert_sha256s)
}

/// Resolve a usable local signing identity in Keychain (returning its unambiguous 40-hex SHA-1),
/// automatically supporting legacy `"iPhone Distribution"` / `"iOS Distribution"` when
/// `"Apple Distribution"` is requested.
pub fn resolve_local_codesign_identity(requested: &str) -> Option<String> {
    resolve_local_codesign_identity_for_profile(requested, None, &[])
}

pub fn has_local_codesign_identity(identity: &str) -> bool {
    resolve_local_codesign_identity(identity).is_some()
}

/// Parse `/usr/bin/security find-identity -v` output (without `-p codesigning`) to locate a valid
/// macOS Installer certificate matching `requested` CN and optional `team_id`.
pub(crate) fn parse_installer_identity_from_security_output(
    stdout: &str,
    requested: &str,
    team_id: &str,
) -> Option<String> {
    let req = requested.trim();
    if req.is_empty() {
        return None;
    }
    let team = team_id.trim();
    let team_paren = (!team.is_empty()).then(|| format!("({team})"));
    for line in stdout.lines() {
        if line.contains("CSSMERR_") {
            continue;
        }
        let Some(first_q) = line.find('"') else {
            continue;
        };
        let Some(last_q) = line.rfind('"') else {
            continue;
        };
        if last_q <= first_q {
            continue;
        }
        let cn = &line[first_q + 1..last_q];
        if !cn.contains(req) {
            continue;
        }
        if let Some(ref tp) = team_paren
            && !cn.contains(tp.as_str())
        {
            continue;
        }
        return Some(cn.to_string());
    }
    None
}

/// Query macOS Keychain for a valid Installer certificate without `-p codesigning` (which filters
/// out `3rd Party Mac Developer Installer` and `Developer ID Installer` certificates).
pub fn resolve_local_installer_identity(requested: &str, team_id: &str) -> Option<String> {
    let out = Command::new("/usr/bin/security")
        .args(["find-identity", "-v"])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_installer_identity_from_security_output(&stdout, requested, team_id)
}

pub(crate) fn installer_identity_candidates_for_method(
    method: ExportMethod,
) -> &'static [&'static str] {
    match method {
        ExportMethod::AppStore => &[
            "3rd Party Mac Developer Installer",
            "Mac Installer Distribution",
        ],
        ExportMethod::AdHoc | ExportMethod::Enterprise => &["Developer ID Installer"],
        ExportMethod::Development => &[
            "3rd Party Mac Developer Installer",
            "Developer ID Installer",
        ],
    }
}

pub(crate) fn build_codesign_base_args(
    resolved_identity: &str,
    is_macos_bundle: bool,
    is_dist_cert: bool,
) -> Vec<&str> {
    let mut args = vec!["--force", "--sign", resolved_identity];
    if is_macos_bundle && is_dist_cert && resolved_identity != "-" {
        args.extend(["--options", "runtime", "--timestamp"]);
    } else {
        args.push("--timestamp=none");
    }
    args
}

#[cfg(target_os = "macos")]
fn strip_xattrs_single(path: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    unsafe {
        let len = libc::listxattr(
            c_path.as_ptr(),
            std::ptr::null_mut(),
            0,
            libc::XATTR_NOFOLLOW,
        );
        if len <= 0 {
            return;
        }
        let mut buf = vec![0u8; len as usize];
        let read_len = libc::listxattr(
            c_path.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            libc::XATTR_NOFOLLOW,
        );
        if read_len <= 0 {
            return;
        }
        for name in buf[..read_len as usize].split(|&b| b == 0) {
            if name.is_empty() {
                continue;
            }
            if let Ok(c_name) = CString::new(name) {
                let _ = libc::removexattr(c_path.as_ptr(), c_name.as_ptr(), libc::XATTR_NOFOLLOW);
            }
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn strip_xattrs_single(_path: &Path) {}

/// Strip extended attributes recursively across the staged bundle tree in pure Rust (`listxattr`/`removexattr`),
/// and remove BSD-tar AppleDouble `._*` (`0x00051607`) xattr sidecar files when unpacking `.xcarchive` on Linux!
fn strip_xattrs_recursive(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if meta.is_file()
        && let Some(name) = root.file_name().and_then(|s| s.to_str())
        && name.starts_with("._")
        && let Ok(mut f) = fs::File::open(root)
    {
        let mut hdr = [0u8; 4];
        if f.read_exact(&mut hdr).is_ok() && hdr == [0x00, 0x05, 0x16, 0x07] {
            let _ = fs::remove_file(root);
            return;
        }
    }
    strip_xattrs_single(root);
    if meta.is_dir()
        && !meta.file_type().is_symlink()
        && let Ok(entries) = fs::read_dir(root)
    {
        let children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.par_iter().for_each(|c| strip_xattrs_recursive(c));
    }
}

fn default_home_provisioning_dir() -> PathBuf {
    let dir = std::env::var("XCLOOM_PROVISIONING_CACHE_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| xcloom_core::cache_root::home_state_dir().join("provisioning"));
    xcloom_core::config::guard_no_real_host_user_path_in_tests(
        &dir,
        "default_ipa_provisioning_cache_dir",
    );
    dir
}

fn default_profile_dirs(extra_default_dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for dir in extra_default_dirs {
        if !dirs.contains(dir) {
            dirs.push(dir.clone());
        }
    }
    let home_prov = default_home_provisioning_dir();
    for dir in xcloom_sign::default_local_profile_dirs(Some(&home_prov)) {
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs
}

/// Resolve the initial provisioning profile search directories for IPA packaging.
///
/// When `opts.provisioning_cache_dir` is `None` (no hermetic cache override) and `opts.profile_dirs`
/// is empty, `default_dirs` (including `~/.cache/xcloom/provisioning` and Xcode's
/// `~/Library/MobileDevice/Provisioning Profiles` / `~/Library/Developer/Xcode/UserData/Provisioning Profiles`)
/// is searched so Xcode-managed profiles remain discoverable during `archive` / `testflight`.
fn resolve_ipa_profile_search_dirs_with(
    opts: &PackIpaOptions,
    is_test: bool,
    default_dirs: impl FnOnce() -> Vec<PathBuf>,
    default_cache_dir: impl FnOnce() -> PathBuf,
) -> Vec<PathBuf> {
    let mut pdirs = opts.profile_dirs.clone();
    if pdirs.is_empty() {
        if let Some(ref override_cache) = opts.provisioning_cache_dir {
            pdirs.push(override_cache.clone());
        } else if !is_test && opts.explicit_profile.is_none() && opts.extension_profiles.is_empty()
        {
            pdirs = default_dirs();
        }
    } else if let Some(ref override_cache) = opts.provisioning_cache_dir {
        if !pdirs.contains(override_cache) {
            pdirs.push(override_cache.clone());
        }
    } else if !is_test {
        let cache_pdir = default_cache_dir();
        if !pdirs.contains(&cache_pdir) {
            pdirs.push(cache_pdir);
        }
    }
    if let Some(ref ep) = opts.explicit_profile
        && let Some(parent) = ep.parent()
        && !pdirs.contains(&parent.to_path_buf())
    {
        pdirs.insert(0, parent.to_path_buf());
    }
    for ext_p in &opts.extension_profiles {
        if let Some(parent) = ext_p.parent() {
            let pb = parent.to_path_buf();
            if !pdirs.contains(&pb) {
                pdirs.insert(0, pb);
            }
        }
    }
    pdirs
}

fn load_profiles(dirs: &[PathBuf]) -> Vec<ProvisioningProfileMeta> {
    xcloom_sign::load_profiles_with_paths(dirs)
        .into_iter()
        .map(|p| p.meta)
        .collect()
}

fn match_profile_with_cert<'a>(
    profiles: &'a [ProvisioningProfileMeta],
    team_id: &str,
    bundle_id: &str,
    method: ExportMethod,
    require_method_match: bool,
    cert_sha256: Option<&str>,
) -> Option<&'a ProvisioningProfileMeta> {
    let criteria = ProfileSelectionCriteria {
        bundle_id,
        team_id: if team_id.trim().is_empty() {
            None
        } else {
            Some(team_id)
        },
        channel: if require_method_match {
            Some(ProfileChannel::from_export_method(method))
        } else {
            None
        },
        cert_sha256: cert_sha256.map(str::trim).filter(|s| !s.is_empty()),
        ..Default::default()
    };
    select_best_profile(profiles, &criteria).or_else(|| {
        if criteria.cert_sha256.is_some() {
            select_best_profile(
                profiles,
                &ProfileSelectionCriteria {
                    cert_sha256: None,
                    ..criteria
                },
            )
        } else {
            None
        }
    })
}

fn match_profile<'a>(
    profiles: &'a [ProvisioningProfileMeta],
    team_id: &str,
    bundle_id: &str,
    method: ExportMethod,
    require_method_match: bool,
) -> Option<&'a ProvisioningProfileMeta> {
    match_profile_with_cert(
        profiles,
        team_id,
        bundle_id,
        method,
        require_method_match,
        None,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignableKind {
    AppOrExtension,
    Framework,
    ResourceBundle,
    StandaloneDylib,
}

fn discover_all_signable_bundles(root_app: &Path) -> Vec<(PathBuf, SignableKind)> {
    let mut found: BTreeMap<PathBuf, SignableKind> = BTreeMap::new();
    found.insert(root_app.to_path_buf(), SignableKind::AppOrExtension);
    walk_signables(root_app, &mut found);
    let mut vec: Vec<(PathBuf, SignableKind)> = found.into_iter().collect();
    vec.sort_by(|(a, _), (b, _)| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    vec
}

fn walk_signables(dir: &Path, out: &mut BTreeMap<PathBuf, SignableKind>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(smeta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if smeta.file_type().is_symlink() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "_CodeSignature" || name == "SC_Info" || name.starts_with("._") {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if smeta.is_file() {
            if ext == "dylib" {
                out.insert(p, SignableKind::StandaloneDylib);
            }
            continue;
        }
        match ext {
            "app" | "appex" | "xpc"
                if p.join("Info.plist").is_file() || p.join("Contents/Info.plist").is_file() =>
            {
                out.insert(p.clone(), SignableKind::AppOrExtension);
            }
            "framework" => {
                out.insert(p.clone(), SignableKind::Framework);
            }
            "bundle"
                if p.join("Info.plist").is_file() || p.join("Contents/Info.plist").is_file() =>
            {
                out.insert(p.clone(), SignableKind::ResourceBundle);
            }
            _ => {}
        }
        walk_signables(&p, out);
    }
}

fn synthesize_entitlements(
    archived: &Dictionary,
    profile: Option<&ProvisioningProfileMeta>,
    team_id: &str,
    bundle_id: &str,
    method: ExportMethod,
    is_dist_cert: bool,
    is_macos_bundle: bool,
) -> Dictionary {
    let mut out = match profile {
        Some(pm) => xcloom_sign::resolve_entitlements_intersected_with_profile(
            archived,
            pm,
            team_id,
            bundle_id,
            is_macos_bundle,
        ),
        None => xcloom_sign::strip_raw_wildcard_entitlements(archived),
    };
    let profile_ent = profile.map(|p| &p.entitlements);
    let app_id_key = if is_macos_bundle {
        "com.apple.application-identifier"
    } else {
        "application-identifier"
    };
    let task_allow_key = if is_macos_bundle {
        "com.apple.security.get-task-allow"
    } else {
        "get-task-allow"
    };
    let eff_prefix = profile
        .map(|p| p.effective_app_id_prefix(team_id))
        .unwrap_or_else(|| team_id.to_string());
    if !eff_prefix.is_empty() && !bundle_id.is_empty() {
        out.insert(
            app_id_key.into(),
            Value::String(format!("{eff_prefix}.{bundle_id}")),
        );
    }
    if !team_id.is_empty() && !bundle_id.is_empty() {
        out.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(team_id.to_string()),
        );
    }
    if profile.is_none()
        && !eff_prefix.is_empty()
        && let Some(Value::Array(groups)) = out.get_mut("keychain-access-groups")
    {
        let group_prefix = format!("{eff_prefix}.");
        for item in groups.iter_mut() {
            if let Value::String(s) = item {
                if let Some(rest) = s
                    .strip_prefix("$(AppIdentifierPrefix)")
                    .or_else(|| s.strip_prefix("${AppIdentifierPrefix}"))
                {
                    *s = format!("{group_prefix}{rest}");
                    continue;
                }
                if !s.starts_with(&group_prefix)
                    && let Some((_, rest)) = s.split_once('.')
                {
                    *s = format!("{group_prefix}{rest}");
                }
            }
        }
    }
    match method {
        ExportMethod::AppStore if is_dist_cert => {
            out.insert(task_allow_key.into(), Value::Boolean(false));
            if !is_macos_bundle {
                out.insert("beta-reports-active".into(), Value::Boolean(true));
            }
            if out.contains_key("aps-environment") {
                out.insert("aps-environment".into(), Value::String("production".into()));
            } else if let Some(pe) = profile_ent
                && pe.get("aps-environment").and_then(|v| v.as_string()) == Some("production")
                && archived.contains_key("aps-environment")
            {
                out.insert("aps-environment".into(), Value::String("production".into()));
            }
            if out.contains_key("com.apple.developer.icloud-container-environment") {
                out.insert(
                    "com.apple.developer.icloud-container-environment".into(),
                    Value::String("Production".into()),
                );
            }
        }
        ExportMethod::AdHoc | ExportMethod::Enterprise if is_dist_cert => {
            out.insert(task_allow_key.into(), Value::Boolean(false));
            out.remove("beta-reports-active");
            if out.contains_key("aps-environment") {
                out.insert("aps-environment".into(), Value::String("production".into()));
            }
            if out.contains_key("com.apple.developer.icloud-container-environment") {
                out.insert(
                    "com.apple.developer.icloud-container-environment".into(),
                    Value::String("Production".into()),
                );
            }
        }
        _ => {}
    }
    xcloom_sign::strip_raw_wildcard_entitlements(&out)
}

fn profile_filename_for_bundle(bundle_path: &Path) -> &'static str {
    if bundle_path.join("Contents").join("Info.plist").is_file() {
        "Contents/embedded.provisionprofile"
    } else {
        "embedded.mobileprovision"
    }
}

fn collect_app_and_extension_bundles_with_entitlements(
    root_app: &Path,
) -> (Vec<String>, BTreeMap<String, Dictionary>) {
    let signables = discover_all_signable_bundles(root_app);
    let mut ids = Vec::new();
    let mut ent_by_bid = BTreeMap::new();
    // Root app first, followed by nested extensions
    for (p, kind) in signables.iter().rev() {
        if *kind != SignableKind::AppOrExtension {
            continue;
        }
        let b_plist = if p.join("Info.plist").is_file() {
            p.join("Info.plist")
        } else {
            p.join("Contents").join("Info.plist")
        };
        if let Ok((pl, _)) = read_plist_preserving_format(&b_plist)
            && let Some(bid) = pl.get("CFBundleIdentifier").and_then(|v| v.as_string())
            && !bid.is_empty()
            && !ids.iter().any(|x| x == bid)
        {
            ids.push(bid.to_string());
            let archived_ent = read_archived_entitlements(p);
            if !archived_ent.is_empty() {
                ent_by_bid.insert(bid.to_string(), archived_ent);
            }
        }
    }
    (ids, ent_by_bid)
}

/// Two-step IPA signing plan produced by [`plan_ipa_signing`] and consumed by [`finish_ipa_pack`].
///
/// Higher-level crates (`xcloom-worker`) inspect [`PreparedIpaPack::needs`] between the two steps
/// to resolve cached or App Store Connect signing assets without coupling `xcloom-pack` to
/// `xcloom-asc`.
pub enum IpaSigningPlan {
    ForceXcodebuildExport {
        team_id: String,
        started_at: Instant,
    },
    Prepared(Box<PreparedIpaPack>),
}

pub struct PreparedIpaPack {
    needs: SigningNeeds,
    src_app: PathBuf,
    pure_material: Option<SigningMaterial>,
    pdirs: Vec<PathBuf>,
    profiles: Vec<ProvisioningProfileMeta>,
    effective_profile_method: ExportMethod,
    keychain_identity: Option<String>,
    keychain_cert_sha256: Option<String>,
    started_at: Instant,
}

impl PreparedIpaPack {
    pub fn needs(&self) -> &SigningNeeds {
        &self.needs
    }

    pub fn has_explicit_pure_material(&self) -> bool {
        self.pure_material.is_some()
    }
}

/// Inspect an `.xcarchive`, discover target bundle IDs and archived entitlements, and probe local
/// Keychain identities and provisioning profiles before packaging.
pub fn plan_ipa_signing(
    opts: &PackIpaOptions,
    extra_default_profile_dirs: &[PathBuf],
) -> Result<IpaSigningPlan> {
    let started_at = Instant::now();
    let apps_dir = opts.archive_path.join("Products").join("Applications");
    let src_app = fs::read_dir(&apps_dir)
        .with_context(|| format!("reading {}", apps_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_dir() && p.extension().and_then(|s| s.to_str()) == Some("app"))
        .ok_or_else(|| anyhow::anyhow!("no .app found in {}", apps_dir.display()))?;

    let (_, detected_team) = read_codesign_meta(&src_app);
    let mut team_id = if !opts.team_id.is_empty() {
        opts.team_id.clone()
    } else {
        detected_team
    };
    if team_id.is_empty()
        && let Some(ref ep) = opts.explicit_profile
        && let Ok(pm) = xcloom_sign::ProvisioningProfileMeta::from_file(ep)
    {
        team_id = pm.team_id;
    }

    if opts.force_xcodebuild_export {
        return Ok(IpaSigningPlan::ForceXcodebuildExport {
            team_id,
            started_at,
        });
    }

    let is_macos_bundle =
        src_app.join("Contents").join("MacOS").is_dir() && !src_app.join("Info.plist").is_file();

    let default_identity = match (is_macos_bundle, opts.export_method) {
        (_, ExportMethod::Development) => "Apple Development",
        (true, ExportMethod::AppStore) => "3rd Party Mac Developer Application",
        (true, _) => "Developer ID Application",
        (false, _) => "Apple Distribution",
    };
    let requested_identity = if opts.signing_identity.is_empty() {
        default_identity.to_string()
    } else {
        opts.signing_identity.clone()
    };
    let is_dist_cert =
        requested_identity.contains("Distribution") || requested_identity.contains("Application");

    let (target_bundle_ids, archived_entitlements_by_bundle_id) =
        collect_app_and_extension_bundles_with_entitlements(&src_app);

    let mut use_pure_rust = opts.pure_rust_sign
        || opts.p12_path.is_some()
        || (opts.cert_path.is_some() && opts.key_path.is_some())
        || !Path::new("/usr/bin/codesign").is_file();

    let pure_material = if let Some(ref p12) = opts.p12_path {
        use_pure_rust = true;
        Some(SigningMaterial::from_p12_file(
            p12,
            &opts.p12_password,
            opts.cert_chain_path.as_deref(),
        )?)
    } else if let (Some(cp), Some(kp)) = (&opts.cert_path, &opts.key_path) {
        use_pure_rust = true;
        Some(SigningMaterial::from_files(
            cp,
            kp,
            opts.cert_chain_path.as_deref(),
        )?)
    } else if use_pure_rust && requested_identity == "-" {
        Some(SigningMaterial::AdHoc)
    } else {
        None
    };

    // Build initial profile search directories (respecting `provisioning_cache_dir` override when
    // set; never touching host `$HOME/.cache/xcloom/provisioning` under test processes).
    let is_test = cfg!(test) || xcloom_core::config::is_cargo_test_process();
    let pdirs = resolve_ipa_profile_search_dirs_with(
        opts,
        is_test,
        || default_profile_dirs(extra_default_profile_dirs),
        default_home_provisioning_dir,
    );

    let profiles = load_profiles(&pdirs);
    let effective_profile_method = if is_dist_cert {
        opts.export_method
    } else {
        ExportMethod::Development
    };
    let primary_prof_certs: Vec<String> = target_bundle_ids
        .first()
        .and_then(|bid| {
            match_profile(
                &profiles,
                &team_id,
                bid,
                effective_profile_method,
                is_dist_cert,
            )
        })
        .map(|pm| pm.cert_sha256s.clone())
        .unwrap_or_default();

    let (keychain_identity, keychain_cert_sha256) = if !use_pure_rust {
        let probed = xcloom_sign::probe_macos_keychain_codesigning_identities();
        let team_opt = (!team_id.trim().is_empty()).then_some(team_id.trim());
        let picked = select_exact_codesign_identity_sha1(
            &probed,
            &requested_identity,
            team_opt,
            &primary_prof_certs,
        );
        let cert_fp = picked.as_deref().and_then(|sha1| {
            probed
                .iter()
                .find(|id| id.sha1_hex.eq_ignore_ascii_case(sha1))
                .and_then(|id| id.cert_sha256_hex.clone())
        });
        (picked, cert_fp)
    } else {
        (None, None)
    };
    let missing_any_profile = requested_identity != "-"
        && is_dist_cert
        && target_bundle_ids.iter().any(|bid| {
            match_profile(
                &profiles,
                &team_id,
                bid,
                effective_profile_method,
                is_dist_cert,
            )
            .is_none()
        });
    let missing_signing_cert = pure_material.is_none() && keychain_identity.is_none();

    Ok(IpaSigningPlan::Prepared(Box::new(PreparedIpaPack {
        needs: SigningNeeds {
            team_id,
            is_macos_bundle,
            export_method: opts.export_method,
            requested_identity,
            is_dist_cert,
            use_pure_rust,
            target_bundle_ids,
            archived_entitlements_by_bundle_id,
            missing_signing_cert,
            missing_any_profile,
        },
        src_app,
        pure_material,
        pdirs,
        profiles,
        effective_profile_method,
        keychain_identity,
        keychain_cert_sha256,
        started_at,
    })))
}

enum StagedBundlesOutcome {
    Ready {
        ent_files: BTreeMap<PathBuf, PathBuf>,
        ent_dicts: BTreeMap<PathBuf, Dictionary>,
    },
    NeedsXcodebuildFallback,
}

fn prepare_staged_bundles(
    opts: &PackIpaOptions,
    prep: &PreparedIpaPack,
    staged_app: &Path,
    ent_dir: &Path,
    all_signables: &[(PathBuf, SignableKind)],
    resolved_identity: &str,
    active_signing_cert_sha256: Option<&str>,
) -> Result<StagedBundlesOutcome> {
    let mut ent_files: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    let mut ent_dicts: BTreeMap<PathBuf, Dictionary> = BTreeMap::new();
    for (idx, (bundle_path, kind)) in all_signables.iter().enumerate() {
        if *kind != SignableKind::AppOrExtension {
            continue;
        }
        let b_plist = if bundle_path.join("Info.plist").is_file() {
            bundle_path.join("Info.plist")
        } else {
            bundle_path.join("Contents").join("Info.plist")
        };
        let (pl, _) = read_plist_preserving_format(&b_plist)?;
        let bundle_id = pl
            .get("CFBundleIdentifier")
            .and_then(|v| v.as_string())
            .unwrap_or("");
        let rel = bundle_path.strip_prefix(staged_app)?;
        let orig_bundle = if rel.as_os_str().is_empty() {
            prep.src_app.clone()
        } else {
            prep.src_app.join(rel)
        };
        let archived_ent = read_archived_entitlements(&orig_bundle);

        let matched_prof = match_profile_with_cert(
            &prep.profiles,
            &prep.needs.team_id,
            bundle_id,
            prep.effective_profile_method,
            prep.needs.is_dist_cert,
            active_signing_cert_sha256,
        );
        if let Some(prof) = matched_prof {
            let prof_rel = profile_filename_for_bundle(bundle_path);
            fs::write(bundle_path.join(prof_rel), &prof.raw_bytes)?;
        } else if prep.needs.is_dist_cert && resolved_identity != "-" {
            if opts.allow_xcodebuild_fallback {
                return Ok(StagedBundlesOutcome::NeedsXcodebuildFallback);
            }
            bail!(
                "missing local {:?} provisioning profile for {}.{bundle_id}",
                opts.export_method,
                prep.needs.team_id,
            );
        }

        let synth = synthesize_entitlements(
            &archived_ent,
            matched_prof,
            &prep.needs.team_id,
            bundle_id,
            opts.export_method,
            prep.needs.is_dist_cert,
            prep.needs.is_macos_bundle,
        );
        let ent_path = ent_dir.join(format!("ent-{idx}.plist"));
        write_plist_with_format(&ent_path, &synth, PlistFormat::Xml)?;
        ent_files.insert(bundle_path.clone(), ent_path);
        ent_dicts.insert(bundle_path.clone(), synth);
    }
    Ok(StagedBundlesOutcome::Ready {
        ent_files,
        ent_dicts,
    })
}

fn sign_staged_app_tree(
    staged_app: &Path,
    prep: &PreparedIpaPack,
    all_signables: Vec<(PathBuf, SignableKind)>,
    ent_files: &BTreeMap<PathBuf, PathBuf>,
    ent_dicts: &BTreeMap<PathBuf, Dictionary>,
    resolved_identity: &str,
) -> Result<PackMethod> {
    if let Some(ref mat) = prep.pure_material {
        resign_app_tree_pure(staged_app, &prep.needs.team_id, ent_dicts, mat)?;
        return Ok(PackMethod::PureRustKeychainlessPack);
    }
    // Group signables by path component count descending so deeper children sign before parents.
    let mut tiers: BTreeMap<usize, Vec<(PathBuf, SignableKind)>> = BTreeMap::new();
    for item in all_signables {
        tiers
            .entry(item.0.components().count())
            .or_default()
            .push(item);
    }

    for (_depth, tier_items) in tiers.into_iter().rev() {
        tier_items
            .par_iter()
            .try_for_each(|(bundle_path, kind)| -> Result<()> {
                use std::ffi::{OsStr, OsString};
                let mut args: Vec<OsString> = build_codesign_base_args(
                    resolved_identity,
                    prep.needs.is_macos_bundle,
                    prep.needs.is_dist_cert,
                )
                .into_iter()
                .map(OsString::from)
                .collect();
                if *kind == SignableKind::AppOrExtension
                    && let Some(ent_p) = ent_files.get(bundle_path)
                {
                    args.push(OsString::from("--entitlements"));
                    args.push(ent_p.as_os_str().to_os_string());
                }
                args.push(bundle_path.as_os_str().to_os_string());
                let arg_refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
                let out = xcloom_sign::run_codesign_bounded(
                    &arg_refs,
                    xcloom_sign::DEFAULT_CODESIGN_TIMEOUT,
                )?;
                if !out.status.success() {
                    bail!(
                        "codesign failed on {}: {}",
                        bundle_path.display(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    );
                }
                Ok(())
            })?;
    }
    Ok(PackMethod::NativeRustPack)
}

fn package_macos_bundle(
    opts: &PackIpaOptions,
    prep: &PreparedIpaPack,
    tmp_stage_root: &Path,
    staged_app: &Path,
    app_file_name: &str,
    resolved_identity: &str,
    pack_method: PackMethod,
) -> Result<PackedIpaResult> {
    let out_ext = opts
        .output_ipa
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let want_pkg =
        out_ext == "pkg" || (out_ext != "zip" && opts.export_method == ExportMethod::AppStore);
    if want_pkg && Path::new("/usr/bin/productbuild").is_file() {
        if let Some(parent) = opts
            .output_ipa
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            fs::create_dir_all(parent)?;
        }
        let mut pb = Command::new("/usr/bin/productbuild");
        pb.arg("--component").arg(staged_app).arg("/Applications");
        let inst_candidates = installer_identity_candidates_for_method(opts.export_method);
        let matched_installer = inst_candidates
            .iter()
            .find_map(|inst_cand| resolve_local_installer_identity(inst_cand, &prep.needs.team_id));
        if let Some(inst_id) = matched_installer {
            pb.arg("--sign").arg(inst_id);
        } else if prep.needs.is_dist_cert && resolved_identity != "-" {
            let team_note = if prep.needs.team_id.trim().is_empty() {
                String::new()
            } else {
                format!(" for team '{}'", prep.needs.team_id.trim())
            };
            bail!(
                "no matching macOS installer certificate ({}) found in local Keychain{team_note}; refusing to produce an unsigned .pkg for {:?} export",
                inst_candidates.join(" / "),
                opts.export_method
            );
        }
        pb.arg(&opts.output_ipa);
        let pb_out = pb.output()?;
        if !pb_out.status.success() {
            bail!(
                "productbuild failed for macOS bundle: {}",
                String::from_utf8_lossy(&pb_out.stderr).trim()
            );
        }
        let (pkg_bytes, md5_hex, sha256_hex) = stream_hash_file(&opts.output_ipa)?;
        return Ok(PackedIpaResult {
            ipa_path: opts.output_ipa.clone(),
            ipa_bytes: pkg_bytes,
            md5_hex,
            sha256_hex,
            method: pack_method,
            elapsed_ms: prep.started_at.elapsed().as_millis(),
        });
    }
    let zip_info = pack_directory_to_ipa_zip(tmp_stage_root, &[app_file_name], &opts.output_ipa)?;
    Ok(PackedIpaResult {
        ipa_path: opts.output_ipa.clone(),
        ipa_bytes: zip_info.ipa_bytes,
        md5_hex: zip_info.md5_hex,
        sha256_hex: zip_info.sha256_hex,
        method: pack_method,
        elapsed_ms: prep.started_at.elapsed().as_millis(),
    })
}

fn generate_ios_symbols_top_dirs(
    opts: &PackIpaOptions,
    tmp_stage_root: &Path,
) -> Result<Vec<&'static str>> {
    let mut top_dirs = vec!["Payload"];
    let dsyms_dir = opts.archive_path.join("dSYMs");
    let symbols_tool = Path::new("/usr/bin/symbols");
    if !opts.upload_symbols || !dsyms_dir.is_dir() || !symbols_tool.is_file() {
        return Ok(top_dirs);
    }
    let dwarf_files: Vec<PathBuf> = fs::read_dir(&dsyms_dir)?
        .flatten()
        .map(|e| e.path().join("Contents").join("Resources").join("DWARF"))
        .filter(|d| d.is_dir())
        .flat_map(|d| {
            fs::read_dir(d)
                .ok()
                .into_iter()
                .flatten()
                .flatten()
                .map(|f| f.path())
        })
        .filter(|f| f.is_file())
        .collect();
    if dwarf_files.is_empty() {
        return Ok(top_dirs);
    }
    let symbols_out = tmp_stage_root.join("Symbols");
    fs::create_dir_all(&symbols_out)?;
    dwarf_files.par_iter().try_for_each(|df| -> Result<()> {
        let st = Command::new(symbols_tool)
            .args([
                "-noTextInSOD",
                "-noDaemon",
                "-arch",
                "all",
                "-symbolsPackageDir",
            ])
            .arg(&symbols_out)
            .arg(df)
            .output()?;
        if !st.status.success() {
            bail!(
                "/usr/bin/symbols failed on {}: {}",
                df.display(),
                String::from_utf8_lossy(&st.stderr).trim()
            );
        }
        Ok(())
    })?;
    top_dirs = collect_ipa_top_dirs_with_symbols(&symbols_out);
    if !top_dirs.contains(&"Symbols") {
        let _ = fs::remove_dir_all(&symbols_out);
    }
    Ok(top_dirs)
}

/// Complete `.xcarchive -> .ipa` signing and packaging from a [`plan_ipa_signing`] plan and any
/// externally resolved signing assets (e.g., from a provisioning store or App Store Connect).
///
/// `on_xcodebuild_export` is invoked immediately before running `xcodebuild -exportArchive` so
/// callers that audit ASC write side effects can record `-allowProvisioningUpdates` even if the
/// subprocess later fails.
pub fn finish_ipa_pack(
    opts: &PackIpaOptions,
    plan: IpaSigningPlan,
    resolved: Option<ResolvedSigning>,
    auto_provision_allowed: bool,
    on_xcodebuild_export: impl FnOnce(),
) -> Result<PackedIpaResult> {
    let mut prep = match plan {
        IpaSigningPlan::ForceXcodebuildExport {
            team_id,
            started_at,
        } => {
            if !Path::new("/usr/bin/xcodebuild").is_file() {
                bail!(
                    "--xcode-export / force_xcodebuild_export requires /usr/bin/xcodebuild on macOS"
                );
            }
            return run_xcodebuild_export_fallback(
                opts,
                &team_id,
                started_at,
                on_xcodebuild_export,
            );
        }
        IpaSigningPlan::Prepared(prep) => *prep,
    };

    if let Some(ext) = resolved {
        if prep.needs.team_id.is_empty()
            && let Some(tid) = ext.team_id
            && !tid.is_empty()
        {
            prep.needs.team_id = tid;
        }
        if prep.pure_material.is_none()
            && let Some(mat) = ext.signing_material
        {
            prep.needs.use_pure_rust = true;
            prep.pure_material = Some(mat);
        }
        for pb in ext.extra_profile_dirs {
            if !prep.pdirs.contains(&pb) {
                prep.pdirs.insert(0, pb);
            }
        }
        // Always reload profiles after external resolution: ASC auto-provisioning may have
        // written a fresh `.mobileprovision` into a directory already listed in `prep.pdirs`.
        prep.profiles = load_profiles(&prep.pdirs);
    }

    if prep.needs.use_pure_rust && prep.pure_material.is_none() {
        let explicit_identity = opts.signing_identity.trim();
        let requested_real_identity = !explicit_identity.is_empty() && explicit_identity != "-";
        if opts.export_method == ExportMethod::AppStore {
            let msg = if !auto_provision_allowed {
                "--rust-sign with --method app-store requires --p12 <file.p12> or --cert <pem/der> + --key <pem/der> (or pass --allow-asc-writes with ASC credentials for automatic provisioning)"
            } else {
                "--rust-sign with --method app-store requires --p12 <file.p12>, --cert <pem/der> + --key <pem/der>, or ASC credentials (ASC_KEY_ID / ASC_ISSUER_ID / AuthKey.p8)"
            };
            bail!("{msg}");
        }
        if requested_real_identity || prep.needs.is_dist_cert {
            let hint = if !auto_provision_allowed {
                "provide --p12 <file.p12> or --cert <pem/der> + --key <pem/der> (or pass --allow-asc-writes with ASC credentials for automatic provisioning; use --signing-identity - for explicit ad-hoc development signing)"
            } else {
                "provide --p12 <file.p12>, --cert <pem/der> + --key <pem/der>, or ASC credentials (ASC_KEY_ID / ASC_ISSUER_ID / AuthKey.p8), or pass --signing-identity - for explicit ad-hoc development signing"
            };
            bail!(
                "--rust-sign requested signing identity '{}' without certificate/key material; refusing to fall back to ad-hoc signing ({hint})",
                prep.needs.requested_identity
            );
        }
        prep.pure_material = Some(SigningMaterial::AdHoc);
    }

    let resolved_identity = if prep.needs.use_pure_rust {
        if prep
            .pure_material
            .as_ref()
            .map(|m| m.is_adhoc())
            .unwrap_or(true)
        {
            if opts.export_method == ExportMethod::AppStore {
                let msg = if !auto_provision_allowed {
                    "--rust-sign with --method app-store requires --p12 <file.p12> or --cert <pem/der> + --key <pem/der> (or pass --allow-asc-writes with ASC credentials for automatic provisioning)"
                } else {
                    "--rust-sign with --method app-store requires --p12 <file.p12>, --cert <pem/der> + --key <pem/der>, or ASC credentials (ASC_KEY_ID / ASC_ISSUER_ID / AuthKey.p8)"
                };
                bail!("{msg}");
            }
            "-".to_string()
        } else {
            prep.needs.requested_identity.clone()
        }
    } else if let Some(ref id) = prep.keychain_identity {
        id.clone()
    } else if opts.allow_xcodebuild_fallback {
        return run_xcodebuild_export_fallback(
            opts,
            &prep.needs.team_id,
            prep.started_at,
            on_xcodebuild_export,
        );
    } else {
        bail!(
            "signing identity '{}' not found in local Keychain (and neither ASC credentials nor fallback available)",
            prep.needs.requested_identity
        );
    };

    let stage_parent = opts
        .output_ipa
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(stage_parent)?;
    let tmp_stage = tempfile::Builder::new()
        .prefix("xcloom-ipa-")
        .tempdir_in(stage_parent)?;
    let app_file_name = prep
        .src_app
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let staged_app = if prep.needs.is_macos_bundle {
        tmp_stage.path().join(&app_file_name)
    } else {
        let payload_dir = tmp_stage.path().join("Payload");
        fs::create_dir_all(&payload_dir)?;
        payload_dir.join(&app_file_name)
    };
    clone_or_copy_entry(&prep.src_app, &staged_app)?;

    let root_plist_path = if staged_app.join("Info.plist").is_file() {
        staged_app.join("Info.plist")
    } else {
        staged_app.join("Contents").join("Info.plist")
    };
    if root_plist_path.is_file() && opts.export_method == ExportMethod::AppStore {
        let (mut root_pl, fmt) = read_plist_preserving_format(&root_plist_path)?;
        if opts.internal_only {
            root_pl.insert("TFInternalTestingOnly".into(), Value::Boolean(true));
        } else {
            root_pl.remove("TFInternalTestingOnly");
        }
        write_plist_with_format(&root_plist_path, &root_pl, fmt)?;
    }

    let active_signing_cert_sha256: Option<String> = match prep.pure_material {
        Some(SigningMaterial::Certificate { ref certs_der, .. }) => certs_der.first().map(|der| {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(der))
        }),
        _ => prep.keychain_cert_sha256.clone(),
    };
    let all_signables = discover_all_signable_bundles(&staged_app);
    let ent_dir = tmp_stage.path().join("entitlements");
    fs::create_dir_all(&ent_dir)?;

    let (ent_files, ent_dicts) = match prepare_staged_bundles(
        opts,
        &prep,
        &staged_app,
        &ent_dir,
        &all_signables,
        &resolved_identity,
        active_signing_cert_sha256.as_deref(),
    )? {
        StagedBundlesOutcome::Ready {
            ent_files,
            ent_dicts,
        } => (ent_files, ent_dicts),
        StagedBundlesOutcome::NeedsXcodebuildFallback => {
            return run_xcodebuild_export_fallback(
                opts,
                &prep.needs.team_id,
                prep.started_at,
                on_xcodebuild_export,
            );
        }
    };

    // Strip extended attributes across the entire staged app in one pure-Rust parallel pass.
    strip_xattrs_recursive(&staged_app);

    let pack_method = sign_staged_app_tree(
        &staged_app,
        &prep,
        all_signables,
        &ent_files,
        &ent_dicts,
        &resolved_identity,
    )?;

    if prep.needs.is_macos_bundle {
        return package_macos_bundle(
            opts,
            &prep,
            tmp_stage.path(),
            &staged_app,
            &app_file_name,
            &resolved_identity,
            pack_method,
        );
    }

    let top_dirs = generate_ios_symbols_top_dirs(opts, tmp_stage.path())?;
    let zip_info = pack_directory_to_ipa_zip(tmp_stage.path(), &top_dirs, &opts.output_ipa)?;
    Ok(PackedIpaResult {
        ipa_path: opts.output_ipa.clone(),
        ipa_bytes: zip_info.ipa_bytes,
        md5_hex: zip_info.md5_hex,
        sha256_hex: zip_info.sha256_hex,
        method: pack_method,
        elapsed_ms: prep.started_at.elapsed().as_millis(),
    })
}

/// Fast offline native Rust `.xcarchive -> .ipa` packager replacing `xcodebuild -exportArchive` &
/// Ruby `ipatool`. For App Store Connect auto-provisioning and ASC write-log tracking, use
/// `xcloom_worker::pack_ipa_with_asc_provisioning`.
pub fn pack_ipa_from_archive(opts: &PackIpaOptions) -> Result<PackedIpaResult> {
    let plan = plan_ipa_signing(opts, &[])?;
    finish_ipa_pack(opts, plan, None, false, || {})
}

fn dir_has_any_regular_file(root: &Path) -> bool {
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() {
            continue;
        }
        if sm.is_file() {
            return true;
        }
        if sm.is_dir() && dir_has_any_regular_file(&p) {
            return true;
        }
    }
    false
}

pub(crate) fn collect_ipa_top_dirs_with_symbols(symbols_dir: &Path) -> Vec<&'static str> {
    if dir_has_any_regular_file(symbols_dir) {
        vec!["Payload", "Symbols"]
    } else {
        vec!["Payload"]
    }
}

fn stream_hash_file(path: &Path) -> Result<(u64, String, String)> {
    use md5::Md5;
    use sha2::{Digest, Sha256};

    let mut f = fs::File::open(path)?;
    let mut md5 = Md5::new();
    let mut sha = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        md5.update(&buf[..n]);
        sha.update(&buf[..n]);
        total += n as u64;
    }
    Ok((
        total,
        hex::encode(md5.finalize()),
        hex::encode(sha.finalize()),
    ))
}

fn darwin_user_temp_dir() -> Option<PathBuf> {
    if let Ok(out) = Command::new("/usr/bin/getconf")
        .arg("DARWIN_USER_TEMP_DIR")
        .output()
        && out.status.success()
    {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() {
            let p = PathBuf::from(s);
            if p.is_dir() {
                return Some(p);
            }
        }
    }
    None
}

fn dir_contains_file_named(root: &Path, target_name: &str, max_depth: usize) -> bool {
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.file_name().and_then(|s| s.to_str()) == Some(target_name) && p.is_file() {
            return true;
        }
        if max_depth > 1
            && p.is_dir()
            && !p.is_symlink()
            && dir_contains_file_named(&p, target_name, max_depth - 1)
        {
            return true;
        }
    }
    false
}

/// Remove `XcodeDistPipeline.*` scratch directories left by `xcodebuild -exportArchive` in
/// `temp_root` that are at least as new as `started_marker` and contain our exported `.ipa`.
fn cleanup_xcode_dist_pipeline_dirs(
    temp_root: &Path,
    started_marker: &Path,
    ipa_file_name: &str,
) -> usize {
    if ipa_file_name.is_empty() || !temp_root.is_dir() {
        return 0;
    }
    let Ok(marker_mtime) = fs::metadata(started_marker).and_then(|m| m.modified()) else {
        return 0;
    };
    let Ok(entries) = fs::read_dir(temp_root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let p = entry.path();
        let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !name.starts_with("XcodeDistPipeline.") || !p.is_dir() {
            continue;
        }
        let Ok(mtime) = fs::metadata(&p).and_then(|m| m.modified()) else {
            continue;
        };
        if mtime < marker_mtime {
            continue;
        }
        if dir_contains_file_named(&p, ipa_file_name, 4) && fs::remove_dir_all(&p).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn run_xcodebuild_export_fallback(
    opts: &PackIpaOptions,
    team_id: &str,
    t0: Instant,
    on_xcodebuild_export: impl FnOnce(),
) -> Result<PackedIpaResult> {
    let stage_parent = opts
        .output_ipa
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/tmp"));
    fs::create_dir_all(stage_parent)?;
    let tmp_exp = tempfile::Builder::new()
        .prefix("xcloom-xcexp-")
        .tempdir_in(stage_parent)?;
    let plist_path = tmp_exp.path().join("ExportOptions.plist");
    let export_dir = tmp_exp.path().join("export");
    let export_began = tmp_exp.path().join("export-began");
    let _ = fs::write(&export_began, b"");

    let mut d = Dictionary::new();
    d.insert(
        "method".into(),
        Value::String(opts.export_method.xcodebuild_method().into()),
    );
    d.insert("destination".into(), Value::String("export".into()));
    if !team_id.is_empty() {
        d.insert("teamID".into(), Value::String(team_id.to_string()));
    }
    d.insert("signingStyle".into(), Value::String("automatic".into()));
    if opts.export_method == ExportMethod::AppStore {
        d.insert("uploadSymbols".into(), Value::Boolean(opts.upload_symbols));
        d.insert(
            "testFlightInternalTestingOnly".into(),
            Value::Boolean(opts.internal_only),
        );
        d.insert(
            "manageAppVersionAndBuildNumber".into(),
            Value::Boolean(false),
        );
    }
    write_plist_with_format(&plist_path, &d, PlistFormat::Xml)?;

    on_xcodebuild_export();
    let xcodebuild_bin = opts
        .xcodebuild_bin_override
        .as_deref()
        .unwrap_or_else(|| Path::new("/usr/bin/xcodebuild"));
    let mut cmd = Command::new(xcodebuild_bin);
    cmd.env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .args(["-exportArchive", "-archivePath"])
        .arg(&opts.archive_path)
        .arg("-exportOptionsPlist")
        .arg(&plist_path)
        .arg("-exportPath")
        .arg(&export_dir)
        .args(&opts.asc_auth_flags);
    let out = cmd.output()?;
    if !out.status.success() {
        bail!(
            "xcodebuild -exportArchive failed: {}",
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .chain(String::from_utf8_lossy(&out.stderr).lines())
                .rev()
                .take(15)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    let produced = fs::read_dir(&export_dir)?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("ipa"))
        .ok_or_else(|| anyhow::anyhow!("xcodebuild -exportArchive produced no .ipa"))?;
    let produced_name = produced
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    if let Some(parent) = opts
        .output_ipa
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        fs::create_dir_all(parent)?;
    }
    fs::rename(&produced, &opts.output_ipa)
        .or_else(|_| fs::copy(&produced, &opts.output_ipa).map(|_| ()))?;

    if let Some(user_tmp) = darwin_user_temp_dir() {
        let _ = cleanup_xcode_dist_pipeline_dirs(&user_tmp, &export_began, &produced_name);
    }

    let (ipa_bytes, md5_hex, sha256_hex) = stream_hash_file(&opts.output_ipa)?;
    Ok(PackedIpaResult {
        ipa_path: opts.output_ipa.clone(),
        ipa_bytes,
        md5_hex,
        sha256_hex,
        method: PackMethod::XcodebuildCloudFallback,
        elapsed_ms: t0.elapsed().as_millis(),
    })
}

#[cfg(test)]
#[path = "ipa_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "ipa_keychain_tests.rs"]
mod keychain_tests;
