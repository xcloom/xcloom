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
use xcloom_sign::{sign_app_tree_pure, ProvisioningProfileMeta, SigningMaterial};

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
    /// Keychain/pure-Rust re-signing and ASC certificate/profile auto-provisioning.
    pub force_xcodebuild_export: bool,
    /// Allow pure-Rust ASC REST API certificate/profile auto-provisioning when local Keychain
    /// signing identity or provisioning profile is absent. Defaults to `false` (read-only).
    pub allow_asc_auto_provision: bool,
    /// Optional explicit App Store Connect credentials override (avoids touching `$HOME/.appstoreconnect`).
    pub asc_creds_override: Option<xcloom_asc::AscCredentials>,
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
            allow_asc_auto_provision: false,
            asc_creds_override: None,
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
    /// ASC write operations actually invoked during packaging (empty when read-only).
    pub asc_write_calls: Vec<String>,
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

fn default_profile_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let cache_prov = xcloom_core::cache_root::cache_root().join("provisioning");
    if let Some(resolved) = xcloom_asc::resolve_provisioning_cache_dir(Some(&cache_prov)) {
        dirs.push(resolved);
    }
    for dir in
        xcloom_sign::default_local_profile_dirs(Some(&xcloom_asc::default_provisioning_cache_dir()))
    {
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

/// Fast native Rust `.xcarchive -> .ipa` packager replacing `xcodebuild -exportArchive` & Ruby `ipatool`.
/// Automatically checks `~/.cache/xcloom/provisioning/` and provisions missing certs/profiles via ASC REST API!
pub fn pack_ipa_from_archive(opts: &PackIpaOptions) -> Result<PackedIpaResult> {
    pack_ipa_from_archive_with_asc(opts, None, None)
}

/// Same as [`pack_ipa_from_archive`], with optional explicit `AscCredentials` and custom `asc_base_url`
/// for pure-Rust App Store Connect auto-provisioning when local Keychain or profiles are absent.
pub fn pack_ipa_from_archive_with_asc(
    opts: &PackIpaOptions,
    asc_creds_override: Option<&xcloom_asc::AscCredentials>,
    asc_base_url: Option<&str>,
) -> Result<PackedIpaResult> {
    let t0 = Instant::now();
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
        if !Path::new("/usr/bin/xcodebuild").is_file() {
            bail!("--xcode-export / force_xcodebuild_export requires /usr/bin/xcodebuild on macOS");
        }
        return run_xcodebuild_export_fallback(opts, &team_id, t0, &[]);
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
        default_identity
    } else {
        opts.signing_identity.as_str()
    };
    let is_dist_cert =
        requested_identity.contains("Distribution") || requested_identity.contains("Application");

    let (target_bundle_ids, archived_ent_by_bid) =
        collect_app_and_extension_bundles_with_entitlements(&src_app);
    let asc_profile_type =
        xcloom_asc::AscProfileType::for_platform_and_method(is_macos_bundle, opts.export_method);
    let asc_cert_type = xcloom_asc::AscCertificateType::for_platform_and_method(
        is_macos_bundle,
        opts.export_method,
    );
    let mut cand_keys = Vec::new();
    if let Some(ref kp) = opts.key_path {
        cand_keys.push(kp.clone());
    }
    let mut cand_p12s = Vec::new();
    if let Some(ref p12) = opts.p12_path {
        cand_p12s.push((p12.clone(), opts.p12_password.clone()));
    }
    let prov_opts = xcloom_asc::ProvisionOptions {
        request: xcloom_asc::ProvisionRequest {
            bundle_ids: target_bundle_ids.clone(),
            profile_type: asc_profile_type,
            certificate_type: Some(asc_cert_type),
            team_id: (!opts.team_id.trim().is_empty()).then(|| opts.team_id.trim().to_string()),
            register_devices: Vec::new(),
            cache_dir: opts.provisioning_cache_dir.clone(),
            // Empty = xcloom-asc generates a random per-file .p12 password (stored 0600).
            p12_password: opts.p12_password.clone(),
            force_refresh: false,
        },
        revoke_expired: false,
        revoke_certificate_ids: Vec::new(),
        candidate_key_paths: cand_keys,
        candidate_p12_paths: cand_p12s,
        entitlements_by_bundle_id: archived_ent_by_bid,
        entitlements_paths: BTreeMap::new(),
    };

    let mut use_pure_rust = opts.pure_rust_sign
        || opts.p12_path.is_some()
        || (opts.cert_path.is_some() && opts.key_path.is_some())
        || !Path::new("/usr/bin/codesign").is_file();

    let mut pure_material = if let Some(ref p12) = opts.p12_path {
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

    // Build initial profile search directories (respecting `provisioning_cache_dir` override when set;
    // never touching host `$HOME/.cache/xcloom/provisioning` under `#[cfg(test)]`).
    let mut pdirs = resolve_ipa_profile_search_dirs_with(
        opts,
        cfg!(test),
        default_profile_dirs,
        xcloom_asc::default_provisioning_cache_dir,
    );

    let mut profiles = load_profiles(&pdirs);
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
            requested_identity,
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

    // Auto-check provisioning cache first, then pure-Rust ASC auto-provisioning (`ensure_signing_assets_blocking`)
    // whenever local Keychain identity or `.mobileprovision` is missing—unless disabled by
    // `allow_asc_auto_provision == false` (the default) or `force_xcodebuild_export == true`.
    let asc_write_log = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let snapshot_writes = || -> Vec<String> {
        asc_write_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    };
    let allow_auto_prov = opts.allow_asc_auto_provision && !opts.force_xcodebuild_export;
    let asc_creds_avail = if allow_auto_prov && (missing_signing_cert || missing_any_profile) {
        asc_creds_override
            .cloned()
            .or_else(|| opts.asc_creds_override.clone())
            .or_else(|| xcloom_asc::AscCredentials::from_xcodebuild_flags(&opts.asc_auth_flags))
            .or_else(xcloom_asc::AscCredentials::discover_local)
    } else {
        asc_creds_override
            .cloned()
            .or_else(|| opts.asc_creds_override.clone())
            .or_else(|| xcloom_asc::AscCredentials::from_xcodebuild_flags(&opts.asc_auth_flags))
    };
    if !opts.force_xcodebuild_export
        && requested_identity != "-"
        && (missing_signing_cert || missing_any_profile)
        && !target_bundle_ids.is_empty()
    {
        let allow_local_cache_lookup = !cfg!(test) || prov_opts.request.cache_dir.is_some();
        let cached_opt = if allow_local_cache_lookup {
            xcloom_asc::try_load_cached_signing_assets_with_options(&prov_opts)
        } else {
            None
        };
        let provisioned_opt = if cached_opt.is_some() {
            cached_opt
        } else if allow_auto_prov {
            if let Some(ref creds) = asc_creds_avail {
                match xcloom_asc::ensure_signing_assets_with_options_and_log_blocking(
                    creds.clone(),
                    asc_base_url.map(|s| s.to_string()),
                    prov_opts.clone(),
                    asc_write_log.clone(),
                ) {
                    Ok(assets) => Some(assets),
                    Err(e)
                        if !use_pure_rust
                            && opts.allow_xcodebuild_fallback
                            && Path::new("/usr/bin/xcodebuild").is_file()
                            && snapshot_writes().is_empty() =>
                    {
                        let _ = e;
                        None
                    }
                    Err(e) => return Err(xcloom_asc::attach_asc_write_calls(e, snapshot_writes())),
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some(prov) = provisioned_opt {
            if team_id.is_empty() && !prov.team_id.is_empty() {
                team_id = prov.team_id.clone();
            }
            if pure_material.is_none() {
                use_pure_rust = true;
                pure_material = Some(prov.load_signing_material(opts.cert_chain_path.as_deref())?);
            }
            if let Some(parent) = prov.primary_profile_path.parent() {
                let pb = parent.to_path_buf();
                if !pdirs.contains(&pb) {
                    pdirs.insert(0, pb);
                }
            }
            for prof_path in prov.profiles_by_bundle_id.values() {
                if let Some(parent) = prof_path.parent() {
                    let pb = parent.to_path_buf();
                    if !pdirs.contains(&pb) {
                        pdirs.insert(0, pb);
                    }
                }
            }
            profiles = load_profiles(&pdirs);
        }
    }

    if use_pure_rust && pure_material.is_none() {
        pure_material = Some(SigningMaterial::AdHoc);
    }

    let resolved_identity = if use_pure_rust {
        if pure_material.as_ref().map(|m| m.is_adhoc()).unwrap_or(true) {
            if opts.export_method == ExportMethod::AppStore {
                let msg = if !opts.allow_asc_auto_provision {
                    "--rust-sign with --method app-store requires --p12 <file.p12> or --cert <pem/der> + --key <pem/der> (or pass --allow-asc-writes with ASC credentials for automatic provisioning)"
                } else {
                    "--rust-sign with --method app-store requires --p12 <file.p12>, --cert <pem/der> + --key <pem/der>, or ASC credentials (ASC_KEY_ID / ASC_ISSUER_ID / AuthKey.p8)"
                };
                return Err(xcloom_asc::attach_asc_write_calls(
                    anyhow::anyhow!(msg),
                    snapshot_writes(),
                ));
            }
            "-".to_string()
        } else {
            requested_identity.to_string()
        }
    } else if let Some(id) = keychain_identity {
        id
    } else if opts.allow_xcodebuild_fallback {
        return run_xcodebuild_export_fallback(opts, &team_id, t0, &snapshot_writes());
    } else {
        return Err(xcloom_asc::attach_asc_write_calls(
            anyhow::anyhow!(
                "signing identity '{}' not found in local Keychain (and neither ASC credentials nor fallback available)",
                requested_identity
            ),
            snapshot_writes(),
        ));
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
    let app_file_name = src_app.file_name().unwrap().to_string_lossy().into_owned();
    let staged_app = if is_macos_bundle {
        tmp_stage.path().join(&app_file_name)
    } else {
        let payload_dir = tmp_stage.path().join("Payload");
        fs::create_dir_all(&payload_dir)?;
        payload_dir.join(&app_file_name)
    };
    clone_or_copy_entry(&src_app, &staged_app)?;

    // 1. Update root Info.plist TFInternalTestingOnly flag when exporting for App Store / TestFlight.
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

    // 2. Prepare embedded.mobileprovision and entitlements for all App/Extension/AppClip bundles.
    let active_signing_cert_sha256: Option<String> = match pure_material {
        Some(SigningMaterial::Certificate { ref certs_der, .. }) => certs_der.first().map(|der| {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(der))
        }),
        _ => keychain_cert_sha256,
    };
    let all_signables = discover_all_signable_bundles(&staged_app);
    let ent_dir = tmp_stage.path().join("entitlements");
    fs::create_dir_all(&ent_dir)?;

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
        let rel = bundle_path.strip_prefix(&staged_app)?;
        let orig_bundle = if rel.as_os_str().is_empty() {
            src_app.clone()
        } else {
            src_app.join(rel)
        };
        let archived_ent = read_archived_entitlements(&orig_bundle);

        let matched_prof = match_profile_with_cert(
            &profiles,
            &team_id,
            bundle_id,
            effective_profile_method,
            is_dist_cert,
            active_signing_cert_sha256.as_deref(),
        );
        if let Some(prof) = matched_prof {
            let prof_rel = profile_filename_for_bundle(bundle_path);
            fs::write(bundle_path.join(prof_rel), &prof.raw_bytes)?;
        } else if is_dist_cert && resolved_identity != "-" {
            if opts.allow_xcodebuild_fallback {
                return run_xcodebuild_export_fallback(opts, &team_id, t0, &snapshot_writes());
            }
            return Err(xcloom_asc::attach_asc_write_calls(
                anyhow::anyhow!(
                    "missing local {:?} provisioning profile for {team_id}.{bundle_id}",
                    opts.export_method
                ),
                snapshot_writes(),
            ));
        }

        let synth = synthesize_entitlements(
            &archived_ent,
            matched_prof,
            &team_id,
            bundle_id,
            opts.export_method,
            is_dist_cert,
            is_macos_bundle,
        );
        let ent_path = ent_dir.join(format!("ent-{idx}.plist"));
        write_plist_with_format(&ent_path, &synth, PlistFormat::Xml)?;
        ent_files.insert(bundle_path.clone(), ent_path);
        ent_dicts.insert(bundle_path.clone(), synth);
    }

    // Strip extended attributes across the entire staged app in one pure-Rust parallel pass (~0.5ms, 0 subprocesses!).
    strip_xattrs_recursive(&staged_app);

    let pack_method = if let Some(ref mat) = pure_material {
        sign_app_tree_pure(&staged_app, &team_id, &ent_dicts, mat)?;
        PackMethod::PureRustKeychainlessPack
    } else {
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
                    let mut args: Vec<OsString> =
                        build_codesign_base_args(&resolved_identity, is_macos_bundle, is_dist_cert)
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
        PackMethod::NativeRustPack
    };

    // 4. macOS `.pkg` / `.zip` packaging vs iOS/visionOS/tvOS `Payload/` `.ipa` packaging!
    if is_macos_bundle {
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
            pb.arg("--component").arg(&staged_app).arg("/Applications");
            let inst_candidates = installer_identity_candidates_for_method(opts.export_method);
            let matched_installer = inst_candidates
                .iter()
                .find_map(|inst_cand| resolve_local_installer_identity(inst_cand, &team_id));
            if let Some(inst_id) = matched_installer {
                pb.arg("--sign").arg(inst_id);
            } else if is_dist_cert && resolved_identity != "-" {
                let team_note = if team_id.trim().is_empty() {
                    String::new()
                } else {
                    format!(" for team '{}'", team_id.trim())
                };
                return Err(xcloom_asc::attach_asc_write_calls(
                    anyhow::anyhow!(
                        "no matching macOS installer certificate ({}) found in local Keychain{team_note}; refusing to produce an unsigned .pkg for {:?} export",
                        inst_candidates.join(" / "),
                        opts.export_method
                    ),
                    snapshot_writes(),
                ));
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
                elapsed_ms: t0.elapsed().as_millis(),
                asc_write_calls: snapshot_writes(),
            });
        }
        let zip_info = pack_directory_to_ipa_zip(
            tmp_stage.path(),
            &[app_file_name.as_str()],
            &opts.output_ipa,
        )?;
        return Ok(PackedIpaResult {
            ipa_path: opts.output_ipa.clone(),
            ipa_bytes: zip_info.ipa_bytes,
            md5_hex: zip_info.md5_hex,
            sha256_hex: zip_info.sha256_hex,
            method: pack_method,
            elapsed_ms: t0.elapsed().as_millis(),
            asc_write_calls: snapshot_writes(),
        });
    }

    // 4b. Optional iOS Symbols/ generation when upload_symbols == true.
    let mut top_dirs = vec!["Payload"];
    let dsyms_dir = opts.archive_path.join("dSYMs");
    let symbols_tool = Path::new("/usr/bin/symbols");
    if opts.upload_symbols && dsyms_dir.is_dir() && symbols_tool.is_file() {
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
        if !dwarf_files.is_empty() {
            let symbols_out = tmp_stage.path().join("Symbols");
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
        }
    }

    // 5. Parallel multi-core SIMD Deflate ZIP + inline MD5/SHA-256!
    let zip_info = pack_directory_to_ipa_zip(tmp_stage.path(), &top_dirs, &opts.output_ipa)?;
    Ok(PackedIpaResult {
        ipa_path: opts.output_ipa.clone(),
        ipa_bytes: zip_info.ipa_bytes,
        md5_hex: zip_info.md5_hex,
        sha256_hex: zip_info.sha256_hex,
        method: pack_method,
        elapsed_ms: t0.elapsed().as_millis(),
        asc_write_calls: snapshot_writes(),
    })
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
    prior_writes: &[String],
) -> Result<PackedIpaResult> {
    let mut asc_write_calls: Vec<String> = prior_writes.to_vec();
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

    if opts
        .asc_auth_flags
        .iter()
        .any(|f| f == "-allowProvisioningUpdates")
    {
        asc_write_calls.push("xcodebuild-export:allowProvisioningUpdates".to_string());
    }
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
        return Err(xcloom_asc::attach_asc_write_calls(
            anyhow::anyhow!(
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
            ),
            asc_write_calls,
        ));
    }

    let produced = fs::read_dir(&export_dir)?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("ipa"))
        .ok_or_else(|| {
            xcloom_asc::attach_asc_write_calls(
                anyhow::anyhow!("xcodebuild -exportArchive produced no .ipa"),
                asc_write_calls.clone(),
            )
        })?;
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
        asc_write_calls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use std::time::SystemTime;
    // Only the T1 `pack_ipa_*` tests (real `codesign` oracle) use these.
    #[cfg(feature = "oracle-tests")]
    use {
        axum::routing::get,
        axum::{Json, Router},
        base64::engine::general_purpose::STANDARD as B64_STD,
        base64::Engine,
        p256::ecdsa::SigningKey as P256SigningKey,
        p256::elliptic_curve::Generate as _,
        p256::pkcs8::{EncodePrivateKey, LineEnding},
        serde_json::json,
        std::sync::{Arc, Mutex},
        xcloom_asc::{
            AscCredentials, AscProfileType, AscUploadClient, ProvisionOptions, ProvisionRequest,
        },
        xcloom_core::zip_read::ZipArchiveReader,
        xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS,
        xcloom_sign::der_cms::verify_pkcs10_csr_der,
        xcloom_sign::der_cms::{
            build_x500_name_cn, build_x509_certificate_der, extract_x509_meta, CodeSignPrivateKey,
        },
    };

    #[cfg(feature = "oracle-tests")]
    fn make_arm64_macho_exec() -> Vec<u8> {
        let mut bin = vec![0u8; 0x8000];
        bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        bin[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        bin[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds = 2
        bin[20..24].copy_from_slice(&(152u32 + 72u32).to_le_bytes());
        bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        let c0 = 32usize;
        bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
        bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());

        let s0 = c0 + 72;
        bin[s0..s0 + 6].copy_from_slice(b"__text");
        bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
        bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
        bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());

        let c1 = 184usize;
        bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());
        bin
    }

    #[cfg(feature = "oracle-tests")]
    #[tokio::test]
    async fn pack_ipa_keychainless_auto_provision_cache_eliminates_xcodebuild_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_dir = tmp.path().join("prov-cache");

        // Build synthetic `.xcarchive`
        let xcarchive = tmp.path().join("Demo.xcarchive");
        let app_dir = xcarchive
            .join("Products")
            .join("Applications")
            .join("Demo.app");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(app_dir.join("Demo"), make_arm64_macho_exec()).unwrap();
        fs::write(app_dir.join("PkgInfo"), b"APPL????").unwrap();

        let mut info = Dictionary::new();
        info.insert("CFBundleExecutable".into(), Value::String("Demo".into()));
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.example.packdemo".into()),
        );
        info.insert("CFBundlePackageType".into(), Value::String("APPL".into()));
        info.insert(
            "CFBundleShortVersionString".into(),
            Value::String("1.0".into()),
        );
        info.insert("CFBundleVersion".into(), Value::String("99".into()));
        write_plist_with_format(&app_dir.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

        // Start mock App Store Connect server to provision cert + App Store profile into `cache_dir`
        let p8_key = P256SigningKey::generate();
        let p8_path = tmp.path().join("AuthKey_PACK1.p8");
        fs::write(
            &p8_path,
            p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
        )
        .unwrap();
        let creds = AscCredentials {
            key_id: "PACK1".into(),
            issuer_id: "00000000-0000-0000-0000-000000000099".into(),
            p8_path,
        };

        let ca_key = Arc::new(CodeSignPrivateKey::test_fixture_rsa_2048(1));
        let minted_der: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));

        let router = Router::new()
            .route(
                "/v1/certificates",
                get(|| async { Json(json!({ "data": [] })) }).post({
                    let ca = ca_key.clone();
                    let md = minted_der.clone();
                    move |Json(req): Json<serde_json::Value>| {
                        let csr_b64 = req["data"]["attributes"]["csrContent"]
                            .as_str()
                            .unwrap()
                            .to_string();
                        let spki =
                            verify_pkcs10_csr_der(&B64_STD.decode(csr_b64).unwrap()).unwrap();
                        let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                        let subj = build_x500_name_cn("Apple Distribution: Pack Test", "US");
                        let cert_der = build_x509_certificate_der(
                            101,
                            &wwdr.subject_tlv,
                            &subj,
                            &spki,
                            &ca,
                            false,
                        )
                        .unwrap();
                        *md.lock().unwrap() = cert_der.clone();
                        async move {
                            Json(json!({
                                "data": {
                                    "id": "CERT_PACK",
                                    "attributes": {
                                        "certificateType": "IOS_DISTRIBUTION",
                                        "displayName": "Apple Distribution: Pack Test",
                                        "serialNumber": "101",
                                        "certificateContent": B64_STD.encode(&cert_der),
                                    }
                                }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/v1/bundleIds",
                get(|| async { Json(json!({ "data": [] })) }).post(|| async {
                    Json(json!({
                        "data": {
                            "id": "BID_PACK",
                            "attributes": {
                                "identifier": "com.example.packdemo",
                                "name": "Pack Demo",
                                "platform": "IOS",
                                "seedId": "TEAMPACK99",
                            }
                        }
                    }))
                }),
            )
            .route(
                "/v1/profiles",
                get(|| async { Json(json!({ "data": [] })) }).post({
                    let md = minted_der.clone();
                    move || {
                        let cert_der = md.lock().unwrap().clone();
                        let mut ent = Dictionary::new();
                        ent.insert(
                            "application-identifier".into(),
                            Value::String("TEAMPACK99.com.example.packdemo".into()),
                        );
                        ent.insert(
                            "com.apple.developer.team-identifier".into(),
                            Value::String("TEAMPACK99".into()),
                        );
                        ent.insert("get-task-allow".into(), Value::Boolean(false));
                        ent.insert("beta-reports-active".into(), Value::Boolean(true));

                        let mut pl = Dictionary::new();
                        pl.insert("UUID".into(), Value::String("uuid-pack-99".into()));
                        pl.insert(
                            "TeamIdentifier".into(),
                            Value::Array(vec![Value::String("TEAMPACK99".into())]),
                        );
                        pl.insert("Entitlements".into(), Value::Dictionary(ent));
                        pl.insert(
                            "DeveloperCertificates".into(),
                            Value::Array(vec![Value::Data(cert_der)]),
                        );
                        pl.insert(
                            "ExpirationDate".into(),
                            Value::Date(plist::Date::from(
                                SystemTime::now() + Duration::from_secs(86_400 * 180),
                            )),
                        );
                        let mut xml = Vec::new();
                        Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();
                        let cms = xcloom_test_support::cms_signed_data(&xml);
                        async move {
                            Json(json!({
                                "data": {
                                    "id": "PROF_PACK",
                                    "attributes": {
                                        "name": "XCLoom IOS_APP_STORE com.example.packdemo",
                                        "uuid": "uuid-pack-99",
                                        "profileType": "IOS_APP_STORE",
                                        "profileState": "ACTIVE",
                                        "profileContent": B64_STD.encode(&cms),
                                    }
                                }
                            }))
                        }
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        // Pre-provision into `cache_dir` (hardened store: private key lives only inside the
        // password-protected `.p12` with its 0600 password file, never as a plaintext `.key.pem`),
        // then verify `pack_ipa_from_archive` picks up the cached `.p12` + `.mobileprovision`
        // automatically AND works with explicit `--p12`, both with `allow_xcodebuild_fallback: false`
        // and producing a cryptographically verified `.ipa` in `PureRustKeychainlessPack` mode.
        let asc_client =
            AscUploadClient::new(creds.clone(), Some(format!("http://{addr}")), 4).unwrap();
        let mint_key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
        let assets = asc_client
            .ensure_signing_assets_with_mint_key(
                &ProvisionOptions::from_request(ProvisionRequest {
                    bundle_ids: vec!["com.example.packdemo".into()],
                    profile_type: AscProfileType::IosAppStore,
                    certificate_type: None,
                    team_id: None,
                    register_devices: Vec::new(),
                    cache_dir: Some(cache_dir.clone()),
                    p12_password: "pack-pw".into(),
                    force_refresh: false,
                }),
                Some(&mint_key),
            )
            .await
            .unwrap();

        assert!(
            assets.key_path.as_os_str().is_empty(),
            "provisioned cache must not write a plaintext .key.pem; got {:?}",
            assets.key_path
        );
        assert!(assets.p12_path.is_file());
        let pw_path = assets
            .p12_password_path
            .as_ref()
            .expect("provisioned cache must write a 0600 .p12 password file");
        assert!(pw_path.is_file());
        let expected_cert_sha256 = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&*minted_der.lock().unwrap()))
        };

        let unpack_and_verify_ipa = |ipa_path: &Path, stage_name: &str| {
            let extract_root = tmp.path().join(stage_name);
            crate::unpack_ipa_confined(ipa_path, &extract_root).unwrap();
            let unpacked_app = extract_root.join("Payload/Demo.app");
            assert!(
                unpacked_app.join("embedded.mobileprovision").is_file(),
                "packaged .ipa must contain Payload/Demo.app/embedded.mobileprovision"
            );
            assert!(
                unpacked_app.join("_CodeSignature/CodeResources").is_file(),
                "packaged .ipa must contain _CodeSignature/CodeResources"
            );
            let report = xcloom_sign::verify_signature_pure(&unpacked_app).unwrap();
            assert!(!report.adhoc, "App Store .ipa must not be ad-hoc signed");
            assert!(report.has_cms, "App Store .ipa must carry a CMS signature");
            assert_eq!(report.team_id, "TEAMPACK99");
            assert_eq!(report.identifier, "com.example.packdemo");
            assert!(report.has_entitlements && report.has_der_entitlements);
            assert_eq!(
                report.signer_cert_sha256.as_deref(),
                Some(expected_cert_sha256.as_str())
            );
        };

        // 1) Auto-provision cache lookup: no explicit cert/key/p12/profile/team_id required.
        let out_ipa_cached = tmp.path().join("Demo-cached.ipa");
        let packed_cached = pack_ipa_from_archive(&PackIpaOptions {
            archive_path: xcarchive.clone(),
            output_ipa: out_ipa_cached.clone(),
            team_id: String::new(), // auto-resolved from provisioned cache
            signing_identity: "Apple Distribution".into(),
            export_method: ExportMethod::AppStore,
            internal_only: true,
            upload_symbols: false,
            provisioning_cache_dir: Some(cache_dir.clone()),
            allow_xcodebuild_fallback: false,
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        })
        .unwrap();

        assert_eq!(packed_cached.method, PackMethod::PureRustKeychainlessPack);
        assert!(packed_cached.asc_write_calls.is_empty());
        assert!(out_ipa_cached.is_file());
        unpack_and_verify_ipa(&out_ipa_cached, "verify-cached");

        // 2) Explicit `.p12` + generated store password + explicit profile path.
        let store_p12_pw = fs::read_to_string(pw_path)
            .unwrap()
            .trim_end_matches(['\r', '\n'])
            .to_string();
        let out_ipa_p12 = tmp.path().join("Demo-p12.ipa");
        let packed_p12 = pack_ipa_from_archive(&PackIpaOptions {
            archive_path: xcarchive.clone(),
            output_ipa: out_ipa_p12.clone(),
            team_id: String::new(), // auto-resolved from explicit_profile
            signing_identity: "Apple Distribution".into(),
            export_method: ExportMethod::AppStore,
            internal_only: true,
            upload_symbols: false,
            profile_dirs: vec![cache_dir.clone()],
            allow_xcodebuild_fallback: false,
            asc_auth_flags: Vec::new(),
            cert_path: None,
            key_path: None,
            cert_chain_path: None,
            p12_path: Some(assets.p12_path),
            p12_password: store_p12_pw,
            explicit_profile: Some(assets.primary_profile_path.clone()),
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        })
        .unwrap();

        assert_eq!(packed_p12.method, PackMethod::PureRustKeychainlessPack);
        assert!(packed_p12.asc_write_calls.is_empty());
        assert!(out_ipa_p12.is_file());
        unpack_and_verify_ipa(&out_ipa_p12, "verify-p12");

        // 3) Explicit `--cert` + `--key` PEM + explicit profile path.
        let key_pem_path = tmp.path().join("explicit-mint.key.pem");
        fs::write(&key_pem_path, mint_key.to_pkcs8_pem().unwrap().as_bytes()).unwrap();
        let out_ipa_cert_key = tmp.path().join("Demo-cert-key.ipa");
        let packed_cert_key = pack_ipa_from_archive(&PackIpaOptions {
            archive_path: xcarchive,
            output_ipa: out_ipa_cert_key.clone(),
            team_id: String::new(), // auto-resolved from explicit_profile
            signing_identity: "Apple Distribution".into(),
            export_method: ExportMethod::AppStore,
            internal_only: true,
            upload_symbols: false,
            profile_dirs: vec![cache_dir],
            allow_xcodebuild_fallback: false,
            asc_auth_flags: Vec::new(),
            cert_path: Some(assets.cert_path),
            key_path: Some(key_pem_path),
            cert_chain_path: None,
            p12_path: None,
            p12_password: String::new(),
            explicit_profile: Some(assets.primary_profile_path),
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        })
        .unwrap();

        assert_eq!(packed_cert_key.method, PackMethod::PureRustKeychainlessPack);
        assert!(packed_cert_key.asc_write_calls.is_empty());
        assert!(out_ipa_cert_key.is_file());
        unpack_and_verify_ipa(&out_ipa_cert_key, "verify-cert-key");
    }

    #[allow(clippy::too_many_arguments)]
    fn build_cms_mobileprovision(
        team_id: &str,
        app_id_pattern: &str,
        devices: Option<Vec<&str>>,
        enterprise: bool,
        get_task_allow: bool,
        beta_active: bool,
        creation_offset_secs: i64,
        exp_offset_secs: i64,
    ) -> Vec<u8> {
        let now = SystemTime::now();
        let mk_time = |off: i64| -> SystemTime {
            if off >= 0 {
                now + Duration::from_secs(off as u64)
            } else {
                now - Duration::from_secs((-off) as u64)
            }
        };
        let mut ent = Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            Value::String(app_id_pattern.into()),
        );
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(team_id.into()),
        );
        ent.insert("get-task-allow".into(), Value::Boolean(get_task_allow));
        if beta_active {
            ent.insert("beta-reports-active".into(), Value::Boolean(true));
        }
        let mut pl = Dictionary::new();
        pl.insert(
            "TeamIdentifier".into(),
            Value::Array(vec![Value::String(team_id.into())]),
        );
        pl.insert("Entitlements".into(), Value::Dictionary(ent));
        if let Some(devs) = devices {
            pl.insert(
                "ProvisionedDevices".into(),
                Value::Array(devs.into_iter().map(|s| Value::String(s.into())).collect()),
            );
        }
        if enterprise {
            pl.insert("ProvisionsAllDevices".into(), Value::Boolean(true));
        }
        pl.insert(
            "CreationDate".into(),
            Value::Date(plist::Date::from(mk_time(creation_offset_secs))),
        );
        pl.insert(
            "ExpirationDate".into(),
            Value::Date(plist::Date::from(mk_time(exp_offset_secs))),
        );
        let mut xml = Vec::new();
        Value::Dictionary(pl).to_writer_xml(&mut xml).unwrap();

        xcloom_test_support::cms_signed_data(&xml)
    }

    #[cfg(feature = "oracle-tests")]
    fn cached_p12_fixture() -> Vec<u8> {
        static P12: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        P12.get_or_init(|| {
            let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
            let ca = CodeSignPrivateKey::test_fixture_rsa_2048(1);
            let leaf = CodeSignPrivateKey::test_fixture_rsa_2048(0);
            let subj = build_x500_name_cn("Apple Distribution: Fixture Team", "US");
            let spki = leaf.public_key_spki_der().unwrap();
            let cert = build_x509_certificate_der(501, &wwdr.subject_tlv, &subj, &spki, &ca, false)
                .unwrap();
            xcloom_sign::der_cms::export_pkcs12_bundle(&leaf, &[cert], "pw123", "dist").unwrap()
        })
        .clone()
    }

    #[test]
    fn strip_xattrs_recursive_deletes_appledouble_00051607_sidecars_and_keeps_other_dot_underscore_files(
    ) {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Stage.app/Nested");
        fs::create_dir_all(&app).unwrap();
        let apple_double = app.join("._Icon.png");
        fs::write(&apple_double, b"\x00\x05\x16\x07\x00\x02\x00\x00Mac OS X").unwrap();
        let non_apple_double = app.join("._keep_me.txt");
        fs::write(&non_apple_double, b"regular-file-not-appledouble").unwrap();
        let normal = app.join("Icon.png");
        fs::write(&normal, b"png-bytes").unwrap();

        strip_xattrs_recursive(&tmp.path().join("Stage.app"));

        assert!(
            !apple_double.exists(),
            "0x00051607 AppleDouble sidecar must be removed"
        );
        assert!(
            non_apple_double.is_file(),
            "non-AppleDouble ._* file must NOT be deleted"
        );
        assert!(normal.is_file());
    }

    #[test]
    fn load_and_match_profile_distinguishes_appstore_adhoc_dev_enterprise_wildcard_and_expired() {
        let tmp = tempfile::tempdir().unwrap();
        let pdir = tmp.path().join("profiles");
        fs::create_dir_all(&pdir).unwrap();

        // 1) Expired exact AppStore profile -> must be skipped!
        fs::write(
            pdir.join("expired_store.mobileprovision"),
            build_cms_mobileprovision(
                "T1",
                "T1.com.acme.app",
                None,
                false,
                false,
                true,
                -7200,
                -60,
            ),
        )
        .unwrap();
        // 2) Wildcard AppStore profile (older)
        fs::write(
            pdir.join("wild_store.mobileprovision"),
            build_cms_mobileprovision("T1", "T1.*", None, false, false, true, -3600, 86400),
        )
        .unwrap();
        // 3) Exact AppStore profile (newer) -> beats wildcard!
        fs::write(
            pdir.join("exact_store.mobileprovision"),
            build_cms_mobileprovision(
                "T1",
                "T1.com.acme.app",
                None,
                false,
                false,
                true,
                -60,
                86400,
            ),
        )
        .unwrap();
        // 4) AdHoc profile (`ProvisionedDevices` + `!get_task_allow` + `!beta`)
        fs::write(
            pdir.join("adhoc.mobileprovision"),
            build_cms_mobileprovision(
                "T1",
                "T1.com.acme.app",
                Some(vec!["00008110-0001"]),
                false,
                false,
                false,
                -60,
                86400,
            ),
        )
        .unwrap();
        // 5) Development profile (`ProvisionedDevices` + `get_task_allow`)
        fs::write(
            pdir.join("dev.mobileprovision"),
            build_cms_mobileprovision(
                "T1",
                "T1.com.acme.app",
                Some(vec!["00008110-0001"]),
                false,
                true,
                false,
                -60,
                86400,
            ),
        )
        .unwrap();
        // 6) Enterprise profile (`ProvisionsAllDevices = true`)
        fs::write(
            pdir.join("ent.provisionprofile"),
            build_cms_mobileprovision("T1", "T1.*", None, true, false, false, -60, 86400),
        )
        .unwrap();

        let loaded = load_profiles(&[pdir]);
        assert_eq!(loaded.len(), 6);

        // Exact AppStore beats wildcard AppStore, while wildcard still matches extension `com.acme.app.widget`!
        let m_store =
            match_profile(&loaded, "T1", "com.acme.app", ExportMethod::AppStore, true).unwrap();
        assert_eq!(m_store.profile_channel, ProfileChannel::AppStore);
        assert_eq!(m_store.app_id_pattern, "T1.com.acme.app");

        let m_wild = match_profile(
            &loaded,
            "T1",
            "com.acme.app.widget",
            ExportMethod::AppStore,
            true,
        )
        .unwrap();
        assert_eq!(m_wild.app_id_pattern, "T1.*");

        let m_adhoc =
            match_profile(&loaded, "T1", "com.acme.app", ExportMethod::AdHoc, true).unwrap();
        assert_eq!(m_adhoc.profile_channel, ProfileChannel::AdHoc);

        let m_dev = match_profile(
            &loaded,
            "T1",
            "com.acme.app",
            ExportMethod::Development,
            true,
        )
        .unwrap();
        assert_eq!(m_dev.profile_channel, ProfileChannel::Development);

        let m_ent = match_profile(
            &loaded,
            "T1",
            "com.acme.app",
            ExportMethod::Enterprise,
            true,
        )
        .unwrap();
        assert_eq!(m_ent.profile_channel, ProfileChannel::Enterprise);

        assert!(match_profile(
            &loaded,
            "OTHER",
            "com.acme.app",
            ExportMethod::AppStore,
            true
        )
        .is_none());
    }

    #[test]
    fn synthesize_entitlements_rewrites_keychain_groups_and_flips_production_env_for_ios_and_macos()
    {
        let mut archived = Dictionary::new();
        archived.insert(
            "aps-environment".into(),
            Value::String("development".into()),
        );
        archived.insert(
            "com.apple.developer.icloud-container-environment".into(),
            Value::String("Development".into()),
        );
        archived.insert(
            "keychain-access-groups".into(),
            Value::Array(vec![
                Value::String("$(AppIdentifierPrefix)com.acme.app".into()),
                Value::String("OLDTEAM.com.acme.shared".into()),
            ]),
        );

        // iOS AppStore with distribution cert
        let ios_store = synthesize_entitlements(
            &archived,
            None,
            "NEWTEAM",
            "com.acme.app",
            ExportMethod::AppStore,
            true,
            false,
        );
        assert_eq!(
            ios_store
                .get("application-identifier")
                .and_then(|v| v.as_string()),
            Some("NEWTEAM.com.acme.app")
        );
        assert_eq!(
            ios_store.get("get-task-allow").and_then(|v| v.as_boolean()),
            Some(false)
        );
        assert_eq!(
            ios_store
                .get("beta-reports-active")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );
        assert_eq!(
            ios_store.get("aps-environment").and_then(|v| v.as_string()),
            Some("production")
        );
        assert_eq!(
            ios_store
                .get("com.apple.developer.icloud-container-environment")
                .and_then(|v| v.as_string()),
            Some("Production")
        );
        let kc: Vec<&str> = ios_store
            .get("keychain-access-groups")
            .and_then(|v| v.as_array())
            .unwrap()
            .iter()
            .filter_map(|v| v.as_string())
            .collect();
        assert_eq!(kc, vec!["NEWTEAM.com.acme.app", "NEWTEAM.com.acme.shared"]);

        // iOS AdHoc removes `beta-reports-active`
        let ios_adhoc = synthesize_entitlements(
            &ios_store,
            None,
            "NEWTEAM",
            "com.acme.app",
            ExportMethod::AdHoc,
            true,
            false,
        );
        assert!(!ios_adhoc.contains_key("beta-reports-active"));

        // macOS AppStore uses `com.apple.application-identifier` and `com.apple.security.get-task-allow`
        let mac_store = synthesize_entitlements(
            &archived,
            None,
            "NEWTEAM",
            "com.acme.mac",
            ExportMethod::AppStore,
            true,
            true,
        );
        assert_eq!(
            mac_store
                .get("com.apple.application-identifier")
                .and_then(|v| v.as_string()),
            Some("NEWTEAM.com.acme.mac")
        );
        assert_eq!(
            mac_store
                .get("com.apple.security.get-task-allow")
                .and_then(|v| v.as_boolean()),
            Some(false)
        );
        assert!(!mac_store.contains_key("beta-reports-active"));
    }

    #[test]
    fn discover_all_signable_bundles_classifies_app_appex_framework_bundle_and_dylib_deepest_first()
    {
        let tmp = tempfile::tempdir().unwrap();
        let app = tmp.path().join("Root.app");
        let appex = app.join("PlugIns/Share.appex");
        let fw = app.join("Frameworks/Net.framework");
        let bndl = app.join("Assets.bundle");
        let dylib = app.join("Frameworks/libSwiftShim.dylib");
        for d in [&app, &appex, &fw, &bndl] {
            fs::create_dir_all(d).unwrap();
            let mut pl = Dictionary::new();
            pl.insert(
                "CFBundleIdentifier".into(),
                Value::String("com.acme.x".into()),
            );
            write_plist_with_format(&d.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();
        }
        fs::write(&dylib, b"dylib").unwrap();

        let signables = discover_all_signable_bundles(&app);
        assert_eq!(signables.len(), 5);
        assert_eq!(
            signables.last().unwrap(),
            &(app, SignableKind::AppOrExtension)
        );
        assert!(signables.contains(&(appex, SignableKind::AppOrExtension)));
        assert!(signables.contains(&(fw, SignableKind::Framework)));
        assert!(signables.contains(&(bndl, SignableKind::ResourceBundle)));
        assert!(signables.contains(&(dylib, SignableKind::StandaloneDylib)));
    }

    #[cfg(feature = "oracle-tests")]
    #[test]
    fn pack_ipa_pure_rust_adhoc_development_and_appstore_adhoc_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("Dev.xcarchive");
        let app = xc.join("Products/Applications/Dev.app");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("Dev"), make_arm64_macho_exec()).unwrap();
        let mut info = Dictionary::new();
        info.insert("CFBundleExecutable".into(), Value::String("Dev".into()));
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.dev".into()),
        );
        write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

        // 1) AdHoc + AppStore export MUST fail cleanly with actionable error
        let bad = pack_ipa_from_archive(&PackIpaOptions {
            archive_path: xc.clone(),
            output_ipa: tmp.path().join("Bad.ipa"),
            signing_identity: "-".into(),
            export_method: ExportMethod::AppStore,
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        });
        assert!(bad.is_err());

        // 2) AdHoc + Development export succeeds in pure Rust with zero Keychain/ASC dependencies!
        let out_ipa = tmp.path().join("Dev.ipa");
        let ok = pack_ipa_from_archive(&PackIpaOptions {
            archive_path: xc,
            output_ipa: out_ipa.clone(),
            team_id: "TEAMDEV".into(),
            signing_identity: "-".into(),
            export_method: ExportMethod::Development,
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        })
        .unwrap();
        assert_eq!(ok.method, PackMethod::PureRustKeychainlessPack);
        let zr = ZipArchiveReader::open(&out_ipa).unwrap();
        assert!(zr.entries().iter().any(|e| e.name == "Payload/Dev.app/Dev"));
    }

    #[cfg(feature = "oracle-tests")]
    #[test]
    fn pack_ipa_pure_rust_p12_appstore_sets_tf_internal_testing_only_and_embeds_extension_profiles()
    {
        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("Multi.xcarchive");
        let app = xc.join("Products/Applications/Multi.app");
        let ext = app.join("PlugIns/Share.appex");
        fs::create_dir_all(&ext).unwrap();
        fs::write(app.join("Multi"), make_arm64_macho_exec()).unwrap();
        fs::write(ext.join("Share"), make_arm64_macho_exec()).unwrap();

        let mut app_pl = Dictionary::new();
        app_pl.insert("CFBundleExecutable".into(), Value::String("Multi".into()));
        app_pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.multi".into()),
        );
        write_plist_with_format(&app.join("Info.plist"), &app_pl, PlistFormat::Xml).unwrap();

        let mut ext_pl = Dictionary::new();
        ext_pl.insert("CFBundleExecutable".into(), Value::String("Share".into()));
        ext_pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.multi.share".into()),
        );
        write_plist_with_format(&ext.join("Info.plist"), &ext_pl, PlistFormat::Xml).unwrap();

        let pdir = tmp.path().join("pdir");
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("app.mobileprovision"),
            build_cms_mobileprovision(
                "TMP12",
                "TMP12.com.acme.multi",
                None,
                false,
                false,
                true,
                -60,
                86400,
            ),
        )
        .unwrap();
        fs::write(
            pdir.join("ext.mobileprovision"),
            build_cms_mobileprovision(
                "TMP12",
                "TMP12.com.acme.multi.share",
                None,
                false,
                false,
                true,
                -60,
                86400,
            ),
        )
        .unwrap();

        let p12_path = tmp.path().join("dist.p12");
        fs::write(&p12_path, cached_p12_fixture()).unwrap();

        let ipa_internal = tmp.path().join("Internal.ipa");
        pack_ipa_from_archive(&PackIpaOptions {
            archive_path: xc.clone(),
            output_ipa: ipa_internal.clone(),
            team_id: "TMP12".into(),
            signing_identity: "Apple Distribution".into(),
            export_method: ExportMethod::AppStore,
            internal_only: true,
            profile_dirs: vec![pdir.clone()],
            p12_path: Some(p12_path.clone()),
            p12_password: "pw123".into(),
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        })
        .unwrap();

        let mut zr = ZipArchiveReader::open(&ipa_internal).unwrap();
        let entries = zr.entries().to_vec();
        assert!(entries
            .iter()
            .any(|e| e.name == "Payload/Multi.app/PlugIns/Share.appex/embedded.mobileprovision"));
        let info_meta = entries
            .iter()
            .find(|e| e.name == "Payload/Multi.app/Info.plist")
            .unwrap();
        let info_pl: Value = plist::from_bytes(&zr.read_member_bytes(info_meta).unwrap()).unwrap();
        assert_eq!(
            info_pl
                .as_dictionary()
                .unwrap()
                .get("TFInternalTestingOnly")
                .and_then(|v| v.as_boolean()),
            Some(true)
        );
    }

    #[cfg(feature = "oracle-tests")]
    #[test]
    fn pack_ipa_macos_archive_outputs_top_level_app_zip_without_payload_wrapper() {
        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("MacDesk.xcarchive");
        let app = xc.join("Products/Applications/MacDesk.app");
        let contents = app.join("Contents");
        fs::create_dir_all(contents.join("MacOS")).unwrap();
        fs::create_dir_all(contents.join("Resources")).unwrap();
        fs::write(contents.join("MacOS/MacDesk"), make_arm64_macho_exec()).unwrap();
        fs::write(contents.join("Resources/note.txt"), b"hello mac").unwrap();

        let mut pl = Dictionary::new();
        pl.insert("CFBundleExecutable".into(), Value::String("MacDesk".into()));
        pl.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.acme.macdesk".into()),
        );
        write_plist_with_format(&contents.join("Info.plist"), &pl, PlistFormat::Xml).unwrap();

        let pdir = tmp.path().join("mac-pdir");
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("mac.provisionprofile"),
            build_cms_mobileprovision(
                "TMMAC",
                "TMMAC.com.acme.macdesk",
                None,
                false,
                false,
                false,
                -60,
                86400,
            ),
        )
        .unwrap();
        let p12_path = tmp.path().join("mac.p12");
        fs::write(&p12_path, cached_p12_fixture()).unwrap();

        let out_zip = tmp.path().join("MacDesk.zip");
        let res = pack_ipa_from_archive(&PackIpaOptions {
            archive_path: xc,
            output_ipa: out_zip.clone(),
            team_id: "TMMAC".into(),
            signing_identity: "3rd Party Mac Developer Application".into(),
            export_method: ExportMethod::AppStore,
            profile_dirs: vec![pdir],
            p12_path: Some(p12_path),
            p12_password: "pw123".into(),
            pure_rust_sign: true,
            ..PackIpaOptions::default()
        })
        .unwrap();
        assert_eq!(res.method, PackMethod::PureRustKeychainlessPack);

        let zr = ZipArchiveReader::open(&out_zip).unwrap();
        assert!(zr
            .entries()
            .iter()
            .any(|e| e.name == "MacDesk.app/Contents/embedded.provisionprofile"));
        assert!(!zr.entries().iter().any(|e| e.name.starts_with("Payload/")));
    }

    #[test]
    fn profile_filename_and_stream_hash_file_consistency() {
        let tmp = tempfile::tempdir().unwrap();
        let ios_b = tmp.path().join("Ios.app");
        fs::create_dir_all(&ios_b).unwrap();
        fs::write(ios_b.join("Info.plist"), b"xml").unwrap();
        assert_eq!(
            profile_filename_for_bundle(&ios_b),
            "embedded.mobileprovision"
        );

        let mac_b = tmp.path().join("Mac.app");
        fs::create_dir_all(mac_b.join("Contents")).unwrap();
        fs::write(mac_b.join("Contents/Info.plist"), b"xml").unwrap();
        assert_eq!(
            profile_filename_for_bundle(&mac_b),
            "Contents/embedded.provisionprofile"
        );

        let big_p = tmp.path().join("big.bin");
        let payload = vec![0x3cu8; 100_000]; // spans >1 64 KiB read chunk
        fs::write(&big_p, &payload).unwrap();
        let (sz, md5_h, sha_h) = stream_hash_file(&big_p).unwrap();
        assert_eq!(sz, 100_000);
        assert_eq!(md5_h.len(), 32);
        assert_eq!(sha_h.len(), 64);
    }

    #[test]
    fn allow_asc_auto_provision_false_never_calls_asc_api_even_when_identity_missing() {
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;

        // Default `PackIpaOptions::default().allow_asc_auto_provision` MUST be `false` (read-only).
        assert!(
            !PackIpaOptions::default().allow_asc_auto_provision,
            "PackIpaOptions::default() must keep allow_asc_auto_provision = false"
        );

        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("NoAutoProv.xcarchive");
        let app = xc.join("Products/Applications/NoAutoProv.app");
        fs::create_dir_all(&app).unwrap();
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleExecutable".into(),
            Value::String("NoAutoProv".into()),
        );
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.example.noautoprov".into()),
        );
        write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

        let p8 = tmp.path().join("AuthKey_TEST1.p8");
        fs::write(
            &p8,
            "-----BEGIN PRIVATE KEY-----\nDUMMY\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let creds = xcloom_asc::AscCredentials {
            key_id: "TEST1".into(),
            issuer_id: "00000000-0000-0000-0000-000000000001".into(),
            p8_path: p8,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_bg = hits.clone();
        let stop_bg = stop.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let _ = ready_tx.send(());
            while let Ok((_s, _)) = listener.accept() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                hits_bg.fetch_add(1, Ordering::SeqCst);
            }
        });
        ready_rx.recv().unwrap();

        let out_ipa = tmp.path().join("NoAutoProv.ipa");
        let iso_cache = tmp.path().join("prov-cache");
        // Using `..PackIpaOptions::default()` (no explicit `allow_asc_auto_provision`) MUST stay read-only!
        let err = pack_ipa_from_archive_with_asc(
            &PackIpaOptions {
                archive_path: xc,
                output_ipa: out_ipa,
                team_id: "TEAMNO1234".into(),
                signing_identity: "NonExistent Distribution Identity For Test".into(),
                export_method: ExportMethod::AppStore,
                internal_only: true,
                profile_dirs: vec![tmp.path().join("empty-profiles")],
                provisioning_cache_dir: Some(iso_cache.clone()),
                allow_xcodebuild_fallback: false,
                force_xcodebuild_export: false,
                ..PackIpaOptions::default()
            },
            Some(&creds),
            Some(&format!("http://{addr}")),
        )
        .unwrap_err();

        // `--rust-sign` read-only error must mention `--allow-asc-writes`.
        let err_rs = pack_ipa_from_archive_with_asc(
            &PackIpaOptions {
                archive_path: tmp.path().join("NoAutoProv.xcarchive"),
                output_ipa: tmp.path().join("RustSignRO.ipa"),
                team_id: "TEAMNO1234".into(),
                signing_identity: "NonExistent Distribution Identity For Test".into(),
                export_method: ExportMethod::AppStore,
                internal_only: true,
                profile_dirs: vec![tmp.path().join("empty-profiles")],
                provisioning_cache_dir: Some(iso_cache.clone()),
                allow_xcodebuild_fallback: true,
                pure_rust_sign: true,
                ..PackIpaOptions::default()
            },
            Some(&creds),
            Some(&format!("http://{addr}")),
        )
        .unwrap_err();
        assert!(
            err_rs.to_string().contains("--allow-asc-writes"),
            "read-only --rust-sign error must mention --allow-asc-writes, got: {err_rs}"
        );

        // `force_xcodebuild_export: true` must also bypass ASC auto-provisioning (0 ASC calls)
        // and go straight to `xcodebuild -exportArchive` (failing on our synthetic dummy archive
        // or missing xcodebuild, never mutating ASC).
        let err_force = pack_ipa_from_archive_with_asc(
            &PackIpaOptions {
                archive_path: tmp.path().join("NoAutoProv.xcarchive"),
                output_ipa: tmp.path().join("ForceExport.ipa"),
                team_id: "TEAMNO1234".into(),
                signing_identity: "NonExistent Distribution Identity For Test".into(),
                export_method: ExportMethod::AppStore,
                internal_only: true,
                profile_dirs: vec![tmp.path().join("empty-profiles")],
                provisioning_cache_dir: Some(iso_cache),
                allow_xcodebuild_fallback: false,
                force_xcodebuild_export: true,
                allow_asc_auto_provision: true,
                xcodebuild_bin_override: Some(PathBuf::from("/usr/bin/false")),
                ..PackIpaOptions::default()
            },
            Some(&creds),
            Some(&format!("http://{addr}")),
        )
        .unwrap_err();

        stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(addr);
        let _ = handle.join();

        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "default PackIpaOptions and force_xcodebuild_export=true MUST make zero ASC API calls"
        );
        if cfg!(target_os = "macos") {
            assert!(
                err.to_string().contains("not found in local Keychain"),
                "expected missing Keychain error when fallback & auto-provision are off, got: {err}"
            );
        } else {
            let err_s = err.to_string();
            assert!(
                err_s.contains("--rust-sign") && err_s.contains("--allow-asc-writes"),
                "expected --rust-sign + --allow-asc-writes error on non-macOS, got: {err_s}"
            );
        }
        let msg = err_force.to_string();
        assert!(
            msg.contains("xcodebuild -exportArchive")
                || msg.contains("requires /usr/bin/xcodebuild"),
            "expected direct xcodebuild -exportArchive path, got: {msg}"
        );
    }

    #[test]
    fn pack_ipa_mid_flight_asc_failure_preserves_completed_asc_write_calls() {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine;
        use p256::ecdsa::SigningKey as P256SigningKey;
        use p256::elliptic_curve::Generate as _;
        use p256::pkcs8::{EncodePrivateKey, LineEnding};
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use xcloom_sign::apple_ca::EMBEDDED_APPLE_CA_DERS;
        use xcloom_sign::der_cms::{
            build_x500_name_cn, build_x509_certificate_der, extract_x509_meta,
            verify_pkcs10_csr_der, CodeSignPrivateKey,
        };

        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("MidFlight.xcarchive");
        let app = xc.join("Products/Applications/MidFlight.app");
        fs::create_dir_all(&app).unwrap();
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleExecutable".into(),
            Value::String("MidFlight".into()),
        );
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.example.midflight".into()),
        );
        write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();

        let p8_key = P256SigningKey::generate();
        let p8 = tmp.path().join("AuthKey_MID1.p8");
        fs::write(&p8, p8_key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes()).unwrap();
        let creds = xcloom_asc::AscCredentials {
            key_id: "MID1".into(),
            issuer_id: "00000000-0000-0000-0000-000000000002".into(),
            p8_path: p8,
        };

        // Tiny deterministic HTTP/1.1 mock ASC server:
        // - GET /v1/certificates -> empty list
        // - POST /v1/certificates -> 201 Created with real signed cert DER
        // - GET /v1/bundleIds -> empty list
        // - POST /v1/bundleIds -> 403 Forbidden (simulating mid-flight failure AFTER cert creation!)
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let ca_key = Arc::new(CodeSignPrivateKey::test_fixture_rsa_2048(1));
            let _ = ready_tx.send(());
            let mut conns = Vec::new();
            while let Ok((mut stream, _)) = listener.accept() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let ca_key = Arc::clone(&ca_key);
                conns.push(std::thread::spawn(move || {
                    let mut buf = Vec::new();
                    let mut tmp_buf = [0u8; 4096];
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    while let Ok(n) = stream.read(&mut tmp_buf) {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp_buf[..n]);
                        if header_end.is_none()
                            && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                header_end = Some(pos + 4);
                                let hdr = String::from_utf8_lossy(&buf[..pos]);
                                for line in hdr.lines() {
                                    if let Some((k, v)) = line.split_once(':')
                                        && k.eq_ignore_ascii_case("content-length") {
                                            content_len = v.trim().parse().unwrap_or(0);
                                        }
                                }
                            }
                        if let Some(hend) = header_end
                            && buf.len() >= hend + content_len {
                                break;
                            }
                    }
                    let Some(hend) = header_end else { return };
                    let req_line = String::from_utf8_lossy(&buf[..hend])
                        .lines()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let mut parts = req_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let target = parts.next().unwrap_or("");
                    let path = target.split('?').next().unwrap_or("");
                    let body_bytes = &buf[hend..hend.saturating_add(content_len).min(buf.len())];

                    let (status_line, resp_body) = match (method, path) {
                        ("GET", "/v1/certificates") | ("GET", "/v1/bundleIds") | ("GET", "/v1/profiles") => {
                            ("200 OK", r#"{"data":[]}"#.to_string())
                        }
                        ("POST", "/v1/certificates") => {
                            let req_v: serde_json::Value =
                                serde_json::from_slice(body_bytes).unwrap_or_default();
                            let csr_b64 = req_v["data"]["attributes"]["csrContent"]
                                .as_str()
                                .unwrap_or("");
                            let spki = verify_pkcs10_csr_der(&B64.decode(csr_b64).unwrap()).unwrap();
                            let wwdr = extract_x509_meta(EMBEDDED_APPLE_CA_DERS[4]).unwrap();
                            let subj = build_x500_name_cn("Apple Distribution: MidFlight", "US");
                            let cert_der = build_x509_certificate_der(
                                202,
                                &wwdr.subject_tlv,
                                &subj,
                                &spki,
                                &ca_key,
                                false,
                            )
                            .unwrap();
                            (
                                "201 Created",
                                serde_json::json!({
                                    "data": {
                                        "id": "CERT_MID",
                                        "attributes": {
                                            "certificateType": "IOS_DISTRIBUTION",
                                            "displayName": "Apple Distribution: MidFlight",
                                            "serialNumber": "202",
                                            "certificateContent": B64.encode(&cert_der),
                                        }
                                    }
                                })
                                .to_string(),
                            )
                        }
                        ("POST", "/v1/bundleIds") => (
                            "403 Forbidden",
                            r#"{"errors":[{"status":"403","code":"FORBIDDEN_ERROR","title":"Forbidden","detail":"simulated mid-flight failure after cert creation"}]}"#.to_string(),
                        ),
                        _ => ("404 Not Found", r#"{"errors":[]}"#.to_string()),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }));
            }
            for c in conns {
                let _ = c.join();
            }
        });
        ready_rx.recv().unwrap();

        let base_url = format!("http://{addr}");
        let (err, err_default_fallback) = std::thread::scope(|s| {
            let t1 = s.spawn(|| {
                pack_ipa_from_archive_with_asc(
                    &PackIpaOptions {
                        archive_path: xc.clone(),
                        output_ipa: tmp.path().join("MidFlight.ipa"),
                        team_id: "TEAMMID123".into(),
                        signing_identity: "NonExistent Distribution Identity For MidFlight".into(),
                        export_method: ExportMethod::AppStore,
                        internal_only: true,
                        profile_dirs: vec![tmp.path().join("empty-profiles")],
                        provisioning_cache_dir: Some(tmp.path().join("prov-cache-1")),
                        allow_xcodebuild_fallback: false,
                        force_xcodebuild_export: false,
                        allow_asc_auto_provision: true,
                        ..PackIpaOptions::default()
                    },
                    Some(&creds),
                    Some(&base_url),
                )
                .unwrap_err()
            });
            // Report 77 Defect 2: default `pack-ipa --rust-sign --allow-asc-writes` has
            // `allow_xcodebuild_fallback: true` AND `pure_rust_sign: true`. It MUST ALSO surface
            // completed `POST /v1/certificates` instead of swallowing the ASC failure!
            let t2 = s.spawn(|| {
                pack_ipa_from_archive_with_asc(
                    &PackIpaOptions {
                        archive_path: xc.clone(),
                        output_ipa: tmp.path().join("MidFlightDefault.ipa"),
                        team_id: "TEAMMID123".into(),
                        signing_identity: "NonExistent Distribution Identity For MidFlight".into(),
                        export_method: ExportMethod::AppStore,
                        internal_only: true,
                        profile_dirs: vec![tmp.path().join("empty-profiles")],
                        provisioning_cache_dir: Some(tmp.path().join("prov-cache-2")),
                        allow_xcodebuild_fallback: true,
                        pure_rust_sign: true,
                        force_xcodebuild_export: false,
                        allow_asc_auto_provision: true,
                        ..PackIpaOptions::default()
                    },
                    Some(&creds),
                    Some(&base_url),
                )
                .unwrap_err()
            });
            (t1.join().unwrap(), t2.join().unwrap())
        });

        stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(addr);
        let _ = handle.join();

        let writes = xcloom_asc::extract_asc_write_calls(&err);
        assert!(
            writes.iter().any(|w| w == "POST /v1/certificates"),
            "mid-flight failure error MUST preserve completed POST /v1/certificates in asc_write_calls; got {writes:?} (err={err:#})"
        );
        let writes_default = xcloom_asc::extract_asc_write_calls(&err_default_fallback);
        assert!(
            writes_default.iter().any(|w| w == "POST /v1/certificates"),
            "default allow_xcodebuild_fallback=true + pure_rust_sign=true MUST ALSO preserve POST /v1/certificates; got {writes_default:?} (err={err_default_fallback:#})"
        );
        assert!(
            format!("{err_default_fallback:#}").contains("simulated mid-flight failure"),
            "default fallback path must surface the actual mid-flight ASC error, not swallow it; got: {err_default_fallback:#}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_xcode_dist_pipeline_dirs_removes_only_matching_newer_scratch() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::time::UNIX_EPOCH;

        fn set_mtime(path: &Path, t: SystemTime) {
            let secs = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as libc::time_t;
            let tv = [
                libc::timeval {
                    tv_sec: secs,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: secs,
                    tv_usec: 0,
                },
            ];
            let c = CString::new(path.as_os_str().as_bytes()).unwrap();
            unsafe {
                assert_eq!(libc::utimes(c.as_ptr(), tv.as_ptr()), 0);
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let now = SystemTime::now();
        let t_old = now.checked_sub(Duration::from_secs(120)).unwrap_or(now);
        let t_marker = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        let t_new = now;

        let old_dir = tmp.path().join("XcodeDistPipeline.OLD");
        fs::create_dir_all(old_dir.join("Root")).unwrap();
        fs::write(old_dir.join("Root/SamplePhone.ipa"), b"old").unwrap();
        set_mtime(&old_dir, t_old);

        let marker = tmp.path().join("export-began");
        fs::write(&marker, b"").unwrap();
        set_mtime(&marker, t_marker);

        let match_dir = tmp.path().join("XcodeDistPipeline.NEW1");
        fs::create_dir_all(match_dir.join("Root/Sub")).unwrap();
        fs::write(match_dir.join("Root/Sub/SamplePhone.ipa"), b"new").unwrap();
        set_mtime(&match_dir, t_new);

        let other_app_dir = tmp.path().join("XcodeDistPipeline.OTHER");
        fs::create_dir_all(other_app_dir.join("Root")).unwrap();
        fs::write(other_app_dir.join("Root/OtherApp.ipa"), b"other").unwrap();
        set_mtime(&other_app_dir, t_new);

        let unrelated = tmp.path().join("SomeOtherDir");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("SamplePhone.ipa"), b"keep").unwrap();
        set_mtime(&unrelated, t_new);

        let removed = cleanup_xcode_dist_pipeline_dirs(tmp.path(), &marker, "SamplePhone.ipa");
        assert_eq!(removed, 1);
        assert!(
            !match_dir.exists(),
            "matching newer XcodeDistPipeline dir must be removed"
        );
        assert!(
            old_dir.exists(),
            "older XcodeDistPipeline dir must be preserved"
        );
        assert!(
            other_app_dir.exists(),
            "other app's XcodeDistPipeline dir must be preserved"
        );
        assert!(unrelated.exists(), "unrelated dir must be preserved");
    }

    #[test]
    fn installer_identity_parser_filters_cn_team_id_and_cssmerr_and_macos_codesign_uses_hardened_runtime(
    ) {
        let security_out = "\
  1) AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA \"3rd Party Mac Developer Installer: Alpha Inc (TEAMAAA111)\" (CSSMERR_TP_CERT_EXPIRED)
  2) BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB \"3rd Party Mac Developer Installer: Beta Inc (TEAMBBB222)\"
  3) CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC \"Developer ID Installer: Gamma LLC (TEAMCCC333)\"
     3 valid identities found
";
        assert_eq!(
            parse_installer_identity_from_security_output(
                security_out,
                "3rd Party Mac Developer Installer",
                "TEAMAAA111"
            ),
            None,
            "CSSMERR_ expired identity must be skipped"
        );
        assert_eq!(
            parse_installer_identity_from_security_output(
                security_out,
                "3rd Party Mac Developer Installer",
                "TEAMBBB222"
            )
            .as_deref(),
            Some("3rd Party Mac Developer Installer: Beta Inc (TEAMBBB222)")
        );
        assert_eq!(
            parse_installer_identity_from_security_output(
                security_out,
                "Developer ID Installer",
                "TEAMCCC333"
            )
            .as_deref(),
            Some("Developer ID Installer: Gamma LLC (TEAMCCC333)")
        );
        assert_eq!(
            parse_installer_identity_from_security_output(
                security_out,
                "Developer ID Installer",
                "WRONGTEAM9"
            ),
            None
        );

        assert_eq!(
            build_codesign_base_args("Developer ID Application", true, true),
            vec![
                "--force",
                "--sign",
                "Developer ID Application",
                "--options",
                "runtime",
                "--timestamp"
            ]
        );
        assert_eq!(
            build_codesign_base_args("Apple Distribution", false, true),
            vec![
                "--force",
                "--sign",
                "Apple Distribution",
                "--timestamp=none"
            ]
        );
        assert_eq!(
            build_codesign_base_args("-", true, false),
            vec!["--force", "--sign", "-", "--timestamp=none"]
        );
    }

    #[test]
    fn pack_ipa_loads_partitioned_provisioning_cache_read_only_without_allow_asc_writes() {
        use xcloom_sign::der_cms::{
            build_self_signed_x509_cert_with_ou_der, export_pkcs12_bundle,
            extract_x509_cert_details,
        };

        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("CachedApp.xcarchive");
        let app = xc.join("Products/Applications/CachedApp.app");
        fs::create_dir_all(&app).unwrap();
        let mut info = Dictionary::new();
        info.insert(
            "CFBundleExecutable".into(),
            Value::String("CachedApp".into()),
        );
        info.insert(
            "CFBundleIdentifier".into(),
            Value::String("com.example.cachedapp".into()),
        );
        write_plist_with_format(&app.join("Info.plist"), &info, PlistFormat::Xml).unwrap();
        // Minimal arm64 Mach-O executable with __TEXT and __LINKEDIT.
        let mut bin = vec![0u8; 0x8000];
        bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        bin[12..16].copy_from_slice(&2u32.to_le_bytes());
        bin[16..20].copy_from_slice(&2u32.to_le_bytes());
        bin[20..24].copy_from_slice(&(152u32 + 72).to_le_bytes());
        bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());
        let c0 = 32usize;
        bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
        bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
        let s0 = c0 + 72;
        bin[s0..s0 + 6].copy_from_slice(b"__text");
        bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
        bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
        bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
        bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
        bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        let c1 = 184usize;
        bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());
        fs::write(app.join("CachedApp"), &bin).unwrap();

        // Populate partitioned provisioning cache under `<cache>/TEAMCACHE1/`.
        let cache = tmp.path().join("prov-cache");
        let tdir = cache.join("TEAMCACHE1");
        fs::create_dir_all(&tdir).unwrap();
        let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
        let cert = build_self_signed_x509_cert_with_ou_der(
            &key,
            1,
            "Apple Distribution: Cached (TEAMCACHE1)",
            "TEAMCACHE1",
            "US",
            -3600,
            86_400 * 100,
        )
        .unwrap();
        let mut ent = Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            Value::String("TEAMCACHE1.com.example.cachedapp".into()),
        );
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String("TEAMCACHE1".into()),
        );
        ent.insert("beta-reports-active".into(), Value::Boolean(true));
        let mut root = Dictionary::new();
        root.insert(
            "UUID".into(),
            Value::String("11111111-2222-3333-4444-555555555555".into()),
        );
        root.insert("Name".into(), Value::String("Cached AppStore".into()));
        root.insert(
            "TeamIdentifier".into(),
            Value::Array(vec![Value::String("TEAMCACHE1".into())]),
        );
        root.insert(
            "ApplicationIdentifierPrefix".into(),
            Value::Array(vec![Value::String("TEAMCACHE1".into())]),
        );
        root.insert("Entitlements".into(), Value::Dictionary(ent));
        root.insert(
            "ExpirationDate".into(),
            Value::Date(plist::Date::from(
                SystemTime::now() + Duration::from_secs(90 * 86_400),
            )),
        );
        root.insert(
            "DeveloperCertificates".into(),
            Value::Array(vec![Value::Data(cert.clone())]),
        );
        let mut xml = Vec::new();
        Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();
        let prof = xcloom_test_support::cms_signed_data(&xml);

        fs::write(tdir.join("dist.cer"), &cert).unwrap();
        fs::write(tdir.join("dist.key.pem"), key.to_pkcs8_pem().unwrap()).unwrap();
        let p12 = export_pkcs12_bundle(&key, std::slice::from_ref(&cert), "pw", "dist").unwrap();
        fs::write(tdir.join("dist.p12"), &p12).unwrap();
        fs::write(tdir.join("dist.p12.pass"), "pw").unwrap();
        fs::write(tdir.join("dist.mobileprovision"), &prof).unwrap();

        let details = extract_x509_cert_details(&cert).unwrap();
        let mut manifest = xcloom_asc::TeamProvisionManifest::new("TEAMCACHE1", None);
        manifest.certs.push(xcloom_asc::CachedCertEntry {
            id: "dist1".into(),
            sha256_fingerprint: details.sha256_hex,
            sha1_fingerprint: details.sha1_hex,
            serial_hex: details.serial_hex,
            common_name: details.common_name,
            team_id: "TEAMCACHE1".into(),
            not_after_unix: details.not_after_unix,
            spki_sha256: details.spki_sha256_hex,
            cert_type: "IOS_DISTRIBUTION".into(),
            source: xcloom_asc::CertSource::AscIssued,
            has_wwdr_chain: false,
            cert_file: "dist.cer".into(),
            key_file: "dist.key.pem".into(),
            p12_file: "dist.p12".into(),
            p12_password_file: Some("dist.p12.pass".into()),
        });
        let pm = ProvisioningProfileMeta::from_bytes(prof).unwrap();
        manifest.profiles.insert(
            "app-store:com.example.cachedapp".into(),
            xcloom_asc::CachedProfileEntry {
                id: pm.uuid.clone(),
                uuid: pm.uuid.clone(),
                team_id: pm.team_id.clone(),
                app_id_prefix: pm.app_id_prefix.clone(),
                bundle_id_pattern: pm.bundle_id_pattern.clone(),
                profile_channel: pm.profile_channel,
                expiration_unix: pm.expiration_unix,
                cert_sha256s: pm.cert_sha256s.clone(),
                devices_hash: pm.devices_hash_sha256(),
                profile_file: "dist.mobileprovision".into(),
            },
        );
        xcloom_asc::save_team_manifest_locked(&cache, &manifest).unwrap();

        let out_ipa = tmp.path().join("CachedApp.ipa");
        let packed = pack_ipa_from_archive_with_asc(
            &PackIpaOptions {
                archive_path: xc.clone(),
                output_ipa: out_ipa.clone(),
                team_id: "TEAMCACHE1".into(),
                signing_identity: "NonExistent Keychain Identity".into(),
                export_method: ExportMethod::AppStore,
                provisioning_cache_dir: Some(cache.clone()),
                allow_asc_auto_provision: false,
                allow_xcodebuild_fallback: false,
                ..PackIpaOptions::default()
            },
            None,
            None,
        )
        .expect("read-only partitioned cache must work when allow_asc_auto_provision=false");
        assert_eq!(packed.method, PackMethod::PureRustKeychainlessPack);
        assert!(packed.asc_write_calls.is_empty());
        assert!(out_ipa.is_file());

        // Also cover the hardened `.p12`-only cache layout (zero plaintext `.key.pem` on disk,
        // `key_file == ""` in manifest) so T0 catches any regression in `.p12`-only loading.
        fs::remove_file(tdir.join("dist.key.pem")).unwrap();
        manifest.certs[0].key_file.clear();
        xcloom_asc::save_team_manifest_locked(&cache, &manifest).unwrap();

        let out_ipa_p12_only = tmp.path().join("CachedAppP12Only.ipa");
        let packed_p12_only = pack_ipa_from_archive_with_asc(
            &PackIpaOptions {
                archive_path: xc,
                output_ipa: out_ipa_p12_only.clone(),
                team_id: "TEAMCACHE1".into(),
                signing_identity: "NonExistent Keychain Identity".into(),
                export_method: ExportMethod::AppStore,
                provisioning_cache_dir: Some(cache),
                allow_asc_auto_provision: false,
                allow_xcodebuild_fallback: false,
                pure_rust_sign: true,
                ..PackIpaOptions::default()
            },
            None,
            None,
        )
        .expect("read-only .p12-only partitioned cache must work without plaintext .key.pem");
        assert_eq!(packed_p12_only.method, PackMethod::PureRustKeychainlessPack);
        assert!(packed_p12_only.asc_write_calls.is_empty());
        assert!(out_ipa_p12_only.is_file());

        let extract_root = tmp.path().join("verify-p12-only");
        crate::unpack_ipa_confined(&out_ipa_p12_only, &extract_root).unwrap();
        let report =
            xcloom_sign::verify_signature_pure(&extract_root.join("Payload/CachedApp.app"))
                .unwrap();
        assert!(!report.adhoc);
        assert!(report.has_cms);
        assert_eq!(report.team_id, "TEAMCACHE1");
        assert_eq!(report.identifier, "com.example.cachedapp");
    }

    #[test]
    fn resolve_ipa_profile_search_dirs_includes_xcode_managed_dirs_when_no_override() {
        let tmp = tempfile::tempdir().unwrap();
        let prov_cache = tmp.path().join("xcloom-prov");
        let xcode_mobile = tmp
            .path()
            .join("Library/MobileDevice/Provisioning Profiles");
        let xcode_userdata = tmp
            .path()
            .join("Library/Developer/Xcode/UserData/Provisioning Profiles");
        fs::create_dir_all(&prov_cache).unwrap();
        fs::create_dir_all(&xcode_mobile).unwrap();
        fs::create_dir_all(&xcode_userdata).unwrap();

        let key = xcloom_sign::der_cms::CodeSignPrivateKey::generate_p256();
        let cert = xcloom_sign::der_cms::build_self_signed_x509_cert_with_ou_der(
            &key,
            91,
            "Apple Distribution: Xcode Managed (TEAMXC9999)",
            "TEAMXC9999",
            "US",
            -3600,
            86_400 * 30,
        )
        .unwrap();
        let mut ent = Dictionary::new();
        ent.insert(
            "application-identifier".into(),
            Value::String("TEAMXC9999.com.example.xcodemanaged".into()),
        );
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String("TEAMXC9999".into()),
        );
        ent.insert("beta-reports-active".into(), Value::Boolean(true));
        let mut root = Dictionary::new();
        root.insert(
            "UUID".into(),
            Value::String("99999999-2222-3333-4444-555555555555".into()),
        );
        root.insert(
            "Name".into(),
            Value::String("Xcode Managed AppStore".into()),
        );
        root.insert(
            "TeamIdentifier".into(),
            Value::Array(vec![Value::String("TEAMXC9999".into())]),
        );
        root.insert(
            "ApplicationIdentifierPrefix".into(),
            Value::Array(vec![Value::String("TEAMXC9999".into())]),
        );
        root.insert("Entitlements".into(), Value::Dictionary(ent));
        root.insert(
            "ExpirationDate".into(),
            Value::Date(plist::Date::from(
                std::time::SystemTime::now() + std::time::Duration::from_secs(90 * 86_400),
            )),
        );
        root.insert(
            "DeveloperCertificates".into(),
            Value::Array(vec![Value::Data(cert)]),
        );
        let mut xml = Vec::new();
        Value::Dictionary(root).to_writer_xml(&mut xml).unwrap();
        let prof_cms = xcloom_test_support::cms_signed_data(&xml);
        fs::write(
            xcode_mobile.join("xcode-managed.mobileprovision"),
            &prof_cms,
        )
        .unwrap();

        let opts = PackIpaOptions {
            provisioning_cache_dir: None,
            ..PackIpaOptions::default()
        };
        let dirs = super::resolve_ipa_profile_search_dirs_with(
            &opts,
            false,
            || {
                vec![
                    prov_cache.clone(),
                    xcode_mobile.clone(),
                    xcode_userdata.clone(),
                ]
            },
            || prov_cache.clone(),
        );
        assert!(dirs.contains(&prov_cache));
        assert!(dirs.contains(&xcode_mobile));
        assert!(dirs.contains(&xcode_userdata));

        let loaded = super::load_profiles(&dirs);
        assert!(
            super::match_profile(
                &loaded,
                "TEAMXC9999",
                "com.example.xcodemanaged",
                ExportMethod::AppStore,
                true,
            )
            .is_some(),
            "profile stored in Xcode-managed directory must still be found when provisioning_cache_dir is None"
        );
    }
}

#[cfg(test)]
#[path = "ipa_keychain_tests.rs"]
mod keychain_tests;
