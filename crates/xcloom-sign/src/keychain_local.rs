//! Local interactive macOS Keychain development identity discovery and `/usr/bin/codesign`
//! fallback for physical-device `run`, `dev`, and `preview` workflows.
//!
//! Discovery is read-only (`security find-identity -v -p codesigning` + `security find-certificate -a -p`)
//! and never triggers Keychain prompts. Signing invokes `/usr/bin/codesign` strictly on local
//! interactive macOS hosts when no cached `.p12` in `~/.cache/xcloom/provisioning` matches.

use crate::der_cms::extract_x509_cert_details;
#[cfg(any(target_os = "macos", test))]
use crate::der_cms::parse_certificates_pem_lenient;
use crate::entitlements_policy::{
    signed_entitlements_for, BundleEntitlementsInput, CompiledEntitlements, EntitlementsPolicy,
};
use crate::profile::{
    select_best_profile, ProfileChannel, ProfileSelectionCriteria, ProvisioningProfileMeta,
};
use anyhow::{bail, Context, Result};
use plist::Dictionary;
use serde::{Deserialize, Serialize};
#[cfg(any(target_os = "macos", test))]
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use xcloom_core::config::home_dir;
use xcloom_core::macho::extract_macho_superblob_metadata;
use xcloom_core::plist_ext::read_plist_preserving_format;

/// Default bounded timeout for read-only `/usr/bin/security` queries.
pub const DEFAULT_SECURITY_TIMEOUT: Duration = Duration::from_secs(15);
/// Default bounded timeout for a single `/usr/bin/codesign` invocation.
pub const DEFAULT_CODESIGN_TIMEOUT: Duration = Duration::from_secs(30);

/// A valid Apple Development code-signing identity discovered from the local macOS Keychain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalKeychainIdentity {
    /// 40-char uppercase SHA-1 hash reported by `security find-identity -v -p codesigning`.
    pub sha1_hex: String,
    /// Common Name (for example `Apple Development: Jane Doe (ABCDE12345)`).
    pub common_name: String,
    /// 10-char Apple Team ID (from X.509 OU when available, else trailing `(TEAMID)` in CN).
    pub team_id: Option<String>,
    /// Lowercase 64-char SHA-256 fingerprint of the leaf X.509 certificate when resolved.
    pub cert_sha256_hex: Option<String>,
    /// Raw DER leaf certificate bytes when resolved via read-only public certificate lookup.
    #[serde(skip)]
    pub cert_der: Option<Vec<u8>>,
}

/// A provisioning profile loaded from disk together with its source path.
#[derive(Debug, Clone)]
pub struct DiscoveredProfile {
    pub path: PathBuf,
    pub meta: ProvisioningProfileMeta,
}

/// Matched local macOS Keychain identity and Xcode provisioning profile for a physical device build.
#[derive(Debug, Clone)]
pub struct LocalKeychainSigningPlan {
    pub identity: LocalKeychainIdentity,
    pub profile_path: PathBuf,
    pub profile: ProvisioningProfileMeta,
    pub team_id: String,
}

/// Result of attempting to pair a local macOS Keychain identity with a local provisioning profile.
#[derive(Debug, Clone)]
pub enum LocalKeychainMatch {
    Matched(LocalKeychainSigningPlan),
    /// No profile matches `requested_bundle_id`, but a profile matches `base_bundle_id`.
    BaseBundleIdOnly {
        requested_bundle_id: String,
        base_bundle_id: String,
        base_profile_name: String,
        base_profile_path: PathBuf,
    },
    /// A profile matches `bundle_id`, but does not include `udid` in `ProvisionedDevices`.
    UdidNotProvisioned {
        udid: String,
        profile: ProvisioningProfileMeta,
        team_id: String,
    },
    /// Local Keychain fallback is disabled, unsupported on this OS, or found no matching pair.
    Unavailable {
        reason: String,
    },
}

/// Returns `true` when Keychain fallback must stay off (CI, GitHub Actions, untrusted PR, or explicit opt-out).
pub fn is_keychain_fallback_disabled_by_env() -> bool {
    for key in [
        "CI",
        "GITHUB_ACTIONS",
        "XCLOOM_NO_KEYCHAIN_FALLBACK",
        "XCLOOM_UNTRUSTED_PR",
    ] {
        if let Ok(val) = std::env::var(key) {
            let low = val.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "1" | "true" | "yes" | "on") {
                return true;
            }
        }
    }
    false
}

/// Classify macOS `/usr/bin/codesign` or `/usr/bin/security` stderr output for locked/headless
/// Keychain errors (`errSecInteractionNotAllowed`, locked login keychain, auth failure).
pub fn classify_codesign_keychain_error(stderr: &str) -> Option<&'static str> {
    let low = stderr.to_ascii_lowercase();
    if low.contains("errsecinteractionnotallowed")
        || low.contains("user interaction is not allowed")
        || low.contains("keychain is locked")
        || low.contains("errsecauthfailed")
        || low.contains("the user name or passphrase you entered is not correct")
    {
        return Some(
            "macOS Keychain is locked or non-interactive (errSecInteractionNotAllowed); unlock it with `security unlock-keychain ~/Library/Keychains/login.keychain-db` or cache signing credentials with `xcloom sign import-keychain`",
        );
    }
    None
}

/// Read-only check whether the macOS default (login) Keychain is locked without triggering any UI
/// prompt. Returns `false` on non-macOS hosts.
pub fn is_macos_default_keychain_locked() -> bool {
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::c_void;
        const ERR_SEC_SUCCESS: i32 = 0;
        const ERR_SEC_INTERACTION_NOT_ALLOWED: i32 = -25308;
        const K_SEC_UNLOCK_STATE_STATUS: u32 = 1;

        #[link(name = "Security", kind = "framework")]
        unsafe extern "C" {
            fn SecKeychainCopyDefault(keychain: *mut *const c_void) -> i32;
            fn SecKeychainGetStatus(keychain: *const c_void, status: *mut u32) -> i32;
        }
        #[link(name = "CoreFoundation", kind = "framework")]
        unsafe extern "C" {
            fn CFRelease(cf: *const c_void);
        }

        unsafe {
            let mut kc: *const c_void = std::ptr::null();
            let copy_st = SecKeychainCopyDefault(&mut kc);
            if copy_st == ERR_SEC_INTERACTION_NOT_ALLOWED {
                return true;
            }
            if copy_st != ERR_SEC_SUCCESS || kc.is_null() {
                return false;
            }
            let mut status: u32 = 0;
            let st = SecKeychainGetStatus(kc, &mut status);
            CFRelease(kc);
            if st == ERR_SEC_INTERACTION_NOT_ALLOWED {
                return true;
            }
            st == ERR_SEC_SUCCESS && (status & K_SEC_UNLOCK_STATE_STATUS) == 0
        }
    }
}

/// Execute an external command with `stdin(Stdio::null())` and a bounded wall-clock timeout so
/// locked Keychain prompts or hung Apple security tools never stall an agent or build indefinitely.
pub fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<Output> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().with_context(|| format!("spawning `{label}`"))?;

    let mut child_stdout = child.stdout.take();
    let mut child_stderr = child.stderr.take();
    let stdout_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut out) = child_stdout {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut err) = child_stderr {
            let _ = err.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    bail!(
                        "`{label}` timed out after {}s (macOS Keychain may be locked or waiting for UI approval; unlock it or run `xcloom sign import-keychain`)",
                        timeout.as_secs().max(1)
                    );
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(err).with_context(|| format!("waiting for `{label}`"));
            }
        }
    };

    let stdout = stdout_thread.join().unwrap_or_default();
    let stderr = stderr_thread.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// Run `/usr/bin/codesign` with a bounded timeout and locked-Keychain detection.
pub fn run_codesign_bounded(args: &[&OsStr], timeout: Duration) -> Result<Output> {
    if !Path::new("/usr/bin/codesign").is_file() {
        bail!("/usr/bin/codesign not found on this host");
    }
    if is_macos_default_keychain_locked() {
        bail!(
            "macOS login Keychain is locked (errSecInteractionNotAllowed); unlock it with `security unlock-keychain ~/Library/Keychains/login.keychain-db` or cache signing credentials with `xcloom sign import-keychain`"
        );
    }
    let mut cmd = Command::new("/usr/bin/codesign");
    cmd.args(args);
    let out = run_command_with_timeout(&mut cmd, timeout, "/usr/bin/codesign")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if let Some(kc_hint) = classify_codesign_keychain_error(&stderr) {
            bail!("{kc_hint}: {}", stderr.trim());
        }
    }
    Ok(out)
}

/// Crisp 1-line notice emitted when local interactive macOS Keychain fallback signs a build.
pub fn format_keychain_fallback_notice(identity: &LocalKeychainIdentity, team_id: &str) -> String {
    let tid = team_id.trim();
    if tid.is_empty() {
        format!(
            "Using local Xcode Keychain identity '{}'. Run 'xcloom sign import-keychain' to cache it and remove Keychain prompts in headless or agent runs.",
            identity.common_name
        )
    } else {
        format!(
            "Using local Xcode Keychain identity '{}' (team {}). Run 'xcloom sign import-keychain --team-id {}' to cache it and remove Keychain prompts in headless or agent runs.",
            identity.common_name, tid, tid
        )
    }
}

/// Crisp 1-line actionable error when a `.dev` bundle ID lacks a profile while the base ID has one.
pub fn format_dev_suffix_profile_mismatch_error(
    dev_bundle_id: &str,
    base_bundle_id: &str,
) -> String {
    format!(
        "No provisioning profile matches '{dev_bundle_id}' (found one for '{base_bundle_id}'). Pass --bundle-id-suffix \"\" to reuse your existing profile, or run 'xcloom provision --bundle-id {dev_bundle_id} --profile-type ios-app-development'."
    )
}

fn is_valid_team_id(s: &str) -> bool {
    s.len() == 10 && s.chars().all(|c| c.is_ascii_alphanumeric())
}

fn extract_trailing_paren_id(cn: &str) -> Option<String> {
    let trimmed = cn.trim();
    let stripped = trimmed.strip_suffix(')')?;
    let (_, inner) = stripped.rsplit_once('(')?;
    let cand = inner.trim();
    is_valid_team_id(cand).then(|| cand.to_string())
}

/// Whether a Keychain identity can sign an iOS app for a device: Apple Development (Development
/// profiles) or Apple Distribution (Ad Hoc profiles), including the older iPhone names.
pub fn is_ios_device_identity_common_name(cn: &str) -> bool {
    is_dev_identity_common_name(cn)
        || cn.starts_with("Apple Distribution:")
        || cn == "Apple Distribution"
        || cn.starts_with("iPhone Distribution:")
        || cn == "iPhone Distribution"
}

fn is_dev_identity_common_name(cn: &str) -> bool {
    cn.starts_with("Apple Development:")
        || cn == "Apple Development"
        || cn.starts_with("iPhone Developer:")
        || cn == "iPhone Developer"
}

/// Parse `/usr/bin/security find-identity -v -p codesigning` output into all valid code-signing
/// identities (Development, Distribution, Developer ID, 3rd Party Mac), skipping `CSSMERR_*`.
pub fn parse_security_find_identity_all_output(stdout: &str) -> Vec<LocalKeychainIdentity> {
    let mut out = Vec::new();
    let mut seen_sha1 = BTreeSet::new();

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
        let common_name = line[first_q + 1..last_q].trim();
        if common_name.is_empty() {
            continue;
        }
        let prefix = &line[..first_q];
        let sha1 = prefix
            .split_whitespace()
            .find(|tok| tok.len() == 40 && tok.chars().all(|c| c.is_ascii_hexdigit()));
        let Some(sha1) = sha1 else {
            continue;
        };
        let sha1_upper = sha1.to_ascii_uppercase();
        if !seen_sha1.insert(sha1_upper.clone()) {
            continue;
        }
        out.push(LocalKeychainIdentity {
            sha1_hex: sha1_upper,
            common_name: common_name.to_string(),
            team_id: extract_trailing_paren_id(common_name),
            cert_sha256_hex: None,
            cert_der: None,
        });
    }
    out
}

/// Parse `/usr/bin/security find-identity -v -p codesigning` output into valid Apple Development
/// (or legacy iPhone Developer) identities, skipping `CSSMERR_*` entries.
pub fn parse_security_find_identity_output(stdout: &str) -> Vec<LocalKeychainIdentity> {
    parse_security_find_identity_all_output(stdout)
        .into_iter()
        .filter(|id| is_dev_identity_common_name(&id.common_name))
        .collect()
}

/// Match parsed Keychain identities against DER public certificates so each identity carries its
/// authoritative X.509 OU Team ID, SHA-256 fingerprint, and DER leaf bytes.
pub fn enrich_identities_with_public_certs(
    identities: &mut [LocalKeychainIdentity],
    cert_ders: &[Vec<u8>],
) {
    if identities.is_empty() || cert_ders.is_empty() {
        return;
    }
    for der in cert_ders {
        let Ok(details) = extract_x509_cert_details(der) else {
            continue;
        };
        for id in identities.iter_mut() {
            if id.sha1_hex.eq_ignore_ascii_case(&details.sha1_hex) {
                if let Some(ref ou) = details.team_id
                    && !ou.trim().is_empty()
                {
                    id.team_id = Some(ou.trim().to_string());
                }
                id.cert_sha256_hex = Some(details.sha256_hex.clone());
                id.cert_der = Some(der.clone());
            }
        }
    }
}

/// Standard local provisioning profile directories (XCLoom cache + Xcode UserData + legacy MobileDevice).
/// Honors `XCLOOM_LOCAL_PROFILE_DIRS` (colon-separated paths) when set for deterministic tests.
pub fn default_local_profile_dirs(prov_cache_dir: Option<&Path>) -> Vec<PathBuf> {
    if let Ok(raw) = std::env::var("XCLOOM_LOCAL_PROFILE_DIRS") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return std::env::split_paths(trimmed)
                .filter(|p| !p.as_os_str().is_empty())
                .collect();
        }
    }
    let h = home_dir();
    let cache_dir = prov_cache_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| xcloom_core::cache_root::cache_root().join("provisioning"));
    vec![
        cache_dir,
        h.join("Library")
            .join("Developer")
            .join("Xcode")
            .join("UserData")
            .join("Provisioning Profiles"),
        h.join("Library")
            .join("MobileDevice")
            .join("Provisioning Profiles"),
    ]
}

fn load_profiles_from_dir_with_paths(dir: &Path, descend: bool, out: &mut Vec<DiscoveredProfile>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() {
            continue;
        }
        if sm.is_dir() {
            if descend {
                load_profiles_from_dir_with_paths(&p, false, out);
            }
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ext != "mobileprovision" && ext != "provisionprofile" {
            continue;
        }
        let Ok(meta) = ProvisioningProfileMeta::from_file(&p) else {
            continue;
        };
        if meta.app_id_pattern.is_empty() {
            continue;
        }
        out.push(DiscoveredProfile { path: p, meta });
    }
}

/// Load all valid `.mobileprovision` / `.provisionprofile` files from `dirs` (descending one level
/// for per-team subdirectories, skipping symlinks).
pub fn load_profiles_with_paths(dirs: &[PathBuf]) -> Vec<DiscoveredProfile> {
    let mut out = Vec::new();
    for dir in dirs {
        load_profiles_from_dir_with_paths(dir, true, &mut out);
    }
    out
}

fn select_discovered_profile<'a>(
    profiles: &'a [DiscoveredProfile],
    criteria: &ProfileSelectionCriteria<'_>,
) -> Option<&'a DiscoveredProfile> {
    let metas: Vec<ProvisioningProfileMeta> = profiles.iter().map(|p| p.meta.clone()).collect();
    let best = select_best_profile(&metas, criteria)?;
    profiles.iter().find(|p| {
        p.meta.uuid == best.uuid
            && p.meta.name == best.name
            && p.meta.app_id_pattern == best.app_id_pattern
            && p.meta.expiration_unix == best.expiration_unix
    })
}

fn bundle_pattern_specificity_rank(pattern: &str, bundle_id: &str) -> Option<(u8, usize)> {
    let pat = pattern.trim();
    let bid = bundle_id.trim();
    if pat.is_empty() || bid.is_empty() {
        return None;
    }
    if pat == bid {
        return Some((2, usize::MAX));
    }
    if pat == "*" {
        return Some((0, 0));
    }
    if let Some(prefix) = pat.strip_suffix('*')
        && bid.starts_with(prefix)
    {
        return Some((1, prefix.len()));
    }
    None
}

fn identity_profile_pair_rank(
    id: &LocalKeychainIdentity,
    prof: &ProvisioningProfileMeta,
    bundle_id: &str,
) -> Option<(u8, u8, usize, u8, i64, i64)> {
    let (tier, prefix_len) = bundle_pattern_specificity_rank(&prof.bundle_id_pattern, bundle_id)?;
    let cert_verified = match id.cert_sha256_hex.as_deref() {
        Some(fp) if prof.contains_cert_sha256(fp) => 2u8,
        Some(_) => return None,
        None => 1u8,
    };
    let team_match =
        u8::from(!prof.team_id.is_empty() && id.team_id.as_deref() == Some(prof.team_id.as_str()));
    Some((
        cert_verified,
        tier,
        prefix_len,
        team_match,
        prof.creation_unix.unwrap_or(i64::MIN),
        prof.expiration_unix,
    ))
}

/// Pure global `(identity, profile)` matching algorithm pairing candidate Keychain identities
/// against discovered provisioning profiles for `channel`, `bundle_id`, optional `base_bundle_id`,
/// `team_id`, and `required_device_udid`.
///
/// Scores every compatible `(identity, profile)` pair globally so a later identity with an exact
/// bundle ID match, cryptographically verified certificate membership, or newer expiration beats
/// an earlier identity that only matches a wildcard or older profile.
#[allow(clippy::too_many_arguments)]
pub fn match_local_keychain_signing_with_channel(
    identities: &[LocalKeychainIdentity],
    profiles: &[DiscoveredProfile],
    channel: ProfileChannel,
    bundle_id: &str,
    base_bundle_id: Option<&str>,
    team_id: Option<&str>,
    required_device_udid: Option<&str>,
    now_unix: Option<i64>,
) -> LocalKeychainMatch {
    let wanted_team = team_id.map(str::trim).filter(|s| !s.is_empty());
    let req_udids: Vec<&str> = required_device_udid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .into_iter()
        .collect();

    // Only enforce team_id filtering strictly when the identity's team_id was verified via X.509 OU
    // (`cert_sha256_hex.is_some()`). An unenriched CN trailing `(ID)` on an org Apple Development
    // cert is the developer's personal user ID rather than the organization Team ID.
    let candidate_ids: Vec<&LocalKeychainIdentity> = identities
        .iter()
        .filter(|id| match (wanted_team, id.team_id.as_deref()) {
            (Some(wt), Some(it)) if id.cert_sha256_hex.is_some() => wt == it,
            _ => true,
        })
        .collect();

    // Global pass: score all valid `(identity, profile)` pairs and select the globally best pair.
    type PairRank = (u8, u8, usize, u8, i64, i64);
    let mut best_match: Option<(PairRank, &LocalKeychainIdentity, &DiscoveredProfile, String)> =
        None;
    let mut best_udid_miss: Option<(PairRank, ProvisioningProfileMeta, String, String)> = None;

    for id in &candidate_ids {
        // When `id` was enriched from X.509 OU, its team_id is authoritative; otherwise prefer
        // `wanted_team` without constraining the profile query to an unverified personal CN ID.
        let eff_team =
            wanted_team.or_else(|| id.cert_sha256_hex.as_ref().and(id.team_id.as_deref()));
        let criteria = ProfileSelectionCriteria {
            bundle_id,
            team_id: eff_team,
            channel: Some(channel),
            cert_sha256: id.cert_sha256_hex.as_deref(),
            required_udids: &req_udids,
            now_unix,
            min_remaining_secs: 0,
        };
        if let Some(found) = select_discovered_profile(profiles, &criteria) {
            if let Some(rank) = identity_profile_pair_rank(id, &found.meta, bundle_id) {
                let resolved_team = if !found.meta.team_id.is_empty() {
                    found.meta.team_id.clone()
                } else {
                    eff_team.or(id.team_id.as_deref()).unwrap_or("").to_string()
                };
                let replace = match &best_match {
                    None => true,
                    Some((best_rank, best_id, best_prof, _)) => rank
                        .cmp(best_rank)
                        .then_with(|| best_prof.meta.uuid.cmp(&found.meta.uuid))
                        .then_with(|| best_id.sha1_hex.cmp(&id.sha1_hex))
                        .is_gt(),
                };
                if replace {
                    best_match = Some((rank, *id, found, resolved_team));
                }
            }
        } else if !req_udids.is_empty() {
            let criteria_no_udid = ProfileSelectionCriteria {
                required_udids: &[],
                ..criteria
            };
            if let Some(found_no_udid) = select_discovered_profile(profiles, &criteria_no_udid)
                && let Some(rank) = identity_profile_pair_rank(id, &found_no_udid.meta, bundle_id)
            {
                let resolved_team = if !found_no_udid.meta.team_id.is_empty() {
                    found_no_udid.meta.team_id.clone()
                } else {
                    eff_team.or(id.team_id.as_deref()).unwrap_or("").to_string()
                };
                let replace = match &best_udid_miss {
                    None => true,
                    Some((best_rank, best_prof, _, best_sha1)) => rank
                        .cmp(best_rank)
                        .then_with(|| best_prof.uuid.cmp(&found_no_udid.meta.uuid))
                        .then_with(|| best_sha1.cmp(&id.sha1_hex))
                        .is_gt(),
                };
                if replace {
                    best_udid_miss = Some((
                        rank,
                        found_no_udid.meta.clone(),
                        resolved_team,
                        id.sha1_hex.clone(),
                    ));
                }
            }
        }
    }

    if let Some((_, id, found, resolved_team)) = best_match {
        return LocalKeychainMatch::Matched(LocalKeychainSigningPlan {
            identity: id.clone(),
            profile_path: found.path.clone(),
            profile: found.meta.clone(),
            team_id: resolved_team,
        });
    }

    if let (Some(udid), Some((_, profile, resolved_team, _))) =
        (req_udids.first().copied(), best_udid_miss)
    {
        return LocalKeychainMatch::UdidNotProvisioned {
            udid: udid.to_string(),
            profile,
            team_id: resolved_team,
        };
    }

    let requested_covered_by_unexpired_profile = |ch_list: &[ProfileChannel]| -> bool {
        ch_list.iter().any(|&ch| {
            let req_criteria = ProfileSelectionCriteria {
                bundle_id,
                team_id: wanted_team,
                channel: Some(ch),
                cert_sha256: None,
                required_udids: &[],
                now_unix,
                min_remaining_secs: 0,
            };
            select_discovered_profile(profiles, &req_criteria).is_some()
        })
    };
    let channels = [channel, ProfileChannel::Development, ProfileChannel::AdHoc];
    let any_profile_covers_requested = requested_covered_by_unexpired_profile(&channels);

    // Check whether a profile exists for the unsuffixed base bundle ID (for example `com.example.App`
    // when `xcloom preview` requested `com.example.App.dev`).
    // Never emit `BaseBundleIdOnly` when the matched profile ALSO covers `bundle_id` (such as a
    // wildcard `TEAM.*` or `TEAM.com.example.*` profile), or when an unexpired profile already
    // covers `bundle_id` and no candidate identity matches the base-only profile — in those cases
    // the real failure was a certificate or UDID mismatch rather than a `.dev` suffix miss.
    if let Some(base) = base_bundle_id
        .map(str::trim)
        .filter(|b| !b.is_empty() && *b != bundle_id)
    {
        for ch in channels {
            let base_criteria = ProfileSelectionCriteria {
                bundle_id: base,
                team_id: wanted_team,
                channel: Some(ch),
                cert_sha256: None,
                required_udids: &[],
                now_unix,
                min_remaining_secs: 0,
            };
            if let Some(found_base) = select_discovered_profile(profiles, &base_criteria) {
                if found_base.meta.matches_bundle_id(bundle_id) {
                    continue;
                }
                let base_matches_candidate_identity = candidate_ids.iter().any(|id| {
                    let cert_ok = id
                        .cert_sha256_hex
                        .as_deref()
                        .is_none_or(|fp| found_base.meta.contains_cert_sha256(fp));
                    let udid_ok = req_udids
                        .iter()
                        .all(|u| found_base.meta.contains_device_udid(u));
                    cert_ok && udid_ok
                });
                if !any_profile_covers_requested || base_matches_candidate_identity {
                    return LocalKeychainMatch::BaseBundleIdOnly {
                        requested_bundle_id: bundle_id.to_string(),
                        base_bundle_id: base.to_string(),
                        base_profile_name: found_base.meta.name.clone(),
                        base_profile_path: found_base.path.clone(),
                    };
                }
            }
        }
    }

    let reason = if candidate_ids.is_empty() {
        format!(
            "no valid {} identity found in local macOS Keychain",
            channel.as_str()
        )
    } else if requested_covered_by_unexpired_profile(&[channel]) {
        format!(
            "local {} provisioning profile(s) cover '{bundle_id}', but none match the local macOS Keychain signing certificate(s)",
            channel.as_str()
        )
    } else {
        format!(
            "no unexpired local {} provisioning profile covers '{bundle_id}'",
            channel.as_str()
        )
    };
    LocalKeychainMatch::Unavailable { reason }
}

/// Pure matching algorithm pairing candidate Keychain development identities against discovered
/// provisioning profiles for `bundle_id` (and optional `base_bundle_id`, `team_id`, `device_udid`).
pub fn match_local_keychain_signing(
    identities: &[LocalKeychainIdentity],
    profiles: &[DiscoveredProfile],
    bundle_id: &str,
    base_bundle_id: Option<&str>,
    team_id: Option<&str>,
    required_device_udid: Option<&str>,
    now_unix: Option<i64>,
) -> LocalKeychainMatch {
    match_local_keychain_signing_with_channel(
        identities,
        profiles,
        ProfileChannel::Development,
        bundle_id,
        base_bundle_id,
        team_id,
        required_device_udid,
        now_unix,
    )
}

/// Probe local macOS Keychain for all valid code-signing identities (Development & Distribution)
/// using strictly read-only `/usr/bin/security` calls with bounded timeouts and corrupt-PEM
/// tolerance (zero Keychain popups). Returns empty on non-macOS or locked Keychain.
pub fn probe_macos_keychain_codesigning_identities() -> Vec<LocalKeychainIdentity> {
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
    #[cfg(target_os = "macos")]
    {
        let mut find_cmd = Command::new("/usr/bin/security");
        find_cmd.args(["find-identity", "-v", "-p", "codesigning"]);
        let Ok(out) = run_command_with_timeout(
            &mut find_cmd,
            DEFAULT_SECURITY_TIMEOUT,
            "security find-identity",
        ) else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut identities = parse_security_find_identity_all_output(&stdout);
        if identities.is_empty() {
            return identities;
        }
        let mut cert_cmd = Command::new("/usr/bin/security");
        cert_cmd.args(["find-certificate", "-a", "-p"]);
        if let Ok(cert_out) = run_command_with_timeout(
            &mut cert_cmd,
            DEFAULT_SECURITY_TIMEOUT,
            "security find-certificate",
        ) && cert_out.status.success()
            && !cert_out.stdout.is_empty()
        {
            let ders = parse_certificates_pem_lenient(&cert_out.stdout);
            enrich_identities_with_public_certs(&mut identities, &ders);
        }
        identities
    }
}

/// Probe local macOS Keychain for valid Apple Development / iPhone Developer identities using
/// strictly read-only `/usr/bin/security` calls (zero Keychain popups). Returns empty on non-macOS.
pub fn probe_macos_keychain_dev_identities() -> Vec<LocalKeychainIdentity> {
    probe_macos_keychain_codesigning_identities()
        .into_iter()
        .filter(|id| is_dev_identity_common_name(&id.common_name))
        .collect()
}

fn probe_guarded_local_keychain_identities(
    channel: ProfileChannel,
) -> std::result::Result<Vec<LocalKeychainIdentity>, String> {
    if !cfg!(target_os = "macos") {
        return Err("local macOS Keychain fallback is only available on macOS".to_string());
    }
    if is_keychain_fallback_disabled_by_env() {
        return Err("local macOS Keychain fallback is disabled in CI or headless mode".to_string());
    }
    if (cfg!(test) || xcloom_core::config::is_cargo_test_process())
        && std::env::var("XCLOOM_LOCAL_PROFILE_DIRS")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_none()
    {
        return Err("host Keychain probing is disabled inside test processes".to_string());
    }
    if is_macos_default_keychain_locked() {
        return Err("local macOS login Keychain is locked (errSecInteractionNotAllowed); unlock it with `security unlock-keychain` or run `xcloom sign import-keychain`".to_string());
    }

    let identities = match channel {
        ProfileChannel::Development => probe_macos_keychain_dev_identities(),
        _ => probe_macos_keychain_codesigning_identities(),
    };
    Ok(identities)
}

/// High-level local macOS Keychain auto-discovery helper for any [`ProfileChannel`].
/// Guards against non-macOS, CI/headless env, locked Keychain (`errSecInteractionNotAllowed`),
/// and `cargo test` without explicit `XCLOOM_LOCAL_PROFILE_DIRS`.
pub fn discover_local_keychain_signing_plan_for_channel(
    prov_cache_dir: Option<&Path>,
    channel: ProfileChannel,
    bundle_id: &str,
    base_bundle_id: Option<&str>,
    team_id: Option<&str>,
    required_device_udid: Option<&str>,
) -> LocalKeychainMatch {
    let identities = match probe_guarded_local_keychain_identities(channel) {
        Ok(ids) => ids,
        Err(reason) => return LocalKeychainMatch::Unavailable { reason },
    };
    let dirs = default_local_profile_dirs(prov_cache_dir);
    let profiles = load_profiles_with_paths(&dirs);
    match_local_keychain_signing_with_channel(
        &identities,
        &profiles,
        channel,
        bundle_id,
        base_bundle_id,
        team_id,
        required_device_udid,
        None,
    )
}

/// Match a local macOS Keychain signing identity strictly against a single explicit provisioning
/// profile (honoring all macOS, CI/untrusted, locked-Keychain, and `cargo test` guards).
pub fn discover_local_keychain_signing_plan_for_explicit_profile(
    explicit_profile: &DiscoveredProfile,
    bundle_id: &str,
    base_bundle_id: Option<&str>,
    team_id: Option<&str>,
    required_device_udid: Option<&str>,
) -> LocalKeychainMatch {
    let channel = explicit_profile.meta.profile_channel;
    let identities = match probe_guarded_local_keychain_identities(channel) {
        Ok(ids) => ids,
        Err(reason) => return LocalKeychainMatch::Unavailable { reason },
    };
    match_local_keychain_signing_with_channel(
        &identities,
        std::slice::from_ref(explicit_profile),
        channel,
        bundle_id,
        base_bundle_id,
        team_id,
        required_device_udid,
        None,
    )
}

/// High-level local macOS Keychain auto-discovery helper for `preview`, `run`, and `dev`.
/// Never probes the host Keychain on Linux, in CI, when `XCLOOM_NO_KEYCHAIN_FALLBACK=1`, or
/// inside `cargo test` unless `XCLOOM_LOCAL_PROFILE_DIRS` is explicitly set.
pub fn discover_local_keychain_signing_plan(
    prov_cache_dir: Option<&Path>,
    bundle_id: &str,
    base_bundle_id: Option<&str>,
    team_id: Option<&str>,
    required_device_udid: Option<&str>,
) -> LocalKeychainMatch {
    discover_local_keychain_signing_plan_for_channel(
        prov_cache_dir,
        ProfileChannel::Development,
        bundle_id,
        base_bundle_id,
        team_id,
        required_device_udid,
    )
}

/// Check whether a local provisioning profile covers `base_bundle_id` when `dev_bundle_id` failed
/// to match (used by `xcloom preview` even when a cached certificate exists in the store).
///
/// Never emits a hint when an unexpired profile already covers `dev_bundle_id` (for example a
/// wildcard `TEAM.*` profile), or when the matched base profile also covers `dev_bundle_id`.
pub fn find_base_bundle_profile_fallback_hint(
    profile_dirs: &[PathBuf],
    dev_bundle_id: &str,
    base_bundle_id: &str,
    team_id: Option<&str>,
    now_unix: Option<i64>,
) -> Option<String> {
    if base_bundle_id.trim().is_empty() || base_bundle_id == dev_bundle_id {
        return None;
    }
    let profiles = load_profiles_with_paths(profile_dirs);
    let wanted_team = team_id.map(str::trim).filter(|s| !s.is_empty());
    let channels = [ProfileChannel::Development, ProfileChannel::AdHoc];
    for ch in channels {
        let dev_criteria = ProfileSelectionCriteria {
            bundle_id: dev_bundle_id,
            team_id: wanted_team,
            channel: Some(ch),
            cert_sha256: None,
            required_udids: &[],
            now_unix,
            min_remaining_secs: 0,
        };
        if select_discovered_profile(&profiles, &dev_criteria).is_some() {
            return None;
        }
    }
    for ch in channels {
        let base_criteria = ProfileSelectionCriteria {
            bundle_id: base_bundle_id,
            team_id: wanted_team,
            channel: Some(ch),
            cert_sha256: None,
            required_udids: &[],
            now_unix,
            min_remaining_secs: 0,
        };
        if let Some(found_base) = select_discovered_profile(&profiles, &base_criteria)
            && !found_base.meta.matches_bundle_id(dev_bundle_id)
        {
            return Some(format_dev_suffix_profile_mismatch_error(
                dev_bundle_id,
                base_bundle_id,
            ));
        }
    }
    None
}

fn collect_macos_codesign_targets(dir: &Path, out: &mut Vec<(PathBuf, bool)>) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "_CodeSignature" || name == "SC_Info" || name.starts_with("._") {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if sm.is_file() {
            if ext == "dylib" {
                out.push((p, false));
            }
            continue;
        }
        if sm.is_dir() {
            collect_macos_codesign_targets(&p, out)?;
            match ext {
                "app" | "appex" => out.push((p, true)),
                "framework" | "xpc" | "bundle" => out.push((p, false)),
                _ => {}
            }
        }
    }
    Ok(())
}

/// Read the embedded XML entitlements (`0xfade7171` in `LC_CODE_SIGNATURE`) from a bundle's main
/// executable in pure Rust. Returns an empty dictionary if the executable is unsigned or carries
/// no entitlements slot.
pub fn read_bundle_embedded_entitlements(bundle_path: &Path) -> Dictionary {
    let is_macos = bundle_path.join("Contents").join("Info.plist").is_file()
        && !bundle_path.join("Info.plist").is_file();
    let info_path = if is_macos {
        bundle_path.join("Contents").join("Info.plist")
    } else {
        bundle_path.join("Info.plist")
    };
    let exec_name = read_plist_preserving_format(&info_path)
        .ok()
        .and_then(|(pl, _)| {
            pl.get("CFBundleExecutable")
                .and_then(|v| v.as_string())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        });
    let bin_path = if let Some(name) = exec_name {
        if is_macos {
            bundle_path.join("Contents").join("MacOS").join(name)
        } else {
            bundle_path.join(name)
        }
    } else if let Some(stem) = bundle_path.file_stem().and_then(|s| s.to_str()) {
        if is_macos {
            bundle_path.join("Contents").join("MacOS").join(stem)
        } else {
            bundle_path.join(stem)
        }
    } else {
        return Dictionary::new();
    };
    extract_macho_superblob_metadata(&bin_path)
        .ok()
        .flatten()
        .and_then(|m| m.entitlements)
        .unwrap_or_default()
}

/// Prepared per-bundle provisioning profile and resolved entitlements for `.app` and nested
/// `.appex` bundles signed via `/usr/bin/codesign`.
#[derive(Debug, Clone)]
pub struct CodesignBundlePlan {
    pub bundle_path: PathBuf,
    pub bundle_id: String,
    pub profile_dest: PathBuf,
    pub profile_bytes: Vec<u8>,
    pub entitlements: Dictionary,
    /// What the entitlements policy and the profile changed ([`crate::BundleEntitlements::notes`]).
    pub entitlement_changes: Vec<String>,
}

fn bundle_profile_rel_path(bundle_path: &Path) -> &'static str {
    if bundle_path.join("Contents").join("Info.plist").is_file()
        && !bundle_path.join("Info.plist").is_file()
    {
        "Contents/embedded.provisionprofile"
    } else {
        "embedded.mobileprovision"
    }
}

fn read_bundle_id_from_dir(bundle_path: &Path) -> Option<String> {
    let info_path = if bundle_path.join("Info.plist").is_file() {
        bundle_path.join("Info.plist")
    } else {
        bundle_path.join("Contents").join("Info.plist")
    };
    let (pl, _) = read_plist_preserving_format(&info_path).ok()?;
    pl.get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

/// Inputs of [`prepare_macos_codesign_bundle_plans`].
#[derive(Debug, Clone, Copy)]
pub struct CodesignPlanRequest<'a> {
    pub root_profile: &'a ProvisioningProfileMeta,
    /// Profiles for nested `.appex` / Watch bundles; the root profile also covers any nested
    /// bundle its App ID matches.
    pub extension_profiles: &'a [ProvisioningProfileMeta],
    pub team_id: &'a str,
    /// Bundle ID of the root app (read from its `Info.plist` when empty).
    pub bundle_id: &'a str,
    /// What each bundle was built with, read before the tree was changed; a bundle it does not
    /// list is read from its executable now.
    pub compiled: Option<&'a CompiledEntitlements>,
    pub required_device_udid: Option<&'a str>,
    pub cert_sha256: Option<&'a str>,
    /// Applied to every bundle ([`signed_entitlements_for`]); `auto` outside `xcloom preview`.
    pub policy: EntitlementsPolicy,
    /// Suffix `rewrite` appends to shared-data identifiers.
    pub bundle_id_suffix: &'a str,
    /// `(production root ID, signed root ID)` for a renamed `.dev` tree.
    pub root_rename: Option<(&'a str, &'a str)>,
}

impl<'a> CodesignPlanRequest<'a> {
    /// A request that keeps what each bundle's profile grants ([`EntitlementsPolicy::Auto`]).
    pub fn auto(
        root_profile: &'a ProvisioningProfileMeta,
        extension_profiles: &'a [ProvisioningProfileMeta],
        team_id: &'a str,
        bundle_id: &'a str,
    ) -> Self {
        Self {
            root_profile,
            extension_profiles,
            team_id,
            bundle_id,
            compiled: None,
            required_device_udid: None,
            cert_sha256: None,
            policy: EntitlementsPolicy::Auto,
            bundle_id_suffix: "",
            root_rename: None,
        }
    }
}

fn is_macos_bundle_dir(dir: &Path) -> bool {
    dir.join("Contents").join("Info.plist").is_file() && !dir.join("Info.plist").is_file()
}

/// Profile placement and entitlements for the root `.app` and every nested `.app` / `.appex`
/// inside `app_dir`.
///
/// - Each nested bundle gets the best of `extension_profiles` and the root profile for its
///   bundle ID (same team and channel, the signing certificate and device when given); none
///   covering it is an error.
/// - Each bundle's entitlements are [`signed_entitlements_for`] what it was built with
///   (`req.compiled`, else its executable), its profile and `req.policy`, so the Keychain path
///   signs exactly what the pure signer and the preview audit compute.
pub fn prepare_macos_codesign_bundle_plans(
    app_dir: &Path,
    req: &CodesignPlanRequest<'_>,
) -> Result<Vec<CodesignBundlePlan>> {
    let root_profile = req.root_profile;
    let compiled_of = |bundle_path: &Path| -> Dictionary {
        bundle_path
            .strip_prefix(app_dir)
            .ok()
            .and_then(|rel| req.compiled?.get(rel).cloned())
            .unwrap_or_else(|| read_bundle_embedded_entitlements(bundle_path))
    };
    let mut targets = Vec::new();
    collect_macos_codesign_targets(app_dir, &mut targets)?;
    targets.sort_by(|(a, _), (b, _)| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });

    let req_udids: Vec<&str> = req
        .required_device_udid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .into_iter()
        .collect();
    let eff_team = if !req.team_id.trim().is_empty() {
        req.team_id.trim()
    } else {
        root_profile.team_id.trim()
    };

    let mut all_candidate_profiles: Vec<ProvisioningProfileMeta> = req.extension_profiles.to_vec();
    all_candidate_profiles.push(root_profile.clone());

    let plan_for = |bundle_path: PathBuf,
                    bundle_id: String,
                    profile: &ProvisioningProfileMeta,
                    compiled: &Dictionary| {
        let is_macos = is_macos_bundle_dir(&bundle_path);
        let decided = signed_entitlements_for(&BundleEntitlementsInput {
            compiled,
            profile: Some(profile),
            policy: req.policy,
            bundle_id_suffix: req.bundle_id_suffix,
            team_id: eff_team,
            bundle_id: &bundle_id,
            root_rename: req.root_rename,
            is_macos,
        });
        CodesignBundlePlan {
            entitlement_changes: decided.notes().cloned().collect(),
            profile_dest: bundle_path.join(bundle_profile_rel_path(&bundle_path)),
            bundle_path,
            bundle_id,
            profile_bytes: profile.raw_bytes.clone(),
            entitlements: decided.signed,
        }
    };

    let mut plans = Vec::new();
    for (target_path, attach_ent) in targets {
        if !attach_ent {
            continue;
        }
        let ext_bid = read_bundle_id_from_dir(&target_path).unwrap_or_default();
        let criteria = ProfileSelectionCriteria {
            bundle_id: &ext_bid,
            team_id: (!eff_team.is_empty()).then_some(eff_team),
            channel: Some(root_profile.profile_channel),
            cert_sha256: req.cert_sha256,
            required_udids: &req_udids,
            now_unix: None,
            min_remaining_secs: 0,
        };
        let matched = select_best_profile(&all_candidate_profiles, &criteria).or_else(|| {
            if ext_bid.is_empty() {
                None
            } else {
                select_best_profile(
                    &all_candidate_profiles,
                    &ProfileSelectionCriteria {
                        cert_sha256: None,
                        ..criteria
                    },
                )
            }
        });
        let Some(ext_profile) = matched else {
            bail!(
                "no {} provisioning profile matches nested extension '{}' ({}); install or provision a profile for '{}' (or pass it explicitly)",
                root_profile.profile_channel.as_str(),
                target_path.file_name().unwrap_or_default().to_string_lossy(),
                ext_bid,
                ext_bid
            );
        };
        let compiled = compiled_of(&target_path);
        plans.push(plan_for(target_path, ext_bid, ext_profile, &compiled));
    }

    let root_bid = if !req.bundle_id.trim().is_empty() {
        req.bundle_id.trim().to_string()
    } else {
        read_bundle_id_from_dir(app_dir).unwrap_or_default()
    };
    let compiled_root = compiled_of(app_dir);
    plans.push(plan_for(
        app_dir.to_path_buf(),
        root_bid,
        root_profile,
        &compiled_root,
    ));
    Ok(plans)
}

#[cfg(target_os = "macos")]
struct TempFileGuard(PathBuf);

#[cfg(target_os = "macos")]
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Embed `profile` into `<App>.app/embedded.mobileprovision` and matching profiles into every
/// nested `.appex`, intersect real compiled entitlements with each profile (never emitting raw
/// `"*"`), and sign nested frameworks/dylibs/`.appex` plus the main `.app` using macOS
/// `/usr/bin/codesign` with bounded timeouts: [`prepare_macos_codesign_bundle_plans`], then
/// [`sign_codesign_bundle_plans`].
#[allow(clippy::too_many_arguments)]
pub fn sign_app_tree_with_macos_codesign_with_extensions(
    app_dir: &Path,
    identity_ref: &str,
    profile: &ProvisioningProfileMeta,
    extension_profiles: &[ProvisioningProfileMeta],
    team_id: &str,
    bundle_id: &str,
    entitlements_override: Option<&Dictionary>,
    required_device_udid: Option<&str>,
    cert_sha256: Option<&str>,
) -> Result<usize> {
    if !cfg!(target_os = "macos") {
        bail!("macOS Keychain codesign fallback is only available on macOS");
    }
    let compiled =
        entitlements_override.map(|d| CompiledEntitlements::from([(PathBuf::new(), d.clone())]));
    let plans = prepare_macos_codesign_bundle_plans(
        app_dir,
        &CodesignPlanRequest {
            compiled: compiled.as_ref(),
            required_device_udid,
            cert_sha256,
            ..CodesignPlanRequest::auto(profile, extension_profiles, team_id, bundle_id)
        },
    )?;
    sign_codesign_bundle_plans(app_dir, identity_ref, &plans)
}

/// Embed each plan's profile and sign the tree at `app_dir` (nested code deepest first, then the
/// app) with `/usr/bin/codesign` and the Keychain identity `identity_ref`, each bundle with its
/// plan's entitlements. Returns how many items were signed.
#[cfg(target_os = "macos")]
pub fn sign_codesign_bundle_plans(
    app_dir: &Path,
    identity_ref: &str,
    plans: &[CodesignBundlePlan],
) -> Result<usize> {
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicU64, Ordering};
    use xcloom_core::plist_ext::{write_plist_with_format, PlistFormat};

    static ENT_SEQ: AtomicU64 = AtomicU64::new(0);

    if !Path::new("/usr/bin/codesign").is_file() {
        bail!("/usr/bin/codesign not found on this Mac");
    }
    if is_macos_default_keychain_locked() {
        bail!(
            "macOS login Keychain is locked (errSecInteractionNotAllowed); unlock it with `security unlock-keychain ~/Library/Keychains/login.keychain-db` or run `xcloom sign import-keychain`"
        );
    }

    let mut ent_guards: Vec<TempFileGuard> = Vec::with_capacity(plans.len());
    let mut ent_paths: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();
    for plan in plans {
        if let Ok(sm) = fs::symlink_metadata(&plan.profile_dest)
            && sm.file_type().is_symlink()
        {
            bail!(
                "refusing symlinked embedded profile at {}",
                plan.profile_dest.display()
            );
        }
        let needs_profile_write = fs::read(&plan.profile_dest)
            .map(|existing| existing != plan.profile_bytes)
            .unwrap_or(true);
        if needs_profile_write {
            fs::write(&plan.profile_dest, &plan.profile_bytes)
                .with_context(|| format!("embedding profile at {}", plan.profile_dest.display()))?;
        }

        let seq = ENT_SEQ.fetch_add(1, Ordering::Relaxed);
        let nonce: u64 = rand::random();
        let ent_path = std::env::temp_dir().join(format!(
            "xcloom-keychain-ent-{}-{seq}-{nonce:08x}.plist",
            std::process::id()
        ));
        write_plist_with_format(&ent_path, &plan.entitlements, PlistFormat::Xml)
            .with_context(|| format!("writing entitlements plist {}", ent_path.display()))?;
        ent_paths.insert(plan.bundle_path.clone(), ent_path.clone());
        ent_guards.push(TempFileGuard(ent_path));
    }

    let mut targets = Vec::new();
    collect_macos_codesign_targets(app_dir, &mut targets)?;
    targets.sort_by(|(a, _), (b, _)| {
        b.components()
            .count()
            .cmp(&a.components().count())
            .then_with(|| a.cmp(b))
    });
    targets.push((app_dir.to_path_buf(), true));

    let mut signed = 0usize;
    for (target_path, attach_entitlements) in targets {
        let mut args: Vec<OsString> = vec![
            OsString::from("--force"),
            OsString::from("--sign"),
            OsString::from(identity_ref),
            OsString::from("--timestamp=none"),
        ];
        if attach_entitlements && let Some(ent_p) = ent_paths.get(&target_path) {
            args.push(OsString::from("--entitlements"));
            args.push(ent_p.as_os_str().to_os_string());
        }
        args.push(target_path.as_os_str().to_os_string());
        let arg_refs: Vec<&OsStr> = args.iter().map(OsString::as_os_str).collect();
        let out = run_codesign_bounded(&arg_refs, DEFAULT_CODESIGN_TIMEOUT)
            .with_context(|| format!("running /usr/bin/codesign on {}", target_path.display()))?;
        if !out.status.success() {
            bail!(
                "/usr/bin/codesign failed on {}: {}",
                target_path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        signed += 1;
    }
    drop(ent_guards);
    Ok(signed)
}

#[cfg(not(target_os = "macos"))]
pub fn sign_codesign_bundle_plans(
    _app_dir: &Path,
    _identity_ref: &str,
    _plans: &[CodesignBundlePlan],
) -> Result<usize> {
    bail!("macOS Keychain codesign fallback is only available on macOS")
}

/// Embed `profile` into `<App>.app/embedded.mobileprovision` (plus any nested `.appex` profiles
/// discovered locally), preserve & intersect real compiled entitlements, and sign nested
/// frameworks/dylibs/`.appex` plus the main `.app` using macOS `/usr/bin/codesign`.
#[cfg(target_os = "macos")]
pub fn sign_app_tree_with_macos_codesign(
    app_dir: &Path,
    identity_ref: &str,
    profile: &ProvisioningProfileMeta,
    team_id: &str,
    bundle_id: &str,
    entitlements_override: Option<&Dictionary>,
) -> Result<usize> {
    let mut ext_targets = Vec::new();
    let _ = collect_macos_codesign_targets(app_dir, &mut ext_targets);
    let has_nested_appex = ext_targets.iter().any(|(_, attach)| *attach);
    let local_profiles: Vec<ProvisioningProfileMeta> = if has_nested_appex
        && (!(cfg!(test) || xcloom_core::config::is_cargo_test_process())
            || std::env::var("XCLOOM_LOCAL_PROFILE_DIRS")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .is_some())
    {
        load_profiles_with_paths(&default_local_profile_dirs(None))
            .into_iter()
            .map(|p| p.meta)
            .collect()
    } else {
        Vec::new()
    };
    sign_app_tree_with_macos_codesign_with_extensions(
        app_dir,
        identity_ref,
        profile,
        &local_profiles,
        team_id,
        bundle_id,
        entitlements_override,
        None,
        None,
    )
}

#[cfg(not(target_os = "macos"))]
pub fn sign_app_tree_with_macos_codesign(
    _app_dir: &Path,
    _identity_ref: &str,
    _profile: &ProvisioningProfileMeta,
    _team_id: &str,
    _bundle_id: &str,
    _entitlements_override: Option<&Dictionary>,
) -> Result<usize> {
    bail!("macOS Keychain codesign fallback is only available on macOS")
}

/// Sign a single Mach-O binary (for example a hot-patch `.dylib`) using macOS `/usr/bin/codesign`.
#[cfg(target_os = "macos")]
pub fn sign_macho_file_with_macos_codesign(binary_path: &Path, identity_ref: &str) -> Result<()> {
    let args = [
        OsStr::new("--force"),
        OsStr::new("--sign"),
        OsStr::new(identity_ref),
        OsStr::new("--timestamp=none"),
        binary_path.as_os_str(),
    ];
    let out = run_codesign_bounded(&args, DEFAULT_CODESIGN_TIMEOUT)
        .with_context(|| format!("running /usr/bin/codesign on {}", binary_path.display()))?;
    if !out.status.success() {
        bail!(
            "/usr/bin/codesign failed on {}: {}",
            binary_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn sign_macho_file_with_macos_codesign(_binary_path: &Path, _identity_ref: &str) -> Result<()> {
    bail!("macOS Keychain codesign fallback is only available on macOS")
}

#[cfg(test)]
#[path = "keychain_local_test.rs"]
mod tests;
