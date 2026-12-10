//! `preview_compat_audit`: a best-effort static scan of an `.app` and its nested `.appex` / Watch
//! / App Clip bundles for what a `.dev` install would lose: entitlements the `.dev` profiles do
//! not grant, a `GoogleService-Info.plist` registered for another bundle ID, third-party login
//! callbacks shared with the production app, and nested bundles no profile covers.
//!
//! Each bundle is named by the plan the packager writes ([`super::nested_bundles`]). Its
//! entitlements are read from the source bundle as the signers read them before the runtime
//! dylibs are injected ([`super::read_compiled_entitlements`]) and decided by the function the
//! signers call ([`xcloom_sign::signed_entitlements_for`]), so an entitlement the audit says is
//! kept is one the signed bundle carries, and one it reports as not granted is one the
//! device-install check refuses.
//!
//! It reads only the bundle on disk, the files `preview.overlay_files` puts in it, and the
//! provisioning profiles. Server-side bundle ID allowlists, StoreKit configuration and backend
//! checks keyed on the bundle ID are outside what it can see.

use super::nested_bundles::{dev_root_ids, plan_nested_bundles, NestedBundleKind};
use super::overlay_files::{
    containing_bundle, is_google_service_plist, read_google_service_overlay_plist,
    resolve_confined_rel_on_disk, resolve_overlay_targets, reversed_client_id, OverlayFile,
    ResolvedOverlayTarget, GOOGLE_SERVICE_INFO_PLIST,
};
use super::{
    find_bundle_info_plist_strict, profiled_bundles, registered_url_schemes, rel_path_string,
    select_profile_for, third_party_url_scheme_owner, EntitlementsPolicy,
};
use crate::archive::read_archived_entitlements;
use anyhow::{Context, Result};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::macho::{
    inspect_macho_file_runtime_compat, observe_app_layout, CodeIdentityError,
};
use xcloom_core::plist_ext::read_plist_preserving_format;
use xcloom_sign::{
    is_high_risk_entitlement_key, signed_entitlements_for, BundleEntitlements,
    BundleEntitlementsInput, ProfileChannel, ProvisioningProfileMeta,
};

const MAX_FRAMEWORKS_SCAN_ENTRIES: usize = 512;
const MAX_FRAMEWORKS_READDIR_ENTRIES: usize = 4096;

const RASP_EXACT_SYMBOLS: &[&str] = &["_ptrace"];

const RUNTIME_COMPAT_SYMBOL_SUBSTRINGS: &[&str] = &[
    "FIRCrashlytics",
    "FirebaseCrashlytics",
    "SentrySDK",
    "SentryCrash",
    "sentrycrash",
    "PLCrashReporter",
    "KSCrash",
    "kscrash_",
    "OBJC_CLASS_$_Bugly",
    "BLYCrashReporter",
    "IOSSecuritySuite",
    "PromonShield",
    "Appdome",
    "DexGuard",
    "iXGuard",
];

/// Exact Objective-C class names matched in `__TEXT,__objc_classname` (which survives Release
/// stripping) where a bare substring would be too broad across arbitrary symbols.
const RUNTIME_COMPAT_EXACT_OBJC_CLASSES: &[&str] = &["Bugly"];

/// How much of an entitlement the signed `.dev` bundle keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementLoss {
    /// The profile does not grant the key at all.
    Dropped,
    /// The profile grants only some of the listed values.
    Narrowed,
}

/// One thing the `.dev` install would lose or break in one bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CompatFinding {
    /// A high-risk entitlement ([`xcloom_sign::is_high_risk_entitlement_key`]) the bundle asks
    /// for and is not signed with in full. `asked` and `granted` list the values (empty for a
    /// bare boolean).
    HighRiskEntitlementLoss {
        key: String,
        loss: EntitlementLoss,
        asked: Vec<String>,
        granted: Vec<String>,
    },
    /// Another entitlement the bundle is not signed with in full (`beta-reports-active`,
    /// WeatherKit).
    EntitlementLoss { key: String, loss: EntitlementLoss },
    /// An entitlement the bundle is signed with that its profile does not grant: the device
    /// refuses the install.
    UngrantedEntitlement { key: String, problem: String },
    /// `GoogleService-Info.plist` names a bundle ID other than the one the bundle is signed with.
    GoogleServiceBundleIdMismatch {
        plist_bundle_id: String,
        signed_bundle_id: String,
    },
    /// A third-party login callback URL scheme the production app registers too.
    ThirdPartyLoginCallback { scheme: String, owner: String },
    /// No provisioning profile covers the bundle ID it is signed with.
    MissingProfile,
    /// Known third-party crash-reporter SDK detected (informational: `libXCLoomHotKernel.dylib`
    /// chains existing POSIX signal handlers and `NSUncaughtExceptionHandler`).
    ThirdPartyCrashReporter { sdk: String },
    /// Known RASP / anti-tamper SDK or anti-debug indicators detected.
    AntiTamperOrRasp { indicators: Vec<String> },
    /// Static runtime-interference scan for a binary or `Frameworks/` directory was truncated or
    /// unreadable, so crash-reporter or anti-tamper detection may be incomplete.
    RuntimeCompatScanIncomplete { binary: String, reason: String },
}

/// Where a bundle sits in the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BundleKind {
    Root,
    Extension,
    WatchApp,
    AppClip,
    /// A nested `.app` / `.appex` outside `PlugIns`, `Extensions`, `Watch` and `AppClips`; the
    /// rename leaves its ID alone.
    Other,
}

impl From<NestedBundleKind> for BundleKind {
    fn from(k: NestedBundleKind) -> Self {
        match k {
            NestedBundleKind::Extension => Self::Extension,
            NestedBundleKind::WatchApp => Self::WatchApp,
            NestedBundleKind::AppClip => Self::AppClip,
        }
    }
}

/// The audit of one `.app` / `.appex` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleCompat {
    /// Path relative to the root `.app`, `/`-separated; empty for the root.
    pub path: String,
    pub kind: BundleKind,
    pub bundle_id: String,
    /// Bundle ID the preview signs it with (the `.dev` ID, or the original for `in-place`).
    pub signed_bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Channel of `profile` (`in-place` needs Development for every bundle).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_channel: Option<ProfileChannel>,
    /// For `--entitlements rewrite`: `` `key`: old -> new `` for every renamed container.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrites: Vec<String>,
    /// For `--entitlements strip`: the shared-data entitlements removed from this bundle, then
    /// every other one its profile does not grant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stripped: Vec<String>,
    pub findings: Vec<CompatFinding>,
}

impl BundleCompat {
    /// `main app` for the root, else the path inside it.
    pub fn label(&self) -> String {
        match self.kind {
            BundleKind::Root => "main app".to_string(),
            _ => self.path.clone(),
        }
    }
}

/// Result of [`preview_compat_audit`]. Best effort: see the module documentation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatAudit {
    pub bundles: Vec<BundleCompat>,
}

impl CompatAudit {
    /// `(bundle, finding)` for every finding, root bundle first.
    pub fn findings(&self) -> impl Iterator<Item = (&BundleCompat, &CompatFinding)> {
        self.bundles
            .iter()
            .flat_map(|b| b.findings.iter().map(move |f| (b, f)))
    }

    /// Every `bundle: key` the `strip` policy removes.
    pub fn stripped_entitlements(&self) -> Vec<String> {
        self.bundles
            .iter()
            .flat_map(|b| {
                let label = b.label();
                b.stripped
                    .iter()
                    .map(move |k| format!("{label}: {k}"))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Labels of the bundles whose profile is not a Development profile.
    pub fn non_development_profiles(&self) -> Vec<String> {
        self.bundles
            .iter()
            .filter_map(|b| match b.profile_channel {
                Some(ch) if ch != ProfileChannel::Development => {
                    Some(format!("{} ({} profile)", b.label(), ch.as_str()))
                }
                _ => None,
            })
            .collect()
    }
}

/// Inputs of [`preview_compat_audit`].
#[derive(Debug, Clone, Copy)]
pub struct CompatAuditInput<'a> {
    /// `.dev` suffix of the root bundle ID; empty for `in-place`.
    pub bundle_id_suffix: &'a str,
    pub team_id: &'a str,
    /// Main profile first, then the extension profiles (the signer's order): the root is signed
    /// with the main profile, every nested bundle with the best match among all of them.
    pub profiles: &'a [ProvisioningProfileMeta],
    pub policy: EntitlementsPolicy,
    /// Files `preview.overlay_files` will put in the bundle; read in place of the bundle's own.
    pub overlay_files: &'a [OverlayFile],
}

fn values_of(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(items) => items
            .iter()
            .filter_map(|x| x.as_string().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// `asked` is narrowed when the signed value lists fewer entries. A scalar such as
/// `aps-environment` keeps working when the profile switches it to `development`, so only its
/// removal counts.
fn loss_of(asked: &Value, signed: Option<&Value>) -> Option<EntitlementLoss> {
    match (asked, signed) {
        (_, None) => Some(EntitlementLoss::Dropped),
        (Value::Array(a), Some(Value::Array(s))) if s.len() < a.len() => {
            Some(EntitlementLoss::Narrowed)
        }
        _ => None,
    }
}

/// Keys the signer sets itself; never reported.
fn is_identity_key(key: &str) -> bool {
    matches!(
        key,
        "application-identifier"
            | "com.apple.application-identifier"
            | "com.apple.developer.team-identifier"
            | "get-task-allow"
    )
}

/// Findings for what `decided` keeps of what the bundle asked for, and what it signs that the
/// profile does not grant.
fn entitlement_findings(decided: &BundleEntitlements) -> Vec<CompatFinding> {
    let mut out = Vec::new();
    for (key, value) in &decided.asked {
        if is_identity_key(key) {
            continue;
        }
        let Some(loss) = loss_of(value, decided.signed.get(key)) else {
            continue;
        };
        out.push(if is_high_risk_entitlement_key(key) {
            CompatFinding::HighRiskEntitlementLoss {
                key: key.clone(),
                loss,
                asked: values_of(value),
                granted: decided.signed.get(key).map(values_of).unwrap_or_default(),
            }
        } else {
            CompatFinding::EntitlementLoss {
                key: key.clone(),
                loss,
            }
        });
    }
    out.extend(decided.ungranted.iter().map(|(key, problem)| {
        CompatFinding::UngrantedEntitlement {
            key: key.clone(),
            problem: problem.clone(),
        }
    }));
    out
}

fn read_dict(path: &Path) -> Option<Dictionary> {
    read_plist_preserving_format(path).ok().map(|(d, _)| d)
}

enum GoogleServiceOrigin {
    /// Replaced by an overlay; carries the replaced file's prior `REVERSED_CLIENT_ID` so
    /// `CFBundleURLTypes` syncing mirrors `prepare_overlay_plan_entries` + `plan_side_by_side`.
    Overlaid { old_client_id: Option<String> },
    /// The bundle's own un-overlaid `GoogleService-Info.plist`; audited for `BUNDLE_ID` without
    /// rewriting `CFBundleURLTypes`.
    BundleOwn,
}

struct BundleGoogleServicePlist {
    plist: Dictionary,
    origin: GoogleServiceOrigin,
}

/// Every `GoogleService-Info.plist` that `bundle_rel` will carry after `resolved_overlays` are
/// applied.
///
/// Covers every overlaid `GoogleService-Info.plist` whose containing bundle is `bundle_rel`
/// (including nested paths such as `Config/GoogleService-Info.plist`), plus the bundle's own
/// `<bundle_rel>/GoogleService-Info.plist` when no overlay replaces it (reading through internal
/// symlinks the same way non-overlaid bundle inspection does). Propagates errors if a matched
/// overlay source cannot be read or parsed as a property-list dictionary.
fn google_service_plists(
    app_canon: &Path,
    bundle_rel: &Path,
    resolved_overlays: &[ResolvedOverlayTarget<'_>],
) -> Result<Vec<BundleGoogleServicePlist>> {
    let bundle_on_disk = if bundle_rel.as_os_str().is_empty() {
        PathBuf::new()
    } else {
        fs::canonicalize(app_canon.join(bundle_rel))
            .ok()
            .and_then(|p| p.strip_prefix(app_canon).ok().map(Path::to_path_buf))
            .unwrap_or_else(|| bundle_rel.to_path_buf())
    };
    let root_rel = bundle_rel.join(GOOGLE_SERVICE_INFO_PLIST);
    let root_on_disk = resolve_confined_rel_on_disk(app_canon, &root_rel);

    let mut out = Vec::new();
    let mut root_overlaid = false;
    for overlay in resolved_overlays {
        if !is_google_service_plist(&overlay.on_disk)
            || containing_bundle(&overlay.on_disk) != bundle_on_disk
        {
            continue;
        }
        if root_on_disk.as_ref() == Some(&overlay.on_disk) {
            root_overlaid = true;
        }
        let old_client_id = read_dict(&overlay.abs)
            .as_ref()
            .and_then(reversed_client_id);
        let plist = read_google_service_overlay_plist(&overlay.file.source, &overlay.file.dest)?;
        out.push(BundleGoogleServicePlist {
            plist,
            origin: GoogleServiceOrigin::Overlaid { old_client_id },
        });
    }
    if !root_overlaid && let Some(plist) = read_dict(&app_canon.join(&root_rel)) {
        out.push(BundleGoogleServicePlist {
            plist,
            origin: GoogleServiceOrigin::BundleOwn,
        });
    }
    Ok(out)
}

/// Third-party login callbacks in `dev_info` that the production app (`production_info`)
/// registers too; a scheme only the `.dev` app has cannot receive the production app's callback.
fn shared_third_party_callbacks(
    dev_info: &Dictionary,
    production_info: &Dictionary,
) -> Vec<CompatFinding> {
    let production = registered_url_schemes(production_info);
    registered_url_schemes(dev_info)
        .into_iter()
        .filter(|s| production.iter().any(|p| p.eq_ignore_ascii_case(s)))
        .filter_map(|s| {
            third_party_url_scheme_owner(&s).map(|owner| CompatFinding::ThirdPartyLoginCallback {
                scheme: s.clone(),
                owner: owner.to_string(),
            })
        })
        .collect()
}

fn bundle_id_of(info: &Dictionary) -> Option<String> {
    info.get("CFBundleIdentifier")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn classify_framework_or_dylib_stem(
    raw_name: &str,
    crash_reporters: &mut BTreeSet<&'static str>,
    rasp_indicators: &mut BTreeSet<&'static str>,
) {
    let mut candidates = Vec::with_capacity(2);
    if let Some(leaf) = raw_name.rsplit('/').next()
        && !leaf.is_empty()
    {
        candidates.push(leaf);
    }
    for seg in raw_name.split('/') {
        if let Some(fw) = seg.strip_suffix(".framework")
            && !fw.is_empty()
        {
            candidates.push(fw);
        }
    }
    for cand in candidates {
        let low = cand.to_ascii_lowercase();
        let trimmed = low
            .strip_suffix(".framework")
            .or_else(|| low.strip_suffix(".dylib"))
            .unwrap_or(low.as_str());
        let stem = trimmed.strip_prefix("lib").unwrap_or(trimmed);
        match stem {
            "firebasecrashlytics" | "crashlytics" => {
                crash_reporters.insert("FirebaseCrashlytics");
            }
            "sentry" | "sentryprivate" | "sentrycrash" => {
                crash_reporters.insert("Sentry");
            }
            s if s.starts_with("sentry_") || s.starts_with("sentry-") => {
                crash_reporters.insert("Sentry");
            }
            "plcrashreporter" | "crashreporter" => {
                crash_reporters.insert("PLCrashReporter");
            }
            "kscrash" => {
                crash_reporters.insert("KSCrash");
            }
            s if s.starts_with("kscrash") => {
                crash_reporters.insert("KSCrash");
            }
            "bugly" | "buglypro" => {
                crash_reporters.insert("Bugly");
            }
            "iossecuritysuite" => {
                rasp_indicators.insert("IOSSecuritySuite");
            }
            "promon" | "promonshield" => {
                rasp_indicators.insert("Promon");
            }
            s if s.starts_with("promon_")
                || s.starts_with("promon-")
                || s.starts_with("promonshield") =>
            {
                rasp_indicators.insert("Promon");
            }
            "appdome" => {
                rasp_indicators.insert("Appdome");
            }
            s if s.starts_with("appdome") => {
                rasp_indicators.insert("Appdome");
            }
            "dexguard" => {
                rasp_indicators.insert("DexGuard");
            }
            s if s.starts_with("dexguard") => {
                rasp_indicators.insert("DexGuard");
            }
            "ixguard" => {
                rasp_indicators.insert("iXGuard");
            }
            s if s.starts_with("ixguard") => {
                rasp_indicators.insert("iXGuard");
            }
            _ => {}
        }
    }
}

fn classify_symbol_needle(
    needle: &str,
    crash_reporters: &mut BTreeSet<&'static str>,
    rasp_indicators: &mut BTreeSet<&'static str>,
) {
    match needle {
        "FIRCrashlytics" | "FirebaseCrashlytics" => {
            crash_reporters.insert("FirebaseCrashlytics");
        }
        "SentrySDK" | "SentryCrash" | "sentrycrash" => {
            crash_reporters.insert("Sentry");
        }
        "PLCrashReporter" => {
            crash_reporters.insert("PLCrashReporter");
        }
        "KSCrash" | "kscrash_" => {
            crash_reporters.insert("KSCrash");
        }
        "OBJC_CLASS_$_Bugly" | "BLYCrashReporter" | "Bugly" => {
            crash_reporters.insert("Bugly");
        }
        "IOSSecuritySuite" => {
            rasp_indicators.insert("IOSSecuritySuite");
        }
        "PromonShield" => {
            rasp_indicators.insert("Promon");
        }
        "Appdome" => {
            rasp_indicators.insert("Appdome");
        }
        "DexGuard" => {
            rasp_indicators.insert("DexGuard");
        }
        "iXGuard" => {
            rasp_indicators.insert("iXGuard");
        }
        "_ptrace" => {
            rasp_indicators.insert("ptrace");
        }
        _ => {}
    }
}

fn inspect_embedded_frameworks_for_interference(
    app_dir: &Path,
    app_canon: &Path,
    is_macos: bool,
    crash_reporters: &mut BTreeSet<&'static str>,
    rasp_indicators: &mut BTreeSet<&'static str>,
    findings: &mut Vec<CompatFinding>,
) {
    let fw_rel = if is_macos {
        "Contents/Frameworks"
    } else {
        "Frameworks"
    };
    let fw_dir = app_dir.join(fw_rel);
    let Ok(meta) = fs::symlink_metadata(&fw_dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(fw_canon) = fs::canonicalize(&fw_dir) else {
        return;
    };
    if !fw_canon.starts_with(app_canon) {
        return;
    }
    let rd = match fs::read_dir(&fw_dir) {
        Ok(rd) => rd,
        Err(err) => {
            findings.push(CompatFinding::RuntimeCompatScanIncomplete {
                binary: fw_rel.to_string(),
                reason: format!("failed to read directory: {err}"),
            });
            return;
        }
    };
    let mut names = Vec::new();
    let mut hit_readdir_cap = false;
    for entry in rd {
        let Ok(entry) = entry else {
            continue;
        };
        if names.len() >= MAX_FRAMEWORKS_READDIR_ENTRIES {
            hit_readdir_cap = true;
            break;
        }
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_string());
        }
    }
    names.sort();
    let total_collected = names.len();
    if hit_readdir_cap || total_collected > MAX_FRAMEWORKS_SCAN_ENTRIES {
        names.truncate(MAX_FRAMEWORKS_SCAN_ENTRIES);
        findings.push(CompatFinding::RuntimeCompatScanIncomplete {
            binary: fw_rel.to_string(),
            reason: format!(
                "directory entry count exceeds {MAX_FRAMEWORKS_SCAN_ENTRIES}-entry scan cap"
            ),
        });
    }
    for name in names {
        if name.ends_with(".framework") || name.ends_with(".dylib") {
            classify_framework_or_dylib_stem(&name, crash_reporters, rasp_indicators);
        }
    }
}

/// Best-effort read-only static scan of the root `.app` for commercial-app runtime sideloading
/// compatibility notes: known third-party crash reporters and RASP / anti-tamper / anti-debug
/// markers (headerpad headroom is enforced by `BundleSnapshot` + `plan_side_by_side`).
fn inspect_root_runtime_interference(
    app_dir: &Path,
    app_canon: &Path,
    is_macos: bool,
) -> Result<Vec<CompatFinding>> {
    let mut findings = Vec::new();
    let mut crash_reporters: BTreeSet<&'static str> = BTreeSet::new();
    let mut rasp_indicators: BTreeSet<&'static str> = BTreeSet::new();

    match observe_app_layout(app_dir) {
        Ok(obs) => {
            for bin_path in obs.all_macho_binaries() {
                match inspect_macho_file_runtime_compat(
                    bin_path,
                    RASP_EXACT_SYMBOLS,
                    RUNTIME_COMPAT_SYMBOL_SUBSTRINGS,
                    RUNTIME_COMPAT_EXACT_OBJC_CLASSES,
                ) {
                    Ok(summary) => {
                        for dylib in &summary.dylib_loads {
                            classify_framework_or_dylib_stem(
                                dylib,
                                &mut crash_reporters,
                                &mut rasp_indicators,
                            );
                        }
                        for needle in &summary.matched_symbol_needles {
                            classify_symbol_needle(
                                needle,
                                &mut crash_reporters,
                                &mut rasp_indicators,
                            );
                        }
                        if summary.truncated {
                            findings.push(CompatFinding::RuntimeCompatScanIncomplete {
                                binary: rel_path_string(app_dir, bin_path),
                                reason: summary.truncation_reason.unwrap_or_else(|| {
                                    "Mach-O symbol or Objective-C class scan exceeded size cap"
                                        .to_string()
                                }),
                            });
                        }
                    }
                    Err(err) => {
                        findings.push(CompatFinding::RuntimeCompatScanIncomplete {
                            binary: rel_path_string(app_dir, bin_path),
                            reason: err.to_string(),
                        });
                    }
                }
            }
        }
        Err(err) => {
            if err
                .downcast_ref::<CodeIdentityError>()
                .is_some_and(CodeIdentityError::is_safety_violation)
            {
                return Err(err);
            }
            // Best-effort static scan: bundles without a Mach-O executable (such as plist-only
            // fixtures) skip Mach-O interference checks without failing entitlement auditing.
        }
    }

    inspect_embedded_frameworks_for_interference(
        app_dir,
        app_canon,
        is_macos,
        &mut crash_reporters,
        &mut rasp_indicators,
        &mut findings,
    );

    for sdk in crash_reporters {
        findings.push(CompatFinding::ThirdPartyCrashReporter {
            sdk: sdk.to_string(),
        });
    }
    if !rasp_indicators.is_empty() {
        findings.push(CompatFinding::AntiTamperOrRasp {
            indicators: rasp_indicators.into_iter().map(str::to_string).collect(),
        });
    }

    Ok(findings)
}

/// Audit `app` (the source bundle, before the `.dev` rewrite) for a preview signed with
/// `input.profiles` under `input.policy`. Covers the bundles the device-install check covers:
/// the root and every nested `.app` / `.appex`.
pub fn preview_compat_audit(app: &Path, input: &CompatAuditInput<'_>) -> Result<CompatAudit> {
    let root_info_path = find_bundle_info_plist_strict(app)?
        .with_context(|| format!("missing Info.plist inside {}", app.display()))?;
    let app_canon =
        fs::canonicalize(app).with_context(|| format!("resolving bundle {}", app.display()))?;
    let resolved_overlays = resolve_overlay_targets(&app_canon, input.overlay_files)?;
    let root_info = read_dict(&root_info_path)
        .with_context(|| format!("reading {}", root_info_path.display()))?;
    let raw_root_id = bundle_id_of(&root_info)
        .with_context(|| format!("{} has no CFBundleIdentifier", root_info_path.display()))?;
    let (base_root_id, new_root_id) = dev_root_ids(&raw_root_id, input.bundle_id_suffix);
    let root_rename = (new_root_id != raw_root_id || new_root_id != base_root_id)
        .then_some((base_root_id.as_str(), new_root_id.as_str()));
    let renamed: BTreeMap<PathBuf, (NestedBundleKind, String)> =
        plan_nested_bundles(app, &base_root_id, &new_root_id)?
            .into_iter()
            .map(|n| (n.dir, (n.kind, n.new_id)))
            .collect();
    let is_macos = app.join("Contents").join("Info.plist").is_file();
    // The root is signed with the main profile when it covers the root ID.
    let root_profile = input
        .profiles
        .first()
        .filter(|pm| {
            select_profile_for(std::slice::from_ref(*pm), input.team_id, &new_root_id).is_some()
        })
        .or_else(|| select_profile_for(input.profiles, input.team_id, &new_root_id));

    let mut out = CompatAudit::default();
    for path in profiled_bundles(app)? {
        let is_root = path == app;
        let rel = rel_path_string(app, &path);
        let Some(info_path) = find_bundle_info_plist_strict(&path)? else {
            continue;
        };
        let Some(info) = read_dict(&info_path) else {
            continue;
        };
        let bundle_id = bundle_id_of(&info).unwrap_or_default();
        let (kind, signed_bundle_id) = if is_root {
            (BundleKind::Root, new_root_id.clone())
        } else {
            match renamed.get(&path) {
                Some((k, id)) => (BundleKind::from(*k), id.clone()),
                None => (BundleKind::Other, bundle_id.clone()),
            }
        };
        let profile = if is_root {
            root_profile
        } else {
            select_profile_for(input.profiles, input.team_id, &signed_bundle_id)
        };
        // As `read_compiled_entitlements` reads it for the signers.
        let compiled = read_archived_entitlements(&path);
        let decided = signed_entitlements_for(&BundleEntitlementsInput {
            compiled: &compiled,
            profile,
            policy: input.policy,
            bundle_id_suffix: input.bundle_id_suffix,
            team_id: input.team_id,
            bundle_id: &signed_bundle_id,
            root_rename,
            is_macos,
        });
        let mut entry = BundleCompat {
            path: rel.clone(),
            kind,
            bundle_id,
            signed_bundle_id: signed_bundle_id.clone(),
            profile: profile.map(|pm| pm.name.clone()),
            profile_channel: profile.map(|pm| pm.profile_channel),
            rewrites: Vec::new(),
            stripped: Vec::new(),
            findings: Vec::new(),
        };
        match input.policy {
            EntitlementsPolicy::Rewrite => entry.rewrites = decided.policy_changes.clone(),
            EntitlementsPolicy::Strip => entry.stripped = decided.stripped_keys(),
            EntitlementsPolicy::Auto | EntitlementsPolicy::Verify => {}
        }
        match profile {
            Some(_) => entry.findings.extend(entitlement_findings(&decided)),
            None => entry.findings.push(CompatFinding::MissingProfile),
        }

        let rel_path = Path::new(&rel);
        let mut dev_info = info.clone();
        for item in google_service_plists(&app_canon, rel_path, &resolved_overlays)? {
            if let Some(plist_bundle_id) = item
                .plist
                .get("BUNDLE_ID")
                .and_then(Value::as_string)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && plist_bundle_id != signed_bundle_id
            {
                entry
                    .findings
                    .push(CompatFinding::GoogleServiceBundleIdMismatch {
                        plist_bundle_id: plist_bundle_id.to_string(),
                        signed_bundle_id: signed_bundle_id.clone(),
                    });
            }
            // Only overlaid plists rewrite `Info.plist` URL schemes in the overlay pipeline.
            if let GoogleServiceOrigin::Overlaid { old_client_id } = item.origin
                && let Some(id) = reversed_client_id(&item.plist)
            {
                super::overlay_files::sync_google_url_scheme(
                    &mut dev_info,
                    old_client_id.as_deref(),
                    &id,
                );
            }
        }
        // In place the app replaces the production app, so no callback is shared with it.
        if entry.signed_bundle_id != entry.bundle_id {
            entry
                .findings
                .extend(shared_third_party_callbacks(&dev_info, &info));
        }
        if is_root {
            entry.findings.extend(inspect_root_runtime_interference(
                app, &app_canon, is_macos,
            )?);
        }
        out.bundles.push(entry);
    }
    Ok(out)
}

/// One-line description of `finding` for the impact table.
pub fn describe_finding(finding: &CompatFinding) -> String {
    let loss_word = |l: &EntitlementLoss| match l {
        EntitlementLoss::Dropped => "dropped",
        EntitlementLoss::Narrowed => "narrowed",
    };
    match finding {
        CompatFinding::HighRiskEntitlementLoss {
            key,
            loss,
            asked,
            granted,
        } => {
            let lost: Vec<&String> = asked.iter().filter(|a| !granted.contains(a)).collect();
            if lost.is_empty() {
                format!("`{key}` {}", loss_word(loss))
            } else {
                format!(
                    "`{key}` {} (not granted: {})",
                    loss_word(loss),
                    lost.iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        }
        CompatFinding::EntitlementLoss { key, loss } => format!("`{key}` {}", loss_word(loss)),
        CompatFinding::UngrantedEntitlement { problem, .. } => problem.clone(),
        CompatFinding::GoogleServiceBundleIdMismatch {
            plist_bundle_id,
            signed_bundle_id,
        } => format!(
            "GoogleService-Info.plist BUNDLE_ID is {plist_bundle_id}, the bundle is signed as {signed_bundle_id}"
        ),
        CompatFinding::ThirdPartyLoginCallback { scheme, owner } => format!(
            "{owner} callback scheme `{scheme}` is registered by the production app too"
        ),
        CompatFinding::MissingProfile => "no provisioning profile covers this bundle ID".into(),
        CompatFinding::ThirdPartyCrashReporter { sdk } => format!(
            "detected {sdk} crash reporter; `libXCLoomHotKernel.dylib` chains existing POSIX signal handlers and `NSUncaughtExceptionHandler` rather than swallowing them (pass `--no-runtime` if diagnosing crash-reporter conflicts)"
        ),
        CompatFinding::AntiTamperOrRasp { indicators } => format!(
            "detected anti-tamper / integrity indicators ({}); injected runtime dylibs or a rewritten `CFBundleIdentifier` may trip the app's runtime guard (try `--no-overlay` or `--no-runtime`)",
            indicators.join(", ")
        ),
        CompatFinding::RuntimeCompatScanIncomplete { binary, reason } => format!(
            "runtime compatibility scan for `{binary}` was incomplete ({reason}); crash-reporter or anti-tamper checks may be partial"
        ),
    }
}
