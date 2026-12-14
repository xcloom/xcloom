use crate::archive::read_archived_entitlements;
use anyhow::{bail, Context, Result};
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use xcloom_core::edge_tunnel::constant_time_eq_bytes;
#[cfg(test)]
use xcloom_core::fs_clone::clone_or_copy_entry;
#[cfg(test)]
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format};
pub use xcloom_sign::profile::entitlement_violations;
#[cfg(test)]
use xcloom_sign::profile::ProfileChannel;
use xcloom_sign::profile::{select_best_profile, ProfileSelectionCriteria};
pub use xcloom_sign::{
    apply_shared_data_entitlements_policy, drop_macos_only_entitlements, CompiledEntitlements,
    EntitlementsPolicy, HIGH_RISK_ENTITLEMENT_KEYS, SHARED_DATA_ENTITLEMENT_KEYS,
};
#[cfg(test)]
use xcloom_sign::{sign_app_tree_pure, verify_signature_pure};
use xcloom_sign::{ProvisioningProfileMeta, SigningMaterial};

pub(crate) mod apply;
pub mod compat_audit;
pub mod install_mode;
mod installability;
pub mod nested_bundles;
pub mod overlay_files;
pub(crate) mod plan;
pub mod prebuilt_runtime;
pub(crate) mod snapshot;

#[cfg(test)]
use apply::{apply_side_by_side_plan, sign_and_verify_staged_app, ApplyOutcome};
pub(crate) use installability::rel_path_string;
pub use installability::{
    check_app_tree_device_platform, check_device_installability, itms_services_url_problem,
    signing_leaf_certificate, BundleInstallCheck, InstallabilityReport,
};
pub use nested_bundles::{
    dev_root_ids, plan_nested_bundles, rewrite_nested_bundle_id, validate_bundle_id_suffix,
    NestedBundle, NestedBundleKind,
};
use plan::{
    plan_side_by_side, RuntimePayloadInput, SideBySidePlanInput, SideBySidePlanOptions,
    SigningPlanInput,
};
#[cfg(test)]
use plan::{
    PlannedIconBadge, PlannedPlistWrite, PlannedProfileAction, PlannedRuntimeInjection,
    PlannedSignItem, ProfileAction,
};
pub(crate) use snapshot::profiled_bundles;
#[cfg(test)]
use snapshot::SignableItemKind;
use snapshot::{
    bundle_embedded_profile_path, ensure_not_symlink, find_bundle_info_plist_strict,
    load_and_validate_profile, same_filesystem_path, BundleSnapshot, SnapshotReadOptions,
};

const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// One development runtime dylib to embed into `<App>.app/Frameworks/<bundle_filename>` and
/// inject into the main executable via `LC_LOAD_DYLIB`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDylibInjection {
    pub source: PathBuf,
    pub bundle_filename: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideBySideOptions {
    pub bundle_id_suffix: String,
    pub display_suffix: String,
    pub url_scheme_prefix: String,
    pub badge_icons: bool,
    pub badge_label: String,
    pub team_id: String,
    /// Profile for the main app (and any nested bundle its app ID pattern covers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_path: Option<PathBuf>,
    /// Additional profiles for extensions / Watch apps; each nested bundle gets the most specific
    /// profile (main or extra) whose app ID covers its rewritten bundle ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_profile_paths: Vec<PathBuf>,
    /// Policy for Keychain / App Group / iCloud / KVS / Associated Domains entitlements.
    #[serde(default)]
    pub entitlements_policy: EntitlementsPolicy,
    /// URL schemes to prefix even though they look like third-party SDK callback schemes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_scheme_include: Vec<String>,
    /// URL schemes never to prefix.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_scheme_exclude: Vec<String>,
    /// Ordered list of runtime dylibs copied into `<App>.app/Frameworks/<bundle_filename>` and
    /// injected via `LC_LOAD_DYLIB` (e.g. `[libXCLoomHotKernel.dylib]` under `--no-overlay`, or
    /// `[libXCLoomHotKernel.dylib, libXCLoomDevOverlay.dylib]` by default).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inject_runtime_dylibs: Vec<RuntimeDylibInjection>,
    /// Pre-verified in-memory runtime dylibs (takes precedence over `inject_runtime_dylibs` when
    /// non-empty so verified bytes are written directly without re-opening source paths).
    #[serde(skip)]
    pub verified_runtime_dylibs: Vec<prebuilt_runtime::VerifiedRuntimeDylib>,
    /// String keys written into the `.dev` `Info.plist`. `xcloom preview` writes only non-secret
    /// keys: `XCLoomHostPubkey`, and in relay mode `XCLoomRelayUrl` and (with `--live`)
    /// `XCLoomPairClaimId`. `XCLoomRelayUrl` must be a device-reachable `https://` URL without a
    /// trailing slash and `XCLoomPairClaimId` must be `pcl_` + 32 lowercase hex digits.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tunnel_pairing_plist: BTreeMap<String, String>,
    /// URL schemes the `.dev` app registers in `CFBundleURLTypes` after the app's own schemes
    /// are prefixed (`xcloom preview` registers `xcloom` so pairing links open the app). Added
    /// once, never prefixed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub register_url_schemes: Vec<String>,
    /// Optional `NSMicrophoneUsageDescription` written into `.dev` `Info.plist` for voice pins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject_mic_usage_description: Option<String>,
    /// Optional `NSCameraUsageDescription` for scanning the pairing QR code in the `.dev` app.
    /// Written only when the app's `Info.plist` has no non-empty camera description of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject_camera_usage_description: Option<String>,
    /// Configuration files replaced in the staged clone before anything else is rewritten
    /// ([`overlay_files::OverlayFile`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlay_files: Vec<overlay_files::OverlayFile>,
    /// Written as `XCLoomStrippedEntitlements` so the `.dev` overlay lists what was stripped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stripped_entitlements: Vec<String>,
}

/// `Info.plist` key naming the relay a `.dev` app exchanges its pairing code with.
pub const PLIST_KEY_RELAY_URL: &str = "XCLoomRelayUrl";
/// `Info.plist` key holding the `.dev` app's pairing claim id (`pcl_` + 32 lowercase hex).
pub const PLIST_KEY_PAIR_CLAIM_ID: &str = "XCLoomPairClaimId";

/// Why `raw` is not a pairing claim id (`pcl_` followed by exactly 32 lowercase hex digits).
pub fn pair_claim_id_problem(raw: &str) -> Option<&'static str> {
    let Some(hex) = raw.strip_prefix("pcl_") else {
        return Some("must start with `pcl_`");
    };
    if hex.len() != 32 {
        return Some("must have exactly 32 hex digits after `pcl_`");
    }
    if !hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Some("must use lowercase hex digits only");
    }
    None
}

impl Default for SideBySideOptions {
    fn default() -> Self {
        Self {
            bundle_id_suffix: ".dev".to_string(),
            display_suffix: " Dev".to_string(),
            url_scheme_prefix: "dev-".to_string(),
            badge_icons: true,
            badge_label: "DEV".to_string(),
            team_id: String::new(),
            profile_path: None,
            extra_profile_paths: Vec::new(),
            entitlements_policy: EntitlementsPolicy::Verify,
            url_scheme_include: Vec::new(),
            url_scheme_exclude: Vec::new(),
            inject_runtime_dylibs: Vec::new(),
            verified_runtime_dylibs: Vec::new(),
            tunnel_pairing_plist: BTreeMap::new(),
            register_url_schemes: Vec::new(),
            inject_mic_usage_description: None,
            inject_camera_usage_description: None,
            overlay_files: Vec::new(),
            stripped_entitlements: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SideBySideReport {
    pub original_bundle_id: String,
    pub bundle_id: String,
    pub display_name: String,
    pub url_schemes: Vec<String>,
    pub nested_bundle_ids: BTreeMap<String, String>,
    pub badged_icons: usize,
    pub signed_items: usize,
    /// `true` when at least one runtime dylib was embedded in `Frameworks/` and injected via `LC_LOAD_DYLIB`.
    #[serde(default)]
    pub injected_runtime_dylib: bool,
    /// Bundle filenames of runtime dylibs embedded into `Frameworks/` (in injection order).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injected_runtime_dylib_names: Vec<String>,
    /// URL schemes left unprefixed (third-party SDK callbacks or `url_scheme_exclude`).
    #[serde(default)]
    pub preserved_url_schemes: Vec<String>,
    /// Entitlement edits made by the entitlements policy (`rewrite` / `strip`).
    #[serde(default)]
    pub entitlement_changes: Vec<String>,
    /// Things the caller should know (shared data containers, preserved schemes, missing profiles).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// What `overlay_files` replaced and which Google Sign-In URL schemes followed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay: Option<overlay_files::OverlayReport>,
    /// What the app and each nested `.app` / `.appex` were built with, read before the runtime
    /// dylibs were injected ([`read_compiled_entitlements`]), for a signer that runs after this
    /// function (the macOS Keychain signer). Empty when the tree is neither signed here nor
    /// provisioned (`profile_path`). Not serialized.
    #[serde(skip)]
    pub compiled_entitlements: CompiledEntitlements,
}

/// What [`profiled_bundles`] of `app` were built with, read the way
/// [`compat_audit::preview_compat_audit`] reads them. Call it before anything rewrites an
/// executable: injecting a runtime dylib drops the main executable's signature and the
/// entitlements in it.
pub fn read_compiled_entitlements(app: &Path) -> Result<CompiledEntitlements> {
    Ok(profiled_bundles(app)?
        .into_iter()
        .map(|p| {
            let compiled = read_archived_entitlements(&p);
            (p.strip_prefix(app).unwrap_or(&p).to_path_buf(), compiled)
        })
        .collect())
}

/// Name of the third-party SDK that owns `scheme` as its login / callback URL scheme, if any.
/// Such schemes must keep their exact value (the SDK and its server-side app registration expect
/// it), so the side-by-side rewrite leaves them alone unless explicitly included.
pub fn third_party_url_scheme_owner(scheme: &str) -> Option<&'static str> {
    let low = scheme.trim().to_ascii_lowercase();
    let digits_after = |prefix: &str, min: usize| -> bool {
        low.strip_prefix(prefix)
            .is_some_and(|rest| rest.chars().take_while(|c| c.is_ascii_digit()).count() >= min)
    };
    let alnum_run_after = |prefix: &str, min: usize| -> bool {
        low.strip_prefix(prefix).is_some_and(|rest| {
            rest.len() >= min && rest.chars().all(|c| c.is_ascii_alphanumeric())
        })
    };
    if low.starts_with("com.googleusercontent.apps.") {
        Some("Google Sign-In")
    } else if digits_after("fb", 5) {
        Some("Facebook Login")
    } else if alnum_run_after("wx", 16) {
        Some("WeChat")
    } else if digits_after("tencent", 5) {
        Some("QQ / Tencent")
    } else if digits_after("wb", 5) {
        Some("Weibo")
    } else if low.starts_with("db-") {
        Some("Dropbox")
    } else if low.starts_with("msauth.") {
        Some("Microsoft MSAL")
    } else if low.starts_with("twitterkit-") {
        Some("Twitter Kit")
    } else if digits_after("pdk", 5) {
        Some("Pinterest")
    } else if digits_after("vk", 5) {
        Some("VK")
    } else if low.starts_with("line3rdp.") {
        Some("LINE")
    } else if low.starts_with("amzn-") {
        Some("Login with Amazon")
    } else if alnum_run_after("kakao", 16) {
        Some("Kakao")
    } else {
        None
    }
}

/// Bundle URL name of the `CFBundleURLTypes` entry XCLoom adds for its own schemes.
pub const XCLOOM_URL_TYPE_NAME: &str = "dev.xcloom.pairing";

/// Every `CFBundleURLTypes[*].CFBundleURLSchemes[*]` of an `Info.plist`, in order.
pub(crate) fn registered_url_schemes(info: &Dictionary) -> Vec<String> {
    let Some(Value::Array(types)) = info.get("CFBundleURLTypes") else {
        return Vec::new();
    };
    types
        .iter()
        .filter_map(Value::as_dictionary)
        .filter_map(|d| d.get("CFBundleURLSchemes").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_string)
        .map(str::to_string)
        .collect()
}

/// Most specific profile whose app-id pattern covers `bundle_id` at `now_unix` (when `Some`,
/// eliminating ambient wall-clock reads; when `None`, uses current system time).
pub(super) fn select_profile_for_at<'a>(
    profiles: &'a [ProvisioningProfileMeta],
    team_id: &str,
    bundle_id: &str,
    now_unix: Option<i64>,
) -> Option<&'a ProvisioningProfileMeta> {
    select_best_profile(
        profiles,
        &ProfileSelectionCriteria {
            bundle_id,
            team_id: if team_id.trim().is_empty() {
                None
            } else {
                Some(team_id)
            },
            now_unix,
            ..Default::default()
        },
    )
}

/// Most specific profile whose app-id pattern covers `bundle_id` (exact beats wildcard; longer
/// wildcard prefix beats shorter).
pub(super) fn select_profile_for<'a>(
    profiles: &'a [ProvisioningProfileMeta],
    team_id: &str,
    bundle_id: &str,
) -> Option<&'a ProvisioningProfileMeta> {
    select_profile_for_at(profiles, team_id, bundle_id, None)
}

/// Transform `src_app` into an idempotent side-by-side `.dev` bundle at `dst_app` via an
/// isolated clone-first 4-stage pure-core pipeline:
/// 0. Stage 0 ([`apply::run_in_isolated_staging`]): validate bundle-independent options/profiles
///    and clone `src_app` into a private sibling staging directory FIRST (zero snapshot -> clone
///    TOCTOU race; `src_app` is never read again or mutated).
/// 1. Stage 1 ([`BundleSnapshot::read_with_options`]): read-only bounded snapshot of the frozen
///    staging clone plus validated overlay metadata.
/// 2. Stage 2 ([`plan_side_by_side`]): pure zero-I/O computation of every bundle ID, plist edit,
///    overlay sync, runtime injection, profile action, icon badge, entitlement map, and signing
///    plan.
/// 3. Stage 3 ([`apply::apply_side_by_side_plan`]): single deterministic pass over the staging
///    clone with strict bundle-root path confinement.
/// 4. Stage 4 ([`apply::sign_and_verify_staged_app`]): confined code signing and signature
///    verification prior to atomic swap/rename onto `dst_app`.
pub fn prepare_side_by_side_app(
    src_app: &Path,
    dst_app: &Path,
    opts: &SideBySideOptions,
    sign: Option<&SigningMaterial>,
) -> Result<SideBySideReport> {
    // Capture wall clock once before Stage 2 so `plan_side_by_side` stays 100% pure, failing
    // closed if the host clock is invalid instead of defaulting to epoch 0.
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock is before UNIX_EPOCH")
        .and_then(|d| i64::try_from(d.as_secs()).context("system clock timestamp overflow"))?;

    // Up-front bundle-independent validation and external input loading (avoids cloning on bad
    // flags, invalid profiles, or missing runtime dylibs).
    plan::validate_tunnel_pairing_plist(&opts.tunnel_pairing_plist)?;
    if opts.badge_icons {
        let _ = xcloom_car::badge::normalize_badge_label(&opts.badge_label)?;
    }
    let (resolved_payloads, runtime_min_ios) =
        prebuilt_runtime::load_runtime_payloads_for_injection(
            &opts.verified_runtime_dylibs,
            &opts.inject_runtime_dylibs,
        )?;
    let runtime_payloads: Vec<RuntimePayloadInput> = resolved_payloads
        .into_iter()
        .map(|p| RuntimePayloadInput {
            bundle_filename: p.bundle_filename,
            bytes: Arc::from(p.bytes),
        })
        .collect();

    let main_profile = match opts.profile_path {
        Some(ref prof_path) => Some(load_and_validate_profile(
            prof_path,
            &opts.team_id,
            now_unix,
        )?),
        None => None,
    };
    let effective_team_for_extras = if !opts.team_id.is_empty() {
        opts.team_id.as_str()
    } else if let Some(ref pm) = main_profile {
        pm.team_id.as_str()
    } else {
        ""
    };
    let mut extra_profiles = Vec::with_capacity(opts.extra_profile_paths.len());
    for extra in &opts.extra_profile_paths {
        extra_profiles.push(load_and_validate_profile(
            extra,
            effective_team_for_extras,
            now_unix,
        )?);
    }

    let has_profiles = main_profile.is_some() || !extra_profiles.is_empty();
    let has_runtime = !runtime_payloads.is_empty();
    let read_opts = SnapshotReadOptions {
        inspect_platforms: has_runtime,
        inspect_headerpad: has_runtime,
        read_signables: sign.is_some()
            || has_profiles
            || has_runtime
            || !opts.overlay_files.is_empty(),
        read_entitlements: sign.is_some() || has_profiles,
        read_embedded_profiles: true,
        read_icons: opts.badge_icons,
        require_root_bundle_id: true,
    };
    let plan_opts = SideBySidePlanOptions::from(opts);
    let signing_input = SigningPlanInput {
        requested: sign.is_some(),
        is_adhoc: sign.is_some_and(SigningMaterial::is_adhoc),
        leaf_cert_der: sign
            .and_then(signing_leaf_certificate)
            .map(|der| der.to_vec()),
    };

    // Clone `src_app` into private staging FIRST, then run Stages 1 -> 2 -> 3 -> 4 exclusively
    // against the frozen staging clone and commit atomically to `dst_app`.
    apply::run_in_isolated_staging(src_app, dst_app, |staged_app, planned_dst| {
        // Stage 1: Immutable bounded snapshot of the frozen staging clone + validated overlays.
        let snapshot = BundleSnapshot::read_with_options(staged_app, read_opts)?;
        let staged_canon = fs::canonicalize(staged_app)
            .with_context(|| format!("canonicalizing staged .app {}", staged_app.display()))?;
        let overlays =
            overlay_files::prepare_overlay_plan_entries(&staged_canon, &opts.overlay_files)?;

        let plan_input = SideBySidePlanInput {
            options: plan_opts,
            fallback_display_name: planned_dst
                .file_stem()
                .and_then(|s| s.to_str())
                .map(str::to_string),
            main_profile,
            extra_profiles,
            runtime_payloads,
            runtime_min_ios,
            overlays,
            signing: signing_input,
            now_unix,
        };

        // Stage 2: 100% pure zero-I/O planning and validation.
        let plan = plan_side_by_side(&snapshot, &plan_input)?;

        // Stage 3: Single deterministic confined mutation pass on `staged_app`.
        let apply_outcome = apply::apply_side_by_side_plan(staged_app, &plan)?;

        // Stage 4: Confined code signing and signature verification before atomic commit.
        let signed_items =
            apply::sign_and_verify_staged_app(staged_app, &plan, &apply_outcome, sign)?;

        let injected_runtime_dylib_names: Vec<String> = plan
            .runtime_injections
            .iter()
            .map(|r| r.bundle_filename.clone())
            .collect();
        let injected_runtime_dylib = !injected_runtime_dylib_names.is_empty();
        let entitlement_changes = plan
            .signing_plan
            .map(|s| s.entitlement_changes)
            .unwrap_or_default();

        Ok(SideBySideReport {
            original_bundle_id: plan.original_bundle_id,
            bundle_id: plan.bundle_id,
            display_name: plan.display_name,
            url_schemes: plan.url_schemes,
            nested_bundle_ids: plan.nested_bundle_ids,
            badged_icons: apply_outcome.badged_icons,
            signed_items,
            injected_runtime_dylib,
            injected_runtime_dylib_names,
            preserved_url_schemes: plan.preserved_url_schemes,
            entitlement_changes,
            warnings: plan.warnings,
            overlay: plan.overlay_report,
            compiled_entitlements: plan.compiled_entitlements,
        })
    })
}

// --- OTA `itms-services` Manifest, Mobile Glass HTML, & Axum HTTP 206 Server ---

pub(super) fn validate_non_empty_no_control<'a>(
    value: &'a str,
    field_name: &str,
) -> Result<&'a str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("OTA {field_name} must not be empty");
    }
    if trimmed.chars().any(|c| c.is_control() || c == '\0') {
        bail!("OTA {field_name} contains forbidden control characters");
    }
    Ok(trimmed)
}

pub(super) fn validate_ota_https_or_loopback_url<'a>(
    raw_url: &'a str,
    field_name: &str,
) -> Result<&'a str> {
    let u = validate_non_empty_no_control(raw_url, field_name)?;
    if u.bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'`' | b'\\'))
    {
        bail!("OTA {field_name} contains unsafe URL characters");
    }
    let after_scheme = if let Some(rest) = u.strip_prefix("https://") {
        rest
    } else if let Some(rest) = u.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let host_only = authority
            .strip_prefix("[::1]")
            .map(|_| "::1")
            .unwrap_or_else(|| authority.split(':').next().unwrap_or(""));
        if !matches!(host_only, "127.0.0.1" | "localhost" | "::1") {
            bail!("OTA {field_name} must use https:// (http:// allowed only on loopback)");
        }
        rest
    } else {
        bail!("OTA {field_name} must start with https://");
    };

    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        bail!("OTA {field_name} has invalid or credential-bearing authority");
    }
    Ok(u)
}

/// `raw` trimmed when it is a plausible bundle ID: `[A-Za-z0-9._-]` only, no empty, leading,
/// trailing or doubled dots (so it is also a safe file name).
pub fn validate_bundle_id(raw: &str) -> Result<&str> {
    let bid = validate_non_empty_no_control(raw, "bundle_id")?;
    if bid.starts_with('.') || bid.ends_with('.') || bid.contains("..") {
        bail!("OTA bundle_id '{bid}' has invalid dot structure");
    }
    if !bid
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("OTA bundle_id '{bid}' contains invalid characters");
    }
    Ok(bid)
}

/// Generate an Apple `itms-services` OTA installation XML plist (`software-package`).
/// Rejects empty values, control bytes, and URL injection vectors.
pub fn generate_ota_manifest_plist(
    ipa_url: &str,
    bundle_id: &str,
    version: &str,
    title: &str,
) -> Result<Vec<u8>> {
    let clean_url = validate_ota_https_or_loopback_url(ipa_url, "ipa_url")?;
    let clean_bid = validate_bundle_id(bundle_id)?;
    let clean_ver = validate_non_empty_no_control(version, "version")?;
    let clean_title = validate_non_empty_no_control(title, "title")?;

    let mut asset = Dictionary::new();
    asset.insert("kind".into(), Value::String("software-package".into()));
    asset.insert("url".into(), Value::String(clean_url.to_string()));

    let mut metadata = Dictionary::new();
    metadata.insert(
        "bundle-identifier".into(),
        Value::String(clean_bid.to_string()),
    );
    metadata.insert(
        "bundle-version".into(),
        Value::String(clean_ver.to_string()),
    );
    metadata.insert("kind".into(), Value::String("software".into()));
    metadata.insert("title".into(), Value::String(clean_title.to_string()));

    let mut item0 = Dictionary::new();
    item0.insert(
        "assets".into(),
        Value::Array(vec![Value::Dictionary(asset)]),
    );
    item0.insert("metadata".into(), Value::Dictionary(metadata));

    let mut root = Dictionary::new();
    root.insert("items".into(), Value::Array(vec![Value::Dictionary(item0)]));

    let mut xml = Vec::with_capacity(768);
    Value::Dictionary(root)
        .to_writer_xml(&mut xml)
        .context("serializing OTA manifest XML plist")?;
    Ok(xml)
}

#[derive(Debug, Clone, Default)]
pub struct OtaArtifact {
    pub token: String,
    pub ipa_path: PathBuf,
    pub bundle_id: String,
    pub version: String,
    pub title: String,
    /// `CFBundleVersion`, shown next to the version when it differs.
    pub build: Option<String>,
    pub branch: Option<String>,
    pub commit: Option<String>,
    /// Unix time after which the install link stops working, when the server enforces one.
    pub expires_at_unix: Option<u64>,
}

impl OtaArtifact {
    /// Install page for this artifact; the IPA size is read from disk when available, and the
    /// language and in-app browser banner come from the request headers.
    pub async fn install_page(
        &self,
        manifest_https_url: &str,
        page_url: &str,
        request: &HeaderMap,
    ) -> OtaInstallPage {
        let ipa_bytes = tokio::fs::metadata(&self.ipa_path)
            .await
            .ok()
            .map(|m| m.len());
        let mut page = install_page_for_request(request);
        page.title = self.title.clone();
        page.bundle_id = self.bundle_id.clone();
        page.version = self.version.clone();
        page.build = self.build.clone();
        page.branch = self.branch.clone();
        page.commit = self.commit.clone();
        page.ipa_bytes = ipa_bytes;
        page.expires_at_unix = self.expires_at_unix;
        page.manifest_https_url = manifest_https_url.to_string();
        page.page_url = page_url.to_string();
        page
    }
}

/// Request-derived page fields: language from `Accept-Language`, layout from `User-Agent`,
/// and the current time.
pub fn install_page_for_request(request: &HeaderMap) -> OtaInstallPage {
    let header_str = |name: header::HeaderName| request.get(name).and_then(|v| v.to_str().ok());
    OtaInstallPage {
        lang: pick_install_page_lang(header_str(header::ACCEPT_LANGUAGE)),
        client: classify_install_client(header_str(header::USER_AGENT).unwrap_or("")),
        now_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        ..OtaInstallPage::default()
    }
}

/// `200 OK` HTML response for the install page with a fresh CSP nonce, the Worker's headers,
/// and `no-store`.
pub fn install_page_response(mut page: OtaInstallPage) -> Response {
    page.nonce = new_csp_nonce();
    let html = render_ota_install_page_html(&page);
    let mut resp = (StatusCode::OK, html).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    let csp = ota_install_page_csp(&page.nonce, page.same_origin_icon().is_some());
    if let Ok(csp) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    resp
}

/// The request prefers an HTML page: some `Accept` media range is `text/html` with a non-zero
/// quality. Requests without `Accept`, with `*/*`, or with `application/json` get JSON.
pub fn request_prefers_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|range| {
            let mut parts = range.split(';').map(str::trim);
            let media = parts.next().unwrap_or("");
            let zero_q = parts.any(|p| {
                p.split_once('=').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("q")
                        && v.trim().parse::<f32>().is_ok_and(|q| q <= 0.0)
                })
            });
            media.eq_ignore_ascii_case("text/html") && !zero_q
        })
}

/// HTML status page (passcode form, expired, not found) with its own nonce CSP.
pub fn status_page_response(
    status: StatusCode,
    headers: &HeaderMap,
    kind: OtaStatusKind,
) -> Response {
    let nonce = new_csp_nonce();
    let has_form = matches!(kind, OtaStatusKind::PasscodeRequired { .. });
    let retry_after = match &kind {
        OtaStatusKind::PasscodeRequired {
            notice: PasscodeNotice::LockedOut { retry_after_secs },
            ..
        } => Some(*retry_after_secs),
        _ => None,
    };
    let html = render_ota_status_page_html(&OtaStatusPage {
        lang: pick_install_page_lang(
            headers
                .get(header::ACCEPT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
        ),
        kind,
        nonce: nonce.clone(),
    });
    let mut builder = axum::http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::VARY, "Accept, Accept-Language")
        .header(header::CACHE_CONTROL, "no-store");
    if let Ok(val) = HeaderValue::from_str(&ota_status_page_csp(&nonce, has_form)) {
        builder = builder.header(header::CONTENT_SECURITY_POLICY, val);
    }
    if let Some(secs) = retry_after {
        builder = builder.header(header::RETRY_AFTER, secs.max(1));
    }
    builder
        .body(Body::from(html))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Debug, Clone)]
pub struct OtaServeState {
    pub public_base_url: Option<String>,
    pub artifacts: Vec<OtaArtifact>,
}

impl OtaServeState {
    pub fn new(artifacts: Vec<OtaArtifact>, public_base_url: Option<String>) -> Self {
        Self {
            public_base_url,
            artifacts,
        }
    }

    pub fn single(artifact: OtaArtifact, public_base_url: Option<String>) -> Self {
        Self {
            public_base_url,
            artifacts: vec![artifact],
        }
    }

    /// Constant-time capability token lookup across all registered OTA artifacts.
    pub fn lookup_token(&self, candidate: &str) -> Option<&OtaArtifact> {
        if candidate.is_empty() {
            return None;
        }
        let cand_bytes = candidate.as_bytes();
        let mut matched: Option<&OtaArtifact> = None;
        for art in &self.artifacts {
            if !art.token.is_empty() && constant_time_eq_bytes(art.token.as_bytes(), cand_bytes) {
                matched = Some(art);
            }
        }
        matched
    }
}

fn sanitize_host_header(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::HOST)?.to_str().ok()?.trim();
    xcloom_core::sanitize_http_host_header(raw)
}

fn resolve_public_https_base(state: &OtaServeState, headers: &HeaderMap) -> Option<String> {
    if let Some(ref explicit) = state.public_base_url {
        let trimmed = explicit.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let host = sanitize_host_header(headers)?;
    Some(format!("https://{host}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeUnsatisfiable;

/// Parse an RFC 9110 single `Range: bytes=...` header against a representation of `total_len` bytes,
/// returning inclusive `(start, end)` offsets in `0..total_len` or `Err(RangeUnsatisfiable)` (`416`)
/// with zero integer underflow or overflow panics.
pub fn parse_http_byte_range(
    range_header: &str,
    total_len: u64,
) -> std::result::Result<(u64, u64), RangeUnsatisfiable> {
    xcloom_core::parse_single_http_byte_range(range_header, total_len)
        .map_err(|_| RangeUnsatisfiable)
}

fn response_416_unsatisfiable(total_len: u64) -> Response {
    let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
    let headers = resp.headers_mut();
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(hv) = HeaderValue::from_str(&format!("bytes */{total_len}")) {
        headers.insert(header::CONTENT_RANGE, hv);
    }
    resp
}

async fn handle_install_page(
    State(state): State<Arc<OtaServeState>>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(art) = state.lookup_token(&token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(base_url) = resolve_public_https_base(&state, &headers) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let manifest_url = format!("{base_url}/manifest/{}/manifest.plist", art.token);
    let page_url = format!("{base_url}/install/{}", art.token);
    install_page_response(art.install_page(&manifest_url, &page_url, &headers).await)
}

async fn handle_manifest_plist(
    State(state): State<Arc<OtaServeState>>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(art) = state.lookup_token(&token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(base_url) = resolve_public_https_base(&state, &headers) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let ipa_url = format!("{base_url}/ipa/{}/app.ipa", art.token);
    let Ok(xml_bytes) =
        generate_ota_manifest_plist(&ipa_url, &art.bundle_id, &art.version, &art.title)
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let mut resp = (StatusCode::OK, xml_bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Stream an `.ipa` file over HTTP with full RFC 9110 `HTTP 206 Partial Content` byte-range support.
pub async fn serve_ipa_file_range(
    ipa_path: &Path,
    method: Method,
    headers: &HeaderMap,
) -> Response {
    let Ok(mut file) = tokio::fs::File::open(ipa_path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(meta) = file.metadata().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let total_len = meta.len();

    let range_result: Option<(u64, u64)> = if let Some(raw_hdr) = headers.get(header::RANGE) {
        let Ok(hdr_str) = raw_hdr.to_str() else {
            return response_416_unsatisfiable(total_len);
        };
        match parse_http_byte_range(hdr_str, total_len) {
            Ok(bounds) => Some(bounds),
            Err(RangeUnsatisfiable) => return response_416_unsatisfiable(total_len),
        }
    } else {
        None
    };

    let (status, start, content_len, content_range_hdr) = match range_result {
        Some((s, e)) => (
            StatusCode::PARTIAL_CONTENT,
            s,
            e - s + 1,
            Some(format!("bytes {s}-{e}/{total_len}")),
        ),
        None => (StatusCode::OK, 0, total_len, None),
    };

    let body = if method == Method::HEAD || content_len == 0 {
        Body::empty()
    } else {
        if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let byte_stream =
            tokio_util::io::ReaderStream::with_capacity(file.take(content_len), STREAM_CHUNK_SIZE);
        Body::from_stream(byte_stream)
    };

    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, content_len.to_string())
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

    if let Some(cr) = content_range_hdr
        && let Ok(hv) = HeaderValue::from_str(&cr)
    {
        resp.headers_mut().insert(header::CONTENT_RANGE, hv);
    }
    resp
}

async fn handle_ipa_download(
    State(state): State<Arc<OtaServeState>>,
    AxumPath(token): AxumPath<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let Some(art) = state.lookup_token(&token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    serve_ipa_file_range(&art.ipa_path, method, &headers).await
}

/// Build the Axum OTA distribution router serving:
/// - `GET /install/:token` -> mobile install page (`itms-services://`, in-app browser guard)
/// - `GET /manifest/:token/manifest.plist` -> `application/xml` `itms-services` manifest
/// - `GET|HEAD /ipa/:token/app.ipa` -> RFC 9110 `HTTP 206 Partial Content` streaming `.ipa`
pub fn ota_router(state: Arc<OtaServeState>) -> Router {
    Router::new()
        .route("/install/{token}", get(handle_install_page))
        .route(
            "/manifest/{token}/manifest.plist",
            get(handle_manifest_plist),
        )
        .route(
            "/ipa/{token}/app.ipa",
            get(handle_ipa_download).head(handle_ipa_download),
        )
        .with_state(state)
}

#[path = "ota_install_page.rs"]
mod install_page;
#[cfg(test)]
#[path = "ota_install_page_tests.rs"]
mod install_page_tests;
pub use install_page::{
    classify_install_client, escape_html, format_expiry, format_passcode_lockout, format_size_mb,
    format_utc_date, new_csp_nonce, ota_install_page_csp, ota_status_page_csp,
    percent_encode_url_param, pick_install_page_lang, render_ota_install_page_html,
    render_ota_status_page_html, ExpiryText, InstallClient, InstallPageLang, OtaInstallPage,
    OtaStatusKind, OtaStatusPage, PasscodeNotice, OTA_INSTALL_PAGE_SCRIPT, OTA_INSTALL_PAGE_STYLE,
    OTA_INSTALL_PAGE_TEMPLATE, OTA_STATUS_PAGE_TEMPLATE,
};

#[cfg(test)]
#[path = "ota_tests.rs"]
mod tests;
