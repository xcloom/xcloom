//! One-command physical-device `.dev` preview (`xcloom preview` and MCP `xcloom_ota` `action: "preview"`).
//!
//! Zero-source-intrusion pipeline:
//! 1. Builds `.app` locally (`run_local_pipeline`, Direct Engine or xcodebuild) or unpacks `--target <.app|.ipa|.xcarchive>`.
//! 2. Resolves signing from explicit flags or Multi-Team store (`resolve_local_signing_bundle`),
//!    emitting `XCLOOM-SIGN-KEYCHAIN-UNIMPORTED` with exact `xcloom sign import-keychain --team-id ...`
//!    if unimported, and verifying `--device-udid` + `DeveloperCertificates` against `.mobileprovision`.
//! 3. Compiles `iphoneos` `libXCLoomHotKernel.dylib` (E2EE hot agent + SwiftUI redraw) and, unless
//!    `--no-overlay`, `libXCLoomDevOverlay.dylib`, clones `.dev` with `LC_LOAD_DYLIB` injection, the non-secret `XCLoomHostPubkey`
//!    `Info.plist` key and `NSMicrophoneUsageDescription`, and signs nested-first. The room token
//!    and pair secret never enter the IPA: they are delivered by the pairing link printed on this
//!    host (and saved to `0600` files), and patches go only to a device whose key is approved.
//! 4. Serves E2EE `/v1/edge` + single-claim `itms-services://` manifest + RFC 9110 `HTTP 206` `.ipa`
//!    and `409 needs_full_ota` branch-upgrade re-signing over a device-reachable `https://` URL
//!    (never `127.0.0.1` or `localhost`), rendering a scannable UTF-8 half-block QR code.

use crate::ota_cli::random_hex;
use crate::output::Output;
use anyhow::{bail, Context, Result};
use axum::routing::{get, post};
use axum::Router;
use clap::Args;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
#[cfg(test)]
use xcloom_branches::sha256_hex;
use xcloom_edge_relay::build_local_edge_relay_router;
use xcloom_pack::ota::{
    itms_services_url_problem, percent_encode_url_param, signing_leaf_certificate,
    EntitlementsPolicy, OtaArtifact,
};

#[path = "preview_cli_hub.rs"]
mod hub;
#[path = "preview_cli_pair_code.rs"]
pub(crate) mod pair_code;
pub(crate) use xcloom_sim::tunnel_room::relay_auth;
mod repackage;
use repackage::handle_needs_full_ota_repackage;
pub(crate) use repackage::{republish_full_ota_to_relay, RelayFullOta};
mod signing;
mod signing_defaults;
mod source_app;
pub(crate) use source_app::extract_preview_built_app_path;
mod tunnel_plan;
pub(crate) use signing::probe_has_matching_cached_signing_readonly;
#[cfg(test)]
pub(crate) use signing::resolve_preview_signing_with_overrides;
mod install_gate;
mod live_handoff;
mod relay_pair;
pub(crate) mod room_reuse {
    use xcloom_pack::live_preview::full_ota::FullOtaState;
    pub(crate) use xcloom_sim::tunnel_room::reuse::{
        app_baseline_uuid, record_room_baseline, RoomBuild,
    };

    /// The build to record on the room after a full OTA: the published build once the install
    /// tracker reports exactly its baseline installed. Pure.
    pub(crate) fn installed_room_build<'a>(
        published: Option<&'a RoomBuild>,
        ota: &FullOtaState,
    ) -> Option<&'a RoomBuild> {
        let FullOtaState::Installed { baseline_uuid, .. } = ota else {
            return None;
        };
        published.filter(|b| b.baseline_uuid == *baseline_uuid)
    }

    /// Save `build` on `room_id`; a failure is only a warning, because a later restart will simply
    /// create a fresh room instead of reusing this one.
    pub(crate) async fn record_for_live_preview(
        paths: &crate::tunnel_cli::TunnelStatePaths,
        room_id: Option<&str>,
        build: Option<&RoomBuild>,
        quiet: bool,
    ) {
        let (Some(room_id), Some(build)) = (room_id, build) else {
            return;
        };
        if let Err(err) = record_room_baseline(paths, room_id, build).await
            && !quiet
        {
            eprintln!(
                "xcloom preview --live: could not record the build of relay room {room_id}: {err:#}"
            );
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use xcloom_core::edge_tunnel::patch_chain::BaselineUuid;
        use xcloom_pack::live_preview::full_ota::PendingInstall;

        #[test]
        fn a_full_ota_build_is_recorded_once_installed() {
            const UUID_A: &str = "1A2B3C4D-0000-1111-2222-333344445555";
            const UUID_B: &str = "9F8E7D6C-0000-1111-2222-333344445555";
            let a = RoomBuild::new(
                BaselineUuid::parse(UUID_A).unwrap(),
                "com.example.app.dev",
                None,
            );
            let installed = |uuid: &str| FullOtaState::Installed {
                install_id: "install-1".into(),
                baseline_uuid: BaselineUuid::parse(uuid).unwrap(),
                bundle_build_id: None,
            };
            let published = FullOtaState::Published {
                epoch: 1,
                pending: PendingInstall {
                    new_baseline_uuid: a.baseline_uuid.clone(),
                    new_bundle_build_id: None,
                    manifest_url: "https://relay.example/manifest.plist".into(),
                },
                since_ms: 0,
            };
            assert_eq!(installed_room_build(Some(&a), &installed(UUID_A)), Some(&a));
            assert_eq!(installed_room_build(Some(&a), &installed(UUID_B)), None);
            assert_eq!(installed_room_build(None, &installed(UUID_A)), None);
            assert_eq!(installed_room_build(Some(&a), &published), None);
            assert_eq!(installed_room_build(Some(&a), &FullOtaState::Idle), None);
        }
    }
}
mod session;
use relay_auth::resolve_relay_upload_token;
use session::check_live_preview_exit_status;
pub use session::execute_preview;
pub(crate) use session::preview_url_schemes;
use xcloom_sign::{LocalKeychainSigningPlan, SigningMaterial};

/// Time to claim the install link (first manifest GET) after the preview starts serving, and the
/// `?ttl=` of a relay upload: one day, so a link opened on the phone hours after the build works.
pub(crate) const PREVIEW_CLAIM_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Download window after the claim: this base plus the IPA size at a slow cellular rate.
const PREVIEW_IPA_DOWNLOAD_BASE: Duration = Duration::from_secs(5 * 60);
/// Slowest sustained rate the download window is sized for (128 KiB/s, about 1 Mbit/s).
const PREVIEW_IPA_MIN_RATE_BYTES_PER_SEC: u64 = 128 * 1024;
const PREVIEW_IPA_DOWNLOAD_MAX: Duration = Duration::from_secs(2 * 60 * 60);

/// How long a claimed IPA stays downloadable, scaled with its size.
pub(crate) fn preview_ipa_download_window(ipa_size: u64) -> Duration {
    (PREVIEW_IPA_DOWNLOAD_BASE + Duration::from_secs(ipa_size / PREVIEW_IPA_MIN_RATE_BYTES_PER_SEC))
        .min(PREVIEW_IPA_DOWNLOAD_MAX)
}

/// Where a single-claim slot is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClaimPhase {
    /// Not claimed yet and inside the claim TTL.
    Open,
    /// Claimed, not fully downloaded, inside the size-scaled download window. The manifest may
    /// be fetched again and the IPA served with any byte ranges.
    Downloading,
    /// Fully downloaded, or a deadline passed.
    Closed,
}

pub(crate) fn claim_phase(slot: &PreviewClaimSlot, now: Instant) -> ClaimPhase {
    if slot.ipa_retired {
        return ClaimPhase::Closed;
    }
    match (slot.claimed, slot.claimed_at) {
        (false, _) if now < slot.expires_at => ClaimPhase::Open,
        (true, Some(at)) if now < at + preview_ipa_download_window(slot.ipa_size) => {
            ClaimPhase::Downloading
        }
        _ => ClaimPhase::Closed,
    }
}
const DEFAULT_MIC_USAGE_DESC: &str =
    "XCLoom .dev preview uses the microphone only when recording voice pin annotations.";
/// Camera purpose string for scanning the pairing QR code; written only when the app has none.
const DEFAULT_CAMERA_USAGE_DESC: &str =
    "Scan the XCLoom QR code in your terminal to pair this dev build with your Mac.";

fn default_repo_dir() -> PathBuf {
    PathBuf::from(".")
}
fn default_p12_pw_env() -> String {
    "XCLOOM_P12_PASSWORD".to_string()
}
fn default_install_mode() -> String {
    "side-by-side".to_string()
}
fn default_tunnel_mode() -> String {
    "auto".to_string()
}

/// Shared clap-free configuration for `xcloom preview` and MCP `xcloom_ota` (`action: "preview"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PreviewOptions {
    #[serde(alias = "repo_dir")]
    pub repo: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub team_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_udid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p12: Option<PathBuf>,
    pub p12_password_env: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<PathBuf>,
    #[serde(default, alias = "extension_profiles")]
    pub extension_profile: Vec<PathBuf>,
    /// Side-by-side bundle ID suffix (`.dev` when unset); refused with `in-place`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id_suffix: Option<String>,
    /// `auto`, `verify`, `rewrite` or `strip`; empty takes the install mode's default.
    pub entitlements: String,
    /// `side-by-side` (default) or `in-place`.
    pub install_mode: String,
    /// `--yes-share-container`: confirm an `in-place` install without a prompt. Over MCP it also
    /// needs `XCLOOM_ALLOW_MCP_IN_PLACE=1` in the server's environment.
    #[serde(default)]
    pub yes_share_container: bool,
    /// `--no-badge`: no `"DEV"` icon badge and no `" Dev"` display-name suffix.
    #[serde(default)]
    pub no_badge: bool,
    pub tunnel: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relay_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_dylib: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prepare_only: Option<PathBuf>,
    pub port: u16,
    pub once: bool,
    pub live: bool,
    #[serde(default)]
    pub no_live: bool,
    #[serde(default)]
    pub no_runtime: bool,
    /// `--no-overlay`: inject only the zero-UI `libXCLoomHotKernel.dylib` (omit `libXCLoomDevOverlay.dylib`).
    /// Always explicit — never inferred from `--json`.
    #[serde(default)]
    pub no_overlay: bool,
    pub debounce_ms: u64,
    pub max_failures: usize,
    /// `--manual-apply`: compile only when `xcloom hot apply` asks.
    #[serde(default)]
    pub manual_apply: bool,
    #[serde(default)]
    pub persist: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub passcode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    /// `--live`: approve the paired device with this key fingerprint without a prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_device: Option<String>,
    /// Generate a fresh one-off host keypair instead of reusing this Mac's persistent host identity.
    #[serde(default)]
    pub ephemeral_host_key: bool,
    /// Stage SwiftUI views with `XCLoomSourceTag` (`#fileID:#line`) metadata before building from `--repo`.
    #[serde(default)]
    pub source_tags: bool,
    /// Build without SwiftUI source tags even with `--live`.
    #[serde(default)]
    pub no_source_tags: bool,
    /// With `--live`: run this shell command for each new device feedback event, the event's
    /// `events.jsonl` line on stdin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_feedback: Option<String>,
    pub json: bool,
}

impl Default for PreviewOptions {
    fn default() -> Self {
        Self {
            repo: default_repo_dir(),
            target: None,
            scheme: None,
            team_id: String::new(),
            device_udid: None,
            p12: None,
            p12_password_env: default_p12_pw_env(),
            cert: None,
            key: None,
            chain: None,
            profile: None,
            extension_profile: Vec::new(),
            bundle_id_suffix: None,
            entitlements: String::new(),
            install_mode: default_install_mode(),
            yes_share_container: false,
            no_badge: false,
            tunnel: default_tunnel_mode(),
            relay_url: None,
            relay_token: None,
            runtime_dylib: None,
            prepare_only: None,
            port: 0,
            once: false,
            live: false,
            no_live: false,
            no_runtime: false,
            no_overlay: false,
            debounce_ms: xcloom_pack::live_preview::DEFAULT_LIVE_DEBOUNCE_MS,
            max_failures: xcloom_pack::live_preview::DEFAULT_MAX_CONSECUTIVE_FAILURES,
            manual_apply: false,
            persist: false,
            passcode: None,
            build_id: None,
            accept_device: None,
            ephemeral_host_key: false,
            source_tags: false,
            no_source_tags: false,
            on_feedback: None,
            json: false,
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct PreviewArgs {
    /// Repository root to build when `--target` is omitted
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Optional prebuilt `.app`, `.ipa`, or `.xcarchive` instead of building from `--repo`
    #[arg(long, visible_alias = "app")]
    pub target: Option<PathBuf>,
    /// Xcode scheme to build when `--target` is omitted
    #[arg(long)]
    pub scheme: Option<String>,
    /// Apple Developer Team ID (10-char OU) for Multi-Team signing selection
    #[arg(long = "team-id", default_value = "", hide_default_value = true)]
    pub team_id: String,
    /// Physical iOS device UDID to verify against `.mobileprovision` `ProvisionedDevices` before serving
    #[arg(long = "device-udid")]
    pub device_udid: Option<String>,
    /// PKCS#12 (`.p12`) signing identity keystore
    #[arg(long)]
    pub p12: Option<PathBuf>,
    /// Environment variable holding the `--p12` password
    #[arg(long = "p12-password-env", default_value = "XCLOOM_P12_PASSWORD")]
    pub p12_password_env: String,
    /// Leaf code-signing certificate (`.cer` / `.pem`), used with `--key`
    #[arg(long)]
    pub cert: Option<PathBuf>,
    /// Private key (`.pem` / `.der`) for `--cert`
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Optional intermediate CA chain PEM/DER file
    #[arg(long)]
    pub chain: Option<PathBuf>,
    /// Development or Ad Hoc `.mobileprovision` for the `.dev` app
    #[arg(long)]
    pub profile: Option<PathBuf>,
    /// Provisioning profile(s) for nested `.appex` / Watch bundles
    #[arg(long = "extension-profile")]
    pub extension_profile: Vec<PathBuf>,
    /// Bundle ID suffix applied to the side-by-side `.dev` clone (default `.dev`; not accepted with `--install-mode in-place`)
    #[arg(long = "bundle-id-suffix")]
    pub bundle_id_suffix: Option<String>,
    /// Entitlements of the `.dev` build (default `auto` side by side, `verify` in place): `auto` keeps what each bundle's profile grants and stops with XCLOOM-PREVIEW-ENTITLEMENT-LOSS when an App Group, iCloud container, Keychain group, push, Sign in with Apple or Associated Domains entitlement would be lost; `verify` keeps all and fails the install check on any the profile lacks; `rewrite` suffixes shared-data identifiers; `strip` removes them
    #[arg(long, value_parser = ["auto", "verify", "rewrite", "strip"])]
    pub entitlements: Option<String>,
    /// `side-by-side` installs a separate `.dev` app; `in-place` replaces the installed app under its own bundle ID with your team's Development profile (same data container and Keychain; needs confirmation or --yes-share-container)
    #[arg(long = "install-mode", default_value = "side-by-side", value_parser = ["side-by-side", "in-place"])]
    pub install_mode: String,
    /// Confirm `--install-mode in-place` (shared data container and Keychain, development push and CloudKit) without a prompt; only with `--install-mode in-place`
    #[arg(long = "yes-share-container")]
    pub yes_share_container: bool,
    /// No "DEV" icon badge and no " Dev" display-name suffix
    #[arg(long = "no-badge")]
    pub no_badge: bool,
    /// Public HTTPS transport: `auto` (the XCLoom relay when signed in with `xcloom login`, else a local Cloudflare quick tunnel; falls back to the tunnel if the relay refuses), `relay` (the XCLoom relay, or `--relay-url`; never falls back), or `cloudflare`
    #[arg(long, default_value = "auto", value_parser = ["auto", "relay", "cloudflare"])]
    pub tunnel: String,
    /// Device-reachable `https://` E2EE + OTA relay base URL (never `127.0.0.1` or `localhost`; default with `--tunnel relay`: https://relay.xcloom.dev)
    #[arg(long = "relay-url")]
    pub relay_url: Option<String>,
    /// Optional Bearer token when uploading to an external `--relay-url`
    #[arg(long = "relay-token")]
    pub relay_token: Option<String>,
    /// Optional prebuilt `iphoneos` `libXCLoomHotKernel.dylib` (`xcloom branch build-runtime --platform ios`), injected without the overlay; compiled and cached when omitted
    #[arg(long = "runtime-dylib")]
    pub runtime_dylib: Option<PathBuf>,
    /// Stage `.dev` `.app`, `.ipa`, `manifest.plist`, and QR into `<OUT_DIR>` and exit without serving
    #[arg(long = "prepare-only")]
    pub prepare_only: Option<PathBuf>,
    /// Local TCP port for the origin server behind Cloudflare (default: ephemeral free port)
    #[arg(long, default_value_t = 0)]
    pub port: u16,
    /// Exit after the `.ipa` download completes once (or after one hot-reload batch with `--live`)
    #[arg(long)]
    pub once: bool,
    /// Watch repository source files and push signed hot-patch `.dylib` reloads over the live E2EE preview tunnel
    #[arg(long, conflicts_with = "prepare_only")]
    pub live: bool,
    /// Disable live hot-reload tunnel and exit immediately after publishing a static OTA preview
    #[arg(long = "no-live", conflicts_with = "live")]
    pub no_live: bool,
    /// Skip compiling/injecting the `.dev` runtime `.dylib` and E2EE pairing plist keys (for static CI OTA signing on Linux and macOS)
    #[arg(long = "no-runtime", conflicts_with = "live")]
    pub no_runtime: bool,
    /// Inject only the zero-UI `libXCLoomHotKernel.dylib` (omit `libXCLoomDevOverlay.dylib`, floating UI, URLSession swizzling, and mic/camera Info.plist descriptions)
    #[arg(long = "no-overlay", conflicts_with = "no_runtime")]
    pub no_overlay: bool,
    /// Quiet debounce window in milliseconds before dispatching a `--live` hot-reload batch
    #[arg(long = "debounce-ms", default_value_t = xcloom_pack::live_preview::DEFAULT_LIVE_DEBOUNCE_MS)]
    pub debounce_ms: u64,
    /// Consecutive `--live` hot-reload failures before marking the live session degraded
    #[arg(long = "max-failures", default_value_t = xcloom_pack::live_preview::DEFAULT_MAX_CONSECUTIVE_FAILURES)]
    pub max_failures: usize,
    /// With `--live`: compile and push only when `xcloom hot apply` asks, never on a save alone
    #[arg(long = "manual-apply", requires = "live")]
    pub manual_apply: bool,
    /// Upload the preview `.ipa` to XCLoom Cloud for a persistent `/p/<id>` OTA install link & QR
    #[arg(long)]
    pub persist: bool,
    /// Optional passcode required to access the persistent `--persist` preview link
    #[arg(long)]
    pub passcode: Option<String>,
    /// Optional XCLoom Cloud build ID to link with `--persist` (falls back to `XCLOOM_BUILD_ID`)
    #[arg(long = "build-id")]
    pub build_id: Option<String>,
    /// With `--live`: approve the device whose key has this fingerprint (as shown when it pairs) without a prompt
    #[arg(long = "accept-device", value_name = "FINGERPRINT")]
    pub accept_device: Option<String>,
    /// Generate a fresh one-off host keypair instead of reusing this Mac's persistent host identity
    #[arg(long = "ephemeral-host-key")]
    pub ephemeral_host_key: bool,
    /// Inject line-preserving SwiftUI source tags via `-vfsoverlay` (`use-external-names: false`) when building from `--repo` (on by default with `--live`; a failed tagged build then stops the run instead of building again without tags)
    #[arg(long = "source-tags", conflicts_with = "no_source_tags")]
    pub source_tags: bool,
    /// With `--live`, build without SwiftUI source tags (Circle & Pin then reports no file:line)
    #[arg(long = "no-source-tags")]
    pub no_source_tags: bool,
    /// With `--live`, run CMD (through `sh -c`, in the artifacts folder) for each Circle & Pin or trace the app sends, with its events.jsonl line on stdin; the loop does not wait for it
    #[arg(long = "on-feedback", value_name = "CMD", requires = "live")]
    pub on_feedback: Option<String>,
    /// Compile on a remote Mac (`xcloom login`) instead of `--target`, then sign and publish here (`--persist` unless `--live`, `--relay-url` or `--prepare-only`)
    #[arg(long, conflicts_with = "target")]
    pub remote: bool,
    /// Print machine-readable JSON output
    #[arg(long)]
    pub json: bool,
}

impl From<&PreviewArgs> for PreviewOptions {
    fn from(a: &PreviewArgs) -> Self {
        Self {
            repo: a.repo.clone(),
            target: a.target.clone(),
            scheme: a.scheme.clone(),
            team_id: a.team_id.clone(),
            device_udid: a.device_udid.clone(),
            p12: a.p12.clone(),
            p12_password_env: a.p12_password_env.clone(),
            cert: a.cert.clone(),
            key: a.key.clone(),
            chain: a.chain.clone(),
            profile: a.profile.clone(),
            extension_profile: a.extension_profile.clone(),
            bundle_id_suffix: a.bundle_id_suffix.clone(),
            entitlements: a.entitlements.clone().unwrap_or_default(),
            install_mode: a.install_mode.clone(),
            yes_share_container: a.yes_share_container,
            no_badge: a.no_badge,
            tunnel: a.tunnel.clone(),
            relay_url: a.relay_url.clone(),
            relay_token: a.relay_token.clone(),
            runtime_dylib: a.runtime_dylib.clone(),
            prepare_only: a.prepare_only.clone(),
            port: a.port,
            once: a.once,
            live: a.live,
            no_live: a.no_live,
            no_runtime: a.no_runtime,
            no_overlay: a.no_overlay,
            debounce_ms: a.debounce_ms,
            max_failures: a.max_failures,
            manual_apply: a.manual_apply,
            persist: a.persist,
            passcode: a.passcode.clone(),
            build_id: a.build_id.clone(),
            accept_device: a.accept_device.clone(),
            ephemeral_host_key: a.ephemeral_host_key,
            source_tags: a.source_tags,
            no_source_tags: a.no_source_tags,
            on_feedback: a.on_feedback.clone(),
            json: a.json,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PreviewClaimSlot {
    pub claim_token: String,
    pub claimed: bool,
    pub claimed_at: Option<Instant>,
    pub ipa_retired: bool,
    pub ipa_size: u64,
    pub downloaded_ranges: Vec<(u64, u64)>,
    pub expires_at: Instant,
    pub artifact: OtaArtifact,
    pub public_base_url: String,
}

#[derive(Clone)]
pub struct PreviewHubState {
    pub slot: Arc<Mutex<PreviewClaimSlot>>,
    pub upgrade_token: String,
    pub resign_ctx: Arc<std::sync::OnceLock<PreviewResignContext>>,
    pub once_notify: Arc<Notify>,
}

#[derive(Clone)]
pub(crate) enum PreviewSigningBackend {
    Pure(SigningMaterial),
    MacOsKeychain(Box<LocalKeychainSigningPlan>),
}

impl PreviewSigningBackend {
    fn leaf_cert_der(&self) -> Option<&[u8]> {
        match self {
            Self::Pure(mat) => signing_leaf_certificate(mat),
            Self::MacOsKeychain(plan) => plan.identity.cert_der.as_deref(),
        }
    }
}

pub struct PreviewResignContext {
    pub stage_dir: PathBuf,
    pub team_id: String,
    pub bundle_id_suffix: String,
    /// Install mode, badge, overlay files and stripped entitlements of the first package.
    pub packaging: xcloom_pack::ota::install_mode::PreviewPackaging,
    pub entitlements_policy: EntitlementsPolicy,
    pub profile_path: PathBuf,
    pub extra_profile_paths: Vec<PathBuf>,
    pub runtime_dylibs: Vec<xcloom_pack::ota::RuntimeDylibInjection>,
    pub verified_runtime_dylibs: Vec<xcloom_pack::ota::prebuilt_runtime::VerifiedRuntimeDylib>,
    pub tunnel_pairing_plist: BTreeMap<String, String>,
    pub signing_material: SigningMaterial,
    pub keychain_plan: Option<LocalKeychainSigningPlan>,
    /// `--device-udid`, which every re-signed profile must include.
    pub device_udid: Option<String>,
    /// Pre-registered allowlist mapping logical target keys (e.g. `"default"` or a branch ID)
    /// to canonicalized host `.app` bundle directories. Remote HTTP callers can NEVER pass
    /// arbitrary host filesystem paths.
    pub allowed_targets: BTreeMap<String, PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NeedsFullOtaRequest {
    /// Pre-registered target key in `PreviewResignContext::allowed_targets` (defaults to
    /// `branch_id` if registered, otherwise `"default"`). Arbitrary filesystem paths are rejected.
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub branch_id: Option<String>,
}

fn create_private_dir_0700(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting 0700 permissions on {}", dir.display()))?;
    }
    Ok(())
}

pub(crate) fn write_private_file_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        create_private_dir_0700(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("opening private file {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("writing private file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 permissions on {}", path.display()))?;
    }
    Ok(())
}

fn restrict_private_file_0600(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 permissions on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn validate_public_https_relay_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if let Some(problem) = itms_services_url_problem(trimmed) {
        bail!(
            "XCLOOM-PREVIEW-PUBLIC-HTTPS-REQUIRED: {problem}; pass a device-reachable https:// URL via --relay-url or use --tunnel cloudflare (never 127.0.0.1 or localhost)"
        );
    }
    Ok(trimmed.to_string())
}

fn build_relay_ota_urls(
    public_base_url: &str,
    cap_token: &str,
) -> Result<(String, String, String, String)> {
    let clean_base = validate_public_https_relay_url(public_base_url)?;
    let install_url = format!("{clean_base}/ota/{cap_token}/install");
    let manifest_url = format!("{clean_base}/ota/{cap_token}/manifest.plist");
    let ipa_url = format!("{clean_base}/ota/{cap_token}/app.ipa");
    let itms_url = format!(
        "itms-services://?action=download-manifest&url={}",
        percent_encode_url_param(&manifest_url)
    );
    Ok((install_url, manifest_url, ipa_url, itms_url))
}

/// `text` with every occurrence of the capability token `cap` replaced by `<capability>`. Pure.
#[cfg(test)]
pub(crate) fn redact_capability(text: &str, cap: &str) -> String {
    crate::ota_cli::redact_ota_secrets(text, cap, None)
}

pub(crate) async fn publish_preview_bundle_to_relay(
    relay_api_base: &str,
    cap_token: &str,
    relay_token: &str,
    ipa_path: &Path,
    manifest_xml: &[u8],
    ttl_secs: u64,
    pair_claim_id: Option<&str>,
) -> Result<()> {
    crate::ota_cli::upload_ota_bundle_assets_to_relay(
        relay_api_base,
        cap_token,
        Some(relay_token),
        ipa_path,
        manifest_xml,
        Some(ttl_secs),
        pair_claim_id,
    )
    .await
    .map_err(|e| {
        if e.chain()
            .any(|c| c.is::<xcloom_core::edge_tunnel::RelayHttpStatus>())
        {
            e.context("XCLOOM-PREVIEW-RELAY-UNAVAILABLE: the relay refused the preview upload")
        } else {
            e.context("XCLOOM-PREVIEW-RELAY-UNAVAILABLE: failed to upload preview bundle to relay")
        }
    })
}

pub(crate) fn parse_content_range_bounds(raw: &str) -> Option<(u64, u64, u64)> {
    let rest = raw.trim().strip_prefix("bytes ")?;
    let (range_part, total_part) = rest.split_once('/')?;
    let (start_s, end_s) = range_part.split_once('-')?;
    let start = start_s.trim().parse::<u64>().ok()?;
    let end = end_s.trim().parse::<u64>().ok()?;
    let total = total_part.trim().parse::<u64>().ok()?;
    Some((start, end, total))
}

pub(crate) fn record_preview_downloaded_range(
    intervals: &mut Vec<(u64, u64)>,
    start: u64,
    end_inclusive: u64,
    total_bytes: u64,
) -> bool {
    if total_bytes == 0 || start > end_inclusive || end_inclusive >= total_bytes {
        return false;
    }
    intervals.push((start, end_inclusive));
    intervals.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (s, e) in intervals.drain(..) {
        if let Some(last) = merged.last_mut()
            && s <= last.1.saturating_add(1)
        {
            if e > last.1 {
                last.1 = e;
            }
            continue;
        }
        merged.push((s, e));
    }
    *intervals = merged;
    intervals.len() == 1 && intervals[0] == (0, total_bytes - 1)
}

fn generate_capability_token_hex() -> String {
    random_hex(24)
}

fn generate_pair_secret_hex() -> String {
    random_hex(32)
}

pub fn build_single_claim_urls(
    public_base_url: &str,
    claim_token: &str,
) -> Result<(String, String, String)> {
    let clean_base = validate_public_https_relay_url(public_base_url)?;
    let install_url = format!("{clean_base}/install/{claim_token}");
    let manifest_url = format!("{clean_base}/ota/claim/{claim_token}/manifest.plist");
    let itms_url = format!(
        "itms-services://?action=download-manifest&url={}",
        percent_encode_url_param(&manifest_url)
    );
    Ok((install_url, manifest_url, itms_url))
}

pub fn build_preview_router_with_token(state: PreviewHubState) -> (Router, String) {
    let preview_routes = Router::new()
        .route(
            "/install/{token}",
            get(pair_code::handle_single_claim_install_page),
        )
        .route(
            "/ota/claim/{token}/manifest.plist",
            get(hub::handle_single_claim_manifest),
        )
        .route(
            "/ipa/{token}/app.ipa",
            get(hub::handle_dynamic_ipa_download).head(hub::handle_dynamic_ipa_download),
        )
        .route(
            "/v1/preview/needs-full-ota",
            post(handle_needs_full_ota_repackage),
        )
        .with_state(state);

    let (edge_router, create_token) = build_local_edge_relay_router();
    (edge_router.merge(preview_routes), create_token)
}

/// Whether the install summary is printed when the run ends: for `--prepare-only`, `--persist`
/// and a relay upload (explicit, or `--tunnel auto` on the XCLoom relay). A terminal run whose
/// live loop ran (`live: true`) printed it when the loop started, so it is not printed again
/// after Ctrl-C. Pure.
pub(crate) fn summary_printed_after(opts: &PreviewOptions, rep: &serde_json::Value) -> bool {
    let reports_upload = opts.prepare_only.is_some()
        || opts.persist
        || rep["relay_uploaded"].as_bool() == Some(true);
    let shown_at_start = !opts.json && rep["live"].as_bool() == Some(true);
    reports_upload && !shown_at_start
}

pub async fn run_preview_cmd(mut args: PreviewArgs, out: Output) -> Result<()> {
    if args.remote {
        let json_mode = out.json_with(args.json);
        crate::remote_loop::prepare_remote_preview(&mut args, json_mode).await?;
    }
    let mut opts = PreviewOptions::from(&args);
    opts.json = out.json_with(args.json);
    let rep = execute_preview(&opts, false).await?;
    let should_print_after = summary_printed_after(&opts, &rep);
    if opts.json {
        // A live session's stdout is its event stream, which ends with its own `summary` line;
        // the report does not follow it.
        if should_print_after && !opts.live {
            crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
        }
    } else if should_print_after {
        println!(
            "XCLoom Preview ({}): {} ({})",
            rep["status"].as_str().unwrap_or("ready"),
            rep["display_name"].as_str().unwrap_or(""),
            rep["bundle_id"].as_str().unwrap_or("")
        );
        println!(
            "  Install Page   : {}",
            rep["install_url"].as_str().unwrap_or("")
        );
        if let Some(p) = rep["qr_png_path"].as_str() {
            println!("  Install QR PNG : {p}");
        }
        println!(
            "  OTA Link       : {}",
            rep["itms_services_url"].as_str().unwrap_or("")
        );
        println!("\n{}", rep["qr_utf8"].as_str().unwrap_or(""));
        if let Some(f) = rep["pairing"]["pair_link_file"].as_str() {
            println!("  Pairing link   : saved to {f} (open it on the device after installing)");
        }
        if let Some(p) = rep["pairing"]["pair_qr_png_file"].as_str() {
            println!("  Pairing QR PNG : {p}");
        }
    }
    check_live_preview_exit_status(&rep, opts.once)?;
    Ok(())
}

#[cfg(test)]
#[path = "preview_cli_tests.rs"]
mod tests;
