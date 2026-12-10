//! Build, archive, TestFlight, hot-patch, Linux cross-build, SPM, X-ray, order-profile,
//! symbolicate, SDK, and asset catalog CLI argument types.

use super::{RepoScheme, SigningInputs};
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[cfg(feature = "cloud-server")]
const REMOTE_URL_HELP: &str = "Remote builds: server URL (overrides `xcloom login` / XCLOOM_URL)";
#[cfg(not(feature = "cloud-server"))]
const REMOTE_URL_HELP: &str = "Remote builds: server URL (overrides XCLOOM_URL)";
#[cfg(feature = "cloud-server")]
const REMOTE_TOKEN_HELP: &str =
    "Remote builds: access token (overrides `xcloom login` / XCLOOM_TOKEN)";
#[cfg(not(feature = "cloud-server"))]
const REMOTE_TOKEN_HELP: &str = "Remote builds: access token (overrides XCLOOM_TOKEN)";
#[cfg(feature = "cloud-server")]
const RECORD_URL_HELP: &str = "Server URL (overrides `xcloom login` / XCLOOM_URL)";
#[cfg(not(feature = "cloud-server"))]
const RECORD_URL_HELP: &str = "Server URL (overrides XCLOOM_URL)";
#[cfg(feature = "cloud-server")]
const RECORD_TOKEN_HELP: &str = "Access token (overrides `xcloom login` / XCLOOM_TOKEN)";
#[cfg(not(feature = "cloud-server"))]
const RECORD_TOKEN_HELP: &str = "Access token (overrides XCLOOM_TOKEN)";

/// Internal, fully-resolved options for one build/archive/testflight run.
///
/// The CLI fills this from `BuildCmdArgs` / `ArchiveCmdArgs` / `TestflightCmdArgs` (each of which
/// only accepts the flags that apply to it); MCP and `ci github` fill it directly.
#[derive(Clone, Default)]
pub(crate) struct BuildArgs {
    pub(crate) repo: String,
    pub(crate) git_ref: String,
    pub(crate) scheme: String,
    pub(crate) platform: String,
    pub(crate) xcode: String,
    pub(crate) team_id: String,
    pub(crate) slot: String,
    pub(crate) trigger: String,
    pub(crate) cancel_group: String,
    pub(crate) out: String,
    pub(crate) url: String,
    pub(crate) token: String,
    pub(crate) ssh: String,
    pub(crate) context: Option<String>,
    pub(crate) dirty: bool,
    pub(crate) require_clean: bool,
    pub(crate) no_wait: bool,
    pub(crate) dry_run: bool,
    pub(crate) scan_only: bool,
    pub(crate) local: bool,
    pub(crate) remote: bool,
    pub(crate) skip_preflight: bool,
    pub(crate) p12: Option<PathBuf>,
    pub(crate) p12_password_env: String,
    pub(crate) p12_password_env_explicit: bool,
    pub(crate) p12_password: Option<String>,
    pub(crate) cert: Option<PathBuf>,
    pub(crate) key: Option<PathBuf>,
    pub(crate) chain: Option<PathBuf>,
    pub(crate) profile: Option<PathBuf>,
    pub(crate) extension_profile: Vec<PathBuf>,
    pub(crate) adhoc_inspect: bool,
    pub(crate) hot_ready: bool,
    pub(crate) archive_out: Option<PathBuf>,
    pub(crate) overwrite: bool,
    pub(crate) build_number: String,
    pub(crate) xcode_archive: bool,
    pub(crate) xcode_export: bool,
    pub(crate) allow_asc_writes: bool,
    pub(crate) no_upload_symbols: bool,
    pub(crate) wait: bool,
    pub(crate) changelog: String,
    pub(crate) groups: Vec<String>,
    pub(crate) uses_non_exempt_encryption: Option<bool>,
    pub(crate) submit_beta_review: bool,
    pub(crate) auto_bump_closed_train: bool,
    pub(crate) fallback_config: Option<PathBuf>,
    pub(crate) workspace_root: Option<PathBuf>,
    pub(crate) configuration: String,
    pub(crate) untrusted_pr: bool,
    pub(crate) explain_cache: bool,
    pub(crate) engine: Option<String>,
    pub(crate) cloned_source_packages_dir: Option<PathBuf>,
    pub(crate) locked_packages: bool,
    pub(crate) no_warm_slots: bool,
    pub(crate) remote_cas: Option<String>,
    pub(crate) remote_cas_read_only: bool,
    pub(crate) remote_cas_required: bool,
    pub(crate) remote_cas_token: Option<String>,
    pub download_app: Option<PathBuf>,
    pub(crate) products_dir: Option<PathBuf>,
    pub(crate) fresh_vm: bool,
    pub(crate) json: bool,
}

/// `--platform` help for `archive` and `testflight`, which build for a device by default.
pub(crate) const ARCHIVE_PLATFORM_HELP: &str = "Target platform: ios, macos, visionos, tvos or watchos (default: `platform` in .xcloom.json; else macos for a macOS-only project, ios otherwise)";
/// `--configuration` help for `archive` and `testflight`.
pub(crate) const ARCHIVE_CONFIGURATION_HELP: &str =
    "Build configuration (default: `configuration` in .xcloom.json; else Release)";

/// Flags shared by `build`, `archive` and `testflight`. `archive` and `testflight` replace the
/// `--platform` and `--configuration` help text (see the `Commands` variants in `main.rs`).
#[derive(Args, Clone)]
pub(crate) struct BuildCommonArgs {
    /// Project directory to build
    #[arg(long, default_value = ".")]
    pub(crate) repo: String,
    /// Commit recorded with the build; it must be the checked-out HEAD, since sources are always read from the working tree, never checked out from this ref
    #[arg(long = "ref", default_value = "HEAD")]
    pub(crate) git_ref: String,
    /// Xcode scheme to build (default: `scheme` in .xcloom.json)
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) scheme: String,
    /// Target platform: ios, ios-simulator, macos, visionos, tvos or watchos (default: `platform` in .xcloom.json; else macos for a macOS-only project, ios-simulator for local builds without --p12/--cert/--profile, ios otherwise)
    #[arg(long, default_value = "", hide_default_value = true, value_parser = crate::args::PlatformValueParser)]
    pub(crate) platform: String,
    /// Build configuration, e.g. Release to check `#if DEBUG` branches on a simulator build (default: `configuration` in .xcloom.json; else Debug)
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) configuration: String,
    /// Required Xcode version, e.g. 26.4; picks a matching installed Xcode (default: .xcode-version / .xcloom.json)
    #[arg(long = "xcode", default_value = "", hide_default_value = true)]
    pub(crate) xcode: String,
    /// Apple Developer Team ID used for signing (default: .xcloom.json, then ASC_TEAM_ID for remote builds)
    #[arg(long = "team-id", default_value = "", hide_default_value = true)]
    pub(crate) team_id: String,
    /// Output path: the .ipa for archive/testflight (and Linux builds); for remote archives, where to download the artifact
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) out: String,
    /// Build on this machine and never contact XCLoom Cloud or a self-hosted server
    #[arg(long, conflicts_with = "remote")]
    pub(crate) local: bool,
    /// Build on XCLoom Cloud, or the server saved by `xcloom login` (default: on this machine unless --url, --ssh, --slot or a `slot` in .xcloom.json is given)
    #[arg(long)]
    pub(crate) remote: bool,
    /// Print the resolved project, scheme, steps and external changes, then exit without building, uploading or contacting a server
    #[arg(long = "dry-run")]
    pub(crate) dry_run: bool,
    /// Only list the files a remote build would upload, then exit (no network)
    #[arg(long = "scan-only")]
    pub(crate) scan_only: bool,
    /// Use the working tree as it is, with uncommitted changes and untracked files that are not git-ignored (recorded as <commit>-dirty-<hash>); without it, archive/testflight runs refuse a working tree that differs from HEAD (`build --remote` uses it by default)
    #[arg(long)]
    pub(crate) dirty: bool,
    /// Remote builds: return as soon as the build is queued instead of streaming its log
    #[arg(long = "no-wait")]
    pub(crate) no_wait: bool,
    /// Remote builds: use the token saved with `xcloom login --slot <NAME>` (default: `slot` in .xcloom.json)
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) slot: String,
    /// Remote builds: free-form label stored with the build, e.g. "pr-42"
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) trigger: String,
    /// Remote builds: a newer build in the same group cancels older queued/running ones
    #[arg(long = "cancel-group", default_value = "", hide_default_value = true)]
    pub(crate) cancel_group: String,
    #[arg(long, default_value = "", hide_default_value = true, help = REMOTE_URL_HELP)]
    pub(crate) url: String,
    #[arg(long, default_value = "", hide_default_value = true, help = REMOTE_TOKEN_HELP)]
    pub(crate) token: String,
    /// Remote builds: reach a self-hosted server on localhost through an SSH tunnel to this host
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) ssh: String,
    /// Remote builds: named cloud context to use (overrides current context and XCLOOM_CONTEXT)
    #[arg(long, value_name = "NAME")]
    pub(crate) context: Option<String>,
    /// .xcloom.json to use when the repository has none
    #[arg(long = "fallback-config")]
    pub(crate) fallback_config: Option<PathBuf>,
    /// Monorepo root that may hold local SwiftPM packages the project references with `../` paths (default: `workspace_root` in .xcloom.json, else the git root)
    #[arg(long = "workspace-root", value_name = "DIR")]
    pub(crate) workspace_root: Option<PathBuf>,
    /// Enforce locked SwiftPM package resolution (`-disableAutomaticPackageResolution -onlyUsePackageVersionsFromResolvedFile -skipPackageUpdates`)
    #[arg(long = "locked-packages")]
    pub(crate) locked_packages: bool,
    /// Disable fixed-path warm build slots for local `xcodebuild` runs (same as XCLOOM_WARM_SLOTS=0)
    #[arg(long = "no-warm-slots")]
    pub(crate) no_warm_slots: bool,
    /// Remote L2 CAS for direct-engine cache sync: `auto` (use the XCLoom Cloud login from `xcloom login`; without a login the build runs with no remote CAS and prints a note), `s3://bucket/prefix`, `r2://bucket/prefix`, `file:///path`, or `http(s)://...`; also XCLOOM_REMOTE_CAS_URL or .xcloom.json `remote_cas`
    #[arg(long = "remote-cas", value_name = "auto|URL")]
    pub(crate) remote_cas: Option<String>,
    /// Pull-only mode for `--remote-cas` (never push blobs or manifests; automatically enabled under `--untrusted-pr`)
    #[arg(long = "remote-cas-read-only")]
    pub(crate) remote_cas_read_only: bool,
    /// Fail with `remote_cache_unreachable` when the remote CAS cannot be reached; without it the build goes on with the local cache and prints one line
    #[arg(long = "remote-cas-required")]
    pub(crate) remote_cas_required: bool,
    /// Bearer token for authenticating against `--remote-cas` (defaults to XCLOOM_REMOTE_CAS_TOKEN, --token, or XCLOOM_TOKEN)
    #[arg(long = "remote-cas-token", value_name = "TOKEN")]
    pub(crate) remote_cas_token: Option<String>,
}

/// Signing flags shared by `archive` and `testflight` (local builds only).
#[derive(Args, Clone)]
pub(crate) struct BuildSigningArgs {
    /// Sign with this PKCS#12 (.p12) certificate instead of the Keychain (local builds only)
    #[arg(long)]
    pub(crate) p12: Option<PathBuf>,
    /// Name of the environment variable that holds the .p12 password
    #[arg(long = "p12-password-env", default_value = "XCLOOM_P12_PASSWORD")]
    pub(crate) p12_password_env: String,
    /// Provisioning profile (.mobileprovision / .provisionprofile) to embed instead of auto-selecting one
    #[arg(long)]
    pub(crate) profile: Option<PathBuf>,
    /// Write and keep the produced .xcarchive at this exact path (local builds only)
    #[arg(long = "archive-out")]
    pub(crate) archive_out: Option<PathBuf>,
    /// Allow replacing an existing XCLoom-generated .xcarchive at --archive-out (never deletes non-XCLoom directories)
    #[arg(long = "overwrite")]
    pub(crate) overwrite: bool,
    /// Explicit build number (CFBundleVersion) to embed instead of auto-generating a monotonic UTC timestamp
    #[arg(long = "build-number", default_value = "", hide_default_value = true)]
    pub(crate) build_number: String,
    /// Run `xcodebuild archive` directly instead of `xcodebuild build` + post-hoc archive assembly (local builds only)
    #[arg(long = "xcode-archive")]
    pub(crate) xcode_archive: bool,
    /// Export the .ipa via `xcodebuild -exportArchive` (Xcode automatic signing) and never auto-provision ASC certs/profiles (local builds only)
    #[arg(long = "xcode-export")]
    pub(crate) xcode_export: bool,
    /// Opt in to App Store Connect write operations (`-allowProvisioningUpdates` and ASC cert/profile auto-provisioning); default is read-only
    #[arg(long = "allow-asc-writes")]
    pub(crate) allow_asc_writes: bool,
    /// Omit debug symbols (dSYMs / Symbols/) from archive and TestFlight exports (symbols are included by default)
    #[arg(long = "no-upload-symbols")]
    pub(crate) no_upload_symbols: bool,
}

/// Arguments for `xcloom build`.
#[derive(Args, Clone)]
pub(crate) struct BuildCmdArgs {
    #[command(flatten)]
    pub(crate) common: BuildCommonArgs,
    /// After a --local build, explain cache misses by cause and list the work the compilation
    /// cache does not cover (with --json the same data is in `cache_report`)
    #[arg(long = "explain-cache")]
    pub(crate) explain_cache: bool,
    /// For untrusted pull requests: separate caches and DerivedData, no repository hooks, plugins or macros, scrubbed host environment (also on with XCLOOM_UNTRUSTED_PR=1).
    /// Best effort only; run untrusted code inside a VM.
    #[arg(long)]
    pub(crate) untrusted_pr: bool,
    /// Local macOS build engine: `auto` (default: selects `direct` after fast preflight, else explicit fallback to `xcodebuild`), `direct`, or `xcodebuild` (overridable via XCLOOM_BUILD_ENGINE)
    #[arg(long = "engine", value_name = "auto|direct|xcodebuild", value_parser = clap::builder::PossibleValuesParser::new(xcloom_worker::LocalBuildEngine::NAMES), ignore_case = true)]
    pub(crate) engine: Option<String>,
    /// Pre-seeded SwiftPM SourcePackages directory (checkouts/ and artifacts/) for offline `--engine direct` builds (also XCLOOM_SPM_SOURCE_PACKAGES_DIR)
    #[arg(long = "cloned-source-packages-dir", value_name = "DIR")]
    pub(crate) cloned_source_packages_dir: Option<PathBuf>,
    #[command(flatten)]
    pub(crate) signing: SigningInputs,
    /// Provisioning profile (.mobileprovision / .provisionprofile) to embed in main app bundle
    #[arg(long)]
    pub(crate) profile: Option<PathBuf>,
    /// Provisioning profile for embedded `.appex` extension(s) (repeatable)
    #[arg(long = "extension-profile", value_name = "PROFILE")]
    pub(crate) extension_profile: Vec<PathBuf>,
    /// Inspection only: allow ad-hoc signing on `--platform ios --engine direct` builds without a certificate
    #[arg(long = "adhoc-inspect")]
    pub(crate) adhoc_inspect: bool,
    /// Local builds: compile hot-reload ready (`-enable-implicit-dynamic`, `-interposable`, and C-1 resource hot-routing shims on iOS 17+ / macOS 14+ Debug targets; set XCLOOM_NO_RESOURCE_HOT=1 to skip resource shims only)
    #[arg(long = "hot-ready")]
    pub(crate) hot_ready: bool,
    /// Remote builds: download and unpack the unsigned `.app` bundle into this directory (for runner-side CI signing)
    #[arg(long = "download-app", value_name = "DIR")]
    pub(crate) download_app: Option<PathBuf>,
    /// Local builds: after a successful build, place the `.app` and its dSYMs in DIR/<Configuration>-<sdk>/ (the xcodebuild Build/Products layout, e.g. DIR/Debug-iphonesimulator/App.app) whichever engine ran; replaces the previous placement there
    #[arg(long = "products-dir", value_name = "DIR")]
    pub(crate) products_dir: Option<PathBuf>,
    /// Remote builds: run on a fresh macOS VM, never on one that already ran an earlier build of this workspace
    #[arg(long = "fresh-vm")]
    pub(crate) fresh_vm: bool,
    /// Remote builds: refuse a working tree that differs from HEAD instead of uploading it as <commit>-dirty-<hash> (also `"remote_dirty": false` in .xcloom.json)
    #[arg(long = "require-clean", conflicts_with = "dirty")]
    pub(crate) require_clean: bool,
}

/// Arguments for `xcloom hot` (sub-second single-file `.dylib` hot-patch builder & 1-call reload).
#[derive(Args, Clone)]
pub(crate) struct HotCmdArgs {
    /// Run locally on this machine
    #[arg(long)]
    pub(crate) local: bool,
    /// Local build engine (`auto` or `direct`; overridable via XCLOOM_BUILD_ENGINE)
    #[arg(long = "engine", value_name = "auto|direct", value_parser = ["auto", "direct"], ignore_case = true)]
    pub(crate) engine: Option<String>,
    #[command(flatten)]
    pub(crate) target: RepoScheme,
    /// Optional Swift source file to hot-patch (when omitted, compiles all modified Swift files since the last direct build)
    #[arg(long = "file", value_name = "PATH")]
    pub(crate) file: Option<PathBuf>,
    /// Target platform (ios-simulator, ios, macos, watchos, tvos, visionos)
    #[arg(long, default_value = "", hide_default_value = true, value_parser = crate::args::PlatformValueParser)]
    pub(crate) platform: String,
    /// Output path for the signed hot-patch `.dylib` (defaults under DerivedData/direct-build/hot/)
    #[arg(long, value_name = "DYLIB_PATH")]
    pub(crate) out: Option<PathBuf>,
    /// Pre-seeded SwiftPM SourcePackages directory (accepted for parity with `xcloom build --engine direct`)
    #[arg(long = "cloned-source-packages-dir", value_name = "DIR")]
    pub(crate) cloned_source_packages_dir: Option<PathBuf>,
    /// Optional Xcode DEVELOPER_DIR override
    #[arg(long = "developer-dir", value_name = "DIR")]
    pub(crate) developer_dir: Option<PathBuf>,
    /// Team ID to embed in the signed `.dylib`
    #[arg(long = "team-id", default_value = "", hide_default_value = true)]
    pub(crate) team_id: String,
    #[command(flatten)]
    pub(crate) signing: SigningInputs,
    /// Inspection only: allow ad-hoc signing on `--platform ios` hot-patch `.dylib`
    #[arg(long = "adhoc-inspect")]
    pub(crate) adhoc_inspect: bool,
    /// Compile and deliver the hot-patch `.dylib` to the running app in one call, falling back to an incremental Direct Engine rebuild on structural layout changes
    #[arg(long)]
    pub(crate) reload: bool,
    /// Quiet PostToolUse hook mode: implies `--reload` and exits 0 without noise when no active hot-reload workspace state exists
    #[arg(long)]
    pub(crate) hook: bool,
    /// Suppress human-readable status output (keeps `--json` output intact)
    #[arg(long)]
    pub(crate) quiet: bool,
    /// Optional booted iOS Simulator UDID for `--reload` relaunch, screenshot, and accessibility text capture
    #[arg(long, value_name = "UDID")]
    pub(crate) udid: Option<String>,
    /// Running app `XCLoomHotAgent` loopback TCP port for `--reload` delivery (default: saved session port or 8790)
    #[arg(long = "hot-port", value_name = "PORT")]
    pub(crate) hot_port: Option<u16>,
    /// With `--reload`, capture a PNG screenshot into `.xcloom/hot-reload-latest.png` when a simulator or host agent is active
    #[arg(long)]
    pub(crate) screenshot: bool,
    /// With `--reload`, automatically fall back to an incremental Direct Engine rebuild and relaunch on structural layout changes (default: true)
    #[arg(long = "fallback-rebuild", value_name = "true|false", action = clap::ArgAction::Set, value_parser = clap::value_parser!(bool))]
    pub(crate) fallback_rebuild: Option<bool>,
    /// With `--reload --platform ios`, deliver the patch through this E2EE tunnel room ID instead of the room saved in `.xcloom/hot-session.json`
    #[arg(long = "room-id", value_name = "ROOM_ID")]
    pub(crate) room_id: Option<String>,
    /// With `--reload --platform ios`, approve the paired device with this fingerprint when the room has no approval yet
    #[arg(long = "accept-device", value_name = "FINGERPRINT")]
    pub(crate) accept_device: Option<String>,
    /// Live preview session subcommand (`apply`, `wait`, or `status`)
    #[command(subcommand)]
    pub(crate) action: Option<HotSubcommand>,
}

/// Live preview hot-reload session IPC subcommands under `xcloom hot`.
#[derive(Subcommand, Clone)]
pub(crate) enum HotSubcommand {
    /// Flush pending edits on a running `xcloom preview --live` session (required under `--manual-apply`)
    Apply(HotApplyArgs),
    /// Wait for the next settled hot-reload outcome from a running `xcloom preview --live` session
    Wait(HotWaitArgs),
    /// Print the current state of a `xcloom preview --live` session
    Status(HotStatusArgs),
}

/// Arguments for `xcloom hot apply`.
#[derive(Args, Clone)]
pub(crate) struct HotApplyArgs {
    /// Live preview session directory or `session_id` (default: session for `--repo`)
    #[arg(long, value_name = "DIR|ID")]
    pub(crate) session: Option<String>,
    /// Repository directory used when `--session` is omitted
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub(crate) repo: PathBuf,
    /// Block until the triggered hot-reload attempt settles (exit codes: 0 applied, 1 error, 2 usage, 10 compile_failed, 11 needs_full_ota, 12 timeout)
    #[arg(long)]
    pub(crate) wait: bool,
    /// Maximum milliseconds to wait when `--wait` is set (default: 60000)
    #[arg(long = "timeout-ms", default_value_t = 60_000, value_name = "MS")]
    pub(crate) timeout_ms: u64,
}

/// Arguments for `xcloom hot wait`.
#[derive(Args, Clone)]
pub(crate) struct HotWaitArgs {
    /// Live preview session directory or `session_id` (default: session for `--repo`)
    #[arg(long, value_name = "DIR|ID")]
    pub(crate) session: Option<String>,
    /// Repository directory used when `--session` is omitted
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub(crate) repo: PathBuf,
    /// Wait for the first settled hot-reload generation strictly greater than N (default: current `settled_gen`)
    #[arg(long = "after-gen", value_name = "N")]
    pub(crate) after_gen: Option<u64>,
    /// Maximum milliseconds to wait before exiting 12 (`timeout`; default: 60000)
    #[arg(long = "timeout-ms", default_value_t = 60_000, value_name = "MS")]
    pub(crate) timeout_ms: u64,
}

/// Arguments for `xcloom hot status`.
#[derive(Args, Clone)]
pub(crate) struct HotStatusArgs {
    /// Live preview session directory or `session_id` (default: session for `--repo`)
    #[arg(long, value_name = "DIR|ID")]
    pub(crate) session: Option<String>,
    /// Repository directory used when `--session` is omitted
    #[arg(long, default_value = ".", value_name = "DIR")]
    pub(crate) repo: PathBuf,
}

/// Arguments for `xcloom archive`.
#[derive(Args, Clone)]
pub(crate) struct ArchiveCmdArgs {
    #[command(flatten)]
    pub(crate) common: BuildCommonArgs,
    #[command(flatten)]
    pub(crate) signing: BuildSigningArgs,
    /// Local macOS build engine: `auto`, `direct` (Release .xcarchive + parallel dSYMs + built-in .ipa without xcodebuild), or `xcodebuild` (overridable via XCLOOM_BUILD_ENGINE)
    #[arg(long = "engine", value_name = "auto|direct|xcodebuild", value_parser = clap::builder::PossibleValuesParser::new(xcloom_worker::LocalBuildEngine::NAMES), ignore_case = true)]
    pub(crate) engine: Option<String>,
    /// Pre-seeded SwiftPM SourcePackages directory (checkouts/ and artifacts/) for offline `--engine direct` archive builds
    #[arg(long = "cloned-source-packages-dir", value_name = "DIR")]
    pub(crate) cloned_source_packages_dir: Option<PathBuf>,
    /// PEM/DER X.509 signing certificate for Keychain-less archive/IPA signing
    #[arg(long)]
    pub(crate) cert: Option<PathBuf>,
    /// PEM/DER private key matching --cert for Keychain-less archive/IPA signing
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,
    /// Optional intermediate CA certificate chain PEM/DER
    #[arg(long)]
    pub(crate) chain: Option<PathBuf>,
    /// Provisioning profile for embedded `.appex` extension(s) (repeatable)
    #[arg(long = "extension-profile", value_name = "PROFILE")]
    pub(crate) extension_profile: Vec<PathBuf>,
    /// Inspection only: allow ad-hoc signing on `--platform ios --engine direct` archives without a certificate
    #[arg(long = "adhoc-inspect")]
    pub(crate) adhoc_inspect: bool,
}

/// Arguments for `xcloom testflight`.
#[derive(Args, Clone)]
pub(crate) struct TestflightCmdArgs {
    #[command(flatten)]
    pub(crate) common: BuildCommonArgs,
    #[command(flatten)]
    pub(crate) signing: BuildSigningArgs,
    /// Wait until App Store Connect finishes processing the uploaded build
    #[arg(long)]
    pub(crate) wait: bool,
    /// "What to Test" notes shown to TestFlight testers
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) changelog: String,
    /// Comma-separated TestFlight beta group names or IDs to add the build to
    #[arg(long, value_delimiter = ',')]
    pub(crate) groups: Vec<String>,
    /// Skip the App Store ITMS-* preflight verdict; the Guideline 2.5.2 check and the signing facts that make an upload impossible (ad-hoc or missing signature, no or non-distribution profile) always block
    #[arg(long = "skip-preflight")]
    pub(crate) skip_preflight: bool,
    /// Export compliance answer to declare for this build (usesNonExemptEncryption); omit to declare nothing
    #[arg(long = "uses-non-exempt-encryption", value_name = "true|false", action = clap::ArgAction::Set, value_parser = clap::value_parser!(bool))]
    pub(crate) uses_non_exempt_encryption: Option<bool>,
    /// Submit the processed build for TestFlight Beta App Review
    #[arg(long = "submit-beta-review")]
    pub(crate) submit_beta_review: bool,
    /// When App Store Connect rejects a closed marketing version train (HTTP 409), bump the archive's patch CFBundleShortVersionString (e.g. 1.0.2 -> 1.0.3), re-sign the IPA, and retry upload once
    #[arg(long = "auto-bump-closed-train")]
    pub(crate) auto_bump_closed_train: bool,
    /// PEM/DER X.509 signing certificate for Keychain-less signing (local builds; needs --key)
    #[arg(long)]
    pub(crate) cert: Option<PathBuf>,
    /// PEM/DER private key matching --cert (local builds)
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,
    /// Optional intermediate CA certificate chain PEM/DER
    #[arg(long)]
    pub(crate) chain: Option<PathBuf>,
    /// Provisioning profile for embedded `.appex` extension(s) (repeatable)
    #[arg(long = "extension-profile", value_name = "PROFILE")]
    pub(crate) extension_profile: Vec<PathBuf>,
}

macro_rules! deref_build_common {
    ($t:ty) => {
        impl std::ops::Deref for $t {
            type Target = BuildCommonArgs;
            fn deref(&self) -> &BuildCommonArgs {
                &self.common
            }
        }
    };
}
deref_build_common!(BuildCmdArgs);
deref_build_common!(ArchiveCmdArgs);
deref_build_common!(TestflightCmdArgs);

impl BuildCommonArgs {
    fn to_build_args_with_env(&self, json: bool, env_untrusted_pr: Option<&str>) -> BuildArgs {
        BuildArgs {
            repo: self.repo.clone(),
            git_ref: self.git_ref.clone(),
            scheme: self.scheme.clone(),
            platform: self.platform.clone(),
            xcode: self.xcode.clone(),
            team_id: self.team_id.clone(),
            slot: self.slot.clone(),
            trigger: self.trigger.clone(),
            cancel_group: self.cancel_group.clone(),
            out: self.out.clone(),
            url: self.url.clone(),
            token: self.token.clone(),
            ssh: self.ssh.clone(),
            context: self.context.clone(),
            dirty: self.dirty,
            no_wait: self.no_wait,
            dry_run: self.dry_run,
            scan_only: self.scan_only,
            local: self.local,
            remote: self.remote,
            p12_password_env: "XCLOOM_P12_PASSWORD".to_string(),
            fallback_config: self.fallback_config.clone(),
            workspace_root: self.workspace_root.clone(),
            configuration: self.configuration.clone(),
            untrusted_pr: xcloom_core::config::resolve_untrusted_pr(false, env_untrusted_pr),
            locked_packages: self.locked_packages,
            no_warm_slots: self.no_warm_slots,
            remote_cas: self.remote_cas.clone(),
            remote_cas_read_only: self.remote_cas_read_only,
            remote_cas_required: self.remote_cas_required,
            remote_cas_token: self.remote_cas_token.clone(),
            json,
            ..Default::default()
        }
    }

    fn to_build_args(&self, json: bool) -> BuildArgs {
        let env_untrusted = std::env::var("XCLOOM_UNTRUSTED_PR").ok();
        self.to_build_args_with_env(json, env_untrusted.as_deref())
    }
}

impl BuildSigningArgs {
    fn apply(&self, b: &mut BuildArgs) {
        b.p12 = self.p12.clone();
        b.p12_password_env = self.p12_password_env.clone();
        b.p12_password_env_explicit = self.p12_password_env.trim() != "XCLOOM_P12_PASSWORD";
        b.profile = self.profile.clone();
        b.archive_out = self.archive_out.clone();
        b.overwrite = self.overwrite;
        b.build_number = self.build_number.clone();
        b.xcode_archive = self.xcode_archive;
        b.xcode_export = self.xcode_export;
        b.allow_asc_writes = self.allow_asc_writes;
        b.no_upload_symbols = self.no_upload_symbols;
    }
}

impl BuildCmdArgs {
    pub(crate) fn to_build_args_with_env(
        &self,
        json: bool,
        env_untrusted_pr: Option<&str>,
    ) -> BuildArgs {
        let mut b = self.common.to_build_args_with_env(json, env_untrusted_pr);
        b.explain_cache = self.explain_cache;
        b.untrusted_pr =
            xcloom_core::config::resolve_untrusted_pr(self.untrusted_pr, env_untrusted_pr);
        b.engine = self.engine.clone();
        b.cloned_source_packages_dir = self.cloned_source_packages_dir.clone();
        b.p12 = self.signing.p12.clone();
        b.p12_password_env = self.signing.p12_password_env.clone();
        b.p12_password_env_explicit = self.signing.p12_password_env.trim() != "XCLOOM_P12_PASSWORD";
        b.cert = self.signing.cert.clone();
        b.key = self.signing.key.clone();
        b.chain = self.signing.chain.clone();
        b.profile = self.profile.clone();
        b.extension_profile = self.extension_profile.clone();
        b.adhoc_inspect = self.adhoc_inspect;
        b.hot_ready = self.hot_ready;
        b.download_app = self.download_app.clone();
        b.products_dir = self.products_dir.clone();
        b.fresh_vm = self.fresh_vm;
        b.require_clean = self.require_clean;
        b
    }

    pub(crate) fn to_build_args(&self, json: bool) -> BuildArgs {
        let env_untrusted = std::env::var("XCLOOM_UNTRUSTED_PR").ok();
        self.to_build_args_with_env(json, env_untrusted.as_deref())
    }
}

impl ArchiveCmdArgs {
    pub(crate) fn to_build_args(&self, json: bool) -> BuildArgs {
        let mut b = self.common.to_build_args(json);
        self.signing.apply(&mut b);
        b.engine = self.engine.clone();
        b.cloned_source_packages_dir = self.cloned_source_packages_dir.clone();
        b.cert = self.cert.clone();
        b.key = self.key.clone();
        b.chain = self.chain.clone();
        b.extension_profile = self.extension_profile.clone();
        b.adhoc_inspect = self.adhoc_inspect;
        b
    }
}

impl TestflightCmdArgs {
    pub(crate) fn to_build_args(&self, json: bool) -> BuildArgs {
        let mut b = self.common.to_build_args(json);
        self.signing.apply(&mut b);
        b.wait = self.wait;
        b.changelog = self.changelog.clone();
        b.groups = self.groups.clone();
        b.skip_preflight = self.skip_preflight;
        b.uses_non_exempt_encryption = self.uses_non_exempt_encryption;
        b.submit_beta_review = self.submit_beta_review;
        b.auto_bump_closed_train = self.auto_bump_closed_train;
        b.cert = self.cert.clone();
        b.key = self.key.clone();
        b.chain = self.chain.clone();
        b.extension_profile = self.extension_profile.clone();
        b
    }
}

#[derive(Args)]
pub(crate) struct RecordArgs {
    /// Project directory the run belongs to (used for the repo ID, git metadata and .xcloom.json)
    #[arg(long, default_value = ".")]
    pub(crate) repo: String,
    /// Use the token saved with `xcloom login --slot <NAME>` (default: `slot` in .xcloom.json)
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) slot: String,
    /// Kind of run being recorded, e.g. build, archive or testflight
    #[arg(long, default_value = "testflight")]
    pub(crate) mode: String,
    /// Git ref whose commit is recorded with the run
    #[arg(long = "ref", default_value = "HEAD")]
    pub(crate) git_ref: String,
    /// Scheme that was built (default: `scheme` in .xcloom.json)
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) scheme: String,
    /// Name of the machine that did the work
    #[arg(long = "worker-id", default_value = "local-signing-mac")]
    pub(crate) worker_id: String,
    /// 1 if the run succeeded, 0 if it failed
    #[arg(long, default_value_t = 1)]
    pub(crate) ok: i32,
    /// Seconds spent archiving
    #[arg(long = "archive-seconds")]
    pub(crate) archive_seconds: Option<f64>,
    /// Seconds spent exporting the .ipa
    #[arg(long = "export-seconds")]
    pub(crate) export_seconds: Option<f64>,
    /// Seconds spent uploading to App Store Connect
    #[arg(long = "upload-seconds")]
    pub(crate) upload_seconds: Option<f64>,
    /// Total wall-clock seconds of the run
    #[arg(long = "total-seconds")]
    pub(crate) total_seconds: Option<f64>,
    /// Number of compilation-cache hits
    #[arg(long = "cache-hits")]
    pub(crate) cache_hits: Option<i64>,
    /// Number of compilation-cache misses
    #[arg(long = "cache-misses")]
    pub(crate) cache_misses: Option<i64>,
    /// Cache hit rate between 0 and 1 (used when hits/misses are not given)
    #[arg(long = "cache-hit-rate")]
    pub(crate) cache_hit_rate: Option<f64>,
    /// Size of the produced .ipa in bytes
    #[arg(long = "ipa-bytes")]
    pub(crate) ipa_bytes: Option<i64>,
    /// Build number (CFBundleVersion) that was uploaded
    #[arg(long = "build-number", default_value = "", hide_default_value = true)]
    pub(crate) build_number: String,
    /// Free-form label stored with the run
    #[arg(long, default_value = "local-testflight")]
    pub(crate) trigger: String,
    /// Error message to store for a failed run
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) error: String,
    /// Log file whose last 80 lines are attached to the record
    #[arg(long = "log-file", default_value = "", hide_default_value = true)]
    pub(crate) log_file: String,
    /// Print the record that would be sent, then exit without contacting the server
    #[arg(long = "dry-run")]
    pub(crate) dry_run: bool,
    /// Exit 0 even if the record could not be sent (for best-effort use in scripts)
    #[arg(long = "ignore-errors")]
    pub(crate) ignore_errors: bool,
    /// Print the server's response as JSON
    #[arg(long)]
    pub(crate) json: bool,
    #[arg(long, default_value = "", hide_default_value = true, help = RECORD_URL_HELP)]
    pub(crate) url: String,
    #[arg(long, default_value = "", hide_default_value = true, help = RECORD_TOKEN_HELP)]
    pub(crate) token: String,
    /// Reach a self-hosted server on localhost through an SSH tunnel to this host
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) ssh: String,
}

#[derive(Args)]
pub(crate) struct BundleSpmArgs {
    #[arg(long, help = "Path to compiled arm64 Mach-O executable")]
    pub(crate) binary: PathBuf,
    #[arg(long = "out-app", help = "Output .app directory path")]
    pub(crate) out_app: PathBuf,
    #[arg(
        long = "out-ipa",
        help = "Optional output .ipa path to package after signing"
    )]
    pub(crate) out_ipa: Option<PathBuf>,
    /// App name (CFBundleName); defaults to the executable's file name
    #[arg(long = "product-name", default_value = "", hide_default_value = true)]
    pub(crate) product_name: String,
    /// Bundle identifier (CFBundleIdentifier)
    #[arg(long = "bundle-id", default_value = "", hide_default_value = true)]
    pub(crate) bundle_id: String,
    /// Marketing version (CFBundleShortVersionString)
    #[arg(long = "short-version", default_value = "1.0")]
    pub(crate) short_version: String,
    /// Build number (CFBundleVersion)
    #[arg(long = "build-number", default_value = "1")]
    pub(crate) build_number: String,
    /// Minimum iOS version (MinimumOSVersion)
    #[arg(long = "min-os", default_value = "18.0")]
    pub(crate) min_os: String,
    /// SwiftPM resource bundle or directory to copy into the app (repeatable)
    #[arg(long = "resource", visible_alias = "resources")]
    pub(crate) resources: Vec<PathBuf>,
    /// Entitlements plist to embed in the signature
    #[arg(long)]
    pub(crate) entitlements: Option<PathBuf>,
    /// Provisioning profile to embed as embedded.mobileprovision
    #[arg(long)]
    pub(crate) profile: Option<PathBuf>,
    /// Team ID written into the signature
    #[arg(long = "team-id", default_value = "", hide_default_value = true)]
    pub(crate) team_id: String,
    /// Signing certificate (PEM or DER); use with --key
    #[arg(long)]
    pub(crate) cert: Option<PathBuf>,
    /// Private key (PEM or DER) for --cert
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,
    /// PKCS#12 (.p12) file holding the certificate and key
    #[arg(long)]
    pub(crate) p12: Option<PathBuf>,
    /// Name of the environment variable that holds the .p12 password
    #[arg(long = "p12-password-env", default_value = "XCLOOM_P12_PASSWORD")]
    pub(crate) p12_password_env: String,
    /// Intermediate CA certificates (PEM or DER) to include in the signature
    #[arg(long)]
    pub(crate) chain: Option<PathBuf>,
    /// Extracted Apple SDK directory (e.g. iPhoneOS.sdk) to inject canonical DT* Info.plist keys and validate --min-os
    #[arg(long = "sdk")]
    pub(crate) sdk: Option<PathBuf>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

/// `xcloom xray` flags; MCP `xcloom_xray` deserializes its arguments into the same struct.
#[derive(Args, Debug, Clone, Default, serde::Deserialize)]
#[serde(default)]
pub(crate) struct XrayArgs {
    /// The .ipa, .xcarchive or .app to analyze
    pub(crate) target: PathBuf,
    #[arg(
        long,
        help = "Optional baseline .ipa/.xcarchive/.app to compute PR module/symbol/size deltas"
    )]
    pub(crate) baseline: Option<PathBuf>,
    #[arg(
        long,
        help = "Optional Xcode LinkMap.txt path for object-level module & symbol attribution"
    )]
    pub(crate) linkmap: Option<PathBuf>,
    #[arg(
        long = "baseline-linkmap",
        help = "Optional baseline Xcode LinkMap.txt path when passing --baseline"
    )]
    pub(crate) baseline_linkmap: Option<PathBuf>,
    /// dSYM bundle, .xcarchive or DWARF file that names stripped functions and maps them to
    /// modules (repeatable). dSYMs next to the target are used without this flag
    #[arg(long = "dsym", value_name = "PATH")]
    #[serde(alias = "dsyms")]
    pub(crate) dsym: Vec<PathBuf>,
    #[arg(
        long = "trace-order",
        help = "Optional SanitizerCoverage raw PC trace file to resolve runtime cold-start order & 16 KB page delta"
    )]
    pub(crate) trace_order: Option<PathBuf>,
    #[arg(
        long = "emit-order-file",
        help = "Write a linker order file (.order) to this path. Without --trace-order it is a static heuristic (load/initializer sections plus symbol-name guesses such as setup/configure/launch), not a measurement; with --trace-order it follows the measured trace"
    )]
    pub(crate) emit_order_file: Option<PathBuf>,
    #[arg(
        long,
        conflicts_with = "markdown",
        help = "Emit compact totals and top findings instead of the full symbol/asset breakdown (works with both text and --json)"
    )]
    pub(crate) summary: bool,
    #[arg(
        long,
        help = "Emit GitHub-flavored Markdown report (useful for PR comments)"
    )]
    pub(crate) markdown: bool,
    #[arg(
        long,
        help = "Write self-contained interactive HTML Treemap report to this path"
    )]
    pub(crate) html: Option<PathBuf>,
    /// Print the full report as JSON
    #[arg(long)]
    pub(crate) json: bool,
    #[arg(
        long,
        help = "Upload the size breakdown to XCLoom Cloud (PUT /v1/builds/:build_id/xray)"
    )]
    pub(crate) upload: bool,
    #[arg(
        long = "build-id",
        help = "Remote build ID to attach the uploaded X-Ray report to (defaults to XCLOOM_BUILD_ID)"
    )]
    pub(crate) build_id: Option<String>,
    #[arg(long, help = "Optional XCLoom Cloud server URL override for --upload")]
    pub(crate) url: Option<String>,
    #[arg(
        long,
        help = "Optional bearer token override for --upload (defaults to XCLOOM_TOKEN or saved login)"
    )]
    pub(crate) token: Option<String>,
    #[arg(
        long = "base-branch",
        help = "Base branch name to diff against when uploading (defaults to GITHUB_BASE_REF or repo default)"
    )]
    pub(crate) base_branch: Option<String>,
}

#[derive(Args)]
pub(crate) struct OrderProfileArgs {
    #[arg(long, help = "Target .ipa, .xcarchive, .app, .dSYM, or Mach-O binary")]
    pub(crate) binary: Option<PathBuf>,
    #[arg(
        long = "trace-offsets",
        help = "Raw SanitizerCoverage PC trace file (`XCLOOM_ORDER_OUT`)"
    )]
    pub(crate) trace_offsets: Option<PathBuf>,
    #[arg(
        long = "emit-probe",
        help = "Write self-contained C SanitizerCoverage runtime probe (`xcloom_order_probe.c`) to this path"
    )]
    pub(crate) emit_probe: Option<PathBuf>,
    #[arg(
        long = "print-flags",
        help = "Print Swift/Clang SanitizerCoverage & linker `-order_file` flags"
    )]
    pub(crate) print_flags: bool,
    #[arg(
        long,
        help = "Live sampling target (no full rebuild): running PID or executable path (macOS `/usr/bin/sample`)"
    )]
    pub(crate) sample: Option<String>,
    #[arg(
        long = "sample-file",
        help = "Parse an existing `/usr/bin/sample` text file against `--binary`"
    )]
    pub(crate) sample_file: Option<PathBuf>,
    #[arg(
        long = "duration-secs",
        default_value_t = 2.0,
        help = "Sampling duration in seconds for `--sample`"
    )]
    pub(crate) duration_secs: f64,
    #[arg(
        long = "out",
        help = "Write resolved startup `.order` file to this path"
    )]
    pub(crate) out: Option<PathBuf>,
    #[arg(
        long,
        help = "Verify a linker order file with alternating ABBA cold-launch page-in measurement and Mach-O LC_SYMTAB packing checks"
    )]
    pub(crate) verify: bool,
    #[arg(
        long,
        value_name = "PATH",
        help = "Baseline Mach-O executable or .app bundle for `--verify` (falls back to `--binary`)"
    )]
    pub(crate) app: Option<PathBuf>,
    #[arg(
        long = "ordered-app",
        value_name = "PATH",
        help = "Ordered Mach-O executable or .app bundle linked with `-order_file` for `--verify`"
    )]
    pub(crate) ordered_app: Option<PathBuf>,
    #[arg(
        long,
        value_name = "PATH",
        help = "Xcode LinkMap.txt path for per-Pod/SwiftPM/static-lib cold-launch contribution leaderboard"
    )]
    pub(crate) linkmap: Option<PathBuf>,
    #[arg(
        long = "order-file",
        value_name = "PATH",
        help = "Existing linker `.order` file to verify with `--verify` or score against `--linkmap`"
    )]
    pub(crate) order_file: Option<PathBuf>,
    #[arg(
        long,
        default_value_t = 4,
        help = "Number of alternating ABBA launch pairs for `--verify`"
    )]
    pub(crate) rounds: usize,
    #[arg(
        long,
        value_name = "UDID",
        help = "Explicit already-booted iOS Simulator UUID for live `.app` A/B verification with `--verify`"
    )]
    pub(crate) udid: Option<String>,
    #[arg(
        long = "out-md",
        value_name = "FILE",
        help = "Write the Markdown verification or LinkMap leaderboard report to this file"
    )]
    pub(crate) out_md: Option<PathBuf>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SymbolicateArgs {
    #[arg(
        long = "dsym",
        help = "Path to .xcarchive, dSYMs directory, .dSYM bundle, or DWARF binary (optional for --crash: auto-discovers UUID-matched dSYMs when omitted)"
    )]
    pub(crate) dsym: Option<PathBuf>,
    #[arg(
        long,
        help = "Apple .ips crash report file (JSON-header + JSON-body or raw JSON)"
    )]
    pub(crate) crash: Option<PathBuf>,
    #[arg(
        long,
        help = "Single runtime address (e.g. 0x10004a2bc) when not passing --crash"
    )]
    pub(crate) addr: Option<String>,
    #[arg(
        long,
        value_delimiter = ',',
        help = "Comma-separated batch of runtime addresses to symbolicate in parallel"
    )]
    pub(crate) addrs: Vec<String>,
    #[arg(
        long = "load-addr",
        default_value = "0x100000000",
        help = "Runtime image load base address"
    )]
    pub(crate) load_addr: String,
    #[arg(long, help = "Optional binary image name filter")]
    pub(crate) image: Option<String>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[cfg(feature = "linux-cross")]
#[derive(Args)]
pub(crate) struct LinuxBuildArgs {
    #[arg(
        long,
        default_value = ".",
        help = "Path to repository root, Package.swift, or .xcodeproj"
    )]
    pub(crate) repo: PathBuf,
    #[arg(long, default_value = "./App.ipa", help = "Output .ipa file path")]
    pub(crate) out: PathBuf,
    #[arg(long = "sdk", help = "Path to extracted iPhoneOS.sdk directory")]
    pub(crate) sdk: Option<PathBuf>,
    #[arg(long = "swift-sdk", help = "Installed SE-0387 Swift SDK ID")]
    pub(crate) swift_sdk: Option<String>,
    #[arg(long, help = "Scheme or target name override")]
    pub(crate) scheme: Option<String>,
    /// Build configuration (Debug or Release)
    #[arg(long, default_value = "Release")]
    pub(crate) configuration: String,
    /// Minimum iOS version to compile for (default: from the project)
    #[arg(long = "deployment-target")]
    pub(crate) deployment_target: Option<String>,
    /// Override the bundle identifier
    #[arg(long = "bundle-id")]
    pub(crate) bundle_id: Option<String>,
    /// Override the marketing version (CFBundleShortVersionString)
    #[arg(long = "short-version")]
    pub(crate) short_version: Option<String>,
    /// Override the build number (CFBundleVersion)
    #[arg(long = "build-number")]
    pub(crate) build_number: Option<String>,
    /// Directory for intermediate build files (default: a temporary directory)
    #[arg(long = "work-dir")]
    pub(crate) work_dir: Option<PathBuf>,
    /// Directory that caches compiled object files between runs
    #[arg(long = "object-cache-dir")]
    pub(crate) object_cache_dir: Option<PathBuf>,
    /// Provisioning profile to embed
    #[arg(long)]
    pub(crate) profile: Option<PathBuf>,
    /// Entitlements plist to embed in the signature
    #[arg(long)]
    pub(crate) entitlements: Option<PathBuf>,
    /// Team ID written into the signature
    #[arg(long = "team-id", default_value = "", hide_default_value = true)]
    pub(crate) team_id: String,
    /// Signing certificate (PEM or DER); use with --key
    #[arg(long)]
    pub(crate) cert: Option<PathBuf>,
    /// Private key (PEM or DER) for --cert
    #[arg(long)]
    pub(crate) key: Option<PathBuf>,
    /// PKCS#12 (.p12) file holding the certificate and key
    #[arg(long)]
    pub(crate) p12: Option<PathBuf>,
    /// Name of the environment variable that holds the .p12 password
    #[arg(long = "p12-password-env", default_value = "XCLOOM_P12_PASSWORD")]
    pub(crate) p12_password_env: String,
    /// Intermediate CA certificates (PEM or DER) to include in the signature
    #[arg(long)]
    pub(crate) chain: Option<PathBuf>,
    #[arg(
        long,
        help = "Treat the repository as untrusted: never run Package.swift or macros on the host, confine compiler/linker flag paths, and run every compiler/linker step in the OS sandbox"
    )]
    pub(crate) untrusted: bool,
    #[arg(
        long,
        default_value = "auto",
        help = "OS sandbox for compiler/linker steps: auto (required for --untrusted), required, off (trusted only)"
    )]
    pub(crate) sandbox: String,
    #[arg(
        long = "allow-unsupported",
        value_delimiter = ',',
        help = "Build anyway, leaving out these unsupported input categories (e.g. run-script,interface-builder,asset-catalog)"
    )]
    pub(crate) allow_unsupported: Vec<String>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone)]
pub(crate) struct CacheWhyArgs {
    /// Optional Xcode target name to scope the attribution report to
    pub(crate) target: Option<String>,
    /// Repository or worktree directory whose latest local build to inspect
    #[arg(long, default_value = ".")]
    pub(crate) repo: PathBuf,
    /// Optional path to a specific xcodebuild.log to analyze read-only against the shared repo ledger
    #[arg(long)]
    pub(crate) log: Option<PathBuf>,
    /// Optional local cache root directory (overrides XCLOOM_LOCAL_CACHE_DIR, XCLOOM_CACHE_DIR, and ~/.cache/xcloom)
    #[arg(long = "cache-dir")]
    pub(crate) cache_dir: Option<PathBuf>,
}

#[cfg(feature = "linux-cross")]
#[derive(Subcommand)]
pub(crate) enum SdkSub {
    /// Extract the iPhoneOS, iPhoneSimulator and MacOSX SDKs from an Xcode.xip (works on Linux)
    ExtractXip {
        /// Path to the downloaded Xcode .xip
        xip: PathBuf,
        /// Directory to extract the SDKs into
        #[arg(long = "out", default_value = "./apple-sdks")]
        out: PathBuf,
        /// Minimum iOS version for the generated Swift SDK bundle (default: the SDK's own default)
        #[arg(
            long = "deployment-target",
            default_value = "",
            hide_default_value = true
        )]
        deployment_target: String,
        #[arg(
            long = "no-swift-sdk",
            help = "Only extract the SDKs; do not also create a Swift SDK bundle (.artifactbundle)"
        )]
        no_swift_sdk: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum CarSub {
    /// Compile asset catalogs (.xcassets) into Assets.car plus the loose AppIcon PNGs
    Compile {
        #[arg(required = true, num_args = 1.., help = "Input .xcassets directory path(s)")]
        xcassets: Vec<PathBuf>,
        #[arg(
            long = "out",
            default_value = ".",
            help = "Output directory for Assets.car and loose AppIcon PNGs"
        )]
        out: PathBuf,
        #[arg(
            long,
            default_value = "ios",
            help = "Target platform: ios, macos, watchos, tvos, visionos"
        )]
        platform: String,
        #[arg(long = "app-icon", help = "Optional explicit AppIcon set name")]
        app_icon: Option<String>,
        #[arg(
            long = "include-all-app-icons",
            help = "Compile every .appiconset in the catalogs as alternate icons (matches actool --include-all-app-icons)"
        )]
        include_all_app_icons: bool,
        #[arg(
            long = "alternate-app-icon",
            value_name = "NAME",
            help = "Alternate .appiconset name to compile into CFBundleAlternateIcons (repeatable)"
        )]
        alternate_app_icons: Vec<String>,
        /// Minimum OS version the compiled catalog targets
        #[arg(long = "min-deployment-target", default_value = "17.0")]
        min_deployment_target: String,
        #[arg(
            long = "allow-unsupported",
            help = "Build Assets.car even if some entries cannot be reproduced (they are listed and left out or emitted best-effort)"
        )]
        allow_unsupported: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// List the images, colors and data in an Assets.car and find duplicated images
    Inspect {
        /// Path to the Assets.car file
        car_path: PathBuf,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
}
