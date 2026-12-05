//! iOS Simulator (`xcloom sim`) CLI argument types.

use super::{MacosUiSub, SimTarget};
use clap::{Args, Subcommand};
use std::path::PathBuf;
use xcloom_sim::display::SimDisplayTarget;

#[derive(Args, Clone, Debug, Default)]
pub(crate) struct SimSlimFlags {
    /// App `.app` bundle or project directory to analyze for app-aware simulator slimming
    #[arg(long = "for", value_name = "APP_OR_REPO")]
    pub(crate) for_path: Option<PathBuf>,
    /// JSON profile file overriding kept/disabled slim categories and daemons
    #[arg(long = "profile", value_name = "JSON_FILE")]
    pub(crate) profile: Option<PathBuf>,
    /// Comma-separated slim categories to keep running (repeatable)
    #[arg(long = "keep-category", value_name = "CSV")]
    pub(crate) keep_category: Vec<String>,
    /// Comma-separated slim categories to disable (repeatable)
    #[arg(long = "disable-category", value_name = "CSV")]
    pub(crate) disable_category: Vec<String>,
    /// Comma-separated daemon labels to keep running (repeatable)
    #[arg(long = "keep", value_name = "DAEMON_CSV")]
    pub(crate) keep: Vec<String>,
}

#[derive(Args)]
pub(crate) struct SimLeaseArgs {
    /// Simulator device type or family to lease (default: "iPhone"; prefers latest iOS runtime and stock Apple models; also accepts "iphone-pro", "iphone-duo", "ipad", exact name, or UDID)
    #[arg(long = "device-type", default_value = "iPhone")]
    pub(crate) device_type: String,
    /// Optional runtime filter (e.g. "27.3", "iOS.27.3", "27", or "latest")
    #[arg(long, value_name = "RUNTIME")]
    pub(crate) runtime: Option<String>,
    /// Optional minimum OS version floor (e.g. "27.0", "27.3")
    #[arg(long = "min-os", value_name = "VERSION")]
    pub(crate) min_os: Option<String>,
    #[arg(
        long = "owner-pid",
        help = "Process whose exit ends the lease (default: the parent of this CLI, e.g. your shell or agent)"
    )]
    pub(crate) owner_pid: Option<u32>,
    #[arg(
        long = "ttl-only",
        conflicts_with = "owner_pid",
        help = "Lease is governed by --ttl-secs only (no owner process)"
    )]
    pub(crate) ttl_only: bool,
    /// Lease lifetime in seconds (default: 900 on acquire; omitted on --renew preserves existing TTL)
    #[arg(long = "ttl-secs")]
    pub(crate) ttl_secs: Option<u64>,
    #[arg(
        long,
        help = "Allow leasing a simulator someone else already booted; XCLoom never shuts an adopted device down"
    )]
    pub(crate) adopt: bool,
    #[arg(long = "stock", help = "Boot without background daemon slimming")]
    pub(crate) stock: bool,
    #[command(flatten)]
    pub(crate) slim_flags: SimSlimFlags,
    #[arg(
        long = "wait-secs",
        default_value_t = 60,
        help = "Wait up to N seconds with bounded backoff when the pool or cold-boot gate is busy (default: 60; pass 0 to fail immediately)"
    )]
    pub(crate) wait_secs: u64,
    #[arg(
        long,
        help = "List lease records with their state (read-only: never reaps or shuts down)"
    )]
    pub(crate) list: bool,
    #[arg(long, help = "Renew existing lease for this UDID")]
    pub(crate) renew: Option<String>,
    #[arg(long, help = "Release existing lease for this UDID")]
    pub(crate) release: Option<String>,
    #[arg(
        long = "no-shutdown",
        help = "Keep simulator running when releasing lease (devices XCLoom did not boot are never shut down)"
    )]
    pub(crate) no_shutdown: bool,
    #[arg(
        long,
        requires = "release",
        help = "With --release: remove a lease you do not hold when its simulator is already shut down (a TTL-only lease whose token is lost). Refused while the simulator runs"
    )]
    pub(crate) force: bool,
    #[arg(
        long = "lease-token",
        value_name = "TOKEN",
        help = "Token of a lease you hold (`token` from `sim lease --json`; default: XCLOOM_SIM_LEASE_TOKEN). Required to --renew or --release a TTL-only lease; on acquire, renews your lease in place"
    )]
    pub(crate) lease_token: Option<String>,
    #[arg(
        long = "reap-once",
        help = "Explicit reaper sweep: drop expired/orphaned leases, shutting down only devices XCLoom booted"
    )]
    pub(crate) reap_once: bool,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimExplainArgs {
    /// App `.app` bundle or project directory to analyze
    #[arg(long = "for", value_name = "APP_OR_REPO")]
    pub(crate) for_path: PathBuf,
    /// JSON profile file overriding kept/disabled slim categories and daemons
    #[arg(long = "profile", value_name = "JSON_FILE")]
    pub(crate) profile: Option<PathBuf>,
    /// Comma-separated slim categories to keep running (repeatable)
    #[arg(long = "keep-category", value_name = "CSV")]
    pub(crate) keep_category: Vec<String>,
    /// Comma-separated slim categories to disable (repeatable)
    #[arg(long = "disable-category", value_name = "CSV")]
    pub(crate) disable_category: Vec<String>,
    /// Comma-separated daemon labels to keep running (repeatable)
    #[arg(long = "keep", value_name = "DAEMON_CSV")]
    pub(crate) keep: Vec<String>,
    /// Print the app-aware slim plan as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimAssertArgs {
    /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    #[arg(
        long,
        help = "Optional CoreSimulator display (`primary` / `cover` | `primary-1` / `inner`)"
    )]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Assert that a selector exists in the live accessibility tree (repeatable)
    #[arg(long)]
    pub(crate) exists: Vec<String>,
    /// Assert that a selector does NOT exist in the live accessibility tree (repeatable)
    #[arg(long = "not-exists")]
    pub(crate) not_exists: Vec<String>,
    /// Assert that an element at least partly on screen has a label or value containing this substring; text scrolled out of view does not count (repeatable)
    #[arg(long = "text-contains")]
    pub(crate) text_contains: Vec<String>,
    /// Assert no text is drawn cut with an ellipsis (OCR of a screenshot against the
    /// accessibility labels) and nothing runs past the screen edge. Fails closed (not checked,
    /// exit 1) when no text could be read; texts OCR could not match are listed as unchecked
    #[arg(long = "no-truncation")]
    pub(crate) no_truncation: bool,
    /// With --no-truncation: any on-screen text OCR could not match to its label makes the
    /// check not checked (exit 1) instead of a pass that lists it
    #[arg(long = "strict-coverage", requires = "no_truncation")]
    pub(crate) strict_coverage: bool,
    /// Assert zero recent simulator crash reports
    #[arg(long = "no-crashes")]
    pub(crate) no_crashes: bool,
    /// Assert zero recent OSLog error/fault messages
    #[arg(long = "no-error-logs")]
    pub(crate) no_error_logs: bool,
    /// Optional app name or bundle ID used to filter crashes and logs
    #[arg(long)]
    pub(crate) app: Option<String>,
    /// Optional process name used to filter OSLog error checks
    #[arg(long)]
    pub(crate) process: Option<String>,
    /// Optional .dSYM path used to symbolicate any detected crash reports
    #[arg(long)]
    pub(crate) dsym: Option<PathBuf>,
    /// Lookback window in seconds for --no-crashes and --no-error-logs
    #[arg(long = "last-secs", default_value_t = 30)]
    pub(crate) last_secs: u64,
    /// Include private UIKit/AppKit system chrome nodes during tree evaluation
    #[arg(long = "include-private-views")]
    pub(crate) include_private_views: bool,
    /// For --exists: when a selector matches several usable elements, take the first (controls first, then
    /// tree order) instead of failing with `ambiguous_selector`; the same as `#1`
    #[arg(long)]
    pub(crate) first: bool,
    /// Print the assertion report as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimTapArgs {
    /// Element (@eN, id:..., label:..., label~:..., [focused]) or x,y point
    pub(crate) target: String,
    /// When the selector matches several usable elements, take the first (controls first, then
    /// tree order) instead of failing with `ambiguous_selector`; the same as `#1`
    #[arg(long)]
    pub(crate) first: bool,

    #[command(flatten)]
    pub(crate) sim: SimTarget,
    /// Optional CoreSimulator display (`primary` / `cover` | `primary-1` / `inner`)
    #[arg(long)]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Fail (non-zero exit) when the screen shows no visible change within MS milliseconds after the tap (default 3000)
    #[arg(
        long = "wait-change",
        value_name = "MS",
        num_args = 0..=1,
        default_missing_value = "3000"
    )]
    pub(crate) wait_change: Option<u64>,
    /// Also report frame hitches, memory, recent error logs and crashes after the action
    #[arg(long)]
    pub(crate) telemetry: bool,
    /// Print the UI tree after the action
    #[arg(long = "return-tree")]
    pub(crate) return_tree: bool,
    /// Return the post-action settled `@eN` snapshot and semantic delta via the resident daemon
    #[arg(long = "after-snapshot")]
    pub(crate) after_snapshot: bool,
    /// Screen settle strategy (`none`, `first_change`, or `stable`)
    #[arg(long)]
    pub(crate) settle: Option<String>,
    /// dSYM used to symbolicate crashes found after the action
    #[arg(long)]
    pub(crate) dsym: Option<PathBuf>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimTypeArgs {
    /// Text to type
    pub(crate) text: String,
    /// Element to type into (default: the focused field)
    #[arg(long)]
    pub(crate) target: Option<String>,
    /// When the selector matches several usable elements, take the first (controls first, then
    /// tree order) instead of failing with `ambiguous_selector`; the same as `#1`
    #[arg(long)]
    pub(crate) first: bool,

    #[command(flatten)]
    pub(crate) sim: SimTarget,
    /// Optional CoreSimulator display (`primary` / `cover` | `primary-1` / `inner`)
    #[arg(long)]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Also report frame hitches, memory, recent error logs and crashes after the action
    #[arg(long)]
    pub(crate) telemetry: bool,
    /// Print the UI tree after the action
    #[arg(long = "return-tree")]
    pub(crate) return_tree: bool,
    /// Return the post-action settled `@eN` snapshot and semantic delta via the resident daemon
    #[arg(long = "after-snapshot")]
    pub(crate) after_snapshot: bool,
    /// dSYM used to symbolicate crashes found after the action
    #[arg(long)]
    pub(crate) dsym: Option<PathBuf>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimSwipeArgs {
    /// up, down, left or right
    pub(crate) direction: String,
    /// Swipe length in points
    #[arg(long, default_value_t = 280.0)]
    pub(crate) distance: f64,
    /// Swipe duration in seconds (default 0.35, range 0.02..=10.0)
    #[arg(long)]
    pub(crate) duration: Option<f64>,
    /// Screen settle strategy (`none`, `first_change`, or `stable`; default `stable`)
    #[arg(long)]
    pub(crate) settle: Option<String>,
    #[command(flatten)]
    pub(crate) sim: SimTarget,
    /// Optional CoreSimulator display (`primary` / `cover` | `primary-1` / `inner`)
    #[arg(long)]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Also report frame hitches, memory, recent error logs and crashes after the action
    #[arg(long)]
    pub(crate) telemetry: bool,
    /// Print the UI tree after the action
    #[arg(long = "return-tree")]
    pub(crate) return_tree: bool,
    /// Return the post-action settled `@eN` snapshot and semantic delta via the resident daemon
    #[arg(long = "after-snapshot")]
    pub(crate) after_snapshot: bool,
    /// dSYM used to symbolicate crashes found after the action
    #[arg(long)]
    pub(crate) dsym: Option<PathBuf>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimDragArgs {
    /// Start coordinate in points (`X,Y`, e.g. `200,720`)
    #[arg(long, value_name = "X,Y")]
    pub(crate) from: String,
    /// End coordinate in points (`X,Y`, e.g. `200,260`)
    #[arg(long, value_name = "X,Y")]
    pub(crate) to: String,
    /// Optional intermediate waypoint(s) in points (`X,Y`, repeatable)
    #[arg(long, value_name = "X,Y")]
    pub(crate) via: Vec<String>,
    /// Drag duration in seconds (default 0.4, range 0.02..=10.0)
    #[arg(long, default_value_t = 0.4)]
    pub(crate) duration: f64,
    /// Total interpolated move steps (optional, range 2..=240; e.g. 50 for smooth 60fps capture)
    #[arg(long)]
    pub(crate) steps: Option<usize>,
    /// Screen settle strategy (`none`, `first_change`, or `stable`; default `none`, or `stable` with `--after-snapshot`)
    #[arg(long)]
    pub(crate) settle: Option<String>,
    #[command(flatten)]
    pub(crate) sim: SimTarget,
    /// Optional CoreSimulator display (`primary` / `cover` | `primary-1` / `inner`)
    #[arg(long)]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Return the post-action settled `@eN` snapshot and semantic delta via the resident daemon
    #[arg(long = "after-snapshot")]
    pub(crate) after_snapshot: bool,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimKeyArgs {
    /// Key name or HID usage code
    pub(crate) key: String,
    #[command(flatten)]
    pub(crate) sim: SimTarget,
    /// Also report frame hitches, memory, recent error logs and crashes after the action
    #[arg(long)]
    pub(crate) telemetry: bool,
    /// Print the UI tree after the action
    #[arg(long = "return-tree")]
    pub(crate) return_tree: bool,
    /// dSYM used to symbolicate crashes found after the action
    #[arg(long)]
    pub(crate) dsym: Option<PathBuf>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimButtonArgs {
    /// Button name
    pub(crate) button: String,
    #[command(flatten)]
    pub(crate) sim: SimTarget,
    /// Also report frame hitches, memory, recent error logs and crashes after the action
    #[arg(long)]
    pub(crate) telemetry: bool,
    /// Print the UI tree after the action
    #[arg(long = "return-tree")]
    pub(crate) return_tree: bool,
    /// dSYM used to symbolicate crashes found after the action
    #[arg(long)]
    pub(crate) dsym: Option<PathBuf>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimLaunchArgs {
    /// Bundle identifier of the app to launch
    pub(crate) bundle_id: String,
    /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    /// Inject the opt-in open-source debug view-hierarchy inspector dylib (Simulator Debug builds)
    #[arg(long)]
    pub(crate) inspect: bool,
    /// Optional localhost port for the debug view inspector (0 = ephemeral)
    #[arg(long = "inspect-port")]
    pub(crate) inspect_port: Option<u16>,
    /// Also report frame hitches, memory, recent error logs and crashes after the action
    #[arg(long)]
    pub(crate) telemetry: bool,
    /// Print the UI tree after the action
    #[arg(long = "return-tree")]
    pub(crate) return_tree: bool,
    /// dSYM used to symbolicate crashes found after the action
    #[arg(long)]
    pub(crate) dsym: Option<PathBuf>,
    /// Override app locale on launch via `-AppleLanguages` and `-AppleLocale` (e.g. `zh_CN`, `en_US`, `ja_JP`)
    #[arg(long, value_name = "LOCALE")]
    pub(crate) locale: Option<String>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
    /// Arguments passed to the app
    #[arg(trailing_var_arg = true)]
    pub(crate) args: Vec<String>,
}

#[derive(Args)]
pub(crate) struct SimDaemonCmd {
    #[command(subcommand)]
    pub(crate) sub: SimDaemonSub,
}

#[derive(Args)]
pub(crate) struct SimLocationCmd {
    #[command(subcommand)]
    pub(crate) sub: SimLocationSub,
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum SimLocationSub {
    /// Pin the simulator's CoreLocation coordinates (`<lat>,<lon>`)
    Set {
        /// Coordinates in `lat,lon` form (e.g. `37.7749,-122.4194`)
        #[arg(allow_hyphen_values = true)]
        coords: String,
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Replay a GPX or JSON GPS route onto a booted simulator (clears location automatically on exit unless `--keep` is set)
    Route {
        /// Path to a `.gpx` or `.json` route file
        file: PathBuf,
        /// Optional travel speed in meters/second for linear interpolation between waypoints (e.g. `1.4` walking)
        #[arg(long = "speed-mps")]
        speed_mps: Option<f64>,
        /// Delay between waypoint updates in milliseconds
        #[arg(long = "interval-ms", default_value_t = 500)]
        interval_ms: u64,
        /// Leave the final simulated coordinate active instead of clearing location on exit
        #[arg(long)]
        keep: bool,
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Clear simulated GPS coordinates and remove the host dirty-location marker
    Clear {
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
pub(crate) struct SimPrivacyArgs {
    /// Permission action: `grant`, `revoke`, or `reset`
    pub(crate) action: String,
    /// CoreSimulator privacy service (`all`, `location`, `location-always`, `photos`, `photos-add`, `contacts`, `contacts-limited`, `calendar`, `reminders`, `microphone`, `motion`, `media-library`, `siri`)
    pub(crate) service: String,
    /// Target app bundle identifier (required for `grant` and `revoke`; optional for `reset`)
    #[arg(long = "bundle-id")]
    pub(crate) bundle_id: Option<String>,
    /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimLocaleArgs {
    /// Target locale identifier (e.g. `en_US`, `en_GB`, `zh_CN`, `ja_JP`, `de_DE`)
    #[arg(long)]
    pub(crate) locale: String,
    /// Optional 2-letter ISO region override (e.g. `US`, `GB`, `JP`, `DE`)
    #[arg(long)]
    pub(crate) region: Option<String>,
    /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimCaptureArgs {
    /// Path to a JSON batch capture manifest describing named screenshots
    pub(crate) manifest: PathBuf,
    /// Optional `.app` bundle override to install once before capturing shots
    #[arg(long, value_name = "APP")]
    pub(crate) app: Option<PathBuf>,
    /// Optional bundle identifier override for launching shots
    #[arg(long = "bundle-id", value_name = "BUNDLE_ID")]
    pub(crate) bundle_id: Option<String>,
    /// Device model or family to lease when `--udid` is omitted (default: manifest `device_type` or `"iPhone"`)
    #[arg(long = "device-type")]
    pub(crate) device_type: Option<String>,
    /// Optional runtime filter for auto-leasing (e.g. `27.3`, `latest`)
    #[arg(long)]
    pub(crate) runtime: Option<String>,
    /// Optional minimum OS version floor for auto-leasing (e.g. `27.0`)
    #[arg(long = "min-os")]
    pub(crate) min_os: Option<String>,
    /// Boot the leased simulator in `--stock` mode (skip daemon slimming)
    #[arg(long)]
    pub(crate) stock: bool,
    /// Use an already-booted simulator UUID instead of acquiring and releasing an automatic lease
    #[arg(long)]
    pub(crate) udid: Option<String>,
    /// Override output directory for relative shot paths in the manifest
    #[arg(long = "out-dir", value_name = "DIR")]
    pub(crate) out_dir: Option<PathBuf>,
    /// Seconds to wait when the simulator pool is busy during auto-leasing (default: 60)
    #[arg(long = "wait-secs", default_value_t = 60)]
    pub(crate) wait_secs: u64,
    /// Lease TTL in seconds when auto-leasing (default: 900)
    #[arg(long = "ttl-secs", default_value_t = 900)]
    pub(crate) ttl_secs: u64,
    /// Print the batch capture report as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimListArgs {
    /// Only list booted simulators
    #[arg(long, conflicts_with = "shutdown")]
    pub(crate) booted: bool,
    /// Only list shut-down simulators
    #[arg(long, conflicts_with = "booted")]
    pub(crate) shutdown: bool,
    /// Filter by runtime version or prefix (e.g. `27.3`, `iOS.27.3`, `27`)
    #[arg(long)]
    pub(crate) runtime: Option<String>,
    /// Filter by device name or device type substring (e.g. `iPhone 18`, `Duo`, `iPad`)
    #[arg(long = "device-type")]
    pub(crate) device_type: Option<String>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimBootArgs {
    /// Simulator UDID or name (default: XCLoom picks one)
    #[arg(default_value = "", hide_default_value = true)]
    pub(crate) udid: String,
    #[arg(long = "stock", help = "Skip background daemon slimming")]
    pub(crate) stock: bool,
    #[command(flatten)]
    pub(crate) slim_flags: SimSlimFlags,
    /// Print the boot and daemon-slimming report as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimUiArgs {
    /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    /// light or dark
    #[arg(long, value_name = "light|dark", value_parser = parse_appearance_arg)]
    pub(crate) appearance: Option<String>,
    /// Preferred text size: extra-small .. extra-extra-extra-large, accessibility-medium .. accessibility-extra-extra-extra-large, or a short form (xs, l, xxxl, ax-xxxl, default)
    #[arg(long = "content-size", value_name = "SIZE", value_parser = parse_content_size_arg)]
    pub(crate) content_size: Option<String>,
    /// Turn Increase Contrast on or off
    #[arg(long = "increase-contrast", value_name = "on|off", value_parser = parse_on_off)]
    pub(crate) increase_contrast: Option<bool>,
    /// Set global simulator locale via `.GlobalPreferences` (`AppleLanguages` / `AppleLocale`, e.g. `zh_CN`, `en_US`)
    #[arg(long, value_name = "LOCALE")]
    pub(crate) locale: Option<String>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimCalibrateArgs {
    /// Simulator UDID or name (default: the one booted simulator)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    /// Display to calibrate (`primary`, `primary-1`, aliases, or a screen ID)
    #[arg(long)]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Orientations to measure, comma-separated, or `all` (default: the current one)
    #[arg(long = "orientation", value_name = "ORIENTATION")]
    pub(crate) orientations: Vec<String>,
    /// Probe app bundle ID
    #[arg(long = "bundle-id")]
    pub(crate) bundle_id: Option<String>,
    /// Measure without writing records
    #[arg(long = "dry-run")]
    pub(crate) dry_run: bool,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("unfold_target").args(["duo_both", "display", "duo_display"]).multiple(true)))]
pub(crate) struct SimScreenshotArgs {
    /// Output PNG path (or pass `--output <PATH>`)
    pub(crate) out: Option<PathBuf>,
    /// Output PNG path (alias for positional `<OUT>`)
    #[arg(
        short = 'o',
        long = "output",
        alias = "out",
        hide = true,
        value_name = "PATH"
    )]
    pub(crate) output_flag: Option<PathBuf>,
    /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    #[arg(
        long,
        help = "Target CoreSimulator display (`primary`/`cover` | `primary-1`/`inner` on `iPhone Duo`)"
    )]
    pub(crate) display: Option<SimDisplayTarget>,
    #[arg(
        long = "duo-display",
        value_name = "inner|cover|both",
        value_parser = ["inner", "cover", "both"],
        help = "Explicit `iPhone Duo` display mode (`inner`, `cover`, or `both`); aligns with `--display` and `--duo-both`"
    )]
    pub(crate) duo_display: Option<String>,
    #[arg(
        long = "duo-both",
        help = "Capture both `iPhone Duo` displays: `<out>` (`primary` cover) + `<stem>.inner.png` (or `--inner-out`) (`primary-1` inner)"
    )]
    pub(crate) duo_both: bool,
    /// Custom output PNG path for the `iPhone Duo` inner display when `--duo-both` or `--duo-display both` is set (default: `<stem>.inner.png`)
    #[arg(long = "inner-out", value_name = "PATH")]
    pub(crate) inner_out: Option<PathBuf>,
    #[arg(
        long = "auto-unfold",
        requires = "unfold_target",
        help = "With `--duo-both`, `--duo-display inner|both`, or `--display inner`, headlessly unfold to 180 deg before capturing `primary-1` and fold back to 0 deg"
    )]
    pub(crate) auto_unfold: bool,
    /// Install this .app first (and launch it when --launch is omitted)
    #[arg(long, value_name = "APP")]
    pub(crate) install: Option<PathBuf>,
    /// Uninstall the app bundle ID extracted from `--install <APP>/Info.plist` before reinstalling to wipe stale sandbox state
    #[arg(long = "clean-install")]
    pub(crate) clean_install: bool,
    /// Terminate and launch this bundle id before the capture (pass `auto` with `--install <APP>` to resolve CFBundleIdentifier from Info.plist)
    #[arg(long, value_name = "BUNDLE_ID")]
    pub(crate) launch: Option<String>,
    /// Terminate any running instance of the target bundle ID before installing (when `--install` is set) and before launching so running binaries are not replaced in-place; also automatic with `--launch-arg` or `--clean-install`
    #[arg(long = "terminate-first")]
    pub(crate) terminate_first: bool,
    /// Argument passed to the launched app (repeatable, e.g. `--launch-arg=-tab`)
    #[arg(long = "launch-arg", value_name = "ARG", allow_hyphen_values = true)]
    pub(crate) launch_args: Vec<String>,
    /// Override app locale on launch via `-AppleLanguages` and `-AppleLocale` (e.g. `zh_CN`, `en_US`, `ja_JP`)
    #[arg(long, value_name = "LOCALE")]
    pub(crate) locale: Option<String>,
    /// Wait for this accessibility selector before settling pixels (e.g. `label~:Settings`, `id:home_tab`)
    #[arg(long = "wait-for", value_name = "SELECTOR")]
    pub(crate) wait_for: Option<String>,
    /// Minimum time, in ms, to wait after `--launch` before frame stability may complete
    #[arg(long = "min-wait-ms", value_name = "MS")]
    pub(crate) min_wait_ms: Option<u64>,
    /// Show the fixed 9:41 status bar (full signal, full battery without the charging bolt) in the capture (cleared afterwards unless --persist-ui)
    #[arg(long = "status-bar")]
    pub(crate) status_bar: bool,
    /// Set light or dark appearance before the launch and capture (put back afterwards unless --persist-ui)
    #[arg(long, value_name = "light|dark", value_parser = parse_appearance_arg)]
    pub(crate) appearance: Option<String>,
    /// Set the preferred text size before the launch and capture, e.g. large, xxxl, ax-xxxl (put back afterwards unless --persist-ui)
    #[arg(long = "content-size", value_name = "SIZE", value_parser = parse_content_size_arg)]
    pub(crate) content_size: Option<String>,
    /// Keep --appearance, --content-size and --status-bar applied after the capture (an --auto-unfold hinge still folds back)
    #[arg(long = "persist-ui")]
    pub(crate) persist_ui: bool,
    /// Longest wait, in ms, for each captured display to stop changing (default 1500, or 10000 after a launch; with --auto-unfold also the wait after unfolding)
    #[arg(long = "settle-ms", value_name = "MS")]
    pub(crate) settle_ms: Option<u64>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimLaunchInstrumentedArgs {
    /// Explicit Booted simulator UUID (required; implicit "booted" is refused for shared-machine safety)
    #[arg(long)]
    pub(crate) udid: String,
    /// Bundle identifier of the installed simulator app to launch
    #[arg(long = "bundle-id")]
    pub(crate) bundle_id: String,
    /// Existing iphonesimulator Mach-O .dylib to inject via SIMCTL_CHILD_DYLD_INSERT_LIBRARIES (repeatable)
    #[arg(long = "dylib", required = true)]
    pub(crate) dylib: Vec<PathBuf>,
    /// Child environment variable in KEY=VAL form, mapped to SIMCTL_CHILD_KEY (repeatable)
    #[arg(long = "env")]
    pub(crate) env: Vec<String>,
    /// Optional seed directory (containing Documents/ and/or Library/) to hydrate via APFS clonefile before launch
    #[arg(long = "hydrate-dir")]
    pub(crate) hydrate_dir: Option<PathBuf>,
    /// Bounded launch timeout in seconds (Condvar timeout; terminates app cleanly on expiry)
    #[arg(long = "timeout-secs", default_value_t = 30)]
    pub(crate) timeout_secs: u64,
    /// Terminate any existing running instance of the app before launching
    #[arg(long = "terminate-existing")]
    pub(crate) terminate_existing: bool,
    /// Arguments passed to the simulator app
    #[arg(trailing_var_arg = true)]
    pub(crate) args: Vec<String>,
}

#[derive(Args)]
pub(crate) struct SimFlowArgs {
    /// JSON file with the list of steps
    pub(crate) flow_json_path: PathBuf,
    /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    /// Record the flow to this MP4 path (stages off `/Volumes/*`, disables implicit settle polling, and transcodes to CFR unless `--fps 0`)
    #[arg(long, value_name = "OUT.MP4")]
    pub(crate) record: Option<PathBuf>,
    /// Target constant frame rate for `--record` via FFmpeg `-fps_mode cfr` (default 60; pass 0 to keep raw `simctl` output)
    #[arg(long, default_value_t = 60)]
    pub(crate) fps: u32,
    /// `simctl io recordVideo --codec` value (`h264` or `hevc`; default `h264`)
    #[arg(long, default_value = "h264")]
    pub(crate) codec: String,
    /// Skip setting the clean 9:41 full-battery (no charging bolt) status bar while recording
    #[arg(long = "no-status-bar")]
    pub(crate) no_status_bar: bool,
    /// Optional CoreSimulator display (`primary` / `cover` | `primary-1` / `inner`) for gestures and recording
    #[arg(long)]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Lead-in delay in ms after recording starts before step 0 runs (default 250)
    #[arg(long = "lead-in-ms", default_value_t = 250)]
    pub(crate) lead_in_ms: u64,
    /// Trailing delay in ms after the final step before stopping recording (default 450)
    #[arg(long = "lead-out-ms", default_value_t = 450)]
    pub(crate) lead_out_ms: u64,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct SimSnapshotArgs {
    /// Optional app-state snapshot subcommand (`save`, `restore`, `list`, `delete`); omit to capture a live `@eN` UI snapshot
    #[command(subcommand)]
    pub(crate) sub: Option<SimSnapshotSub>,
    /// Simulator UDID or name for live UI snapshot (default: the booted simulator)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    #[arg(
        long,
        help = "Optional CoreSimulator display (`primary` / `cover` | `primary-1` / `inner`)"
    )]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Include private UIKit/AppKit system chrome nodes filtered by default
    #[arg(long = "include-private-views")]
    pub(crate) include_private_views: bool,
    /// Optional bundle ID hint for merging an active `--inspect` debug view inspector
    #[arg(long = "inspect-bundle-id")]
    pub(crate) inspect_bundle_id: Option<String>,
    /// Optional explicit localhost port of an active `--inspect` debug view inspector
    #[arg(long = "inspect-port")]
    pub(crate) inspect_port: Option<u16>,
    /// Print the UI snapshot as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Subcommand)]
pub(crate) enum SimSub {
    /// Show machine-wide simulator fleet, daemon mode (slim/stock), resident RAM, lease owners and orphans
    Status {
        /// Print the fleet telemetry report as JSON
        #[arg(long)]
        json: bool,
    },
    /// List simulator slimming categories, daemon counts, impact notes, default policy, and always-protected daemons
    Profiles {
        /// Filter output to a single category ID (e.g. widgets, store, icloud)
        #[arg(long)]
        category: Option<String>,
        /// Print the profiles catalog as JSON
        #[arg(long)]
        json: bool,
    },
    /// Dry-run app-aware simulator slimming analysis for an .app bundle or project directory
    Explain(Box<SimExplainArgs>),
    /// List available simulators
    List(Box<SimListArgs>),
    /// Boot a simulator without opening Simulator.app, with fewer background services and a fixed 9:41 status bar (iOS)
    Boot(Box<SimBootArgs>),
    /// Shut down a simulator; refused when someone else holds an active lease on it
    Shutdown {
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(default_value = "booted")]
        udid: String,
        #[arg(
            long = "lease-token",
            value_name = "TOKEN",
            help = "Token of the lease you hold on it (`token` from `sim lease --json`; default: XCLOOM_SIM_LEASE_TOKEN). Your lease is released with the shutdown"
        )]
        lease_token: Option<String>,
    },
    /// Take, renew, list or release a simulator lease so parallel jobs do not share one simulator
    Lease(Box<SimLeaseArgs>),
    /// Run in the background and release simulator leases whose owner has exited
    ReapDaemon {
        /// How often to check leases, in milliseconds
        #[arg(long = "poll-ms", default_value_t = 1000)]
        poll_ms: u64,
    },
    /// Print the simulator screen's accessibility tree with short element references (@e1, @e2, ...)
    Tree {
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        #[arg(
            long,
            help = "Optional CoreSimulator display (`primary` / `cover` | `primary-1` / `inner`)"
        )]
        display: Option<SimDisplayTarget>,
        /// Include private UIKit/AppKit system chrome nodes filtered by default
        #[arg(long = "include-private-views")]
        include_private_views: bool,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Assert UI element presence, text content, no ellipsis labels or overflow, zero crashes, and zero error logs in one command
    Assert(Box<SimAssertArgs>),
    /// List a simulator's displays (the iPhone Duo has two)
    Displays {
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Unfold a booted foldable simulator (iPhone Duo) to 180 degrees headlessly without Simulator.app
    Unfold {
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Milliseconds to wait for SpringBoard display transition to settle (0-5000)
        #[arg(long = "settle-ms", default_value_t = 1200)]
        settle_ms: u64,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Fold a booted foldable simulator (iPhone Duo) to 0 degrees headlessly without Simulator.app
    Fold {
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Milliseconds to wait for SpringBoard display transition to settle (0-5000)
        #[arg(long = "settle-ms", default_value_t = 1200)]
        settle_ms: u64,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Set the hinge angle (0-180 degrees) of a booted foldable simulator (iPhone Duo) headlessly
    Hinge {
        /// Target hinge angle in degrees (0 = folded, 90 = half-folded, 180 = unfolded)
        angle: f64,
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Milliseconds to wait for SpringBoard display transition to settle (0-5000)
        #[arg(long = "settle-ms", default_value_t = 1200)]
        settle_ms: u64,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Show or set the simulator's light/dark appearance, text size and Increase Contrast (`xcrun simctl ui`)
    Ui(Box<SimUiArgs>),
    /// Measure how touches map onto a display in each interface orientation
    ///
    /// Needs the touch probe app (bundle `dev.xcloom.touchprobe`) installed on the simulator.
    /// Releases do not include it: build it from `tests/fixtures/touch-probe` in the XCLoom source
    /// repository. Records for common devices ship with XCLoom; new records go to
    /// `~/.cache/xcloom/sim-calibration/`. Selector taps on rotated or secondary displays without a
    /// record fail with `unverified_transform`.
    Calibrate(Box<SimCalibrateArgs>),
    /// Rotate a booted simulator headlessly via `xcrun devicectl device orientation set`
    Rotate {
        /// Target orientation: portrait, portrait-upside-down, landscape-left, landscape-right, face-up, or face-down
        orientation: String,
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Tap an element (@e3, id:..., label:..., label~:..., [focused]) or an x,y point
    ///
    /// The first tap starts a background simulator daemon that keeps the connection to the
    /// simulator open for later taps. It exits by itself after 180 s without a request
    /// (`XCLOOM_SIM_DAEMON_IDLE_SECS` sets another timeout); `xcloom sim daemon status` shows it
    /// and `xcloom sim daemon stop` ends it at once.
    Tap(Box<SimTapArgs>),
    /// Type text into an element or the focused field
    Type(Box<SimTypeArgs>),
    /// Swipe up, down, left or right and wait for the animation to finish
    Swipe(Box<SimSwipeArgs>),
    /// Drag smoothly between exact `X,Y` points via native HID (with optional `--duration`, `--steps`, and `--settle none` for 60fps capture)
    Drag(Box<SimDragArgs>),
    /// Press a key (up, down, left, right, select, menu, enter, escape, tab, backspace, or a HID code)
    Key(Box<SimKeyArgs>),
    /// Press a hardware button (home, lock, side-button, siri, apple-pay)
    Button(Box<SimButtonArgs>),
    /// Wait until an element appears on screen
    WaitFor {
        /// Element to wait for (@eN, id:..., label:..., label~:...)
        target: String,
        /// Give up after this many milliseconds
        #[arg(long = "timeout-ms", default_value_t = 5000)]
        timeout_ms: u64,
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Optional CoreSimulator display (`primary` / `cover` | `primary-1` / `inner`)
        #[arg(long)]
        display: Option<SimDisplayTarget>,
    },
    /// Simulate GPS single-point coordinates (`set`), GPX/JSON route playback (`route`), or clear simulated location (`clear`)
    Location(Box<SimLocationCmd>),
    /// Grant, revoke, or reset CoreSimulator TCC privacy permissions (`location`, `photos`, `contacts`, `calendar`, `reminders`, `microphone`, `motion`, `siri`, `all`)
    Privacy(Box<SimPrivacyArgs>),
    /// Set global simulator locale and region (`AppleLanguages` and `AppleLocale`)
    Locale(Box<SimLocaleArgs>),
    /// Open a URL or deep link on a booted simulator (`xcrun simctl openurl`)
    OpenUrl {
        /// URL or custom scheme deep link to open
        url: String,
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Print the receipt as JSON
        #[arg(long)]
        json: bool,
    },
    /// Send a validated APNs JSON push notification payload to an app on a booted simulator
    Push {
        /// Path to an APNs JSON payload file (`<= 4096` bytes, must contain top-level `"aps"` key)
        payload: PathBuf,
        /// Target app bundle identifier
        #[arg(long = "bundle-id")]
        bundle_id: String,
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Print the receipt as JSON
        #[arg(long)]
        json: bool,
    },
    /// Capture a declarative JSON manifest of named screenshots (auto-leases a simulator, installs once, captures every shot, and always releases/shuts down)
    Capture(Box<SimCaptureArgs>),
    /// Save a PNG screenshot once the screen has stopped animating; optionally install, set the 9:41 status bar and relaunch the app with arguments first
    Screenshot(Box<SimScreenshotArgs>),
    /// Compare two PNG screenshots and exit 1 if they differ by more than the threshold
    Diff {
        /// Reference PNG
        baseline: PathBuf,
        /// PNG to compare against the reference
        candidate: PathBuf,
        /// Write a PNG highlighting the differing pixels in red
        #[arg(long = "out")]
        out: Option<PathBuf>,
        /// Per-channel color difference (0-255) still treated as equal
        #[arg(long, default_value_t = 4)]
        tolerance: u8,
        /// Percentage of differing pixels allowed before the comparison fails
        #[arg(long = "max-mismatch-pct", default_value_t = 0.25)]
        max_mismatch_pct: f64,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Install an .app on a simulator
    Install {
        /// The .app to install
        app_path: PathBuf,
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
    },
    /// Launch an app on a simulator and wait for its first frame
    Launch(Box<SimLaunchArgs>),
    /// Launch an installed iOS Simulator app with validated iphonesimulator dylib injection and SIMCTL_CHILD_* env
    LaunchInstrumented(Box<SimLaunchInstrumentedArgs>),
    /// Show recent error and fault log messages from a simulator
    Logs {
        /// Simulator UDID or name (default: the one booted simulator; refused when several are booted)
        #[arg(long, default_value = "booted")]
        udid: String,
        /// Only show messages from this process name
        #[arg(long)]
        process: Option<String>,
        /// How many seconds of history to show
        #[arg(long = "last-secs", default_value_t = 30)]
        last_secs: u64,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// List recent crash reports, optionally symbolicated with --dsym
    Crashes {
        /// Simulator UDID or name to filter crash reports (omit to show crashes from all simulators)
        #[arg(long)]
        udid: Option<String>,
        /// Only show crashes of this app (name or bundle identifier)
        #[arg(long)]
        app: Option<String>,
        /// dSYM used to symbolicate crashes found after the action
        #[arg(long)]
        dsym: Option<PathBuf>,
        /// Only show crashes from the last N seconds
        #[arg(long = "since-secs", default_value_t = 300)]
        since_secs: u64,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Drive macOS apps (same as `xcloom macos-ui`)
    Macos {
        #[command(subcommand)]
        sub: MacosUiSub,
    },
    /// Run a JSON list of UI steps (launch, tap, drag, type, sleep, ...) and optionally record a clean CFR video
    #[command(
        after_help = "Example flow.json (a JSON array; each step names its `op`):\n  [\n    {\"op\": \"launch\", \"bundle_id\": \"com.example.app\"},\n    {\"op\": \"wait_for\", \"target\": \"label:Continue\"},\n    {\"op\": \"tap\", \"target\": \"label:Continue\"},\n    {\"op\": \"swipe\", \"direction\": \"up\"},\n    {\"op\": \"sleep\", \"ms\": 500}\n  ]\n\nRecord it:\n  xcloom sim flow flow.json --udid <UDID> --record demo.mp4 --json"
    )]
    Flow(Box<SimFlowArgs>),
    /// Manage the resident auto-expiring simulator RPC daemon (`start`, `status`, `stop`, `serve`)
    Daemon(Box<SimDaemonCmd>),
    /// Capture an agent-ready `@e1/@e2` unified UI snapshot, or manage APFS clonefile app-state snapshots (`save|restore|list|delete`)
    Snapshot(Box<SimSnapshotArgs>),
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum SimDaemonSub {
    /// Start (or ensure running) the resident auto-expiring simulator RPC daemon
    Start {
        /// Idle timeout in seconds before the daemon auto-exits cleanly
        #[arg(long = "idle-timeout", default_value_t = 180)]
        idle_timeout: u64,
        /// Optional Unix Domain Socket path override
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Print status as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run the simulator RPC daemon in the foreground (used by transparent auto-spawn)
    Serve {
        /// Unix Domain Socket path to bind
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Idle timeout in seconds before auto-exit
        #[arg(long = "idle-timeout", default_value_t = 180)]
        idle_timeout: u64,
    },
    /// Show resident simulator daemon status, active warm sessions, and native HID readiness
    Status {
        /// Optional Unix Domain Socket path override
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Print status as JSON
        #[arg(long)]
        json: bool,
    },
    /// Cleanly stop the resident simulator daemon
    Stop {
        /// Optional Unix Domain Socket path override
        #[arg(long)]
        socket: Option<PathBuf>,
        /// Print result as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum SimSnapshotSub {
    /// Save an installed simulator app's data container (and optional Keychain) as an APFS clonefile snapshot
    Save {
        /// Snapshot name (`[A-Za-z0-9._-]`, max 64 characters)
        name: String,
        /// Application bundle identifier (`CFBundleIdentifier`)
        #[arg(long = "bundle-id")]
        bundle_id: String,
        /// Explicit simulator UUID (`8-4-4-4-12` hex; required; implicit "booted" is refused for shared-host safety)
        #[arg(long)]
        udid: String,
        /// Also capture simulator Keychain SQLite files (`keychain-2-debug.db*`)
        #[arg(long)]
        keychain: bool,
        /// Optional short note stored in `snapshot.json`
        #[arg(long)]
        note: Option<String>,
        /// Overwrite an existing snapshot with the same name
        #[arg(long)]
        overwrite: bool,
        /// Print the saved snapshot manifest as JSON
        #[arg(long)]
        json: bool,
    },
    /// Restore a saved snapshot onto an installed simulator app with atomic swap and rollback
    Restore {
        /// Snapshot name to restore
        name: String,
        /// Optional bundle identifier override (inferred from snapshot manifest when omitted)
        #[arg(long = "bundle-id")]
        bundle_id: Option<String>,
        /// Explicit simulator UUID (`8-4-4-4-12` hex; required; implicit "booted" is refused for shared-host safety)
        #[arg(long)]
        udid: String,
        /// Restore simulator Keychain SQLite files when included in the snapshot
        #[arg(long)]
        keychain: bool,
        /// Print the restore receipt as JSON
        #[arg(long)]
        json: bool,
    },
    /// List saved simulator app snapshots (newest first)
    List {
        /// Filter snapshots by application bundle identifier
        #[arg(long = "bundle-id")]
        bundle_id: Option<String>,
        /// Print the snapshot list as JSON
        #[arg(long)]
        json: bool,
    },
    /// Delete a saved simulator app snapshot
    Delete {
        /// Snapshot name to delete
        name: String,
        /// Print the deletion receipt as JSON
        #[arg(long)]
        json: bool,
    },
}

fn parse_on_off(raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "enabled" | "1" => Ok(true),
        "off" | "false" | "disabled" | "0" => Ok(false),
        other => Err(format!("expected on or off, got '{other}'")),
    }
}

// Invalid values are usage errors (exit 2), caught by clap before anything runs.
fn parse_appearance_arg(raw: &str) -> Result<String, String> {
    xcloom_sim::parse_appearance(raw)
        .map(str::to_string)
        .map_err(|e| e.to_string())
}

fn parse_content_size_arg(raw: &str) -> Result<String, String> {
    xcloom_sim::parse_content_size(raw)
        .map(str::to_string)
        .map_err(|e| e.to_string())
}
