//! Clap argument definitions for `xcloom ux` (Automatic UX Testing System).

use clap::{Args, Subcommand};
use std::path::PathBuf;
use xcloom_sim::display::SimDisplayTarget;

#[derive(Subcommand, Debug)]
pub(crate) enum UxSub {
    /// Unattended CI smoke crawl over an APFS CoW state tree (dead taps, crashes, OSLog faults, HIG & Duo layout audits); use `ux session` for intent-driven flow QA
    Explore(Box<UxExploreArgs>),
    /// Generate a self-contained offline HTML trace viewer, E2E replay flows, and optional SHA-256-verified `.tar.gz` repro pack from ux-graph.json
    Report(Box<UxReportArgs>),
    /// Verify a UX repro pack (`.tar.gz` / `.tgz`) manifest, per-entry SHA-256 checksums, path safety, and graph metadata
    VerifyPack(Box<UxVerifyPackArgs>),
    /// Agent- and developer-driven interactive APFS CoW UX sessions (`start`, `step`, `checkpoint`, `backtrack`, `status`, `stop`)
    Session(Box<UxSessionCmd>),
}

#[derive(Args, Debug)]
pub(crate) struct UxSessionCmd {
    #[command(subcommand)]
    pub(crate) sub: UxSessionSub,
}

#[derive(Subcommand, Debug)]
pub(crate) enum UxSessionSub {
    /// Start an interactive CoW UX session, capture baseline `root` checkpoint, and emit initial tree + audit findings
    Start(Box<UxSessionStartArgs>),
    /// Execute one interactive step (`tap`, `swipe`, `type`, `back`, `relaunch`) with visual/tree diff and audit telemetry
    Step(Box<UxSessionStepArgs>),
    /// Capture a named APFS CoW container + UserDefaults checkpoint for later backtracking
    Checkpoint(Box<UxSessionCheckpointArgs>),
    /// Restore a named CoW checkpoint (default: `root`), relaunch the app, and reset session state
    Backtrack(Box<UxSessionBacktrackArgs>),
    /// Read-only status summary of a persisted interactive UX session
    Status(Box<UxSessionStatusArgs>),
    /// Stop an interactive UX session, optionally restore `root`, write final `ux-graph.json`, and release any owned simulator lease
    Stop(Box<UxSessionStopArgs>),
}

#[derive(Args, Clone, Debug)]
pub(crate) struct UxSessionStartArgs {
    /// Session directory storing `session.json`, `ux-graph.json`, `snapshots/`, and `assets/`
    #[arg(long = "session-dir", alias = "out", default_value = "./ux-session")]
    pub(crate) session_dir: PathBuf,
    /// Target app bundle identifier (optional when `--app` is given; read from Info.plist)
    #[arg(long = "bundle-id")]
    pub(crate) bundle_id: Option<String>,
    /// Optional `.app` bundle to install once before starting the session
    #[arg(long = "app")]
    pub(crate) app: Option<PathBuf>,
    /// Explicit already-booted simulator UUID (omit to auto-lease and release on `ux session stop`)
    #[arg(long)]
    pub(crate) udid: Option<String>,
    /// Simulator device family/model when auto-leasing (default: iPhone)
    #[arg(long = "device-type")]
    pub(crate) device_type: Option<String>,
    /// Optional runtime filter when auto-leasing, e.g. 27.3 or latest
    #[arg(long)]
    pub(crate) runtime: Option<String>,
    /// Optional minimum OS floor when auto-leasing, e.g. 27.0
    #[arg(long = "min-os")]
    pub(crate) min_os: Option<String>,
    /// Boot full stock simulator daemons when auto-leasing
    #[arg(long)]
    pub(crate) stock: bool,
    /// Target iPhone Duo display: primary/cover/folded or primary-1/inner/unfolded
    #[arg(long)]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Arguments passed when launching the app (repeatable)
    #[arg(long = "launch-arg", allow_hyphen_values = true)]
    pub(crate) launch_arg: Vec<String>,
    /// Optional `.dSYM` path used to symbolicate any captured crashes
    #[arg(long)]
    pub(crate) dsym: Option<PathBuf>,
    /// Maximum settle wait per action in milliseconds
    #[arg(long = "settle-ms", default_value_t = 1500)]
    pub(crate) settle_ms: u64,
    /// Seconds to wait when auto-leasing a busy simulator pool
    #[arg(long = "wait-secs", default_value_t = 60)]
    pub(crate) wait_secs: u64,
    /// Lease TTL in seconds when auto-leasing
    #[arg(long = "ttl-secs", default_value_t = 900)]
    pub(crate) ttl_secs: u64,
    /// Optional explicit owner PID for auto-leased simulators (defaults to parent process PID; must be > 0)
    #[arg(long = "owner-pid")]
    pub(crate) owner_pid: Option<u32>,
    /// Print the started session state as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct UxSessionStepArgs {
    /// Session directory containing `session.json`
    #[arg(long = "session-dir", alias = "out", default_value = "./ux-session")]
    pub(crate) session_dir: PathBuf,
    /// Action kind: `tap`, `swipe`, `type`, `back`, or `relaunch`
    pub(crate) action: String,
    /// Positional action value: selector/`@eN`/`x,y` for `tap`, direction for `swipe`, or text for `type`
    #[arg(allow_hyphen_values = true)]
    pub(crate) value: Option<String>,
    /// Optional element selector target for `type` (or fallback target for `tap`)
    #[arg(long)]
    pub(crate) target: Option<String>,
    /// Swipe distance in points (used by `swipe`; default: 280)
    #[arg(long, default_value_t = 280.0)]
    pub(crate) distance: f64,
    /// Print the step delta and audit findings as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct UxSessionCheckpointArgs {
    /// Session directory containing `session.json`
    #[arg(long = "session-dir", alias = "out", default_value = "./ux-session")]
    pub(crate) session_dir: PathBuf,
    /// Safe checkpoint name matching `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`
    pub(crate) name: String,
    /// Print the saved checkpoint metadata as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct UxSessionBacktrackArgs {
    /// Session directory containing `session.json`
    #[arg(long = "session-dir", alias = "out", default_value = "./ux-session")]
    pub(crate) session_dir: PathBuf,
    /// Named checkpoint to restore (defaults to `root`)
    pub(crate) snapshot: Option<String>,
    /// Print the restored session state as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct UxSessionStatusArgs {
    /// Session directory containing `session.json`
    #[arg(long = "session-dir", alias = "out", default_value = "./ux-session")]
    pub(crate) session_dir: PathBuf,
    /// Print the session status summary as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct UxSessionStopArgs {
    /// Session directory containing `session.json`
    #[arg(long = "session-dir", alias = "out", default_value = "./ux-session")]
    pub(crate) session_dir: PathBuf,
    /// Restore the baseline `root` CoW checkpoint before terminating the app
    #[arg(long = "restore-root")]
    pub(crate) restore_root: bool,
    /// Print the final session stop receipt as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct UxReportArgs {
    /// Path to `ux-graph.json` or a directory containing `ux-graph.json`
    pub(crate) graph: PathBuf,
    /// Output directory for `index.html`, `repro-flows/*.yaml`, and copied `assets/` PNGs
    #[arg(long, visible_alias = "out-dir", default_value = "./ux-report")]
    pub(crate) out: PathBuf,
    /// Embed referenced PNG screenshots as base64 data URIs inside `index.html`
    #[arg(long = "inline-images")]
    pub(crate) inline_images: bool,
    /// Optional destination path (`.tar.gz` or `.tgz`) for an unencrypted deterministic SHA-256-verified repro archive
    #[arg(long = "repro-pack")]
    pub(crate) repro_pack: Option<PathBuf>,
    /// Open the generated HTML report in the default browser on macOS (ignored with `--json`)
    #[arg(long)]
    pub(crate) open: bool,
    /// Print the UX report generation summary as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct UxVerifyPackArgs {
    /// Path to the `.tar.gz` or `.tgz` UX repro pack archive to verify
    pub(crate) pack: PathBuf,
    /// Print the verification summary and manifest as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone, Debug)]
pub(crate) struct UxExploreArgs {
    /// App bundle identifier to explore (optional when --app is given; read from Info.plist)
    #[arg(long = "bundle-id")]
    pub(crate) bundle_id: Option<String>,
    /// Optional .app bundle to install once before exploring
    #[arg(long = "app", alias = "target")]
    pub(crate) app: Option<PathBuf>,
    /// Explicit already-booted simulator UDID (omit to auto-lease and shut down on exit)
    #[arg(long)]
    pub(crate) udid: Option<String>,
    /// Simulator device family/model when auto-leasing (default: iPhone)
    #[arg(long = "device-type")]
    pub(crate) device_type: Option<String>,
    /// Optional runtime filter when auto-leasing, e.g. 27.3 or latest
    #[arg(long)]
    pub(crate) runtime: Option<String>,
    /// Optional minimum OS floor when auto-leasing, e.g. 27.0
    #[arg(long = "min-os")]
    pub(crate) min_os: Option<String>,
    /// Boot full stock simulator daemons when auto-leasing
    #[arg(long)]
    pub(crate) stock: bool,
    /// Output directory for `ux-graph.json`, `nodes/*.png`, and `edges/*.png`
    #[arg(long, visible_alias = "out-dir", default_value = "./ux-explore")]
    pub(crate) out: PathBuf,
    /// State-tree traversal order: bfs or dfs
    #[arg(long, default_value = "bfs")]
    pub(crate) strategy: String,
    /// Maximum exploration depth from the root screen
    #[arg(long = "max-depth", default_value_t = 3)]
    pub(crate) max_depth: usize,
    /// Maximum unique discovered screen states
    #[arg(long = "max-nodes", default_value_t = 24)]
    pub(crate) max_nodes: usize,
    /// Maximum transition edges explored
    #[arg(long = "max-edges", default_value_t = 64)]
    pub(crate) max_edges: usize,
    /// Wall-clock exploration budget in seconds
    #[arg(long = "max-seconds", default_value_t = 120)]
    pub(crate) max_seconds: u64,
    /// Additional label/identifier patterns to skip (repeatable; supports `*` wildcards)
    #[arg(long = "deny-pattern")]
    pub(crate) deny_pattern: Vec<String>,
    /// Explicit label/identifier patterns that override built-in destructive guards (repeatable)
    #[arg(long = "allow-pattern")]
    pub(crate) allow_pattern: Vec<String>,
    /// Comma-separated trait variants to re-check on unique nodes: light, dark, ax-xxxl, duo-unfolded
    #[arg(long = "check-variants", value_delimiter = ',')]
    pub(crate) check_variants: Vec<String>,
    /// Target iPhone Duo display: primary/cover/folded or primary-1/inner/unfolded
    #[arg(long)]
    pub(crate) display: Option<SimDisplayTarget>,
    /// Arguments passed when launching the app (repeatable)
    #[arg(long = "launch-arg", allow_hyphen_values = true)]
    pub(crate) launch_arg: Vec<String>,
    /// Optional .dSYM path used to symbolicate any captured crashes
    #[arg(long)]
    pub(crate) dsym: Option<PathBuf>,
    /// Disable APFS CoW state snapshots and always backtrack via relaunch + replay
    #[arg(long = "no-cow-snapshots")]
    pub(crate) no_cow_snapshots: bool,
    /// Keep temporary CoW snapshots after finishing (under --out/.cow-snapshots, or the relocated APFS CoW path reported in cow_stats.warnings when --out is on another volume)
    #[arg(long = "keep-snapshots")]
    pub(crate) keep_snapshots: bool,
    /// Maximum settle wait per tap in milliseconds
    #[arg(long = "settle-ms", default_value_t = 1500)]
    pub(crate) settle_ms: u64,
    /// Seconds to wait when auto-leasing a busy simulator pool
    #[arg(long = "wait-secs", default_value_t = 60)]
    pub(crate) wait_secs: u64,
    /// Lease TTL in seconds when auto-leasing
    #[arg(long = "ttl-secs", default_value_t = 900)]
    pub(crate) ttl_secs: u64,
    /// Compatibility flag (non-zero exit now happens by default when error findings, crashes, dead taps, or unverified runs occur)
    #[arg(long = "fail-on-error")]
    pub(crate) fail_on_error: bool,
    /// Print the exploration graph summary as JSON
    #[arg(long)]
    pub(crate) json: bool,
}
