//! Command-line entrypoint and subcommand wiring for `xcloom`, driving Apple builds,
//! simulator/device workflows, hot reload, verification, signing, and the MCP server.

#![recursion_limit = "512"]

mod agent_hook_cli;
mod app_download;
mod args;
mod bench_cli;
mod bisect_cli;
mod branches_cli;
mod build_flow;
mod builds_cli;
mod cache_cli;
mod cache_remote;
mod canvas_cli;
mod ci_cli;
#[cfg(test)]
mod cli_contract_tests;
#[cfg(test)]
mod cli_smoke_tests;
mod client_phases;
mod cloud_api;
mod cloud_auth;
mod cloud_cli;
#[cfg(all(test, feature = "embedded-server"))]
mod cloud_cli_tests;
mod cloud_commands;
#[cfg(test)]
mod cloud_groups_tests;
mod cloud_http;
#[cfg(test)]
mod cloud_login_tests;
mod cluster_cli;
mod context_cli;
mod device_cli;
mod devux;
mod diag_cli;
mod diff_ui_cli;
#[cfg(test)]
mod direct_engine_cli_tests;
mod disk_cli;
mod doctor_cli;
mod doctor_cloud;
mod doctor_render;
mod dry_run;
mod durable;
#[cfg(test)]
mod dx_init_doctor_tests;
mod e2e_cli;
mod edge_cli;
#[cfg(test)]
mod edge_cli_tests;
mod error_guidance;
mod explain_cli;
mod feel_cli;
mod frameworks_cli;
mod help_groups;
#[cfg(test)]
mod hot_bsp_cli_tests;
mod hot_reload_cli;
mod hot_resource_reload;
mod hot_session_cli;
mod init_cli;
mod init_render;
#[cfg(test)]
mod main_tests;
mod matrix_cli;
mod mcp_args;
#[cfg(test)]
mod mcp_cli_parity_tests;
mod mcp_server;
mod merge_cli;
mod ota_cli;
mod output;
mod preview_cli;
mod preview_live;
mod project_detect;
mod qr;
mod remote_build;
mod remote_loop;
mod remote_progress;
mod repro_cli;
mod sandbox_cli;
mod scanner;
mod sensitive_args;
mod sign_asc_cli;
mod sim_launch_cli;
mod sim_screenshot_cli;
mod sim_status_cli;
mod skill_cli;
mod smoke_cli;
mod source_sync;
mod swift_testing_index;
mod telemetry;
mod term_style;
mod test_extras_cli;
mod tokens_cli;
mod toolchain_cli;
mod tools_cli;
mod tunnel_cli;
mod usage_cli;
mod usage_hints;
mod ux_cli;
mod verify_cli;
mod verify_parity;
mod verify_pr;
mod vm_reuse_cli;
#[cfg(test)]
mod vm_reuse_cli_tests;
mod xcodebuild_cli;

pub(crate) use args::*;
pub(crate) use build_flow::with_optional_tunnel;
pub(crate) use build_flow::{format_summary, run_build_flow};
#[cfg(test)]
pub(crate) use ci_cli::{format_github_ci_status_description, is_apple_relevant_file};
pub(crate) use ci_cli::{run_ci_sub, CiSub};
pub(crate) use cluster_cli::resolve_cas_gc_l1_root;
#[cfg(test)]
pub(crate) use init_cli::{run_init, InitOptions};
#[cfg(test)]
pub(crate) use mcp_server::mcp_tools_schema;
pub(crate) use mcp_server::{cli_subcommands_list, mcp_tool_names_list};
pub(crate) use output::{
    argv_requests_json, emit_json_line, error_exit_code, print_json_error, render_cli_error_json,
    render_error_message, Output, EXIT_USAGE,
};
#[cfg(test)]
pub(crate) use output::{error_code, format_json_error_with_asc_writes, CliError, EXIT_FAILURE};
pub(crate) use sim_launch_cli::execute_sim_launch_instrumented_cancellable;
pub(crate) use tools_cli::{car_compile_json, execute_order_profile_value};

use anyhow::Result;
use clap::{Parser, Subcommand};
use clap_complete::{generate, Shell};
use std::path::PathBuf;

/// `xcloom --version`: the package version and, when known, the commit (see `build.rs`).
pub(crate) const LONG_VERSION: &str =
    concat!(env!("CARGO_PKG_VERSION"), env!("XCLOOM_VERSION_SUFFIX"));

#[derive(Parser)]
#[command(
    name = "xcloom",
    version = LONG_VERSION,
    about = "Build, sign, test and ship Apple-platform apps from one command-line tool",
    after_help = "Exit codes: 0 success, 1 the command failed, 2 invalid command-line usage.\nWith --json, results and errors go to stdout as JSON. An error is\n{\"ok\": false, \"error\": {\"code\", \"message\", \"exit_code\", \"summary\", \"likely_cause\", \"next_command\"}};\nscheme errors also list \"available_schemes\". With --json a failed command also prints\none line on stderr: `xcloom: error [<code>]: <summary>`."
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) cmd: Commands,
    /// Print machine-readable JSON (results and errors) instead of text; accepted by every subcommand
    #[arg(long, global = true)]
    pub(crate) json: bool,
}

macro_rules! boxed_sub_args {
    ($name:ident, $sub:ty) => {
        #[derive(clap::Args)]
        pub(crate) struct $name {
            #[command(subcommand)]
            pub(crate) sub: $sub,
        }
    };
}

boxed_sub_args!(CanvasCmd, canvas_cli::CanvasSub);
boxed_sub_args!(E2eCmd, e2e_cli::E2eSub);
boxed_sub_args!(UxCmd, UxSub);
boxed_sub_args!(SimCmd, SimSub);
boxed_sub_args!(DeviceCmd, DeviceSub);
boxed_sub_args!(MergeCmd, merge_cli::MergeSub);
boxed_sub_args!(FeelCmd, feel_cli::FeelSub);
boxed_sub_args!(ReproCmd, repro_cli::ReproSub);
boxed_sub_args!(BranchCmd, branches_cli::BranchSub);
boxed_sub_args!(SandboxCmd, sandbox_cli::SandboxSub);
boxed_sub_args!(FrameworksCmd, frameworks_cli::FrameworksSub);
boxed_sub_args!(CiCmd, CiSub);
#[cfg(feature = "cloud-server")]
boxed_sub_args!(SlotsCmd, SlotsSub);
boxed_sub_args!(TunnelCmd, edge_cli::TunnelSub);
boxed_sub_args!(SkillCmd, edge_cli::SkillSub);
boxed_sub_args!(TelemetryCmd, telemetry::TelemetrySub);
boxed_sub_args!(VerifyCmd, edge_cli::VerifySub);
boxed_sub_args!(ToolchainCmd, toolchain_cli::ToolchainSub);
boxed_sub_args!(CarCmd, CarSub);
boxed_sub_args!(MacosUiCmd, MacosUiSub);

#[derive(clap::Args)]
pub(crate) struct LoginCmdArgs {
    /// XCLoom Cloud or self-hosted server URL (defaults to XCLOOM_CLOUD_URL, XCLOOM_URL, or https://cloud.xcloom.dev)
    #[arg(long, default_value = "", hide_default_value = true)]
    url: String,
    /// Target personal or team workspace slug to bind during login
    #[arg(
        long,
        value_name = "WORKSPACE",
        conflicts_with_all = ["slot", "ssh", "admin_token"]
    )]
    workspace: Option<String>,
    /// Show the currently saved Cloud login and bound workspace status without starting a new login
    #[arg(
        long,
        conflicts_with_all = ["workspace", "console_url", "no_open", "ssh", "slot", "admin_token"]
    )]
    status: bool,
    /// Optional Console UI URL shown during interactive device-code login
    #[arg(long = "console-url")]
    console_url: Option<String>,
    /// Do not open the verification URL in a browser during device-code login
    #[arg(long = "no-open")]
    no_open: bool,
    /// Maximum seconds to wait for device-code approval (default: 300)
    #[arg(long = "timeout-secs", default_value_t = 300)]
    timeout_secs: u64,
    /// Reach a self-hosted server on localhost through an SSH tunnel to this host
    #[arg(long, default_value = "", hide_default_value = true)]
    ssh: String,
    /// Save --token under this name (used with `--slot` on later commands) instead of as the default token
    #[arg(long, default_value = "", hide_default_value = true)]
    slot: String,
    /// Access token for builds (skips interactive device-code login when provided)
    #[arg(long, default_value = "", hide_default_value = true)]
    token: String,
    #[cfg_attr(
        feature = "cloud-server",
        arg(
            long = "admin-token",
            default_value = "",
            hide_default_value = true,
            help = "Admin token for `xcloom slots`"
        )
    )]
    #[cfg_attr(
        not(feature = "cloud-server"),
        arg(
            long = "admin-token",
            default_value = "",
            hide_default_value = true,
            help = "Admin token for remote control-plane cluster administration"
        )
    )]
    admin_token: String,
}

#[derive(clap::Args)]
pub(crate) struct WhoamiCmdArgs {
    /// Cloud API URL override (defaults to ~/.xcloom/cloud.json or XCLOOM_CLOUD_URL)
    #[arg(long, default_value = "", hide_default_value = true)]
    url: String,
    /// Bearer token override (defaults to XCLOOM_TOKEN or ~/.xcloom/cloud.json)
    #[arg(long, default_value = "", hide_default_value = true)]
    token: String,
}

#[derive(clap::Args)]
pub(crate) struct CleanCmdArgs {
    /// Project directory to clean
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Delete this project's derived data including resolved SwiftPM checkouts. With no flags, `clean` removes derived data (keeping SwiftPM checkouts) and Canvas working copies; with flags it removes only what they name
    #[arg(long = "derived-data")]
    derived_data: bool,
    #[cfg_attr(
        feature = "studio-ui",
        arg(long, help = "Delete Canvas Studio working copies (.xcloom/canvas)")
    )]
    #[cfg_attr(
        not(feature = "studio-ui"),
        arg(long, help = "Delete Canvas DAG working copies (.xcloom/canvas)")
    )]
    canvas: bool,
    #[arg(
        long,
        help = "Also delete the local compilation caches (<cache root>/cas-l1, direct-cas, global-direct-cas and their module caches). They are shared by every project and git worktree that builds on this machine, so all of them build cold afterwards; kept by default"
    )]
    cas: bool,
    /// List what would be removed, with sizes, and remove nothing
    #[arg(long = "dry-run")]
    dry_run: bool,
    /// Print what was removed as JSON
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
pub(crate) struct PreflightCmdArgs {
    /// The .ipa, .app or .xcarchive to check
    target: PathBuf,
    /// Distribution method the rules apply to: app-store (default), development, ad-hoc or enterprise. Without it, a simulator build gets the simulator precheck
    #[arg(long, value_parser = crate::args::ExportMethodValueParser { allow_strict: true })]
    method: Option<String>,
    /// Check a Debug simulator .app before a release archive exists: code-signing, entitlement, simulator-slice and hot-reload findings are reported as `deferred` and do not fail the run
    #[arg(long = "simulator-precheck")]
    simulator_precheck: bool,
    /// List every finding instead of one line per repeated code
    #[arg(long)]
    verbose: bool,
    /// Print the findings as JSON
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
pub(crate) struct LspCmdArgs {
    /// Project directory
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(
        long,
        help = "Write buildServer.json and .sourcekit-lsp/config.json into the project (otherwise only print them)"
    )]
    write: bool,
    /// Overwrite an existing non-XCLoom buildServer.json
    #[arg(long)]
    force: bool,
    /// Print the generated config as JSON
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
pub(crate) struct BspCmdArgs {
    /// Project directory to serve Build Server Protocol 2.0 metadata for
    #[arg(long, default_value = ".")]
    root: PathBuf,
}

#[derive(clap::Args)]
pub(crate) struct StatusCmdArgs {
    /// Build ID to show (omit to show cluster health)
    #[arg(value_name = "BUILD_ID")]
    build_id: Option<String>,
    /// Stream live build logs, queue/phase transitions, and final summary until the build finishes
    #[arg(long, conflicts_with_all = ["cancel", "retry"])]
    watch: bool,
    #[arg(long, help = "Cancel this queued/running build (slot owner or admin)")]
    cancel: bool,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Reason recorded with --cancel"
    )]
    reason: String,
    #[arg(
        long,
        conflicts_with = "cancel",
        help = "Re-run this finished build with the same parameters and retained source"
    )]
    retry: bool,
    /// Named cloud context to use (overrides current context and XCLOOM_CONTEXT)
    #[arg(long, value_name = "NAME")]
    context: Option<String>,
    /// Use the token saved with `xcloom login --slot <NAME>`
    #[arg(long, default_value = "", hide_default_value = true)]
    slot: String,
    /// Server URL (overrides `xcloom login` / XCLOOM_URL)
    #[arg(long, default_value = "", hide_default_value = true)]
    url: String,
    /// Access token (overrides `xcloom login` / XCLOOM_TOKEN)
    #[arg(long, default_value = "", hide_default_value = true)]
    token: String,
    /// Reach a self-hosted server on localhost through an SSH tunnel to this host
    #[arg(long, default_value = "", hide_default_value = true)]
    ssh: String,
}

#[cfg(feature = "linux-cross")]
#[derive(clap::Args)]
pub(crate) struct SdkCmdArgs {
    #[command(subcommand)]
    sub: Option<SdkSub>,
    #[arg(
        long = "iphoneos-sdk",
        help = "Path to extracted iPhoneOS.sdk directory"
    )]
    iphoneos_sdk: Option<PathBuf>,
    #[arg(
        long = "out",
        default_value = ".",
        help = "Output directory for generated .artifactbundle"
    )]
    out: PathBuf,
    /// Minimum iOS version the Swift SDK targets
    #[arg(long = "deployment-target", default_value = "18.0")]
    deployment_target: String,
}

#[derive(clap::Args)]
pub(crate) struct CasGcCmdArgs {
    #[arg(
        long = "l1-dir",
        default_value = "",
        hide_default_value = true,
        help = "Cache directory (default: XCLOOM_LOCAL_CAS_DIR or ~/.cache/xcloom/cas-l1)"
    )]
    l1_dir: String,
    #[arg(
        long = "max-gb",
        default_value_t = 20.0,
        help = "Maximum L1 CAS size in GiB"
    )]
    max_gb: f64,
    #[arg(
        long = "max-bytes",
        help = "Exact maximum L1 CAS size in bytes (overrides --max-gb)"
    )]
    max_bytes: Option<u64>,
    #[arg(
        long = "max-age-days",
        default_value_t = 30,
        help = "Evict entries older than N days (0 = no age limit)"
    )]
    max_age_days: u64,
    /// Print the result as JSON
    #[arg(long)]
    json: bool,
}

#[cfg(feature = "cloud-server")]
#[derive(clap::Args)]
pub(crate) struct ServerCmdArgs {
    #[command(subcommand)]
    sub: Option<ServerSub>,
    #[arg(long, help = "Bind host (defaults to XCLOOM_HOST or 127.0.0.1)")]
    host: Option<String>,
    #[arg(long, help = "Bind port (defaults to XCLOOM_PORT or 1924)")]
    port: Option<u16>,
    /// Directory of static files (the web dashboard) to serve
    #[arg(long = "static-dir")]
    static_dir: Option<PathBuf>,
}

#[derive(clap::Args)]
pub(crate) struct DoctorCmdArgs {
    #[arg(
        long,
        help = "Optional repository directory to inspect `.xcode-version` and `.xcloom.json`"
    )]
    repo: Option<PathBuf>,
    /// Treat warnings as failures and exit non-zero
    #[arg(long)]
    strict: bool,
    /// Skip the live XCLoom Cloud check (`GET /v1/auth/whoami`, 1.5 s limit)
    #[arg(long)]
    offline: bool,
    /// Also print paths, versions and probe details under each check
    #[arg(long)]
    verbose: bool,
    /// Print the report as JSON
    #[arg(long)]
    json: bool,
}

#[derive(clap::Args)]
pub(crate) struct InitCmdArgs {
    /// Repository to set up
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Scheme to build; skips scheme detection
    #[arg(long)]
    scheme: Option<String>,
    /// Do not run `xcodegen generate` / `tuist generate` before detecting the project
    #[arg(long = "no-generate")]
    no_generate: bool,
    /// Also write buildServer.json and .sourcekit-lsp/config.json for editor autocomplete
    #[arg(long = "lsp")]
    lsp: bool,
    /// Also write .github/workflows/xcloom.yml that builds pull requests on XCLoom Cloud
    #[arg(long = "github-actions")]
    github_actions: bool,
    /// Merge drivers are set up by default; this older spelling makes a failure to set them up an error
    // The conflict lives on the hidden flag: the completion tree drops hidden flags, and a visible
    // flag naming one in `conflicts_with` would fail clap's debug asserts there.
    #[arg(
        long = "merge-drivers",
        hide = true,
        conflicts_with = "skip_merge_drivers"
    )]
    merge_drivers: bool,
    #[command(flatten)]
    hooks: init_cli::InitHookArgs,
    /// Regenerate .xcloom.json even if the repository has one (by default an existing one is kept)
    #[arg(long)]
    force: bool,
}

/// Analysis and diagnostic subcommands flattened into [`Commands`] so clap builds them in a
/// separate stack frame (debug test threads default to 2 MiB on Linux).
#[derive(Subcommand)]
enum AnalysisCommands {
    /// Check an .ipa, .app or .xcarchive offline for App Store upload problems (signing, ITMS-*, privacy manifest, Guideline 2.5.2)
    Preflight(Box<PreflightCmdArgs>),
    /// Binary-search `good..bad` git commits in an isolated detached worktree to find build, test, or size regressions
    Bisect(Box<bisect_cli::BisectArgs>),
    /// Verify Direct Engine parity against xcodebuild (`parity`), compare archives/.ipa files, or check PR gates
    Verify(Box<VerifyCmd>),
    /// Analyze an .ipa, .app or .xcarchive: what takes space, unused code and assets, size change vs a baseline
    Xray(Box<XrayArgs>),
    /// Turn addresses in a crash report (.ips) or a list of addresses into function names and lines
    Symbolicate(Box<SymbolicateArgs>),
    /// Check this machine's setup: Xcode versions, signing identities, App Store Connect key, simulators, XCLoom Cloud
    Doctor(Box<DoctorCmdArgs>),
    /// 120Hz runtime feel probe, visual flicker analyzer, trait matrix, and report inspector
    Feel(Box<FeelCmd>),
    /// Explain why compilation cache tasks missed in the latest local build (or a given xcodebuild log)
    CacheWhy(Box<CacheWhyArgs>),
    /// Benchmark native `xcodebuild` vs `xcloom` in isolated temporary worktrees without mutating your repo or DerivedData
    Bench(Box<bench_cli::BenchArgs>),
    /// Discover, parse, and auto-symbolicate Apple crash reports (.ips/.crash) with dSYM UUID matching
    Crash(Box<diag_cli::CrashArgs>),
    /// Analyze build timing bottlenecks from Direct Engine traces or Xcode .xcactivitylog files and export Chrome Trace JSON
    Trace(Box<diag_cli::TraceArgs>),
}

/// Workspace, editor, and workflow subcommands flattened into [`Commands`] in their own stack frame.
#[derive(Subcommand)]
enum WorkspaceCommands {
    /// Delete a project's build products and XCLoom staging files (keeps the compilation cache unless --cas)
    Clean(Box<CleanCmdArgs>),
    /// Generate editor config so SourceKit-LSP autocomplete works outside Xcode (Antigravity, Cursor, VS Code, Zed, Neovim)
    Lsp(Box<LspCmdArgs>),
    /// Print a shell completion script
    Completions {
        /// Shell to generate completions for
        shell: Shell,
    },
    /// Run the MCP server for coding agents, or add it to an agent's config (`mcp install`)
    Mcp {
        #[command(flatten)]
        serve: devux::McpServeArgs,
        #[command(subcommand)]
        sub: Option<devux::McpSub>,
    },
    /// Show, turn on or turn off anonymous usage telemetry (opt-in, off by default; DO_NOT_TRACK=1 always disables)
    Telemetry(Box<TelemetryCmd>),
    /// Semantic 3-way merge for Xcode .pbxproj, Localizable.xcstrings, and migration collision checks
    Merge(Box<MergeCmd>),
    /// SQLite read-set slicer, credential-scrubbed encrypted XCLR repro capsules, and Darwin replay shims
    Repro(Box<ReproCmd>),
    /// Switch and compare branches on iOS Simulator using dylib patching, APFS sandboxes, and XCBR bundles
    #[command(alias = "branches")]
    Branch(Box<BranchCmd>),
    /// Virtual peripherals without TCC prompts, multi-surface capture board, and local network fault proxy
    Sandbox(Box<SandboxCmd>),
    /// Cross-platform Apple framework detection, clean environment resolution, pre-build preparation, and APFS dependency snapshots
    Frameworks(Box<FrameworksCmd>),
    /// Automated UX exploration, layout/crash/dead-tap auditing, and trace inspection
    Ux(Box<UxCmd>),
}

/// Account, CI, packaging, and cache-daemon subcommands flattened into [`Commands`] in their own stack frame.
#[derive(Subcommand)]
enum OpsCommands {
    /// Clear saved XCLoom Cloud credentials (~/.xcloom/cloud.json)
    Logout,
    /// Show the authenticated XCLoom Cloud workspace, plan, and token scopes
    Whoami(Box<WhoamiCmdArgs>),
    /// Add a build or TestFlight run done outside XCLoom to the server's build history
    Record(Box<RecordArgs>),
    /// Continuous-integration helpers (build GitHub pull requests on XCLoom Cloud)
    Ci(Box<CiCmd>),
    /// Show service health or a specific build's details (`--cancel` / `--retry` a build)
    Status(Box<StatusCmdArgs>),
    /// Manage tenant slots on the remote cluster (needs the admin token)
    #[cfg(feature = "cloud-server")]
    Slots(Box<SlotsCmd>),
    /// Extract Apple SDKs from Xcode.xip, or make a Swift SDK bundle for building iOS apps on Linux
    #[cfg(feature = "linux-cross")]
    Sdk(Box<SdkCmdArgs>),
    /// Build, sign and package an iOS app on Linux without a Mac (experimental)
    #[cfg(feature = "linux-cross")]
    LinuxBuild(Box<LinuxBuildArgs>),
    /// Write a build number and commit into an .xcarchive (optionally assembling it from DerivedData)
    StampArchive(Box<StampArchiveArgs>),
    /// Run the local Unix-socket LLVM CAS plugin server (used by xcodebuild and local build workers)
    CasServe(Box<CasServeArgs>),
    /// Shrink the local compilation cache to a size and age limit
    CasGc(Box<CasGcCmdArgs>),
    /// Print the version (same as --version)
    Version,
}

#[derive(Subcommand)]
enum Commands {
    /// Log in to XCLoom Cloud, or save a self-hosted server's URL, SSH host or token
    Login(Box<LoginCmdArgs>),
    #[command(flatten)]
    Cloud(cloud_commands::CloudCommands),
    #[command(flatten)]
    Analysis(AnalysisCommands),
    #[command(flatten)]
    Workspace(WorkspaceCommands),
    #[command(flatten)]
    Ops(OpsCommands),
    /// Switch between saved servers, such as XCLoom Cloud and a self-hosted one (`list`, `use`, ...)
    Context(Box<context_cli::ContextArgs>),
    /// Compile the app on this machine, or on XCLoom Cloud with --remote
    Build(Box<BuildCmdArgs>),
    /// Drop-in xcodebuild wrapper with fixed-path warm build slots and shared LLVM/Swift CAS
    Xcodebuild(Box<xcodebuild_cli::XcodebuildCmdArgs>),
    /// Compile a single edited Swift file into a signed hot-patch `.dylib` using the direct build index
    Hot(Box<HotCmdArgs>),
    /// Build, sign and export an .ipa
    #[command(
        mut_arg("platform", |a| a.help(args::build_args::ARCHIVE_PLATFORM_HELP)),
        mut_arg("configuration", |a| a.help(args::build_args::ARCHIVE_CONFIGURATION_HELP))
    )]
    Archive(Box<ArchiveCmdArgs>),
    /// Build, check against App Store rules, and upload to TestFlight
    #[command(
        mut_arg("platform", |a| a.help(args::build_args::ARCHIVE_PLATFORM_HELP)),
        mut_arg("configuration", |a| a.help(args::build_args::ARCHIVE_CONFIGURATION_HELP))
    )]
    Testflight(Box<TestflightCmdArgs>),
    /// Build the app, install it on a simulator, device or this Mac, launch it and show its logs
    Run(Box<devux::RunArgs>),
    /// Watch Swift files and asset catalogs and hot-reload changes into the running app
    Dev(Box<devux::DevArgs>),
    /// Run XCTest or SwiftPM tests and print a short pass/fail summary
    Test(Box<devux::TestArgs>),
    /// Run the Build Server Protocol (BSP 2.0) JSON-RPC server over stdio for sourcekit-lsp
    Bsp(Box<BspCmdArgs>),
    #[cfg_attr(
        feature = "studio-ui",
        command(
            about = "Canvas Studio (experimental): branch, preview and compare SwiftUI screens in a browser"
        )
    )]
    #[cfg_attr(
        not(feature = "studio-ui"),
        command(
            about = "Canvas (experimental): headless SwiftUI branch DAG, preview host, and HTTP/SSE API"
        )
    )]
    Canvas(Box<CanvasCmd>),
    /// Install a build on a device over the air, optionally as a side-by-side ".dev" copy
    Ota(Box<edge_cli::OtaArgs>),
    /// Build, inject the .dev runtime without editing source, sign, and serve a single-claim OTA QR for an iPhone
    Preview(Box<preview_cli::PreviewArgs>),
    /// End-to-end encrypted relay tunnel between this machine and an app on a device
    Tunnel(Box<TunnelCmd>),
    /// Install or check the XCLoom skill files for AI coding tools, or show where they are installed
    Skill(Box<SkillCmd>),
    #[cfg_attr(
        feature = "linux-cross",
        command(
            about = "Show which Xcode/Swift a project needs and which are installed; set up the Linux cross toolchain"
        )
    )]
    #[cfg_attr(
        not(feature = "linux-cross"),
        command(
            about = "Show which Xcode and Swift versions a project needs and which are installed"
        )
    )]
    Toolchain(Box<ToolchainCmd>),
    /// Export a signed .ipa from an .xcarchive (a subset of `xcodebuild -exportArchive`; see --help)
    #[command(long_about = PACK_IPA_LONG_ABOUT)]
    PackIpa(Box<PackIpaArgs>),
    /// Code-sign or verify an .app or Mach-O binary without the Keychain (macOS and Linux)
    Sign(Box<SignArgs>),
    /// Package a cross-compiled executable and its SwiftPM resources into a signed iOS .app (and .ipa)
    BundleSpm(Box<BundleSpmArgs>),
    /// Compile .xcassets into Assets.car (replaces actool) or inspect an existing Assets.car
    Car(Box<CarCmd>),
    /// Record which functions run at app launch and write a linker order file to speed up startup
    OrderProfile(Box<OrderProfileArgs>),
    /// Control simulators and the apps on them: boot, install, tap, type, screenshot, logs, crashes
    Sim(Box<SimCmd>),
    /// Inspect and drive a running macOS app through Accessibility without taking focus
    MacosUi(Box<MacosUiCmd>),
    /// Install, launch and drive apps on a connected iPhone or iPad
    Device(Box<DeviceCmd>),
    /// Create or reuse signing certificates and provisioning profiles through App Store Connect
    Provision(Box<ProvisionArgs>),
    /// Upload an existing .ipa to App Store Connect / TestFlight
    UploadAsc(Box<UploadAscArgs>),
    /// Run a standalone HTTP L2 Direct-CAS server (`cas serve`) or sync local direct-engine CAS entries (`cas sync-direct`)
    Cas {
        #[command(subcommand)]
        sub: CasSub,
    },
    /// Run a build worker that takes jobs from the remote cluster
    #[cfg(feature = "cluster-worker")]
    Worker(Box<xcloom_cluster::cli::WorkerArgs>),
    /// Run the control-plane server, or manage workers, tokens, and users (server workers|tokens|users ...)
    #[cfg(feature = "cloud-server")]
    Server(Box<ServerCmdArgs>),
    /// Set up a repository: .xcloom.json, MCP config, agent skills, Git merge drivers and a health check
    Init(Box<InitCmdArgs>),
    /// Capture the app in Light, Dark, Compact SE and Dark + AX-XXXL (RTL with --states) and list layout problems
    Matrix(Box<matrix_cli::MatrixArgs>),
    /// Audit Apple developer caches and simulator disk usage, or safely prune reclaimable storage
    Disk(Box<disk_cli::DiskArgs>),
    /// Explain Apple signing, provisioning, simulator, ITMS-* and XCLoom errors offline, and apply safe fixes
    Explain(Box<explain_cli::ExplainArgs>),
    /// Compare visual screenshots, layout audits, runtime feel, and binary size across git refs or artifact directories
    DiffUi(Box<diff_ui_cli::DiffUiArgs>),
    /// Save a simulator log snapshot, with the crash report attached when the app crashed
    Logs(Box<diag_cli::LogsArgs>),
    /// Run YAML end-to-end flows on a simulator, or convert Maestro flows
    E2e(Box<E2eCmd>),
    /// Internal built-in simulator lease helper (cleanup, acquire, release)
    #[command(name = "__sim-lease-helper", hide = true)]
    SimLeaseHelper {
        /// Internal helper subcommand and flags (`cleanup|acquire|release ...`)
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            help = "Internal helper subcommand and flags (`cleanup|acquire|release ...`)"
        )]
        args: Vec<String>,
    },
    /// Internal built-in parent-death process watchdog (`kqueue` on macOS, `pipe2` on Linux)
    #[command(name = "__process-watchdog", hide = true)]
    ProcessWatchdog {
        /// Internal protocol and observability arguments forwarded to the watchdog process
        #[arg(
            trailing_var_arg = true,
            allow_hyphen_values = true,
            help = "Internal protocol and observability arguments forwarded to the watchdog process"
        )]
        args: Vec<String>,
    },
}

#[cfg(test)]
pub(crate) fn expected_cli_subcommand_count() -> usize {
    69 + usize::from(cfg!(feature = "cloud-server")) * 2
        + usize::from(cfg!(feature = "cluster-worker"))
        + usize::from(cfg!(feature = "linux-cross")) * 2
}

#[cfg(test)]
pub(crate) fn expected_mcp_tool_count() -> usize {
    37 + usize::from(cfg!(feature = "linux-cross"))
}

pub(crate) static CLI_START_INSTANT: std::sync::OnceLock<std::time::Instant> =
    std::sync::OnceLock::new();
pub(crate) static TOKIO_INIT_MS: std::sync::OnceLock<f64> = std::sync::OnceLock::new();

fn main() {
    let raw_argv: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // The worker's privilege-drop `exec` path runs single-threaded before Tokio or proxy env
    // mutation, so it never races background threads or adds startup latency.
    #[cfg(feature = "cluster-worker")]
    xcloom_cluster::cli::run_exec_as_fast_path(&raw_argv);
    // Keep loopback traffic off system proxies.
    // SAFETY: first thread-visible env write in `main`; no other thread or HTTP client exists yet.
    unsafe { xcloom_core::proxy_env::ensure_local_traffic_bypasses_proxies() };
    if !output::is_mcp_stdio_invocation(&raw_argv) {
        output::install_broken_pipe_panic_hook();
    }

    // Fast-path internal helper entrypoints synchronously before building the multi-threaded
    // Tokio runtime or constructing the 51-subcommand clap parser tree.
    {
        let mut raw_it = std::env::args();
        let _bin = raw_it.next();
        if let Some(sub) = raw_it.next() {
            let rest: Vec<String> = raw_it.collect();
            let wants_help = rest.iter().any(|a| a == "-h" || a == "--help");
            if !wants_help {
                if sub == "__process-watchdog" {
                    #[cfg(unix)]
                    std::process::exit(xcloom_core::process_guard::run_process_watchdog_cli(&rest));
                    #[cfg(not(unix))]
                    std::process::exit(2);
                }
                if sub == "__sim-lease-helper" {
                    std::process::exit(xcloom_sim::run_sim_lease_helper_argv(&rest));
                }
                if sub == "__telemetry-send" {
                    std::process::exit(telemetry::run_telemetry_sender_helper());
                }
                if sub == agent_hook_cli::AGENT_HOOK_SUBCOMMAND {
                    std::process::exit(agent_hook_cli::run());
                }
            }
        }
    }

    let t_proc = *CLI_START_INSTANT.get_or_init(std::time::Instant::now);
    // Use an 8 MiB stack for Tokio worker and blocking threads so debug builds on Linux
    // match macOS's 8 MiB stack headroom during deep clap/MCP/JSON schema operations.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
        .expect("build tokio runtime");
    let _ = TOKIO_INIT_MS.set((t_proc.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0);
    let exit_code = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        rt.block_on(async_main(raw_argv))
    })) {
        Ok(code) => code,
        Err(payload) => {
            if output::is_stdout_closed_panic_payload(payload.as_ref()) {
                0
            } else {
                drop(rt);
                std::panic::resume_unwind(payload);
            }
        }
    };
    drop(rt);
    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

/// One-line message for a clap usage error: every non-empty line before `Usage:`, so details
/// that clap prints on following lines (missing `<TARGET>`, valid values, tips) are kept, minus
/// clap's closing "For more information, try '--help'.".
fn usage_error_message(rendered: &str) -> String {
    rendered
        .lines()
        .take_while(|l| !l.starts_with("Usage:"))
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("For more information"))
        .collect::<Vec<_>>()
        .join(" ")
        .trim_start_matches("error: ")
        .to_string()
}

/// A usage error xcloom words itself instead of clap: the xcodebuild flag translation, the
/// missing-subcommand message (whose clap version lists internal commands) and an unknown
/// subcommand clap would answer with a hidden one. `None` for the rest.
fn own_usage_error(e: &clap::Error, argv: &[std::ffi::OsString]) -> Option<(String, String)> {
    use clap::error::ErrorKind;
    match e.kind() {
        ErrorKind::UnknownArgument => {
            usage_hints::xcodebuild_flag_hint(argv).map(|h| (h.message(), h.render()))
        }
        ErrorKind::InvalidSubcommand => {
            usage_hints::UnknownSubcommand::with_hidden_suggestion(e, argv)
                .map(|u| (u.message(), u.render()))
        }
        ErrorKind::MissingSubcommand => {
            let m = usage_hints::missing_subcommand_message(argv);
            Some((m.clone(), m))
        }
        _ => None,
    }
}

async fn async_main(argv: Vec<std::ffi::OsString>) -> i32 {
    let json_requested =
        argv_requests_json(&argv) || cloud_commands::argv_requests_json_format(&argv);
    if help_groups::wants_help_all(&argv) {
        return match help_groups::print_help_all() {
            Ok(()) => 0,
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => 0,
            Err(_) => EXIT_USAGE,
        };
    }
    let cli = match help_groups::parse_cli(&argv) {
        Ok(cli) => cli,
        Err(e) => {
            use clap::error::ErrorKind;
            let informational =
                matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion);
            if !informational {
                let own = own_usage_error(&e, &argv);
                if json_requested {
                    let message = own
                        .map_or_else(|| usage_error_message(&e.render().to_string()), |(m, _)| m);
                    let message = sensitive_args::redact_echoed_argv(&message, &argv);
                    let facts = error_guidance::ErrorFacts {
                        next_command: Some(usage_hints::usage_next_command(&e, &argv)),
                        ..Default::default()
                    };
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        print_json_error("usage_error", &message, EXIT_USAGE, &facts);
                    }));
                    eprintln!(
                        "{}",
                        output::format_json_stderr_summary("usage_error", &message)
                    );
                    return EXIT_USAGE;
                }
                if let Some((_, text)) = own {
                    let text = sensitive_args::redact_echoed_argv(&text, &argv);
                    let color = term_style::TermEnv::stderr().color();
                    eprintln!("{} {text}", term_style::paint("error:", "1;31", color));
                    return EXIT_USAGE;
                }
            }
            // A value clap echoes (`invalid value 'https://u:p@host'`) loses its credentials;
            // such an error is printed plain, every other one as clap styles it.
            let plain = e.render().to_string();
            if !informational {
                let clean = sensitive_args::redact_echoed_argv(&plain, &argv);
                if clean != plain {
                    eprint!("{clean}");
                    return e.exit_code();
                }
            }
            if let Err(io_err) = e.print()
                && io_err.kind() == std::io::ErrorKind::BrokenPipe
                && informational
            {
                return 0;
            }
            return e.exit_code();
        }
    };
    let as_json = cli.json || json_requested;
    telemetry::begin_cli_invocation(&cli.cmd);
    if let Some(name) = telemetry::command_name_for_cli(&cli.cmd) {
        output::set_cli_command(name);
    }
    if let Err(err) = real_main(cli).await {
        if output::is_stdout_closed_error(&err) {
            telemetry::finish_cli_invocation(0, None).await;
            return 0;
        }
        let exit_code = error_exit_code(&err);
        let code = output::error_code(&err);
        let report_already_printed = Output::was_json_emitted();
        if as_json && !report_already_printed {
            let doc = render_cli_error_json(&err, exit_code);
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                // Same layout as usage errors (`print_json_error`) and success documents.
                emit_json_line(serde_json::to_string_pretty(&doc).unwrap_or_default());
            }));
            let message = render_error_message(&err);
            eprintln!("{}", output::format_json_stderr_summary(code, &message));
        } else {
            let message = render_error_message(&err);
            let asc_writes = xcloom_asc::extract_asc_write_calls(&err);
            eprintln!("{}", output::stderr_error_line(&message));
            if !asc_writes.is_empty() {
                eprintln!(
                    "xcloom: ASC write calls completed before failure: {}",
                    asc_writes.join(", ")
                );
            }
            if !as_json && let Some(footer) = explain_cli::format_cli_error_footer(&message, code) {
                eprintln!("{footer}");
            }
        }
        telemetry::finish_cli_invocation(exit_code, Some(code)).await;
        return exit_code;
    }
    telemetry::finish_cli_invocation(0, None).await;
    0
}

async fn run_analysis_cmd(cmd: AnalysisCommands, out: Output) -> Result<()> {
    let as_json = out.is_json();
    match cmd {
        AnalysisCommands::Preflight(a) => {
            // The report is printed by the library; with --json it is the one document on stdout.
            let emit_json = out.json_with(a.json);
            let res = devux::run_preflight_cmd(
                &a.target,
                a.method.as_deref().unwrap_or("app-store"),
                devux::PreflightOptions {
                    simulator_precheck: a.simulator_precheck,
                    auto_simulator_precheck: a.method.is_none(),
                },
                emit_json,
                a.verbose,
            );
            if emit_json
                && res
                    .as_ref()
                    .is_err_and(|e| e.to_string().contains("preflight failed with"))
            {
                Output::mark_json_emitted();
            }
            res?
        }
        AnalysisCommands::Bisect(args) => bisect_cli::run_bisect_cmd(*args, out).await?,
        AnalysisCommands::Verify(v) => verify_cli::run_verify_sub(v.sub, out).await?,
        AnalysisCommands::Xray(x) => tools_cli::run_xray_cmd(*x, out)?,
        AnalysisCommands::Symbolicate(s) => tools_cli::run_symbolicate_cmd(*s, out)?,
        AnalysisCommands::Doctor(a) => {
            let cloud_probe = doctor_cloud::probe_configured_cloud(a.offline).await;
            doctor_cli::run_doctor_with_cloud(
                a.repo.as_deref(),
                doctor_cli::DoctorOutput {
                    json: out.json_with(a.json),
                    verbose: a.verbose,
                },
                a.strict,
                cloud_probe,
            )?;
        }
        AnalysisCommands::Feel(f) => feel_cli::run_feel_sub(f.sub, as_json)?,
        AnalysisCommands::CacheWhy(args) => build_flow::run_cache_why_cmd(*args, out)?,
        AnalysisCommands::Bench(args) => bench_cli::run_bench_cmd(*args, out)?,
        AnalysisCommands::Crash(args) => diag_cli::run_crash_cmd(*args, out)?,
        AnalysisCommands::Trace(args) => diag_cli::run_trace_cmd(*args, out)?,
    }
    Ok(())
}

async fn run_workspace_cmd(cmd: WorkspaceCommands, out: Output) -> Result<()> {
    let as_json = out.is_json();
    match cmd {
        WorkspaceCommands::Clean(a) => devux::run_clean_cmd(
            &a.repo,
            a.derived_data,
            a.canvas,
            a.cas,
            a.dry_run,
            out.json_with(a.json),
        )?,
        WorkspaceCommands::Lsp(a) => {
            devux::run_lsp_cmd(&a.repo, a.write, a.force, out.json_with(a.json))?
        }
        WorkspaceCommands::Completions { shell } => {
            let mut cmd = help_groups::completion_command();
            let mut buf = Vec::new();
            generate(shell, &mut cmd, "xcloom", &mut buf);
            output::write_stdout_bytes_checked(&buf);
        }
        WorkspaceCommands::Mcp {
            serve,
            sub: Some(devux::McpSub::Install(mut a)),
        } => {
            a.json = out.json_with(a.json);
            mcp_server::run_mcp_command(serve, Some(devux::McpSub::Install(a))).await?
        }
        WorkspaceCommands::Mcp {
            serve,
            sub: Some(devux::McpSub::Uninstall(mut a)),
        } => {
            a.json = out.json_with(a.json);
            mcp_server::run_mcp_command(serve, Some(devux::McpSub::Uninstall(a))).await?
        }
        WorkspaceCommands::Mcp { serve, sub } => mcp_server::run_mcp_command(serve, sub).await?,
        WorkspaceCommands::Telemetry(t) => telemetry::run_telemetry_sub(t.sub, out)?,
        WorkspaceCommands::Merge(m) => merge_cli::run_merge_sub(m.sub, as_json)?,
        WorkspaceCommands::Repro(r) => repro_cli::run_repro_sub(r.sub, as_json)?,
        WorkspaceCommands::Branch(b) => branches_cli::run_branch_sub(b.sub, as_json)?,
        WorkspaceCommands::Sandbox(s) => sandbox_cli::run_sandbox_sub(s.sub, as_json).await?,
        WorkspaceCommands::Frameworks(f) => frameworks_cli::run_frameworks_sub(f.sub, as_json)?,
        WorkspaceCommands::Ux(u) => ux_cli::run_ux_sub(u.sub, out).await?,
    }
    Ok(())
}

/// `xcloom version`: the `--version` line, or `{"version": ...}` with --json.
fn print_version(out: Output) {
    if out.is_json() {
        emit_json_line(serde_json::json!({ "version": LONG_VERSION }).to_string());
    } else {
        println!("xcloom {LONG_VERSION}");
    }
}

async fn run_ops_cmd(cmd: OpsCommands, out: Output) -> Result<()> {
    match cmd {
        OpsCommands::Logout => cloud_cli::run_logout_cmd(out).await?,
        OpsCommands::Version => print_version(out),
        OpsCommands::Whoami(a) => cloud_cli::run_whoami_cmd(&a.url, &a.token, out).await?,
        OpsCommands::Record(r) => cluster_cli::run_record_cmd(*r, out).await?,
        OpsCommands::Ci(c) => run_ci_sub(c.sub, out).await?,
        OpsCommands::Status(a) => {
            cluster_cli::run_status_cmd(
                a.build_id.unwrap_or_default(),
                a.watch,
                a.cancel,
                a.reason,
                a.retry,
                a.context,
                a.slot,
                a.url,
                a.token,
                a.ssh,
                out,
            )
            .await?
        }
        #[cfg(feature = "cloud-server")]
        OpsCommands::Slots(s) => cluster_cli::run_slots_sub(s.sub, out).await?,
        #[cfg(feature = "linux-cross")]
        OpsCommands::Sdk(a) => {
            sign_asc_cli::run_sdk_cmd(a.sub, a.iphoneos_sdk, a.out, a.deployment_target, out)?
        }
        #[cfg(feature = "linux-cross")]
        OpsCommands::LinuxBuild(l) => sign_asc_cli::run_linux_build_cmd(*l, out)?,
        OpsCommands::StampArchive(s) => sign_asc_cli::run_stamp_archive_cmd(*s, out)?,
        OpsCommands::CasServe(c) => cluster_cli::run_cas_serve_cmd(*c).await?,
        OpsCommands::CasGc(a) => {
            let CasGcCmdArgs {
                l1_dir,
                max_gb,
                max_bytes,
                max_age_days,
                json,
            } = *a;
            cluster_cli::run_cas_gc_cmd(&l1_dir, max_gb, max_bytes, max_age_days, json, out)?;
        }
    }
    Ok(())
}

async fn real_main(cli: Cli) -> Result<()> {
    let out = Output::new(cli.json);
    let as_json = out.is_json();
    match cli.cmd {
        Commands::Login(a) => {
            if a.status {
                cloud_cli::run_login_status_cmd(&a.url, &a.token, out).await?
            } else if let Some(ws) = a.workspace.as_deref()
                && !a.token.is_empty()
            {
                cloud_cli::run_cloud_token_login_for_workspace(&a.url, &a.token, ws, out).await?
            } else {
                let direct_config = !a.token.is_empty()
                    || !a.admin_token.is_empty()
                    || !a.ssh.is_empty()
                    || !a.slot.is_empty();
                if direct_config {
                    cluster_cli::run_login_cmd(a.url, a.ssh, a.slot, a.token, a.admin_token, out)?
                } else {
                    cloud_cli::run_cloud_device_login(
                        &a.url,
                        a.console_url.as_deref(),
                        a.workspace.as_deref(),
                        a.no_open,
                        a.timeout_secs,
                        out,
                    )
                    .await?
                }
            }
        }
        Commands::Cloud(c) => cloud_commands::run_cloud_cmd(c, out).await?,
        Commands::Analysis(c) => run_analysis_cmd(c, out).await?,
        Commands::Workspace(c) => run_workspace_cmd(c, out).await?,
        Commands::Ops(c) => run_ops_cmd(c, out).await?,
        Commands::Context(c) => context_cli::run_context_cmd(*c, out)?,
        Commands::Build(args) => {
            build_flow::finish_cli_build(&args.to_build_args(as_json), "build").await?
        }
        Commands::Xcodebuild(args) => xcodebuild_cli::run_xcodebuild_cmd(*args, out).await?,
        Commands::Hot(args) => build_flow::run_cli_hot(&args, as_json).await?,
        Commands::Archive(args) => {
            build_flow::finish_cli_build(&args.to_build_args(as_json), "archive").await?
        }
        Commands::Testflight(args) => {
            build_flow::finish_cli_build(&args.to_build_args(as_json), "testflight").await?
        }
        Commands::Run(mut args) => {
            args.json = out.json_with(args.json);
            devux::run_app_cmd(&args).await?
        }
        Commands::Dev(mut args) => {
            args.json = out.json_with(args.json);
            devux::run_dev_cmd(&args).await?
        }
        Commands::Test(mut args) => {
            args.json = out.json_with(args.json);
            devux::run_test_cmd(&args).await?
        }
        Commands::Bsp(a) => {
            let root = a.root;
            let code =
                tokio::task::spawn_blocking(move || xcloom_direct::run_bsp_stdio(&root)).await??;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Canvas(c) => canvas_cli::run_canvas_sub(c.sub, out).await?,
        Commands::Ota(args) => ota_cli::run_ota_cmd(&args, out).await?,
        Commands::Preview(args) => preview_cli::run_preview_cmd(*args, out).await?,
        Commands::Tunnel(t) => tunnel_cli::run_tunnel_sub(t.sub, out).await?,
        Commands::Skill(s) => {
            let cli_subs = cli_subcommands_list();
            let mcp_names = mcp_tool_names_list();
            skill_cli::run_skill_sub(s.sub, &cli_subs, &mcp_names, out)?;
        }
        Commands::Toolchain(t) => toolchain_cli::run_toolchain_sub(t.sub, out)?,
        Commands::PackIpa(p) => sign_asc_cli::run_pack_ipa_cmd(*p, out)?,
        Commands::Sign(s) => sign_asc_cli::run_sign_cmd(*s, out)?,
        Commands::BundleSpm(b) => sign_asc_cli::run_bundle_spm_cmd(*b, out)?,
        Commands::Car(c) => tools_cli::run_car_sub(c.sub, out)?,
        Commands::OrderProfile(o) => tools_cli::run_order_profile_entry(*o, out)?,
        Commands::MacosUi(m) => device_cli::run_macos_ui_sub(m.sub, out)?,
        Commands::Device(d) => device_cli::run_device_sub(d.sub, out).await?,
        Commands::Sim(s) => sim_launch_cli::run_sim_sub(s.sub, out).await?,
        Commands::E2e(e) => e2e_cli::run_e2e_sub(e.sub, out).await?,
        Commands::Provision(p) => sign_asc_cli::run_provision_cmd(*p, out).await?,
        Commands::UploadAsc(u) => sign_asc_cli::run_upload_asc_cmd(*u, out).await?,
        Commands::Cas { sub } => cluster_cli::run_cas_sub(sub, out).await?,
        #[cfg(feature = "cluster-worker")]
        Commands::Worker(w) => xcloom_cluster::cli::run_worker_cmd(*w, out).await?,
        #[cfg(feature = "cloud-server")]
        Commands::Server(a) => match a.sub {
            Some(ServerSub::Workers { sub }) => cluster_cli::run_workers_sub(sub, out).await?,
            Some(ServerSub::Tokens { sub }) => cluster_cli::run_tokens_sub(sub, out).await?,
            Some(ServerSub::Users { sub }) => cluster_cli::run_users_sub(sub, out).await?,
            Some(ServerSub::Keys { sub }) => cluster_cli::run_keys_sub(sub, out).await?,
            Some(ServerSub::Doctor {
                db,
                data_key_env,
                record_receipt,
            }) => cluster_cli::run_doctor_sub(db, data_key_env, record_receipt, out)?,
            None => cluster_cli::run_server_cmd(a.host, a.port, a.static_dir).await?,
        },
        Commands::Init(a) => {
            let init_opts = init_cli::InitOptions {
                github_actions: a.github_actions,
                force: a.force,
                lsp: a.lsp,
                merge_drivers: a.merge_drivers,
                scheme: a.scheme,
                no_generate: a.no_generate,
                json: as_json,
            };
            init_cli::run_init_with_extras(&a.repo, &init_opts, &a.hooks)?;
        }
        Commands::Matrix(args) => matrix_cli::run_matrix_cmd(*args, out).await?,
        Commands::Disk(args) => disk_cli::run_disk_cmd(*args, out)?,
        Commands::Explain(args) => explain_cli::run_explain_cmd(*args, out)?,
        Commands::DiffUi(args) => diff_ui_cli::run_diff_ui_cmd(*args, out).await?,
        Commands::Logs(args) => diag_cli::run_logs_cmd(*args, out)?,
        Commands::SimLeaseHelper { args } => {
            std::process::exit(xcloom_sim::run_sim_lease_helper_argv(&args));
        }
        Commands::ProcessWatchdog { args } => {
            #[cfg(unix)]
            std::process::exit(xcloom_core::process_guard::run_process_watchdog_cli(&args));
            #[cfg(not(unix))]
            {
                let _ = args;
                std::process::exit(2);
            }
        }
    }
    Ok(())
}
