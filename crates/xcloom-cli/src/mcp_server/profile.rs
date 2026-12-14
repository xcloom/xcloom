//! `xcloom mcp --profile`: which tools and arguments `tools/list` shows.
//!
//! The full profile is [`mcp_tools_schema`] as it is. The core profile is built from it with the
//! table below: a one-sentence description per tool and a short one per listed argument; the
//! type, `enum`, `required` and annotations still come from the full schema, so the two listings
//! cannot disagree about what a value may be. `tools/call` checks arguments against the full
//! schema under either profile, so an argument left out of the core listing is still accepted.

use super::schema::mcp_tools_schema;
use serde_json::Value;

/// Which tools `tools/list` shows. `tools/call` accepts every tool under either profile.
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum McpProfile {
    /// The tools an agent uses in most sessions, each with its common arguments.
    #[default]
    Core,
    /// Every tool with every argument.
    Full,
}

/// One tool of the core listing.
pub(super) struct CoreTool {
    pub name: &'static str,
    /// Replaces the full description: one sentence.
    pub description: &'static str,
    /// `(argument, short description)` in listing order. `full_output` is never listed here:
    /// the `initialize` instructions describe it once for every tool.
    pub args: &'static [(&'static str, &'static str)],
}

/// The core listing, picked for the edit-build-run loop the skill describes: build, test, drive
/// the simulator, hot reload, then read what went wrong (explain, logs, crash, symbolicate),
/// check a release (preflight), check Xcode (toolchain), and follow a cloud build (status).
/// Arguments are the ones that loop uses; actions outside it (`xcloom_build` bisect, signing
/// certificates, simulator location and privacy) stay in the full listing.
pub(super) const CORE_TOOLS: &[CoreTool] = &[
    CoreTool {
        name: "xcloom_build",
        description: "Build an Xcode, XcodeGen, Tuist or SwiftPM app here or on the configured cluster; writes build products only.",
        args: &[
            ("repo_dir", "Repository root (default: working directory)"),
            ("scheme", "Xcode scheme (default: .xcloom.json, else auto-detected)"),
            ("platform", "Target platform (default: .xcloom.json, else ios-simulator unless signing inputs are given)"),
            ("configuration", "Build configuration (default: .xcloom.json, else Debug)"),
            ("engine", "Local build engine (default: auto)"),
            ("local", "Build on this machine even if a cluster is configured"),
            ("dry_run", "Return the build plan without building"),
            ("products_dir", "Local .app and dSYMs in <dir>/<Configuration>-<sdk>/. Use a fresh dir to keep this build."),
            ("explain_cache", "Add cache hit/miss reasons to the result"),
            ("team_id", "Team ID for device signing"),
            ("profile", ".mobileprovision to embed in a device build"),
            ("p12", ".p12 signing identity for a device build"),
            ("p12_password_env", "Env var holding the p12 password (default: XCLOOM_P12_PASSWORD)"),
        ],
    },
    CoreTool {
        name: "xcloom_test",
        description: "Run XCTest or SwiftPM tests and return passed, failed, skipped, failures, crashes and flaky retries.",
        args: &[
            ("repo_dir", "Repository root (default: working directory)"),
            ("scheme", "Xcode scheme (default: .xcloom.json, else auto-detected)"),
            ("platform", "Target platform"),
            ("filter", "Run matching tests, e.g. AuthTests/testLogin"),
            ("only_testing", "Strict target/suite/test specifiers, e.g. [\"AppTests/AuthTests/testLogin\"]"),
            ("work_dir", "Use a distinct absolute path outside the checkout per parallel task. Reuse it for retries."),
            ("only_failed", "Retry prior failures only. Rerun the original selection to catch new failures."),
            ("affected_worktree", "Test staged, unstaged and non-ignored untracked paths. Adds to affected. Conflicts with only_failed."),
            ("affected", "Commits: main...HEAD or true (HEAD~1..HEAD). Adds to affected_worktree. Conflicts with only_failed."),
            ("udid", "Simulator UDID or name to test on"),
            ("device_type", "Simulator family when udid is omitted, e.g. iphone-pro, ipad"),
            ("lease_token", "Token of a simulator lease you hold (default: XCLOOM_SIM_LEASE_TOKEN)"),
            ("keep_sim", "Keep the simulator booted for the next run"),
            ("shutdown_after", "Shut down the simulator if this run booted it"),
            ("dry_run", "Return the selected tests without running them"),
        ],
    },
    CoreTool {
        name: "xcloom_sim",
        description: "Drive iOS simulators and macOS apps: lease, boot, install, launch, read the accessibility tree, tap, type, swipe, assert, take and compare screenshots, and run multi-step flows.",
        args: &[
            ("action", "What to do; macos_* actions drive the app named by bundle_id"),
            ("udid", "Simulator UDID (default: the booted one)"),
            ("device_type", "Model or family to lease, e.g. iPhone, iphone-pro, ipad (lease)"),
            ("lease_token", "Token from lease; lease renews it, shutdown releases it (default: XCLOOM_SIM_LEASE_TOKEN)"),
            ("bundle_id", "App bundle ID (launch, logs, crashes, macos_*)"),
            ("app_path", ".app to install (install)"),
            ("target", "Element: @eN from tree, id:..., label:..., label~:... or x,y (tap, type, wait_for)"),
            ("text", "Text to type (type, macos_type)"),
            ("direction", "Swipe direction (swipe; default: up)"),
            ("exists", "Selectors that must exist (assert)"),
            ("not_exists", "Selectors that must be absent (assert)"),
            ("text_contains", "Text that must be on screen (assert)"),
            ("timeout_ms", "Wait limit in ms (wait_for, screenshot; default: 5000)"),
            ("path", "Screenshot PNG to write (screenshot) or image to compare (diff)"),
            ("steps", "Flow steps, e.g. [{\"op\":\"launch\"},{\"op\":\"tap\",\"target\":\"id:login\"}] (flow)"),
        ],
    },
    CoreTool {
        name: "xcloom_hot",
        description: "Hot-reload changed Swift files into the running app, rebuilding and relaunching when a change cannot be patched.",
        args: &[
            ("repo_dir", "Repository root (default: working directory)"),
            ("scheme", "Scheme (default: the hot session or .xcloom.json)"),
            ("platform", "Target platform (default: the hot session, else ios-simulator)"),
            ("udid", "Simulator to relaunch and capture"),
            ("file", "Swift file to patch (default: the changed files)"),
            ("screenshot", "Capture a screenshot after reloading"),
            ("fallback_rebuild", "Rebuild when a change cannot be patched (default: true)"),
        ],
    },
    CoreTool {
        name: "xcloom_explain",
        description: "Explain signing, provisioning, simulator, SwiftPM, linker, App Store Connect and XCLoom errors with ranked causes and fix commands.",
        args: &[
            ("text", "Error text to diagnose"),
            ("file", "Build log file to read"),
            ("build_id", "Cloud build whose log to read"),
            ("repo_dir", "Repository to fix (default: working directory)"),
            ("fix", "Preview safe fixes without changing files"),
            ("fix_id", "Diagnosis ID (diagnoses[].id) to fix"),
            ("apply", "Apply the top fix (or fix_id), with backups"),
        ],
    },
    CoreTool {
        name: "xcloom_logs",
        description: "Read a filtered log snapshot from a booted simulator, with the latest matching crash attached.",
        args: &[
            ("udid", "Booted simulator UUID (default: the only booted one)"),
            ("bundle_id", "Keep lines from this bundle ID"),
            ("process", "Keep lines from this process"),
            ("level", "Minimum level (default: default)"),
            ("since", "Lookback, e.g. 30s, 5m, 1h (default: 5m)"),
            ("max_lines", "Lines to return (default: 200)"),
            ("subsystems", "OSLog subsystems to keep"),
            ("raw", "Keep system daemon noise"),
            ("no_crash_attach", "Do not attach the latest crash"),
        ],
    },
    CoreTool {
        name: "xcloom_crash",
        description: "Find, parse and symbolicate Apple crash reports (.ips or .crash), finding matching dSYMs automatically.",
        args: &[
            ("target", "latest (default), list, or a report path"),
            ("app", "Filter by app or process name"),
            ("bundle_id", "Filter by bundle ID"),
            ("limit", "Reports to list (default: 10)"),
            ("dsyms", ".dSYM bundles or .xcarchive paths to use"),
            ("search_roots", "Folders to search for dSYMs"),
            ("reports_dir", "Folder of reports (default: ~/Library/Logs/DiagnosticReports)"),
            ("full", "Expand Apple system frames"),
            ("include_system", "Let latest pick Apple system processes too"),
        ],
    },
    CoreTool {
        name: "xcloom_symbolicate",
        description: "Turn the addresses in a crash report, or raw addresses, into function, file and line.",
        args: &[
            ("crash_file", ".ips or .crash report"),
            ("address", "One address, e.g. 0x10004a2bc"),
            ("addresses", "Several addresses"),
            ("dsym", ".dSYM, .xcarchive or binary (required for raw addresses)"),
            ("load_address", "Image load address (default: 0x100000000)"),
            ("search_roots", "Folders to search for dSYMs"),
        ],
    },
    CoreTool {
        name: "xcloom_preflight",
        description: "Check an .ipa, .app or .xcarchive offline for App Store Connect rejections (ITMS-*, Guideline 2.5.2, icons, entitlements).",
        args: &[
            ("target", "The .ipa, .app or .xcarchive"),
            ("method", "Distribution method (default: app-store)"),
            ("simulator_precheck", "Check a Debug simulator .app; signing issues become deferred"),
        ],
    },
    CoreTool {
        name: "xcloom_toolchain",
        description: "Report installed Xcode versions and whether the repository's Xcode, Swift and SDK match, or write a Linux cross-toolchain script or Dockerfile.",
        args: &[
            ("action", "What to produce (default: status)"),
            ("repo_dir", "Repository whose .xcode-version and .xcloom.json are read"),
            ("xcode", "Xcode version to check, e.g. 26.4 (status)"),
            ("swift_version", "Swift version to install (setup_script, dockerfile)"),
            ("sdk_path", "SDK to check (status)"),
        ],
    },
    CoreTool {
        name: "xcloom_status",
        description: "Read build server health or one cloud build's status, or cancel or retry that build (needs xcloom login).",
        args: &[
            ("build_id", "Build to inspect, cancel or retry"),
            ("cancel", "Cancel this queued or running build"),
            ("retry", "Re-run this finished build"),
            ("reason", "Cancellation reason"),
            ("context", "Cloud context to use"),
            ("slot", "Slot whose saved token to use"),
        ],
    },
];

/// The `tools/list` array for `profile` (built once per profile).
pub fn mcp_tools_for_profile(profile: McpProfile) -> Value {
    static CORE: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    match profile {
        McpProfile::Full => mcp_tools_schema(),
        McpProfile::Core => CORE.get_or_init(|| core_tools(&mcp_tools_schema())).clone(),
    }
}

/// Builds the core listing from the full schema. A tool or argument named in [`CORE_TOOLS`] but
/// missing from `all` is skipped here and caught by `profile_tests`.
fn core_tools(all: &Value) -> Value {
    let tools = all.as_array().map(Vec::as_slice).unwrap_or_default();
    let mut out = Vec::with_capacity(CORE_TOOLS.len());
    for core in CORE_TOOLS {
        let Some(tool) = tools.iter().find(|t| t["name"] == core.name) else {
            continue;
        };
        let mut tool = tool.clone();
        tool["description"] = core.description.into();
        let schema = &mut tool["inputSchema"];
        let full = schema["properties"].take();
        let mut props = serde_json::Map::new();
        for (arg, text) in core.args {
            if let Some(mut prop) = full.get(*arg).cloned() {
                prop["description"] = (*text).into();
                props.insert((*arg).to_string(), prop);
            }
        }
        schema["properties"] = Value::Object(props);
        out.push(tool);
    }
    Value::Array(out)
}
