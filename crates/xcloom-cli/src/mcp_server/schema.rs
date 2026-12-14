//! MCP tool JSON Schema definitions (`mcp_tools_schema`, 38 tools).

use serde_json::{json, Value};

/// `platform` enum of the build, test and hot tools; `normalize_tool_args` also accepts the
/// aliases `--platform` accepts and rewrites them to these names.
pub(super) const PLATFORMS: [&str; 6] = xcloom_core::config::ApplePlatform::NAMES;
/// The `method` enum: the same names `--method` and `.xcloom.json` `export.method` accept.
pub(super) const EXPORT_METHODS: [&str; 4] = xcloom_core::config::ExportMethod::NAMES;

#[cfg(feature = "studio-ui")]
const CANVAS_MCP_TITLE: &str = "Canvas Studio";
#[cfg(not(feature = "studio-ui"))]
const CANVAS_MCP_TITLE: &str = "Canvas branch DAG and HTTP/SSE API";

#[cfg(feature = "studio-ui")]
const CANVAS_MCP_DESCRIPTION: &str = "Canvas Studio: keep alternative versions of SwiftUI screens as branches (`fork`, 4/5-device `fanout`, `variants` from a prompt), each in its own copy-on-write worktree; preview them on devices including the iPhone Duo (`duo_pair`, `fold_toggle`, 466x678 outer and 951x669 inner displays); capture a 4-cell 1x composite trait/viewport matrix (`matrix_act`) or broadcast a synchronized UI gesture across 2..=8 branches (`broadcast`); attach or record hover-loop H.264 MP4 clips (`attach_clip`, `record_clip`); edit and hot-reload code (`patch`, `rewrite_modifier`); drive the UI (`act`); check Apple layout guidelines (`audit`); compare, version, and export branches (`compare`, `versions`, `pr_bundle`). DESTRUCTIVE: `promote` with `apply_to_root` writes a branch's files into your repository's working tree, and `patch`, `rewrite_modifier`, `restore_version`, and `apply_seed` overwrite branch files.";
#[cfg(not(feature = "studio-ui"))]
const CANVAS_MCP_DESCRIPTION: &str = "Headless Canvas CLI and HTTP/SSE API: keep alternative versions of SwiftUI screens as branches (`fork`, 4/5-device `fanout`, `variants` from a prompt), each in its own copy-on-write worktree; preview them on devices including the iPhone Duo (`duo_pair`, `fold_toggle`, 466x678 outer and 951x669 inner displays); capture a 4-cell 1x composite trait/viewport matrix (`matrix_act`) or broadcast a synchronized UI gesture across 2..=8 branches (`broadcast`); attach or record hover-loop H.264 MP4 clips (`attach_clip`, `record_clip`); edit and hot-reload code (`patch`, `rewrite_modifier`); drive the UI (`act`); check Apple layout guidelines (`audit`); compare, version, and export branches (`compare`, `versions`, `pr_bundle`). DESTRUCTIVE: `promote` with `apply_to_root` writes a branch's files into your repository's working tree, and `patch`, `rewrite_modifier`, `restore_version`, and `apply_seed` overwrite branch files.";

#[cfg(feature = "studio-ui")]
const MATRIX_MCP_DESCRIPTION: &str = "Zero-config standalone 4-state UI trait/viewport sweep on an isolated slim iOS Simulator without starting Canvas Studio: builds the app (or uses `app`), injects libxcloom_matrix_probe.dylib with a per-launch CSPRNG token, optionally taps `tap`, captures simultaneous trait states (Light 393x852, Dark 393x852, Compact 375x667, Dark + AX-XXXL, plus optional `rtl` via `states`), annotates truncation/overflow findings with red boxes in a 2x2 composite PNG, and guarantees clean simulator shutdown.";
#[cfg(not(feature = "studio-ui"))]
const MATRIX_MCP_DESCRIPTION: &str = "Zero-config standalone 4-state UI trait/viewport sweep on an isolated slim iOS Simulator without starting the Canvas HTTP/SSE server: builds the app (or uses `app`), injects libxcloom_matrix_probe.dylib with a per-launch CSPRNG token, optionally taps `tap`, captures simultaneous trait states (Light 393x852, Dark 393x852, Compact 375x667, Dark + AX-XXXL, plus optional `rtl` via `states`), annotates truncation/overflow findings with red boxes in a 2x2 composite PNG, and guarantees clean simulator shutdown.";

/// JSON schema for a display argument: every accepted name from `SimDisplayTarget`, or a screen ID.
fn display_schema(description: &str) -> Value {
    json!({
        "anyOf": [
            {"type": "string", "enum": xcloom_sim::display::SimDisplayTarget::accepted_names()},
            {"type": "string", "pattern": "^[0-9]+$"},
            {"type": "integer", "minimum": 0}
        ],
        "description": description
    })
}

/// MCP tool annotations without the safety hints: `title`, `idempotentHint`, `openWorldHint`.
/// `readOnlyHint` and `destructiveHint` come from [`TOOL_SAFETY`].
fn annotations(title: &str, idempotent: bool, open_world: bool) -> Value {
    json!({
        "title": title,
        "idempotentHint": idempotent,
        "openWorldHint": open_world,
    })
}

/// `(tool, readOnlyHint, destructiveHint)`: the one place the safety hints are decided.
///
/// Hints are per tool, so a tool with several actions carries the hint of its riskiest action.
/// - read-only: no action changes anything on this machine or on a server. Writing an output
///   file the caller named counts as a change, so tools with an optional `out` are not read-only.
/// - destructive: some action deletes or replaces data XCLoom cannot give back (installed apps
///   and their data, saved simulator snapshots, signatures written into a bundle in place,
///   certificates, pruned files and caches, repository files), or publishes outside this machine
///   in a way that cannot be undone (a TestFlight upload). Builds, tests, reports, starting local
///   servers or tunnels, installing XCLoom's own skill files, fixes applied with backups, and
///   cancelling or retrying a cloud build are not destructive.
///
/// A tool missing from this table is reported as destructive; a test checks the table covers
/// every tool exactly once.
pub(super) const TOOL_SAFETY: &[(&str, bool, bool)] = &[
    ("xcloom_build", false, false),
    ("xcloom_testflight", false, true),
    // Not read-only: `cancel` and `retry` change a cloud build.
    ("xcloom_status", false, false),
    ("xcloom_provision", false, true),
    ("xcloom_linux_build", false, false),
    // Not read-only: `html` and `emit_order_file` write files, `upload` sends a report.
    ("xcloom_xray", false, false),
    ("xcloom_car", false, false),
    ("xcloom_order_profile", false, false),
    ("xcloom_symbolicate", true, false),
    ("xcloom_sign", false, true),
    ("xcloom_sim", false, true),
    ("xcloom_device", false, true),
    ("xcloom_test", false, false),
    ("xcloom_canvas", false, true),
    ("xcloom_preflight", true, false),
    // Not read-only: `out` writes the setup script or Dockerfile.
    ("xcloom_toolchain", false, false),
    ("xcloom_ci", false, false),
    ("xcloom_cas_gc", false, true),
    ("xcloom_ota", false, false),
    ("xcloom_tunnel", false, false),
    ("xcloom_skill", false, false),
    ("xcloom_verify", false, false),
    ("xcloom_merge", false, false),
    ("xcloom_feel", false, false),
    ("xcloom_repro", false, false),
    ("xcloom_branch", false, false),
    ("xcloom_sandbox", false, false),
    // Not read-only: `prepare` runs build steps, `snapshot_*` write and delete snapshots.
    ("xcloom_frameworks", false, true),
    ("xcloom_matrix", false, false),
    // Not read-only: `prune` with `apply: true` deletes caches.
    ("xcloom_disk", false, true),
    // Not read-only: `apply: true` patches repository files (with backups).
    ("xcloom_explain", false, false),
    ("xcloom_diff_ui", false, false),
    ("xcloom_crash", true, false),
    ("xcloom_logs", true, false),
    // Not read-only: `chrome_trace` writes a trace file.
    ("xcloom_trace", false, false),
    ("xcloom_e2e", false, false),
    ("xcloom_ux", false, false),
    ("xcloom_hot", false, false),
];

fn apply_safety_hints(tools: &mut [Value]) {
    for tool in tools {
        let name = tool["name"].as_str().unwrap_or_default();
        let (read_only, destructive) = TOOL_SAFETY
            .iter()
            .find(|(n, _, _)| *n == name)
            .map_or((false, true), |&(_, r, d)| (r, d));
        tool["annotations"]["readOnlyHint"] = json!(read_only);
        tool["annotations"]["destructiveHint"] = json!(destructive);
    }
}

/// Every tool takes `full_output` (the context budget in `compact.rs` applies to all of them).
/// Argument aliases (`args::ARG_ALIASES`) are accepted by `tools/call` but not listed: the
/// schema names each argument once, and an `enum` is not repeated in the description.
fn add_full_output(tools: &mut [Value]) {
    for tool in tools {
        if let Some(props) = tool["inputSchema"]["properties"].as_object_mut() {
            props.entry("full_output").or_insert_with(|| {
                json!({"type": "boolean", "description": "Return the whole result instead of one capped to the MCP output budget (default: false)"})
            });
        }
    }
}

pub fn mcp_tools_schema() -> Value {
    static SCHEMA: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let mut all = Vec::with_capacity(38);
            all.extend(mcp_tools_schema_build_and_sign());
            all.extend(mcp_tools_schema_sim_and_canvas());
            all.extend(mcp_tools_schema_edge_and_verify());
            all.extend(mcp_tools_schema_wave2());
            all.extend(mcp_tools_schema_wave3());
            all.extend(mcp_tools_schema_wave17());
            all.extend(mcp_tools_schema_wave20());
            apply_safety_hints(&mut all);
            add_full_output(&mut all);
            Value::Array(all)
        })
        .clone()
}

/// Signing inputs read by `build_args_from_mcp` for both `xcloom_build` and `xcloom_testflight`.
fn signing_file_props() -> serde_json::Map<String, Value> {
    let v = json!({
        "p12_password": {"type": "string", "description": "Password for `p12` (prefer `p12_password_env` / $XCLOOM_P12_PASSWORD; requires `p12`; an empty string is treated as omitted and falls back to `p12_password_env`)"},
        "cert": {"type": "string", "description": "Path to a signing certificate (.pem/.der) for local device builds; must be paired with `key` (relative paths resolve against `repo_dir`)"},
        "key": {"type": "string", "description": "Path to the private key (.pem/.der) matching `cert`; must be paired with `cert` (relative paths resolve against `repo_dir`)"},
        "chain": {"type": "string", "description": "Intermediate CA certificate chain PEM/DER"},
        "extension_profile": {"type": "array", "items": {"type": "string"}, "description": "Provisioning profiles for embedded .appex extensions"}
    });
    match v {
        Value::Object(m) => m,
        _ => unreachable!("signing_file_props is an object literal"),
    }
}

#[inline(never)]
fn mcp_tools_schema_build_and_sign() -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "xcloom_build",
            "description": "Compile an Xcode, XcodeGen, Tuist, or SwiftPM app (`action: \"build\"`, default), or binary-search `good..bad` git commits in an isolated detached worktree to find the exact commit introducing a build, test, or binary size regression (`action: \"bisect\"`). Writes build products only; uploads nothing to Apple. With `action: \"bisect\"`, `cmd` runs through `/bin/sh -c` in the detached worktree.",
            "annotations": annotations("Build app or bisect regression", false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["build", "bisect"], "description": "Operation: build (default) or bisect a regression across good..bad commits"},
                    "repo_dir": {"type": "string", "description": "Repository root to build or bisect (default: the server's working directory)"},
                    "ref": {"type": "string", "description": "Commit recorded with the build (default: HEAD); it must be the checked-out HEAD, because sources are read from the working tree"},
                    "scheme": {"type": "string", "description": "Xcode scheme (default: `scheme` from .xcloom.json, else auto-detected)"},
                    "platform": {"type": "string", "enum": PLATFORMS, "description": "Target platform (default: from .xcloom.json; else ios-simulator for local builds without signing inputs, ios otherwise)"},
                    "xcode": {"type": "string", "description": "Required Xcode version, e.g. 26.4 (default: .xcode-version / .xcloom.json, else the selected Xcode)"},
                    "local": {"type": "boolean", "description": "Build on this machine even if a remote cluster is configured"},
                    "fresh_vm": {"type": "boolean", "description": "Remote builds: run on a fresh macOS VM, never on one that already ran an earlier build of this workspace (build; default: false)"},
                    "products_dir": {"type": "string", "description": "Local build output for the .app and dSYMs under <products_dir>/<Configuration>-<sdk>/ (relative to repo_dir). Use a fresh directory outside the checkout for delayed installs. The result's products_dir and app_path point there."},
                    "dirty": {"type": "boolean", "description": "Remote builds: always record the build as <commit>-dirty-<hash> and upload the working tree as it is, with uncommitted changes and untracked files that are not git-ignored. A remote build already does this when the working tree differs from HEAD, unless `require_clean` is set or .xcloom.json has `\"remote_dirty\": false` (build; default: false)"},
                    "require_clean": {"type": "boolean", "description": "Remote builds: fail with `dirty_working_tree` when the working tree differs from HEAD instead of uploading it as <commit>-dirty-<hash>; cannot be combined with `dirty` (build; default: false)"},
                    "workspace_root": {"type": "string", "description": "Monorepo root holding local SwiftPM packages referenced with ../ paths (default: `workspace_root` in .xcloom.json, else the git root)"},
                    "configuration": {"type": "string", "description": "Build configuration, e.g. Release (default: from .xcloom.json; else Debug for build)"},
                    "explain_cache": {"type": "boolean", "description": "Include detailed cache hit/miss breakdown and miss reasons in the build output (build; default: false)"},
                    "team_id": {"type": "string", "description": "Apple Developer Team ID for device signing (build; default: from .xcloom.json or the project)"},
                    "p12": {"type": "string", "description": "Path to a .p12 signing identity keystore for local device builds (build; relative paths resolve against `repo_dir`)"},
                    "p12_password_env": {"type": "string", "description": "Name of the environment variable holding the `p12` password (preferred over `p12_password` so secrets stay out of transcripts; requires `p12`; default: XCLOOM_P12_PASSWORD) (build)"},
                    "profile": {"type": "string", "description": "Path to a .mobileprovision or .provisionprofile file to embed for local device builds (build; relative paths resolve against `repo_dir`)"},
                    "good": {"type": "string", "description": "Known-good ancestor commit, tag, or ref (bisect)"},
                    "bad": {"type": "string", "description": "Known-bad commit, tag, or ref (bisect; default: HEAD)"},
                    "engine": {"type": "string", "enum": ["direct", "auto", "xcodebuild"], "description": "Local build engine (`auto` default for `action: build`; `direct` default for `action: bisect`)"},
                    "max_app_bytes": {"type": "integer", "description": "Fail a bisected commit when the built .app exceeds this byte budget (bisect)"},
                    "max_ipa_bytes": {"type": "integer", "description": "Fail a bisected commit when the packaged .ipa exceeds this byte budget (bisect)"},
                    "cmd": {"type": "string", "description": "Shell predicate command executed in the detached bisect worktree; exit 0 is good, non-zero is bad (bisect)"},
                    "build_before_cmd": {"type": "boolean", "description": "Build each bisect step before running `cmd` (bisect; default: false)"},
                    "dry_run": {"type": "boolean", "description": "Return the build plan (steps, engine, external changes) without building (build; default: false)"},
                    "out": {"type": "string", "description": "Output path: the .ipa for archive/testflight and Linux builds"},
                    "fallback_config": {"type": "string", "description": ".xcloom.json to use when the repository has none"},
                    "locked_packages": {"type": "boolean", "description": "Enforce locked SwiftPM package resolution from Package.resolved (default: false)"},
                    "no_warm_slots": {"type": "boolean", "description": "Disable fixed-path warm build slots for local xcodebuild runs (default: false)"},
                    "remote_cas": {"type": "string", "description": "Direct-engine L2 remote CAS URL; the token comes from XCLOOM_REMOTE_CAS_TOKEN or XCLOOM_TOKEN"},
                    "remote_cas_read_only": {"type": "boolean", "description": "Pull-only mode for `remote_cas` (default: false)"},
                    "remote_cas_required": {"type": "boolean", "description": "Fail when `remote_cas` is unreachable instead of building locally (default: false)"},
                    "untrusted_pr": {"type": "boolean", "description": "Best-effort static preflight for untrusted code: isolated caches, no repo hooks, plugins or macros (build; default: false)"},
                    "cloned_source_packages_dir": {"type": "string", "description": "Pre-seeded SwiftPM SourcePackages directory for offline direct builds (build)"},
                    "adhoc_inspect": {"type": "boolean", "description": "Inspection only: ad-hoc sign `platform: ios` direct builds without a certificate; such builds install nowhere and cannot be uploaded (build; default: false)"},
                    "hot_ready": {"type": "boolean", "description": "Local builds: compile hot-reload ready (`-enable-implicit-dynamic`, `-interposable`, and C-1 resource hot-routing shims on iOS 17+ / macOS 14+ Debug targets; set XCLOOM_NO_RESOURCE_HOT=1 to disable resource shims only) (build; default: false)"},
                    "full_output": {"type": "boolean", "description": "Return the full uncompacted JSON payload instead of the default context-budgeted compact diagnostics + source context summary (default: false)"}
                }
            }
        }),
        json!({
            "name": "xcloom_testflight",
            "description": "Build and archive the app, run the App Store preflight checks, package an .ipa, and upload it to App Store Connect / TestFlight. DESTRUCTIVE / external: publishes a build to App Store Connect and consumes its build number; this cannot be undone.",
            "annotations": annotations("Upload build to TestFlight", false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_dir": {"type": "string", "description": "Repository root to build (default: the server's working directory)"},
                    "ref": {"type": "string", "description": "Commit recorded with the build (default: HEAD); it must be the checked-out HEAD, because sources are read from the working tree"},
                    "scheme": {"type": "string", "description": "Xcode scheme (default: from .xcloom.json, else auto-detected)"},
                    "xcode": {"type": "string", "description": "Required release (non-beta) Xcode version, e.g. 26.4"},
                    "platform": {"type": "string", "enum": PLATFORMS, "description": "Target platform (default: from .xcloom.json, else ios)"},
                    "configuration": {"type": "string", "description": "Build configuration (default: from .xcloom.json, else Release)"},
                    "local": {"type": "boolean", "description": "Build on this machine even if a remote cluster is configured"},
                    "workspace_root": {"type": "string", "description": "Monorepo root holding local SwiftPM packages referenced with ../ paths (default: `workspace_root` in .xcloom.json, else the git root)"},
                    "team_id": {"type": "string", "description": "Apple Developer team ID (default: from .xcloom.json or the project)"},
                    "wait": {"type": "boolean", "description": "Wait until App Store Connect finishes processing the build"},
                    "changelog": {"type": "string", "description": "TestFlight \"What to Test\" notes for this build"},
                    "groups": {"type": "array", "items": {"type": "string"}, "description": "TestFlight beta group names or IDs to give the build to"},
                    "uses_non_exempt_encryption": {"type": "boolean", "description": "Export compliance answer to declare for the build (usesNonExemptEncryption). Omit to declare nothing."},
                    "submit_beta_review": {"type": "boolean", "description": "Submit the processed build for TestFlight Beta App Review (default false)."},
                    "dry_run": {"type": "boolean", "description": "Build, archive, preflight, and package without uploading to App Store Connect (default false)."},
                    "allow_asc_writes": {"type": "boolean", "description": "Explicitly authorize App Store Connect writes (required for non-dry-run TestFlight uploads; default false)."},
                    "out": {"type": "string", "description": "Output path: the .ipa for archive/testflight and Linux builds"},
                    "fallback_config": {"type": "string", "description": ".xcloom.json to use when the repository has none"},
                    "locked_packages": {"type": "boolean", "description": "Enforce locked SwiftPM package resolution from Package.resolved (default: false)"},
                    "no_warm_slots": {"type": "boolean", "description": "Disable fixed-path warm build slots for local xcodebuild runs (default: false)"},
                    "remote_cas": {"type": "string", "description": "Direct-engine L2 remote CAS URL; the token comes from XCLOOM_REMOTE_CAS_TOKEN or XCLOOM_TOKEN"},
                    "remote_cas_read_only": {"type": "boolean", "description": "Pull-only mode for `remote_cas` (default: false)"},
                    "remote_cas_required": {"type": "boolean", "description": "Fail when `remote_cas` is unreachable instead of building locally (default: false)"},
                    "p12": {"type": "string", "description": "Sign with this PKCS#12 (.p12) certificate instead of the Keychain (local builds)"},
                    "p12_password_env": {"type": "string", "description": "Name of the environment variable that holds the .p12 password (default: XCLOOM_P12_PASSWORD)"},
                    "profile": {"type": "string", "description": "Provisioning profile to embed instead of auto-selecting one"},
                    "archive_out": {"type": "string", "description": "Write and keep the produced .xcarchive at this exact path (local builds)"},
                    "overwrite": {"type": "boolean", "description": "Allow replacing an existing XCLoom-generated .xcarchive at `archive_out` (default: false)"},
                    "build_number": {"type": "string", "description": "CFBundleVersion to embed instead of the monotonic UTC build number"},
                    "xcode_archive": {"type": "boolean", "description": "Run `xcodebuild archive` directly (local builds; default: false)"},
                    "xcode_export": {"type": "boolean", "description": "Export the .ipa with `xcodebuild -exportArchive` and Xcode automatic signing (local builds; default: false)"},
                    "no_upload_symbols": {"type": "boolean", "description": "Omit debug symbols (dSYMs / Symbols/) from TestFlight exports (default: false; symbols are included by default)"},
                    "auto_bump_closed_train": {"type": "boolean", "description": "When App Store Connect rejects a closed version train, bump the patch version, re-sign and retry the upload once (default: false)"},
                    "full_output": {"type": "boolean", "description": "Return the full uncompacted JSON payload instead of the default context-budgeted compact diagnostics summary (default: false)"}
                }
            }
        }),
    ];
    // Both tools sign through the same `build_args_from_mcp`, so they share these properties.
    for tool in &mut tools {
        if let Some(props) = tool["inputSchema"]["properties"].as_object_mut() {
            props.extend(signing_file_props());
        }
    }
    tools.push(json!({
        "name": "xcloom_status",
        "description": "Read the remote build server's health, inspect one build's status and cache statistics, cancel a queued/running build (`cancel: true`), or retry a finished build (`retry: true`). Needs `xcloom login` first. Changes server state when `cancel` or `retry` is true.",
        "annotations": annotations("Build server status, cancel, or retry", false, true),
        "inputSchema": {
            "type": "object",
            "properties": {
                "build_id": {"type": "string", "description": "Build ID to inspect, cancel, or retry (omit for server health; required for `cancel` and `retry`)"},
                "cancel": {"type": "boolean", "description": "Cancel this queued or running build (requires `build_id`; mutually exclusive with `retry`; default: false)"},
                "reason": {"type": "string", "description": "Optional cancellation reason recorded when `cancel` is true"},
                "retry": {"type": "boolean", "description": "Re-run this finished build with the same parameters and retained source (requires `build_id`; mutually exclusive with `cancel`; default: false)"},
                "context": {"type": "string", "description": "Named cloud context to use (overrides current context and XCLOOM_CONTEXT)"},
                "slot": {"type": "string", "description": "Slot (tenant) whose saved token to use"}
            }
        }
    }));
    tools.push(json!({
        "name": "xcloom_provision",
        "description": "Create or reuse Apple signing certificates and provisioning profiles through the App Store Connect API, sync the app's capabilities from its .entitlements files, and cache the results (.mobileprovision and .p12, mode 0600). Pass `bundle_ids` explicitly or `dev_for` (repo / project / workspace / project.yml / .app) to discover `.dev` main + extension/Watch bundle IDs and entitlements automatically with a manual checklist for non-automatable Apple Portal/server items. DESTRUCTIVE / external: creates certificates, profiles, bundle IDs, and devices in your Apple account, and with `revoke_expired` revokes certificates.",
        "annotations": annotations("Provision signing assets", false, true),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_ids": {"type": "array", "items": {"type": "string"}, "description": "Bundle IDs to provision: the app first, then its extensions (required unless `dev_for` is given)"},
                "dev_for": {"type": "string", "description": "Path to a repo, .xcworkspace, .xcodeproj, project.yml, or .app to discover `.dev` bundle IDs (main + extensions/Watch) and entitlements automatically"},
                "scheme": {"type": "string", "description": "Optional Xcode scheme or app target name to inspect with `dev_for`"},
                "bundle_id_suffix": {"type": "string", "description": "Bundle ID suffix for `dev_for` (default: .dev)"},
                "profile_type": {"type": "string", "enum": ["ios-app-store", "ios-app-adhoc", "ios-app-development", "mac-app-store", "mac-app-development", "mac-app-direct", "tvos-app-store", "tvos-app-adhoc", "tvos-app-development"], "description": "Provisioning profile kind (default: ios-app-development with `dev_for`, else ios-app-store)"},
                "cert_type": {"type": "string", "enum": ["ios-distribution", "ios-development", "mac-app-distribution", "distribution", "development", "developer-id"], "description": "Certificate kind (default: the one that matches profile_type)"},
                "team_id": {"type": "string", "description": "Apple Developer Team ID (10-char OU) for multi-team cache partitioning"},
                "devices": {"type": "array", "items": {"type": "string"}, "description": "Devices to register for development/ad-hoc profiles, as `UDID:Name`"},
                "entitlements": {"anyOf": [{"type": "object", "additionalProperties": {"type": "string"}}, {"type": "string"}], "description": "Map of bundle ID (or \"*\" for all) to an .entitlements file, or a single .entitlements path (or `bundle_id=path` spec), whose capabilities are enabled in App Store Connect"},
                "revoke_expired": {"type": "boolean", "description": "If the certificate quota is full, revoke only already-expired certificates of a compatible type"},
                "revoke_certificate_ids": {"type": "array", "items": {"type": "string"}, "description": "If the certificate quota is full, revoke exactly these valid certificate ids (breaks profiles and machines using them)"},
                "dry_run": {"type": "boolean", "description": "Read-only: return the list of App Store Connect changes without making any"},
                "key": {"type": "string", "description": "Existing private key (.pem/.der) to reuse an existing certificate that matches it"},
                "p12": {"type": "string", "description": "Existing .p12 keystore to reuse an existing certificate that matches it"},
                "p12_password": {"type": "string", "description": "Password for `p12` and for the generated .p12 (prefer `p12_password_env` / $XCLOOM_P12_PASSWORD so secrets stay out of transcripts)"},
                "p12_password_env": {"type": "string", "description": "Name of the environment variable holding the `p12` password (default: XCLOOM_P12_PASSWORD)"},
                "cache_dir": {"type": "string", "description": "Where to cache profiles and keys (default: ~/.cache/xcloom/provisioning)"},
                "force_refresh": {"type": "boolean", "description": "Ignore the cache and fetch fresh assets from App Store Connect"}
            }
        }
    }));
    #[cfg(feature = "linux-cross")]
    tools.push(json!({
        "name": "xcloom_linux_build",
        "description": "Build, sign, and package an iOS .ipa without a Mac, using Apple SDKs extracted from Xcode.xip (`xcloom sdk extract-xip`). Overwrites `output_ipa`; uploads nothing.",
        "annotations": annotations("Build iOS app without a Mac", true, false),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_dir": {"type": "string", "description": "Repository root, Package.swift directory, or .xcodeproj (default: the server's working directory)"},
                "output_ipa": {"type": "string", "description": "Where to write the .ipa (default: ./App.ipa)"},
                "sdk_path": {"type": "string", "description": "Extracted iPhoneOS.sdk directory (default: the installed cross toolchain's SDK)"},
                "swift_sdk": {"type": "string", "description": "Installed SE-0387 Swift SDK ID override"},
                "scheme": {"type": "string", "description": "Scheme or target to build (default: auto-detected)"},
                "configuration": {"type": "string", "description": "Build configuration, e.g. Debug or Release (default: Release)"},
                "deployment_target": {"type": "string", "description": "Minimum iOS deployment target version (default: from the project)"},
                "bundle_id": {"type": "string", "description": "Override the bundle identifier"},
                "short_version": {"type": "string", "description": "Override the marketing version (CFBundleShortVersionString)"},
                "build_number": {"type": "string", "description": "Override the build number (CFBundleVersion)"},
                "work_dir": {"type": "string", "description": "Directory for intermediate build files (default: a temporary directory)"},
                "object_cache_dir": {"type": "string", "description": "Directory that caches compiled object files between runs"},
                "profile": {"type": "string", "description": "Provisioning profile (.mobileprovision) to embed"},
                "entitlements": {"type": "string", "description": "Entitlements plist to embed in the signature"},
                "team_id": {"type": "string", "description": "Apple Developer team ID to embed in the signature"},
                "cert": {"type": "string", "description": "Signing certificate (PEM or DER); must be paired with `key`"},
                "key": {"type": "string", "description": "Private key (PEM or DER) matching `cert`; must be paired with `cert`"},
                "p12": {"type": "string", "description": "PKCS#12 (.p12) keystore holding the certificate and private key"},
                "p12_password_env": {"type": "string", "description": "Name of the environment variable holding the `p12` password (default: XCLOOM_P12_PASSWORD)"},
                "chain": {"type": "string", "description": "Intermediate CA certificates (PEM or DER) to include in the signature"},
                "untrusted": {"type": "boolean", "description": "Untrusted repository: no host Package.swift/macros, confined flag paths, sandboxed compiler/linker steps"},
                "sandbox": {"type": "string", "enum": ["auto", "required", "off"], "description": "Compiler/linker sandboxing policy"},
                "allow_unsupported": {"type": "array", "items": {"type": "string"}, "description": "Unsupported input categories to leave out instead of failing (XCLOOM-LINUX-UNSUPPORTED)"}
            }
        }
    }));
    let rest = json!([
        {
            "name": "xcloom_xray",
            "description": "Analyze an .ipa, .xcarchive, or .app: download and install size, size by module and symbol, likely unused code and assets, duplicate images in Assets.car, and size changes against a baseline. Can also write an HTML size map, a startup symbol order file, and upload the breakdown to XCLoom Cloud.",
            "annotations": annotations("Analyze app size", true, true),
            "inputSchema": {
                "type": "object",
                "required": ["target"],
                "properties": {
                    "target": {"type": "string", "description": "The .ipa, .xcarchive, or .app to analyze"},
                    "baseline": {"type": "string", "description": "Older build to compare against; adds a `diff` section to JSON (or a Markdown diff report when `markdown: true`)"},
                    "linkmap": {"type": "string", "description": "Xcode link map (LinkMap.txt) for exact per-file sizes"},
                    "baseline_linkmap": {"type": "string", "description": "Link map for `baseline`"},
                    "dsym": {"type": "array", "items": {"type": "string"}, "description": "dSYM bundles, .xcarchive or DWARF files that name stripped functions and map them to modules; dSYMs next to the target are used without this"},
                    "trace_order": {"type": "string", "description": "SanitizerCoverage trace file recorded at app start, used to build the order file"},
                    "emit_order_file": {"type": "string", "description": "Write a linker .order file (startup functions first) to this path"},
                    "html": {"type": "string", "description": "Write an interactive HTML size map to this path"},
                    "markdown": {"type": "boolean", "description": "Return a Markdown report instead of JSON"},
                    "summary": {"type": "boolean", "description": "Return compact totals and top findings instead of the full symbol table (default: false)"},
                    "upload": {"type": "boolean", "description": "Upload the size breakdown to XCLoom Cloud (PUT /v1/builds/:build_id/xray)"},
                    "build_id": {"type": "string", "description": "Remote build ID to attach the uploaded X-Ray report to (defaults to XCLOOM_BUILD_ID)"},
                    "url": {"type": "string", "description": "Optional XCLoom Cloud server URL override for `upload`"},
                    "base_branch": {"type": "string", "description": "Base branch name to diff against when uploading (defaults to GITHUB_BASE_REF or repo default)"}
                }
            }
        },
        {
            "name": "xcloom_car",
            "description": "Compile .xcassets asset catalogs into Assets.car without Xcode (`compile`), or list what an existing Assets.car contains (`inspect`). `compile` overwrites Assets.car in `out_dir`.",
            "annotations": annotations("Compile or inspect asset catalogs", true, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["compile", "inspect"], "description": "compile: .xcassets -> Assets.car; inspect: read an Assets.car"},
                    "xcassets": {"type": "array", "items": {"type": "string"}, "description": "Input .xcassets directories (compile)"},
                    "out_dir": {"type": "string", "description": "Output directory for Assets.car and app icon PNGs (compile; default: current directory)"},
                    "platform": {"type": "string", "enum": ["ios", "macos", "watchos", "tvos", "visionos"], "description": "Platform to compile for (compile; default: ios)"},
                    "app_icon": {"type": "string", "description": "App icon set name to export (compile; default: none)"},
                    "min_deployment_target": {"type": "string", "description": "Minimum OS version, e.g. 17.0 (compile; default: 17.0)"},
                    "allow_unsupported": {"type": "boolean", "description": "Compile even if entries cannot be reproduced (XCLOOM-CAR-UNSUPPORTED); they are listed in unsupported_assets"},
                    "car_path": {"type": "string", "description": "Assets.car file to read (inspect)"}
                }
            }
        },
        {
            "name": "xcloom_order_profile",
            "description": "Find the functions an app runs at startup and write a linker .order file that puts them together, verify an order file with alternating ABBA cold-launch page-in measurement and Mach-O LC_SYMTAB packing checks (`verify: true`), or generate a per-Pod/SwiftPM/static-lib cold-launch leaderboard from an Xcode LinkMap.txt (`linkmap`). Works from a SanitizerCoverage trace or /usr/bin/sample.",
            "annotations": annotations("Profile and verify startup order", false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "binary": {"type": "string", "description": "App binary, .app, .ipa, .xcarchive, or .dSYM to resolve symbols against"},
                    "trace_offsets": {"type": "string", "description": "Trace file written by the probe (XCLOOM_ORDER_OUT)"},
                    "emit_probe": {"type": "string", "description": "Write the SanitizerCoverage probe C source to this path"},
                    "print_flags": {"type": "boolean", "description": "Return the compiler and linker flags needed for tracing"},
                    "sample": {"type": "string", "description": "PID or executable path of a running process to sample (macOS)"},
                    "sample_file": {"type": "string", "description": "Existing /usr/bin/sample output to parse instead of sampling"},
                    "duration_secs": {"type": "number", "description": "How long to sample, in seconds (default: 2)"},
                    "out": {"type": "string", "description": "Write the resulting .order file to this path"},
                    "verify": {"type": "boolean", "description": "Verify an order file via alternating ABBA cold-launch measurement and Mach-O LC_SYMTAB packing checks"},
                    "app": {"type": "string", "description": "Baseline Mach-O binary or .app bundle for `verify` (falls back to `binary`)"},
                    "ordered_app": {"type": "string", "description": "Ordered Mach-O binary or .app bundle linked with `-order_file` (REQUIRED for `verify` A/B verification; never defaulted to `app`)"},
                    "linkmap": {"type": "string", "description": "Xcode LinkMap.txt path for per-Pod/SwiftPM/static-lib cold-launch leaderboard analysis"},
                    "order_file": {"type": "string", "description": "Existing linker `.order` file to verify or score against `linkmap`"},
                    "rounds": {"type": "integer", "description": "Number of alternating ABBA launch rounds for `verify` (default: 4)"},
                    "udid": {"type": "string", "description": "Explicit already-booted iOS Simulator UUID for live `.app` A/B verification with `verify`"},
                    "out_md": {"type": "string", "description": "Optional path to write the Markdown verification or LinkMap leaderboard report"}
                }
            }
        },
        {
            "name": "xcloom_symbolicate",
            "description": "Turn addresses in an Apple crash report (.ips/.crash) or a list of raw addresses into function names, files, and line numbers. When `crash_file` is supplied and `dsym` is omitted, automatically discovers UUID-matched .dSYM bundles from DerivedData, Archives, and `search_roots`. Read-only.",
            "annotations": annotations("Symbolicate crash", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "dsym": {"type": "string", "description": ".dSYM bundle, dSYMs folder, .xcarchive, or binary with debug info (optional for `crash_file` when auto-discovering by UUID; required for raw `address`/`addresses`)"},
                    "crash_file": {"type": "string", "description": "Crash report (.ips or .crash) to symbolicate"},
                    "search_roots": {"type": "array", "items": {"type": "string"}, "description": "Optional extra directories to scan when auto-discovering UUID-matched .dSYM bundles for `crash_file`"},
                    "address": {"type": "string", "description": "One runtime address, e.g. 0x10004a2bc (when no crash_file)"},
                    "addresses": {"type": "array", "items": {"type": "string"}, "description": "Several runtime addresses (when no crash_file)"},
                    "load_address": {"type": "string", "description": "Address the image was loaded at (default: 0x100000000)"}
                }
            }
        },
        {
            "name": "xcloom_sign",
            "description": "Code-sign or verify an .app bundle or Mach-O binary without the macOS Keychain, list Keychain signing identities read-only (`list-keychain`, zero popups), or import a Keychain identity (`import-keychain`, interactive TTY required unless isolated keychain credentials are supplied). DESTRUCTIVE unless `verify_only` or `action: list-keychain`.",
            "annotations": annotations("Code-sign app or inspect Keychain", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["sign", "verify", "list-keychain", "import-keychain"], "description": "Operation: sign (default), verify, list-keychain (read-only), or import-keychain"},
                    "target": {"type": "string", "description": ".app bundle or Mach-O binary (required for sign/verify)"},
                    "verify_only": {"type": "boolean", "description": "Only check the existing signature; change nothing"},
                    "hardened_runtime": {"type": "boolean", "description": "Sign with the macOS Hardened Runtime flag (needed for notarization)"},
                    "entitlements": {"type": "string", "description": "Entitlements plist to embed in the main executable"},
                    "cert": {"type": "string", "description": "Signing certificate (PEM or DER); use with `key`"},
                    "key": {"type": "string", "description": "Private key (PEM or DER) for `cert`"},
                    "chain": {"type": "string", "description": "Optional intermediate CA certificate chain (PEM or DER)"},
                    "p12": {"type": "string", "description": ".p12 keystore holding certificate and key (password from `p12_password_env`, default $XCLOOM_P12_PASSWORD). Without cert/key/p12 the signature is ad-hoc"},
                    "p12_password_env": {"type": "string", "description": "Name of the environment variable holding the `p12` password (default: XCLOOM_P12_PASSWORD; keeps secrets out of tool arguments)"},
                    "team_id": {"type": "string", "description": "Team ID to record in the signature or select for `import-keychain`"},
                    "keychain": {"type": "string", "description": "Optional keychain file path override (`list-keychain` / `import-keychain`)"},
                    "keychain_password_env": {"type": "string", "description": "Environment variable holding the password for an isolated `keychain` file (`import-keychain`; default: XCLOOM_KEYCHAIN_PASSWORD)"},
                    "profile_dirs": {"type": "array", "items": {"type": "string"}, "description": "Optional provisioning profile directories to cross-reference or import matching profiles from (`list-keychain` / `import-keychain`)"},
                    "cache_dir": {"type": "string", "description": "Provisioning cache root override (`list-keychain` / `import-keychain`)"},
                    "include_expired": {"type": "boolean", "description": "Include expired Keychain certificates (`list-keychain`)"},
                    "cert_sha256": {"type": "string", "description": "Select a specific certificate by SHA-256 hex (`import-keychain`)"},
                    "cert_sha1": {"type": "string", "description": "Select a specific certificate by SHA-1 hex (`import-keychain`)"},
                    "include_distribution": {"type": "boolean", "description": "Allow exporting an Apple Distribution private key (`import-keychain`)"}
                }
            }
        }
    ]);
    tools.extend(rest.as_array().cloned().unwrap_or_default());
    tools
}

#[inline(never)]
fn mcp_tools_schema_sim_and_canvas() -> Vec<Value> {
    let v = json!([
        {
            "name": "xcloom_sim",
            "description": "Drive iOS simulators and macOS apps in the background: list, boot, lease, install, launch, read the accessibility tree, tap, type, swipe, press keys and buttons, wait for elements, take and compare screenshots, read logs and crashes, run multi-step flows, and set location, privacy, locale, orientation, iPhone Duo posture, and app-state snapshots. Shut down simulators you booted when you are done. DESTRUCTIVE: `shutdown` stops a simulator (refused for one another holder leased), `install` replaces an installed app, `launch_instrumented` may hydrate container data or terminate a running app, and `snapshot_restore` / `snapshot_delete` replace or delete saved app state.",
            "annotations": annotations("Simulator and macOS UI automation", false, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["status", "profiles", "explain", "list", "boot", "shutdown", "lease", "lease_list", "lease_renew", "lease_release", "lease_reap", "install", "launch", "launch_instrumented", "open_url", "location_set", "location_route", "location_clear", "privacy", "locale", "push", "capture", "snapshot", "daemon_status", "daemon_stop", "tree", "assert", "tap", "type", "swipe", "drag", "key", "button", "unfold", "fold", "hinge", "ui", "rotate", "calibrate", "wait_for", "screenshot", "displays", "diff", "logs", "crashes", "macos_tree", "macos_tap", "macos_type", "macos_screenshot", "flow", "snapshot_save", "snapshot_restore", "snapshot_list", "snapshot_delete"], "description": "What to do. `status`, `profiles`, `explain`, `lease_list`, `snapshot`, `daemon_status`, `assert`, and `snapshot_list` only read; `lease*` manage shared-machine leases; `macos_*` drive the macOS app named by `bundle_id`; `snapshot_*` save and restore app state; `calibrate` needs the touch probe app"},
                    "udid": {"type": "string", "description": "Simulator UDID (default: the booted simulator; REQUIRED explicit 8-4-4-4-12 UUID for launch_instrumented, snapshot_save, and snapshot_restore where implicit \"booted\" is refused on shared hosts)"},
                    "angle": {"type": "number", "description": "Target hinge angle in degrees 0..180 (hinge; 0=folded, 180=unfolded)"},
                    "appearance": {"type": "string", "enum": ["light", "dark"], "description": "Light or dark appearance (ui; screenshot applies it before the capture and puts it back afterwards unless persist_ui)"},
                    "content_size": {"type": "string", "description": "Preferred text size, e.g. large, extra-extra-extra-large, accessibility-extra-extra-extra-large, or xxxl / ax-xxxl (ui; screenshot)"},
                    "increase_contrast": {"type": "boolean", "description": "Turn Increase Contrast on or off (ui; screenshot)"},
                    "orientation": {"type": "string", "enum": ["portrait", "portrait-upside-down", "landscape-left", "landscape-right", "face-up", "face-down"], "description": "Target simulator orientation (rotate)"},
                    "orientations": {"type": "array", "items": {"type": "string", "enum": ["portrait", "portrait-upside-down", "landscape-left", "landscape-right", "all"]}, "description": "Interface orientations to measure (calibrate; default: the current one). Needs the touch probe app `dev.xcloom.touchprobe` installed"},
                    "dry_run": {"type": "boolean", "description": "Measure without writing calibration records (calibrate)"},
                    "auto_unfold": {"type": "boolean", "description": "With `duo_both` or `display: \"inner\"`, headlessly unfold to 180 deg before capturing `primary-1` and refold back to 0 deg (screenshot)"},
                    "category": {"type": "string", "description": "Optional slimming category ID filter (profiles)"},
                    "for_path": {"type": "string", "description": "App .app bundle or project directory to analyze for app-aware simulator slimming (explain, boot, lease)"},
                    "profile_path": {"type": "string", "description": "JSON profile file overriding kept/disabled slim categories and daemons (explain, boot, lease)"},
                    "keep_categories": {"type": "array", "items": {"type": "string"}, "description": "Slim categories to keep active (explain, boot, lease)"},
                    "disable_categories": {"type": "array", "items": {"type": "string"}, "description": "Slim categories to disable (explain, boot, lease)"},
                    "keep_daemons": {"type": "array", "items": {"type": "string"}, "description": "Daemon labels to keep active (explain, boot, lease)"},
                    "device_type": {"type": "string", "description": "Device model or family to lease, e.g. \"iPhone\", \"iphone-pro\", \"iphone-duo\", \"ipad\", exact name, or UDID (lease; default: iPhone — prefers latest iOS runtime and stock Apple models)"},
                    "runtime": {"type": "string", "description": "lease: optional runtime filter, e.g. \"27.3\", \"iOS.27.3\", \"27\", or \"latest\""},
                    "min_os": {"type": "string", "description": "lease: optional minimum OS version floor, e.g. \"27.0\" or \"27.3\""},
                    "adopt": {"type": "boolean", "description": "lease: allow a simulator someone else already booted (never shut down by XCLoom)"},
                    "stock": {"type": "boolean", "description": "boot/lease: skip background daemon slimming and clear any persistent slimmed daemon overrides"},
                    "wait_secs": {"type": "integer", "description": "lease: seconds to wait with bounded backoff when the simulator pool or cold-boot storm gate is busy (default: 60; pass 0 to fail immediately)"},
                    "lease_token": {"type": "string", "description": "Token of a lease you hold (`token` in the lease result; default: XCLOOM_SIM_LEASE_TOKEN). `lease` renews it in place, while a call without it gets another simulator; `shutdown` refuses a simulator someone else leased (`simulator_leased`) and releases your own lease"},
                    "ttl_secs": {"type": "integer", "description": "lease/lease_renew/capture: lease time-to-live in seconds (default: 900 for lease and capture; omitted on lease_renew preserves existing TTL)"},
                    "ttl_only": {"type": "boolean", "description": "lease: govern the lease by `ttl_secs` only with no owner process (cannot be combined with `owner_pid`; default: false)"},
                    "owner_pid": {"type": "integer", "minimum": 1, "description": "lease/lease_renew/lease_release: explicit owner process PID (cannot be combined with `ttl_only`; defaults to the MCP server PID)"},
                    "no_shutdown": {"type": "boolean", "description": "lease_release: keep the simulator running when releasing the lease (simulators XCLoom did not boot are never shut down; default: false)"},
                    "force": {"type": "boolean", "description": "lease_release: remove a lease you do not hold when its simulator is already shut down (refused while the simulator runs; default: false)"},
                    "timeout_ms": {"type": "integer", "description": "wait_for/screenshot: milliseconds to wait for the selector (default: 5000)"},
                    "display": display_schema("Which display: primary (iPhone Duo outer; aliases cover, outer, folded), primary-1 (iPhone Duo inner; aliases inner, unfolded, main, secondary), or a numeric screen ID from `displays` (tree, tap, type, swipe, drag, wait_for, flow, screenshot)"),
                    "duo_display": {"type": "string", "enum": ["cover", "inner", "both"], "description": "iPhone Duo display choice for screenshot: cover, inner, or both (screenshot)"},
                    "duo_both": {"type": "boolean", "description": "Capture both iPhone Duo displays: `path` (outer) plus `<stem>.inner.png` or `inner_out` (screenshot)"},
                    "inner_out": {"type": "string", "description": "Optional explicit PNG output path for the iPhone Duo inner display when `duo_both` is true or `duo_display` is `both` (screenshot)"},
                    "install": {"type": "string", "description": ".app to install first; launched when `launch` is omitted (screenshot)"},
                    "clean_install": {"type": "boolean", "description": "Uninstall the app's CFBundleIdentifier before installing `install` (screenshot; default: false)"},
                    "launch": {"type": "string", "description": "Bundle id (or `auto` with `install`) to terminate and relaunch before the capture (screenshot)"},
                    "terminate_first": {"type": "boolean", "description": "Terminate any running instance of the app before installing or launching (screenshot; automatic with `launch_args` or `clean_install`; default: false)"},
                    "launch_args": {"type": "array", "items": {"type": "string"}, "description": "Arguments for the launched app (screenshot)"},
                    "locale": {"type": "string", "description": "Optional locale override passed via -AppleLanguages / -AppleLocale on launch, e.g. zh_CN or en_US (screenshot)"},
                    "wait_for": {"type": "string", "description": "Optional accessibility selector to wait for before settling pixels, e.g. label~:Settings or id:home_tab (screenshot)"},
                    "min_wait_ms": {"type": "integer", "description": "Minimum ms to wait after launch before allowing frame settle to complete (screenshot)"},
                    "status_bar": {"type": "boolean", "description": "Show the fixed 9:41 status bar (screenshot; cleared afterwards unless persist_ui)"},
                    "persist_ui": {"type": "boolean", "description": "screenshot: keep appearance, content_size, increase_contrast and status_bar applied after the capture (default false: they are put back; an auto_unfold hinge always folds back)"},
                    "settle_ms": {"type": "integer", "description": "unfold / fold / hinge: ms to wait for the display transition (default 1200). screenshot: longest wait for each display to stop changing, also after auto_unfold (default 1500, 10000 after a launch; a launch whose app draws no content in that time is an error)"},
                    "wait_change_ms": {"type": "integer", "description": "Fail when the screen shows no visible change within this many ms (tap)"},
                    "first": {"type": "boolean", "description": "When a selector matches several usable elements, take the first instead of failing with ambiguous_selector; same as #1 (tap, type, assert; default: false)"},
                    "app_path": {"type": "string", "description": ".app bundle to install (install)"},
                    "bundle_id": {"type": "string", "description": "App bundle ID (launch, launch_instrumented, logs, crashes, telemetry) or the macOS app for macos_* actions"},
                    "dylib": {"type": "string", "description": "Existing iphonesimulator Mach-O .dylib path to inject via SIMCTL_CHILD_DYLD_INSERT_LIBRARIES (launch_instrumented)"},
                    "dylibs": {"type": "array", "items": {"type": "string"}, "description": "Optional list of iphonesimulator Mach-O .dylib paths to inject in order (launch_instrumented)"},
                    "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Child environment variables mapped to SIMCTL_CHILD_* (launch_instrumented)"},
                    "hydrate_dir": {"type": "string", "description": "Optional seed directory (Documents/ and/or Library/) hydrated via APFS clonefile before launch (launch_instrumented)"},
                    "timeout_secs": {"type": "integer", "description": "Bounded launch timeout in seconds (launch_instrumented; default: 30)"},
                    "terminate_existing": {"type": "boolean", "description": "Terminate an existing running instance of the app before launching (launch_instrumented; default: false)"},
                    "args": {"type": "array", "items": {"type": "string"}, "description": "Arguments passed to the launched app (launch, launch_instrumented)"},
                    "url": {"type": "string", "description": "URL to open (open_url)"},
                    "lat": {"type": "number", "description": "Latitude in degrees -90..90 (location_set)"},
                    "lon": {"type": "number", "description": "Longitude in degrees -180..180 (location_set)"},
                    "coords": {"type": "string", "description": "Optional 'lat,lon' string alternative to lat/lon (location_set)"},
                    "route_path": {"type": "string", "description": "Path to a GPX or JSON GPS route file (location_route)"},
                    "speed_mps": {"type": "number", "description": "Optional travel speed in meters/second for route interpolation (location_route)"},
                    "interval_ms": {"type": "integer", "description": "Delay between route waypoint updates in ms (location_route; default: 500)"},
                    "keep": {"type": "boolean", "description": "Leave final route coordinate active instead of clearing on exit (location_route; default: false)"},
                    "privacy_action": {"type": "string", "enum": ["grant", "revoke", "reset"], "description": "Privacy permission action: grant, revoke, or reset (privacy)"},
                    "service": {"type": "string", "description": "CoreSimulator privacy service, e.g. location, location-always, photos, contacts, calendar, reminders, microphone, motion, media-library, siri, all (privacy)"},
                    "region": {"type": "string", "description": "Optional 2-letter ISO region override, e.g. US, GB, JP, DE (locale)"},
                    "payload": {"type": "string", "description": "Path to a validated APNs JSON payload file containing 'aps' (push)"},
                    "manifest": {"type": "string", "description": "Path to a declarative batch capture JSON manifest (capture)"},
                    "out_dir": {"type": "string", "description": "Optional output directory override for relative shot paths (capture)"},
                    "booted": {"type": "boolean", "description": "Only list booted simulators (list)"},
                    "shutdown": {"type": "boolean", "description": "Only list shut-down simulators (list)"},
                    "target": {"type": "string", "description": "Element: @eN from the tree, id:..., label:..., label~:..., [focused], or x,y. Off-screen and covered matches are skipped; several usable matches fail with ambiguous_selector unless #N or first is given (tap, type, wait_for, macos_tap, macos_type)"},
                    "text": {"type": "string", "description": "Text to type (type, macos_type)"},
                    "key": {"type": "string", "description": "Key name (up, down, left, right, select, menu, enter, escape, tab, backspace) or HID usage code (key; default: enter)"},
                    "button": {"type": "string", "enum": ["home", "lock", "side-button", "siri", "apple-pay"], "description": "Hardware button (button; default: home)"},
                    "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "description": "Swipe direction (swipe; default: up)"},
                    "distance": {"type": "number", "description": "Swipe length in points (swipe; default: 280)"},
                    "from": {"type": "string", "description": "Start coordinate 'X,Y' in points (drag)"},
                    "to": {"type": "string", "description": "End coordinate 'X,Y' in points (drag)"},
                    "via": {"type": "array", "items": {"type": "string"}, "description": "Optional intermediate 'X,Y' waypoints in points (drag)"},
                    "duration_ms": {"type": "integer", "description": "Gesture duration in milliseconds 20..=10000 (drag, swipe)"},
                    "record": {"type": "string", "description": "Output MP4 path to record the flow with zero screenshot-polling contention (flow)"},
                    "fps": {"type": "integer", "description": "Target constant frame rate for flow recording via FFmpeg -fps_mode cfr (default 60; 0 keeps raw simctl output)"},
                    "path": {"type": "string", "description": "Screenshot output PNG (screenshot, macos_screenshot) or the new image to compare (diff)"},
                    "baseline": {"type": "string", "description": "Reference PNG to compare `path` against (diff)"},
                    "diff_out": {"type": "string", "description": "Write a PNG highlighting the differences here (diff)"},
                    "dsym": {"type": "string", "description": ".dSYM used to symbolicate crashes (crashes, telemetry)"},
                    "telemetry": {"type": "boolean", "description": "Also report frame hitches, memory, error logs, and crashes caused by the action"},
                    "return_tree": {"type": "boolean", "description": "Return the accessibility tree after the action"},
                    "after_snapshot": {"type": "boolean", "description": "Return the post-action settled `@eN` snapshot and delta via the resident daemon (tap, type, swipe; default: false)"},
                    "settle": {"type": "string", "enum": ["none", "first_change", "stable"], "description": "Screen settle strategy for daemon-backed gestures (tap, type, swipe)"},
                    "inspect": {"type": "boolean", "description": "Inject the opt-in open-source debug view-hierarchy inspector dylib on Simulator Debug launch (launch; default: false)"},
                    "inspect_port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Optional localhost port for the debug view inspector (launch, snapshot)"},
                    "steps": {"type": ["integer", "array"], "items": {"type": "object"}, "description": "drag: interpolated steps 2..=240 as an integer, e.g. 50 for smooth 60fps capture; flow: the flow steps as an array, e.g. [{\"op\":\"launch\",...},{\"op\":\"tap\",...}]"},
                    "name": {"type": "string", "description": "Snapshot name (`[A-Za-z0-9._-]`, max 64 chars) (snapshot_save, snapshot_restore, snapshot_delete)"},
                    "keychain": {"type": "boolean", "description": "Capture or restore simulator Keychain SQLite files with the snapshot (snapshot_save, snapshot_restore; default: false)"},
                    "note": {"type": "string", "description": "Optional short note recorded in snapshot.json (snapshot_save)"},
                    "overwrite": {"type": "boolean", "description": "Overwrite an existing snapshot with the same name (snapshot_save; default: false)"},
                    "include_private_views": {"type": "boolean", "description": "Include private UIKit/AppKit system chrome nodes filtered by default (tree, assert; default: false)"},
                    "exists": {"type": "array", "items": {"type": "string"}, "description": "Selectors asserted to exist in the accessibility tree (assert)"},
                    "not_exists": {"type": "array", "items": {"type": "string"}, "description": "Selectors asserted to be absent from the accessibility tree (assert)"},
                    "text_contains": {"type": "array", "items": {"type": "string"}, "description": "Substrings asserted to appear in the label or value of an element at least partly on screen; text scrolled out of view does not count (assert)"},
                    "no_truncation": {"type": "boolean", "description": "Assert no label ends in an ellipsis, no horizontal viewport overflow, and rendered text checked via Vision OCR is not truncated; returns not_checked when OCR is unavailable or the UI tree is empty on a screen with text (assert; default: false)"},
                    "strict_coverage": {"type": "boolean", "description": "With `no_truncation`, return not_checked instead of passing when some on-screen text elements could not be matched to OCR (assert; default: false)"},
                    "no_crashes": {"type": "boolean", "description": "Assert zero recent crash reports (assert; default: false)"},
                    "no_error_logs": {"type": "boolean", "description": "Assert zero recent OSLog error/fault messages (assert; default: false)"},
                    "app": {"type": "string", "description": "App name or bundle ID filter for crash/log checks (assert)"},
                    "process": {"type": "string", "description": "Process name filter for OSLog checks (assert)"},
                    "last_secs": {"type": "integer", "description": "Lookback window in seconds for crash/log checks (assert; default: 30)"},
                    "full_output": {"type": "boolean", "description": "Bypass MCP default context-budget output compaction (default: false)"}
                }
            }
        },
        {
            "name": "xcloom_device",
            "description": "Manage physical iPhones and iPads over `xcrun devicectl` (list, install, launch, terminate, pull crashes), start, stop, check or attach the managed XCLoom device runner (`runner_start`, `runner_stop`, `runner_status`, `runner_attach`), export `XCLoomDeviceRunner` (`export_runner`) or the in-app `#if DEBUG` `XCLoomHotAgent` (`export_agent`), and drive the device UI through the runner (tree, tap, type, swipe, screenshot, act). Pass `bundle_id` to `runner_start`, `runner_attach`, or any UI action to target that app via `POST /wda/apps/launch` instead of SpringBoard. Without `port`, UI actions use the managed runner for `device` and start it when none is running. DESTRUCTIVE: `install` replaces an installed app, `terminate` stops a running app, and `runner_stop` stops the runner.",
            "annotations": annotations("Physical device automation", false, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["list", "install", "launch", "terminate", "crashes", "runner_start", "runner_stop", "runner_status", "runner_attach", "tree", "tap", "type", "swipe", "screenshot", "act", "export_runner", "export_agent"], "description": "What to do; runner_attach launches/attaches the target app on the USB runner via POST /wda/apps/launch; tree/tap/type/swipe/screenshot/act talk to the device runner (the managed one unless `port` is given); export_agent writes the `#if DEBUG` XCLoomHotAgent Swift package or single file"},
                    "device": {"type": "string", "description": "Device UDID or name (default: auto, the only connected device)"},
                    "app_path": {"type": "string", "description": ".app or .ipa to install (install)"},
                    "bundle_id": {"type": "string", "description": "App bundle ID (launch, terminate, runner_start, runner_attach, or target app attached before tree/tap/type/swipe/screenshot/act)"},
                    "args": {"type": "array", "items": {"type": "string"}, "description": "Arguments passed to the app (launch, runner_attach)"},
                    "out_dir": {"type": "string", "description": "Where to save crash reports (crashes; default: ./device-crashes), the runner project (export_runner; default: ./XCLoomDeviceRunner), or the hot-reload agent export (export_agent; default: ./XCLoomHotAgentExport)"},
                    "format": {"type": "string", "enum": ["spm", "file"], "description": "Export format for `export_agent`: `spm` (local Swift package `XCLoomHotAgent`, default) or `file` (single `XCLoomDeviceAppHotAgent.swift`)"},
                    "dsym": {"type": "string", "description": ".dSYM used to symbolicate pulled crash reports (crashes)"},
                    "host": {"type": "string", "description": "Host of a runner you started yourself (with `port`; default: 127.0.0.1)"},
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Port of a runner you started yourself; skips the managed runner"},
                    "project": {"type": "string", "description": "Exported XCLoomDeviceRunner.xcodeproj the managed runner builds (runner_start and UI actions; default: one exported into the XCLoom state directory)"},
                    "bundle_id_prefix": {"type": "string", "description": "Bundle identifier prefix of the runner project (export_runner, runner_start; default: com.example.xcloomrunner)"},
                    "team_id": {"type": "string", "description": "Apple Team ID that signs the runner project (export_runner, runner_start)"},
                    "runner_port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Port the managed runner listens on inside the phone (default: 8100)"},
                    "local_port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Local port forwarded to the managed runner over USB (default: a free port)"},
                    "ready_timeout_secs": {"type": "integer", "description": "Seconds to wait for a newly started runner to answer (runner_start; default: 180)"},
                    "op": {"type": "string", "enum": ["tap", "swipe", "type", "press_button", "tree"], "description": "Raw runner operation (act; default: tree)"},
                    "target": {"type": "string", "description": "Element: @eN, label/id selector, or \"x,y\" (tap, type, act)"},
                    "x": {"type": "number", "description": "X coordinate in points (tap, swipe start, act)"},
                    "y": {"type": "number", "description": "Y coordinate in points (tap, swipe start, act)"},
                    "to_x": {"type": "number", "description": "Swipe end X in points (swipe, act)"},
                    "to_y": {"type": "number", "description": "Swipe end Y in points (swipe, act)"},
                    "duration_secs": {"type": "number", "description": "Swipe duration in seconds (swipe, act)"},
                    "text": {"type": "string", "description": "Text to type (type, act)"},
                    "button": {"type": "string", "description": "Hardware button for press_button, e.g. home (act)"},
                    "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "description": "Swipe direction when no coordinates are given (swipe; default: up)"},
                    "distance": {"type": "number", "description": "Swipe distance in points (swipe; default: 300)"},
                    "path": {"type": "string", "description": "Output PNG path (screenshot; default: ./device-screenshot.png)"},
                    "return_tree": {"type": "boolean", "description": "Return the accessibility tree after the action (default: true)"},
                    "include_screenshot": {"type": "boolean", "description": "Also return a screenshot after the action"}
                }
            }
        },
        {
            "name": "xcloom_test",
            "description": "Run the project's XCTest or SwiftPM tests and return a compact summary: passed, failed, skipped, duration, failures, crashes, and flake retries. Supports fail-closed git-diff affected-target selection (`affected`), rerunning only prior failures (`only_failed`), bounded per-test flake retries (`retry_flakes`) with honest `flaky` reporting, and `dry_run` selection previews.",
            "annotations": annotations("Run tests", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_dir": {"type": "string", "description": "Repository root (default: the server's working directory)"},
                    "scheme": {"type": "string", "description": "Xcode scheme to test (default: from .xcloom.json, else auto-detected)"},
                    "configuration": {"type": "string", "description": "Xcode build configuration override (e.g. Staging, Release; defaults to .xcloom.json / .xcscheme)"},
                    "filter": {"anyOf": [{"type": "string"}, {"type": "array", "items": {"type": "string"}}], "description": "Only run matching tests, e.g. `AuthTests/testLogin` or an array of filter patterns"},
                    "only_testing": {"type": "array", "items": {"type": "string"}, "description": "Strict Apple target/suite/test specifiers (same as repeatable `--only-testing`, e.g. `[\"AppTests/AuthTests/testLogin\"]`); fails closed on unmatched targets under Direct Engine"},
                    "engine": {"type": "string", "enum": ["auto", "direct", "xcodebuild"], "description": "Local test build engine (default: auto)"},
                    "platform": {"type": "string", "enum": PLATFORMS, "description": "Test on ios-simulator or macos. Defaults to the repository platform when configured."},
                    "workspace_root": {"type": "string", "description": "Monorepo root holding local SwiftPM packages referenced with ../ paths (default: `workspace_root` in .xcloom.json, else the git root)"},
                    "udid": {"type": "string", "description": "iOS Simulator UDID or name to test on (both engines); booted through XCLOOM_SIM_BOOT_CMD or a `sim-boot` queue on PATH when present, and left running if it was already booted"},
                    "device_type": {"type": "string", "description": "Simulator device family or model when `udid` is omitted (`iphone-se`, `iphone-pro`, `iphone-duo`, `ipad`, exact name, or UDID)"},
                    "runtime": {"type": "string", "description": "Optional simulator OS runtime filter (e.g. `27.3` or `latest`)"},
                    "min_os": {"type": "string", "description": "Optional minimum simulator OS version floor (e.g. `27.0`)"},
                    "shutdown_after": {"type": "boolean", "description": "Shut down the simulator after the tests if this run booted it, verify it reached Shutdown, and fail the run otherwise (default: false, best-effort shutdown)"},
                    "keep_sim": {"type": "boolean", "description": "Keep the leased simulator booted after tests finish so subsequent test runs in this session reuse it without a cold boot (default: false)"},
                    "lease_token": {"type": "string", "description": "Token of a simulator lease you hold (from `xcloom_sim` `lease`; default: XCLOOM_SIM_LEASE_TOKEN); with `udid` the leased simulator is reused and left running"},
                    "stock": {"type": "boolean", "description": "Boot the iOS Simulator in stock mode instead of slim mode when tests require system services slim mode pauses (default: false)"},
                    "rerun_failed_stock": {"type": "boolean", "description": "When a slim-mode simulator test run fails, rerun only the failing tests once under stock mode and label tests that pass on stock as `slim_suspect` (default: false)"},
                    "no_cache": {"type": "boolean", "description": "Bypass local/global Direct Engine and xcodebuild compilation caches for this test run (default: false)"},
                    "affected_worktree": {"type": "boolean", "description": "Select tests for staged, unstaged and non-ignored untracked files. Combine with affected for the union. Incompatible with only_failed."},
                    "affected": {"anyOf": [{"type": "string"}, {"type": "boolean"}], "description": "Test committed changes (PR main...HEAD, true for HEAD~1..HEAD). Combine with affected_worktree for the union. Conflicts with only_failed."},
                    "allow_empty": {"type": "boolean", "description": "Exit 0 with a warning instead of failing with `no_affected_tests` when `affected` or `affected_worktree` selects no tests (default: false)"},
                    "only_failed": {"type": "boolean", "description": "Retry prior failures with the same project, platform, scheme, configuration and work_dir. Rerun the original selection to catch new failures."},
                    "retry_flakes": {"type": "integer", "description": "Retry failing tests individually up to N times (`0..=10`; sets integer `flaky` count and `flake_report.clean_pass: false` when a test fails then passes)"},
                    "dry_run": {"type": "boolean", "description": "Compute and return the affected/selected test plan without executing tests (default: false)"},
                    "upload": {"type": "boolean", "description": "Upload the structured test summary to XCLoom Cloud (`PUT /v1/builds/<build_id>/summary`; default: false)"},
                    "build_id": {"type": "string", "description": "XCLoom Cloud build ID for `upload` (falls back to XCLOOM_BUILD_ID)"},
                    "url": {"type": "string", "description": "XCLoom Cloud API base URL for `upload` (defaults to XCLOOM_CLOUD_URL or `xcloom login`)"},
                    "local": {"type": "boolean", "description": "Compatibility no-op flag (`xcloom_test` always runs locally on this machine)"},
                    "cloned_source_packages_dir": {"type": "string", "description": "Pre-seeded SwiftPM SourcePackages directory (checkouts/ and artifacts/) for offline direct test runs"},
                    "developer_dir": {"type": "string", "description": "Xcode DEVELOPER_DIR override for direct test compilation and execution"},
                    "cache_dir": {"type": "string", "description": "Direct CAS cache directory override"},
                    "work_dir": {"type": "string", "description": "Direct build directory. Reuse a distinct path per parallel task to isolate retries on either engine."},
                    "remote_cas": {"type": "string", "description": "Direct-engine L2 remote CAS URI (s3://, r2://, file://, or an xcloom-server URL); the token comes from XCLOOM_REMOTE_CAS_TOKEN or XCLOOM_TOKEN"},
                    "remote_cas_read_only": {"type": "boolean", "description": "Pull-only mode for `remote_cas` (default: false)"},
                    "untrusted_pr": {"type": "boolean", "description": "Treat the repository as an untrusted PR: no repo shell script phases or plugins (default: false)"},
                    "full_output": {"type": "boolean", "description": "Bypass MCP default context-budget output compaction (default: false)"}
                }
            }
        },
        {
            "name": "xcloom_canvas",
            "description": CANVAS_MCP_DESCRIPTION,
            "annotations": annotations(CANVAS_MCP_TITLE, false, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["init", "graph", "screens", "populate", "fork", "fanout", "duo_pair", "fold_toggle", "variants", "comment", "patch", "act", "matrix_act", "broadcast", "audit", "modifiers", "rewrite_modifier", "motion", "attach_clip", "record_clip", "compare", "versions", "restore_version", "seed", "apply_seed", "promote", "pr_bundle", "hot_flags"], "description": "Canvas operation"},
                    "repo_dir": {"type": "string", "description": "Repository root that holds the canvas (default: the server's working directory)"},
                    "node_id": {"type": "string", "description": "Branch (node) to act on (default: root)"},
                    "node_ids": {"type": "array", "items": {"type": "string"}, "description": "Target Canvas node IDs, 1..=8 nodes (broadcast)"},
                    "label": {"type": "string", "description": "Display name for a new branch (init, fork, act with branch_flow)"},
                    "axis": {"type": "string", "enum": ["variant", "flow", "fanout"], "description": "Kind of branch to create (fork; default: variant)"},
                    "device_model": {"type": "string", "description": "Device preset for the new branch, e.g. iphone-duo, iphone-18-pro, iphone-17-pro (fork)"},
                    "duo_posture": {"type": "string", "enum": ["folded", "unfolded", "unfolded_portrait", "tent"], "description": "iPhone Duo posture (fork, fold_toggle; fold_toggle without it switches folded/unfolded)"},
                    "width_pt": {"type": "integer", "description": "Explicit screen width in points (fork)"},
                    "height_pt": {"type": "integer", "description": "Explicit screen height in points (fork)"},
                    "include_pseudo_2x": {"type": "boolean", "description": "Add a branch with 2x-long pseudo-localized strings (fanout)"},
                    "include_duo": {"type": "boolean", "description": "Add a linked iPhone Duo outer + inner pair (fanout)"},
                    "prompt": {"type": "string", "description": "What the variants should change (variants)"},
                    "count": {"type": "integer", "description": "Number of variants (variants; default: 3)"},
                    "x_norm": {"type": "number", "description": "Pin position across the screen, 0 to 1 (comment; default: 0.5)"},
                    "kind": {"type": "string", "description": "Gesture kind, e.g. tap, swipe or type (broadcast)"},
                    "x": {"type": "number", "description": "Gesture point x in points (matrix_act, broadcast)"},
                    "y": {"type": "number", "description": "Gesture point y in points (matrix_act, broadcast)"},
                    "end_x": {"type": "number", "description": "Swipe end x in points (broadcast)"},
                    "end_y": {"type": "number", "description": "Swipe end y in points (broadcast)"},
                    "settle": {"description": "How long to wait after the gesture: \"none\", \"first_change\", \"stable\" or {\"mode\", \"quiet_ms\", \"max_wait_ms\"} (matrix_act, broadcast)"},
                    "bundle_id": {"type": "string", "description": "Bundle ID of the app under the matrix probe (matrix_act)"},
                    "session_token": {"type": "string", "description": "Session token of a running `xcloom canvas serve` (matrix_act, broadcast)"},
                    "action_spec": {"type": "object", "description": "Gesture as an object {op, target, target_accessibility_id, text}; fields override nothing already given at the top level (matrix_act)"},
                    "y_norm": {"type": "number", "description": "Pin position down the screen, 0 to 1 (comment; default: 0.5)"},
                    "element_id": {"type": "string", "description": "Accessibility element the comment refers to (comment)"},
                    "author": {"type": "string", "description": "Comment author (comment; default: agent)"},
                    "text": {"type": "string", "description": "Comment text (comment) or text to type (act, matrix_act, broadcast)"},
                    "path": {"type": "string", "description": "File inside the branch, relative to the repository (patch, modifiers, rewrite_modifier)"},
                    "content": {"type": "string", "description": "New full file content (patch)"},
                    "module_name": {"type": "string", "description": "Swift module name used when compiling for hot reload (patch, rewrite_modifier)"},
                    "auto_compile": {"type": "boolean", "description": "Compile and hot-reload the change into the running preview (patch, rewrite_modifier)"},
                    "op": {"type": "string", "enum": ["tap", "type", "swipe", "duo_pair", "fold_toggle"], "description": "UI action (act, matrix_act; default: tap)"},
                    "target": {"type": "string", "description": "Element to act on (act, matrix_act)"},
                    "target_accessibility_id": {"type": "string", "description": "Accessibility identifier or label resolved per node before falling back to normalized coordinates (matrix_act, broadcast)"},
                    "gesture": {"type": "object", "description": "Gesture payload `{kind, x, y, end_x, end_y, text}` dispatched across target nodes (broadcast)"},
                    "align_delay_ms": {"type": "integer", "description": "Common-start barrier delay in milliseconds across broadcast targets (broadcast; default: 25)"},
                    "probe_port": {"type": "integer", "description": "Loopback TCP port of a running MatrixProbeClient endpoint (matrix_act)"},
                    "probe_socket": {"type": "string", "description": "Unix domain socket path of a running MatrixProbeClient endpoint (matrix_act)"},
                    "server_url": {"type": "string", "description": "Optional running `xcloom canvas serve` URL (`http://127.0.0.1:7878/?token=...`) (matrix_act, broadcast)"},
                    "out_png": {"type": "string", "description": "Optional output PNG path inside the repository for the composite matrix or broadcast strip (matrix_act, broadcast)"},
                    "branch_flow": {"type": "boolean", "description": "Record the result of the action as a new flow branch (act)"},
                    "capture_motion": {"type": "boolean", "description": "Capture animation frames after the action (act)"},
                    "motion_frames": {"type": "integer", "description": "Frames to capture with capture_motion (act; default: 6)"},
                    "capture": {"type": "integer", "description": "Capture this many new frames instead of listing saved ones (motion)"},
                    "index": {"type": "integer", "description": "Index of the modifier to change, from `modifiers` (rewrite_modifier)"},
                    "byte_start": {"type": "integer", "description": "Start byte of the modifier to change, instead of index (rewrite_modifier)"},
                    "byte_end": {"type": "integer", "description": "End byte of the modifier to change (rewrite_modifier)"},
                    "numeric_value": {"type": "number", "description": "New numeric value, e.g. padding or opacity (rewrite_modifier)"},
                    "secondary_value": {"type": "number", "description": "Second numeric value, e.g. height in a frame (rewrite_modifier)"},
                    "edge_or_preset": {"type": "string", "description": "New edge set or named preset, e.g. .horizontal or .title (rewrite_modifier)"},
                    "a": {"type": "string", "description": "First branch to compare (compare; default: root)"},
                    "b": {"type": "string", "description": "Second branch to compare (compare; default: node_id)"},
                    "version": {"type": "integer", "description": "Saved version number to restore (restore_version; default: 1)"},
                    "fork_instead": {"type": "boolean", "description": "Restore into a new branch instead of overwriting this one (restore_version)"},
                    "branch": {"type": "string", "description": "Git branch name to create for the promoted change (promote)"},
                    "apply_to_root": {"type": "boolean", "description": "Also copy the branch's files into the repository's working tree (promote; destructive)"},
                    "out_dir": {"type": "string", "description": "Output directory inside the repository (pr_bundle)"},
                    "control_port": {"type": "integer", "description": "Port of a running hot-reload preview to send UI actions to (act)"},
                    "video_path": {"type": "string", "description": "Path inside the repository to a validated MP4 clip (`ftyp` + `moov`, <= 16 MiB) (attach_clip)"},
                    "udid": {"type": "string", "description": "Explicit booted iOS Simulator UUID to record from or run matrix_act against; \"booted\" is rejected (record_clip, matrix_act)"},
                    "duration_secs": {"type": "integer", "description": "Recording duration in seconds, 1..=15 (record_clip; default: 3)"},
                    "out": {"type": "string", "description": "Optional MP4 output path inside the repository (record_clip)"}
                }
            }
        }
    ]);
    v.as_array().cloned().unwrap_or_default()
}

#[inline(never)]
fn mcp_tools_schema_edge_and_verify() -> Vec<Value> {
    let v = json!([
        {
            "name": "xcloom_preflight",
            "description": "Check an .ipa, .app, or .xcarchive offline for problems App Store Connect would reject (ITMS-* errors, Guideline 2.5.2 private API markers, beta Xcode builds, missing icons, entitlements, extension IDs, iPhone Duo layout support). Read-only; the result has `ok: false` and isError when blocking issues are found.",
            "annotations": annotations("App Store preflight", true, false),
            "inputSchema": {
                "type": "object",
                "required": ["target"],
                "properties": {
                    "target": {"type": "string", "description": "The .ipa, .app, or .xcarchive to check"},
                    "method": {"type": "string", "enum": EXPORT_METHODS, "description": "Distribution method whose rules apply (default: app-store). When omitted and every app is a simulator build, the simulator precheck runs and the report sets simulator_precheck_auto"},
                    "simulator_precheck": {"type": "boolean", "description": "Check a Debug simulator .app before an archive exists: signing, entitlement, simulator-slice and Swift dynamic-replacement (hot-reload) issues become `deferred` and do not set ok:false (default: false)"}
                }
            }
        },
        {
            "name": "xcloom_toolchain",
            "description": "Report installed Xcode versions, the version the repository requires, and whether Swift and the SDK match (`status`); or generate a shell script (`setup_script`) or Dockerfile (`dockerfile`) that installs the Linux cross toolchain. Writes a file only when `out` is given (inside the repository).",
            "annotations": annotations("Xcode and toolchain status", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["status", "setup_script", "dockerfile"], "description": "What to produce (default: status)"},
                    "repo_dir": {"type": "string", "description": "Repository whose .xcode-version and .xcloom.json are read; `out` must be inside it"},
                    "xcode": {"type": "string", "description": "Xcode version requirement to check, e.g. 26.4 (status)"},
                    "policy": {"type": "string", "enum": ["development", "release-app-store"], "description": "development allows beta Xcode; release-app-store requires a release Xcode (status)"},
                    "sdk_path": {"type": "string", "description": "SDK to check against the host Swift (status)"},
                    "arch": {"type": "string", "enum": ["auto", "x86_64", "aarch64"], "description": "Linux CPU architecture for the script (setup_script; default: auto)"},
                    "swift_version": {"type": "string", "description": "Swift toolchain version to install (setup_script, dockerfile)"},
                    "prefix": {"type": "string", "description": "Install directory used by the script (setup_script; default: $HOME/.local/share/xcloom/linux-toolchain)"},
                    "out": {"type": "string", "description": "Also write the script or Dockerfile to this path inside the repository"}
                }
            }
        },
        {
            "name": "xcloom_ci",
            "description": "CI checks. `action: \"report\"` (default): one pull-request check of a built app: App Store preflight, size and dead-code diff against a baseline, and optionally a Canvas layout audit, as JSON or GitHub Markdown; the JSON result has `passed: false` and isError when the gate fails, and a report is written only when `out` is given. `action: \"lint\"`: check the GitHub Actions workflows under `repo_dir` (or `paths`) for hardcoded DerivedData/Build/Products paths, projects compiled twice, and pull-request builds without --untrusted-pr; the result lists `findings` and has `ok: false` and isError when any finding is an error.",
            "annotations": annotations("Pull request gate", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["report", "lint"], "description": "report (default; needs `target`) or lint"},
                    "paths": {"type": "array", "items": {"type": "string"}, "description": "lint: workflow files or directories, relative to repo_dir (default: .github/workflows)"},
                    "target": {"type": "string", "description": "report: the new .ipa, .app, or .xcarchive (required for report)"},
                    "baseline": {"type": "string", "description": "The build to compare against (for size changes)"},
                    "method": {"type": "string", "enum": EXPORT_METHODS, "description": "Distribution method for preflight (default: app-store)"},
                    "linkmap": {"type": "string", "description": "Link map of `target` for exact per-file sizes"},
                    "baseline_linkmap": {"type": "string", "description": "Link map of `baseline`"},
                    "repo_dir": {"type": "string", "description": "Repository root (for the Canvas audit, for `out`, and the workflows lint reads)"},
                    "canvas_node": {"type": "string", "description": "Canvas branch to audit for layout guideline issues"},
                    "max_size_delta_bytes": {"type": "integer", "description": "Fail if the app grows by more than this many bytes"},
                    "markdown": {"type": "boolean", "description": "Return GitHub Markdown instead of JSON"},
                    "out": {"type": "string", "description": "Also write the report to this path inside the repository"},
                    "fail_on_error": {"type": "boolean", "description": "Return an error (instead of a report) when the gate fails"}
                }
            }
        },
        {
            "name": "xcloom_cas_gc",
            "description": "Free disk space in the local compile cache (both L1 CAS and Direct CAS) by deleting the oldest entries above a size limit and entries older than an age limit. DESTRUCTIVE: deletes cache files (they are rebuilt on demand).",
            "annotations": annotations("Prune compile cache", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "l1_dir": {"type": "string", "description": "Cache directory (default: $XCLOOM_LOCAL_CAS_DIR or ~/.cache/xcloom/cas-l1)"},
                    "max_gb": {"type": "number", "description": "Size limit in GiB (default: 20)"},
                    "max_bytes": {"type": "integer", "description": "Exact maximum cache size in bytes (overrides max_gb)"},
                    "max_age_days": {"type": "integer", "description": "Delete entries older than this many days; 0 means no age limit (default: 30)"}
                }
            }
        },
        {
            "name": "xcloom_ota",
            "description": "Install an app on an iPhone over the air (`action: \"serve\"`, default), launch a zero-source-intrusion physical-device `.dev` preview with `LC_LOAD_DYLIB` `libXCLoomHotKernel.dylib` (+ `libXCLoomDevOverlay.dylib`) + E2EE pairing `Info.plist` injection + single-claim `itms-services://` QR (`action: \"preview\"`, never emitting `127.0.0.1` or `localhost`), or stop running background OTA/preview servers (`action: \"stop\"`). External: makes the app downloadable over the network until stopped.",
            "annotations": annotations("Over-the-air install and device preview", false, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["serve", "stop", "preview"], "description": "serve (default) starts an OTA server; preview builds/injects `.dev` runtime + E2EE pairing and renders a single-claim QR; stop stops running servers"},
                    "repo_dir": {"type": "string", "description": "Repository root to build when `target` is omitted (preview)"},
                    "scheme": {"type": "string", "description": "Xcode scheme to build when `target` is omitted (preview)"},
                    "device_udid": {"type": "string", "description": "Physical iOS device UDID verified against `.mobileprovision` `ProvisionedDevices` before serving (preview)"},
                    "runtime_dylib": {"type": "string", "description": "Optional precompiled `iphoneos` `libXCLoomHotKernel.dylib` path (preview; injected without the overlay; compiled and cached when omitted)"},
                    "prepare_only": {"type": "string", "description": "Optional staging output directory to prepare `.dev` `.app`/`.ipa`/`manifest.plist`/QR and return without starting a listener (preview)"},
                    "target": {"type": "string", "description": "The .ipa, .app, or .xcarchive to serve (serve; optional prebuilt input for preview)"},
                    "token": {"type": "string", "description": "Stop only the server with this token (stop)"},
                    "side_by_side": {"type": "boolean", "description": "Make a copy with a different bundle ID so it installs next to the original"},
                    "bundle_id_suffix": {"type": "string", "description": "Suffix for the copy's bundle IDs (with side_by_side or a side-by-side preview; default: .dev; refused with install_mode in-place)"},
                    "badge": {"anyOf": [{"type": "string"}, {"type": "boolean"}], "description": "Text drawn on the copy's icon (default: DEV), true for DEV, or false / \"false\" for none"},
                    "no_badge": {"type": "boolean", "description": "Do not draw a badge on the icon (preview: also no \" Dev\" display-name suffix)"},
                    "tunnel": {"anyOf": [{"type": "string", "enum": ["auto", "local", "cloudflare", "relay"]}, {"type": "boolean"}], "description": "How the phone reaches the server: local | cloudflare | relay, or boolean true (cloudflare) / false (local) on serve. preview takes auto (default: the XCLoom relay when signed in, else a Cloudflare tunnel; falls back to the tunnel if the relay refuses) | relay (XCLoom relay or relay_url, no fallback) | cloudflare"},
                    "relay_url": {"type": "string", "description": "Device-reachable `https://` relay base URL (tunnel=relay or preview; `127.0.0.1` and `localhost` are rejected)"},
                    "relay_token": {"type": "string", "description": "Bearer token for uploading to the relay (tunnel=relay)"},
                    "port": {"type": "integer", "description": "Local port (default: a free port); with stop, stop only this port"},
                    "p12": {"type": "string", "description": ".p12 keystore used to re-sign the copy"},
                    "p12_password_env": {"type": "string", "description": "Name of the environment variable holding the `p12` password (serve, preview; default: XCLOOM_P12_PASSWORD)"},
                    "cert": {"type": "string", "description": "Certificate (PEM/DER) used to re-sign the copy, with `key`"},
                    "key": {"type": "string", "description": "Private key (PEM/DER) for `cert`"},
                    "chain": {"type": "string", "description": "Intermediate CA certificate chain PEM/DER for re-signing (serve, preview)"},
                    "profile": {"type": "string", "description": "Development / Ad Hoc .mobileprovision for the main app (must list the device UDID)"},
                    "extension_profiles": {"type": "array", "items": {"type": "string"}, "description": "Profiles for extensions / Watch apps not covered by `profile`"},
                    "entitlements": {"type": "string", "description": "auto | verify | rewrite | strip. auto (side-by-side preview default) keeps what each bundle's profile grants and stops with XCLOOM-PREVIEW-ENTITLEMENT-LOSS when an App Group, iCloud, Keychain group, aps-environment, Sign in with Apple, Associated Domains, HealthKit, Apple Pay, Wallet or CarPlay entitlement would be lost or a GoogleService-Info.plist names the production bundle ID; verify (serve and in-place default) keeps all and fails on any the profile lacks; rewrite suffixes the Keychain / App Group / iCloud / KVS identifiers and drops Associated Domains, strip removes them, and both then keep what the profile grants of the rest"},
                    "install_mode": {"type": "string", "enum": ["side-by-side", "in-place"], "description": "preview: side-by-side (default) installs a separate .dev app; in-place replaces the installed app under its own bundle ID with your team's Development profiles, sharing its data container and Keychain. Over MCP, in-place also needs the person running the server to set XCLOOM_ALLOW_MCP_IN_PLACE=1 (else XCLOOM-PREVIEW-IN-PLACE-MCP)"},
                    "yes_share_container": {"type": "boolean", "description": "preview: confirm install_mode in-place (shared data container and Keychain, development push and CloudKit, schema migrations the store version cannot undo, .dev runtime included); refused without in-place. Not enough on its own over MCP: the server needs XCLOOM_ALLOW_MCP_IN_PLACE=1"},
                    "url_scheme_include": {"type": "array", "items": {"type": "string"}, "description": "URL schemes to prefix even if they look like third-party SDK callbacks"},
                    "url_scheme_exclude": {"type": "array", "items": {"type": "string"}, "description": "URL schemes never to prefix"},
                    "adhoc_inspect": {"type": "boolean", "description": "Inspection only: allow ad-hoc signing / missing profiles / non-HTTPS URL; reported as installable=false"},
                    "team_id": {"type": "string", "description": "Team ID to record in the signature or select from Multi-Team store"},
                    "once": {"type": "boolean", "description": "Stop the server after one install has been downloaded"},
                    "live": {"type": "boolean", "description": "Watch Swift sources and push incremental E2EE hot-reload patches to the previewed device (preview; default: false)"},
                    "no_live": {"type": "boolean", "description": "Disable live source watching during preview (preview; default: false)"},
                    "no_runtime": {"type": "boolean", "description": "Build a static .dev preview without injecting runtime dylibs or E2EE pairing (preview; default: false)"},
                    "no_overlay": {"type": "boolean", "description": "Inject only the zero-UI libXCLoomHotKernel.dylib (omit libXCLoomDevOverlay.dylib, floating UI, URLSession swizzling, and mic/camera Info.plist descriptions; preview; default: false)"},
                    "debounce_ms": {"type": "integer", "description": "File-watcher debounce delay in milliseconds for live preview rebuilds (preview)"},
                    "max_failures": {"type": "integer", "description": "Maximum consecutive live-reload failures before stopping the watcher (preview)"},
                    "manual_apply": {"type": "boolean", "description": "With live: compile and push only when an apply is requested, never on a save alone (preview)"},
                    "persist": {"type": "boolean", "description": "Upload and persist the preview to XCLoom Cloud `/p/<id>` instead of an ephemeral tunnel (preview; default: false)"},
                    "passcode": {"type": "string", "description": "Optional passcode protecting a persisted `/p/<id>` preview link (preview)"},
                    "build_id": {"type": "string", "description": "Optional remote build ID associated with a persisted preview (preview)"},
                    "accept_device": {"type": "string", "description": "Approve the paired device with this key fingerprint without an interactive prompt during live preview (preview)"},
                    "ephemeral_host_key": {"type": "boolean", "description": "Generate a fresh one-off host keypair instead of reusing this Mac's persistent host identity (preview)"},
                    "source_tags": {"type": "boolean", "description": "Inject line-preserving SwiftUI source tags via -vfsoverlay (use-external-names: false) when building from repo_dir (preview; on by default with live, where a failed tagged build is retried untagged; true makes a failure stop the run)"},
                    "no_source_tags": {"type": "boolean", "description": "With live, build without SwiftUI source tags (preview; default: false)"},
                    "on_feedback": {"type": "string", "description": "With live, a shell command run (sh -c, in the artifacts folder) for each new device feedback event with its events.jsonl line on stdin; its stdout goes to stderr (preview)"},
                    "dry_run": {"type": "boolean", "description": "Prepare the app and report the install link without starting a server or uploading"}
                }
            }
        },
        {
            "name": "xcloom_tunnel",
            "description": "End-to-end encrypted tunnel between this machine and an app on a phone, through a relay, for pushing hot-reload code (`push_dylib`). `start` opens a room, `approve` saves an approved paired device key fingerprint for the room, `stop` closes it, `status` reports it, `wait` blocks until the device pairs, reaches a seq, or sends a Circle & Pin note, 15 s trace or crash report that `xcloom preview --live` saved. External: `start` opens a network endpoint and `push_dylib` loads new code into the running app.",
            "annotations": annotations("Device tunnel", false, true),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["start", "stop", "status", "push_dylib", "approve", "wait"], "description": "Tunnel operation"},
                    "relay_url": {"type": "string", "description": "Relay base URL (start, status, push_dylib)"},
                    "cloudflare": {"type": "boolean", "description": "Expose the room through a Cloudflare quick tunnel (start)"},
                    "port": {"type": "integer", "description": "Local port (start; default: a free port); with stop, stop only this port"},
                    "room_id": {"type": "string", "description": "Room to use (default: the active room)"},
                    "room_token": {"type": "string", "description": "Room access token (status, push_dylib, wait)"},
                    "pair_secret": {"type": "string", "description": "Pairing secret (>= 128 bits); omitted = generated 256-bit secret"},
                    "host_secret_hex": {"type": "string", "description": "Host key in hex, when not using the saved room state (push_dylib)"},
                    "state_dir": {"type": "string", "description": "Directory for room state instead of the default"},
                    "dylib_path": {"type": "string", "description": "Compiled .dylib to send (push_dylib)"},
                    "generation": {"type": "integer", "description": "Reload generation number (push_dylib; default: 1)"},
                    "device": {"type": "string", "description": "Paired device key fingerprint to approve for the room, e.g. `AB12 CD34 EF56 7890` (approve)"},
                    "accept_device": {"type": "string", "description": "Approve the paired device without a prompt if its key fingerprint matches (push_dylib; also accepted for approve)"},
                    "once": {"type": "boolean", "description": "start: create the room on an external relay_url and return (no local hub)"},
                    "ephemeral_host_key": {"type": "boolean", "description": "Generate a fresh one-off host keypair instead of reusing this Mac's persistent host identity (start)"},
                    "wait": {"type": "boolean", "description": "Block until a device pairs with the room (and reaches `wait_seq` when given) before returning status (status)"},
                    "timeout": {"type": "integer", "description": "Maximum seconds to wait (status with `wait` or `wait_seq`, and action wait; default 300, 0 waits indefinitely)"},
                    "wait_seq": {"type": "integer", "description": "Block until room.device_cursor_seq >= N (status, implies `wait`; action wait with `for: ack`)"},
                    "for": {"type": ["string", "array"], "items": {"type": "string", "enum": ["paired", "ack", "pin", "trace", "crash", "feedback", "any"]}, "description": "wait: events to wait for, an array or a comma-separated string: paired, ack (needs wait_seq), pin, trace, crash (a crash report the .dev app sent), feedback (pin or trace), any (paired, pin, trace or crash); default paired, or ack with wait_seq"},
                    "since_seq": {"type": "integer", "description": "wait: only pin/trace/crash events with a larger seq (default: the last event already saved, so each wait returns a new one)"},
                    "artifacts_dir": {"type": "string", "description": "wait: directory preview --live saves device artifacts and events.jsonl in (default: from the room state)"},
                    "dry_run": {"type": "boolean", "description": "Encrypt and measure without sending (push_dylib)"},
                    "no_wait_ack": {"type": "boolean", "description": "push_dylib: do not wait for the device's load receipt"},
                    "ack_timeout_secs": {"type": "integer", "description": "push_dylib: seconds to wait for the device receipt (default 20)"}
                }
            }
        },
        {
            "name": "xcloom_skill",
            "description": "Install the XCLoom agent skill (SKILL.md and references) into AI coding tools (`install`), check it matches the CLI and these MCP tools (`check`), or list where it is installed (`status`). `install` overwrites existing skill files in the chosen tools' folders.",
            "annotations": annotations("Agent skill", true, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["install", "check", "status"], "description": "Skill operation"},
                    "repo_dir": {"type": "string", "description": "Repository to install into or check (default: the server's working directory)"},
                    "global": {"type": "boolean", "description": "Install into the user-level folders in your home directory (install)"},
                    "only": {"type": "string", "enum": ["all", "xcloom", "appstore-review", "ui-qa", "binary-audit"], "description": "Which bundled skills to install (install; default: all)"},
                    "claude": {"type": "boolean", "description": "Install for Claude Code (install)"},
                    "codex": {"type": "boolean", "description": "Install for Codex (install)"},
                    "antigravity": {"type": "boolean", "description": "Install for Antigravity (.agents/skills locally, ~/.gemini/config/skills with global; install)"},
                    "agy": {"type": "boolean", "description": "Alias for antigravity (install)"},
                    "cursor": {"type": "boolean", "description": "Install for Cursor (install)"},
                    "opencode": {"type": "boolean", "description": "Install for OpenCode (.opencode/skills locally, ~/.config/opencode/skills with global; install)"},
                    "agents": {"type": "boolean", "description": "Install into the shared .agents/skills folder (install)"},
                    "all": {"type": "boolean", "description": "Install for all supported harnesses (Claude Code, Codex, Antigravity, Cursor, OpenCode, and .agents/skills; install)"},
                    "dir": {"type": "string", "description": "Install into this directory instead (install)"}
                }
            }
        },
        {
            "name": "xcloom_verify",
            "description": "Compare two .xcarchive (`diff_archive`) or .ipa (`diff_ipa`) builds and report every difference, check a change against the repository's reliability checklist (`checklist`), or run the single-command PR verification loop (`pr`: checklist against `git merge-base`, local build/test or remote build with explicit `no_test` opt-out, plus optional informational `xray` report, `matrix`, `diff_ui`, `preflight`, and cloud upload). Differences, checklist violations, and failed or unavailable steps are returned as errors.",
            "annotations": annotations("Verify builds and changes", true, true),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["diff_archive", "diff_ipa", "checklist", "pr"], "description": "Verification to run"},
                    "lhs": {"type": "string", "description": "First .xcarchive (diff_archive), or .ipa file or .app directory (diff_ipa)"},
                    "rhs": {"type": "string", "description": "Second .xcarchive (diff_archive), or .ipa file or .app directory of the same kind as lhs (diff_ipa)"},
                    "ignore_plist_keys": {"type": "array", "items": {"type": "string"}, "description": "Info.plist keys whose differences are ignored (diff_archive, diff_ipa)"},
                    "verify_codesign": {"type": "boolean", "description": "Also compare code signatures (default: true)"},
                    "no_codesign": {"type": "boolean", "description": "Skip comparing code signatures; overrides verify_codesign"},
                    "repo_dir": {"type": "string", "description": "Repository to check (checklist, pr; default: the server's working directory)"},
                    "base": {"type": "string", "description": "Git ref the rules and diff are taken from (checklist: default HEAD; pr: probes origin/main, origin/HEAD, origin/master, main, master with HEAD~1 fallback and merge-base comparison)"},
                    "allow_local_rules": {"type": "boolean", "description": "Use rule files from the working tree instead of `base` (checklist only; ignored for `pr` where only host `XCLOOM_ALLOW_RULE_EDIT=1` applies)"},
                    "scheme": {"type": "string", "description": "Xcode scheme to build/test (pr; auto-discovered from .xcloom.json or workspace when omitted)"},
                    "remote": {"type": "boolean", "description": "Run the build via remote XCLoom Cloud / cluster instead of locally (pr; requires `no_test: true` to opt out of tests)"},
                    "no_test": {"type": "boolean", "description": "Skip running the test suite (pr; required when using `remote: true` because cloud builds do not run unit tests automatically)"},
                    "matrix": {"type": "boolean", "description": "Run 4-state simulator matrix capture (pr; fails explicitly if unavailable)"},
                    "diff_ui": {"type": "boolean", "description": "Run visual, layout, and size regression diff against `base` (pr; requires a clean working tree and fails explicitly if unavailable)"},
                    "xray": {"type": "boolean", "description": "Collect an informational binary size and dead-code report on the built `.app` (pr; no size budget gate when it succeeds, while a tool/artifact failure still sets ok=false without aborting later gates under `fail_fast`)"},
                    "preflight": {"type": "boolean", "description": "Run App Store ITMS and Guideline 2.5.2 preflight on the built `.app` (pr; simulator builds defer device-signing checks until device archive)"},
                    "upload": {"type": "boolean", "description": "Upload visual/xray report artifacts (`/a/:id`) to XCLoom Cloud (pr; fails explicitly if unauthenticated)"},
                    "udid": {"type": "string", "description": "Optional iOS Simulator UDID (pr; reuses an existing booted simulator or boots through sim-boot/lease)"},
                    "fail_fast": {"type": "boolean", "description": "Stop executing remaining steps after the first failed or unavailable gate step (`report` steps such as `xray` do not abort later gates; pr)"}
                }
            }
        }
    ]);
    v.as_array().cloned().unwrap_or_default()
}

#[inline(never)]
fn mcp_tools_schema_wave2() -> Vec<Value> {
    let v = json!([
        {
            "name": "xcloom_merge",
            "description": "3-way semantic merge for Xcode project.pbxproj (`pbxproj`) and Localizable.xcstrings (`xcstrings`), `.pbxproj` integrity check (`verify`), SQL/GRDB/SwiftData migration collision check (`check_migrations`), or local Git merge driver install (`install_git_driver`). On conflict it writes conflict markers to `ours` (or `out`) and sets `conflict_markers_written: true`; the result lists `warnings` and any `side_fallbacks` (changes a failing side dropped).",
            "annotations": annotations("Semantic merge and migrations", true, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["pbxproj", "xcstrings", "verify", "check_migrations", "install_git_driver"], "description": "Merge, integrity check, or migration check operation to run"},
                    "base": {"type": "string", "description": "Ancestor (base) .pbxproj or .xcstrings file path (pbxproj, xcstrings)"},
                    "ours": {"type": "string", "description": "Current branch (ours) file path; overwritten in place with the merged result or 3-way conflict markers (`conflict_markers_written: true`) if `out` is omitted (pbxproj, xcstrings)"},
                    "theirs": {"type": "string", "description": "Incoming branch (theirs) file path (pbxproj, xcstrings)"},
                    "out": {"type": "string", "description": "Optional output file path instead of overwriting `ours` in place with the merged result or conflict markers (pbxproj, xcstrings)"},
                    "pbxproj": {"type": "string", "description": "Path to a project.pbxproj file (or .xcodeproj bundle) to verify for OpenStep syntax and dangling 24-hex references (verify)"},
                    "dir": {"type": "string", "description": "Directory to scan recursively for SQL/GRDB/SwiftData migration collisions (check_migrations)"},
                    "repo_dir": {"type": "string", "description": "Git repository root to configure merge drivers in (install_git_driver; default: current directory)"}
                }
            }
        },
        {
            "name": "xcloom_feel",
            "description": "Analyze PNG frame sequences for luminance flicker (`audit_frames`), compile libXCLoomFeelProbe.dylib for `macos` or `ios-simulator` (`build_probe`; includes main-thread hitch stack sampling, monotonic `ts_ms`, static SwiftUI `body.getter` discovery, and explicit `xcloom_feel_record_body_eval` counting, plus a `SIGUSR2` flush handler, while omitting scroll-jump swizzles; `ios` and `ios-device` return XCLOOM-FEEL-PLATFORM-UNSUPPORTED), emit the single-process TraitSweepMatrix (`trait_matrix`), or evaluate a FeelAuditReport JSON or raw probe JSONL log (`inspect_report`) with strict probe-evidence validation (`scroll_jumps` reports `unavailable`, `body_evaluations` reports `unavailable` if `xcloom_feel_record_body_eval` is not called and `partial` if ring events are dropped). Preserves explicit unavailable states without fabricating metrics.",
            "annotations": annotations("Runtime feel probe and flicker audit", true, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["audit_frames", "build_probe", "trait_matrix", "inspect_report"], "description": "Feel analysis operation to run"},
                    "frames_dir": {"type": "string", "description": "Directory containing sequential PNG frames sorted naturally by filename (audit_frames)"},
                    "fps": {"type": "integer", "description": "Capture frame rate in Hz used for frame timestamps (audit_frames; default: 120)"},
                    "out": {"type": "string", "description": "Destination path for the compiled probe dylib (build_probe)"},
                    "platform": {"type": "string", "enum": ["macos", "ios-simulator", "ios", "ios-device"], "description": "Target platform for libXCLoomFeelProbe.dylib (build_probe; default: macos; supports macos and ios-simulator; ios and ios-device return XCLOOM-FEEL-PLATFORM-UNSUPPORTED)"},
                    "width": {"type": "integer", "description": "Viewport width in points (trait_matrix; default: 393)"},
                    "height": {"type": "integer", "description": "Viewport height in points (trait_matrix; default: 852)"},
                    "report_path": {"type": "string", "description": "Path to a FeelAuditReport JSON or raw probe JSONL file (inspect_report)"},
                    "sixty_hz": {"type": "boolean", "description": "Evaluate hitches against the 60 Hz threshold instead of 120 Hz (inspect_report; default: false)"}
                }
            }
        },
        {
            "name": "xcloom_repro",
            "description": "Generate a mode-0600 256-bit capsule key file (`keygen`, `out` required so keys stay out of chat transcripts), slice SQLite databases by recorded SELECT read-sets (`slice_sqlite`), scrub credentials and pack encrypted XCLR capsules (`pack`), unpack and hydrate deterministic sandboxes (`unpack`), compile Darwin replay shims (`build_shims`, or platform-aware `build_shim` for `macos`/`ios-simulator`), or replay a non-crash XCLR capsule inside a booted iOS Simulator (`replay_sim`).",
            "annotations": annotations("Repro capsules and SQLite slicing", false, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["keygen", "slice_sqlite", "pack", "unpack", "build_shims", "build_shim", "replay_sim"], "description": "Repro capsule operation to run"},
                    "source": {"type": "string", "description": "Source SQLite database path opened read-only (slice_sqlite)"},
                    "out": {"type": "string", "description": "Output key file path (required for keygen, mode 0600), SQLite slice path (slice_sqlite), .xclr capsule path (pack), or compiled .dylib path (build_shim)"},
                    "force": {"type": "boolean", "description": "Overwrite an existing key file at `out` (keygen; default: false)"},
                    "queries": {"type": "array", "items": {"type": "string"}, "description": "Read-only SELECT queries defining the SQLite read set (slice_sqlite)"},
                    "table_rowids": {"type": "array", "items": {"type": "string"}, "description": "Explicit table rowids in `table:1,2,3` format (slice_sqlite)"},
                    "input_dir": {"type": "string", "description": "Directory holding capsule.json or component files (`virtual_clock.json`, plus optional `network_exchanges.json`, `breadcrumbs.json`, `user_defaults.json`, `keychain_shadow.json`/`.tsv`, `sqlite/*.sqlite`; unrecognized files fail closed) (pack)"},
                    "capsule": {"type": "string", "description": "Encrypted .xclr capsule path to open (unpack, replay_sim)"},
                    "out_dir": {"type": "string", "description": "Output directory for unpacked sandbox or compiled shims (unpack, build_shims, build_shim)"},
                    "key_file": {"type": "string", "description": "Path to a mode-0600 file containing the 64-character hex 256-bit organization key (recommended for pack, unpack; required for replay_sim)"},
                    "key_hex": {"type": "string", "description": "Deprecated: 64-character hex-encoded 256-bit AES-256-GCM organization key (pack, unpack only; forbidden in replay_sim; leaks into chat transcripts, prefer key_file or XCLOOM_REPRO_KEY_HEX)"},
                    "base_container": {"type": "string", "description": "Optional base app container directory cloned via APFS clonefile before overlay (unpack)"},
                    "platform": {"type": "string", "enum": ["macos", "ios-simulator"], "description": "Target platform for libXCLoomReproShim.dylib (build_shim; default: macos; ios-device fails closed)"},
                    "udid": {"type": "string", "description": "Explicit booted iOS Simulator device UUID (required for replay_sim; `booted` alias rejected)"},
                    "bundle_id": {"type": "string", "description": "Installed application bundle identifier on the booted simulator (replay_sim)"},
                    "shim_dylib": {"type": "string", "description": "Optional prebuilt iphonesimulator libXCLoomReproShim.dylib path (replay_sim; auto-compiled if omitted; must be Mach-O platform 7)"},
                    "timeout_secs": {"type": "integer", "description": "Bounded timeout in seconds for simulator launch and runtime evidence collection (replay_sim; default: 30)"},
                    "hydrate_container": {"type": "boolean", "description": "Hydrate UserDefaults plist and SQLite slices into the simulator app Data container via APFS clonefile (replay_sim; default: true)"},
                    "serve_http_mocks": {"type": "boolean", "description": "Serve recorded scrubbed HTTP responses on a local 127.0.0.1 loopback server during replay (replay_sim; default: true)"},
                    "terminate_existing": {"type": "boolean", "description": "Terminate any running instance of the target bundle before launching (replay_sim; default: false when hydrate_container is false; always terminates before snapshotting/hydrating when hydrate_container is true)"},
                    "evidence_log": {"type": "string", "description": "Optional host file path where a copy of the raw runtime JSONL evidence log is preserved (replay_sim)"},
                    "restore": {"type": "boolean", "description": "Restore the pre-hydration simulator container snapshot when replay finishes (replay_sim; default: false; always restores automatically on any failure)"}
                }
            }
        },
        {
            "name": "xcloom_branch",
            "description": "Generate a mode-0600 256-bit workspace key file (`keygen`, `out` required so keys stay out of chat transcripts), classify multi-branch switch gear (`classify`), erase SwiftUI opaque `some View` bodies for staging (`erase_opaque`), pack or unpack 512 KiB chunked AES-256-GCM XCBR bundles (`pack`, `unpack`), manage APFS clonefile branch sandboxes (`sandbox_init`, `sandbox_fork`, `sandbox_reset`), compile `libXCLoomBranchRuntime.dylib` for macOS, iOS Simulator, or physical iOS (`build_runtime`), perform a transactional cold-relaunch branch switch or force recovery (`recover: true`) on a booted iOS Simulator (`switch_sim`, explicit simulator UUID required), switch a paired physical device over an E2EE tunnel room (`switch_device`), or reclaim schema-verified simulator branch store entries (`clean_store`).",
            "annotations": annotations("Multi-branch switching and XCBR bundles", false, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["keygen", "classify", "erase_opaque", "pack", "unpack", "sandbox_init", "sandbox_fork", "sandbox_reset", "build_runtime", "switch_sim", "switch_device", "clean_store"], "description": "Multi-branch engine operation to run"},
                    "base": {"type": "string", "description": "Base file or directory representing the running baseline (classify, switch_device)"},
                    "target": {"type": "string", "description": "Target file or directory representing the candidate branch (classify, switch_device)"},
                    "input": {"type": "string", "description": "Input Swift source file path (erase_opaque)"},
                    "out": {"type": "string", "description": "Output key file path (required for keygen, mode 0600), staging Swift path (erase_opaque), output .xcbr envelope path (pack), compiled runtime .dylib path (build_runtime), or output directory (build_runtime with platform=ios-bundle)"},
                    "source_tags": {"type": "boolean", "description": "Attach XCLoomSourceTag (#fileID:#line) metadata in addition to AnyView erasure (erase_opaque; default: false)"},
                    "platform": {"type": "string", "enum": ["ios-simulator", "ios", "ios-bundle", "macos"], "description": "Target platform for build_runtime (`ios-simulator`, `ios`, `ios-bundle` for paired prebuilt kernel+overlay+manifest directory, or `macos`; default: ios-simulator)"},
                    "force": {"type": "boolean", "description": "Overwrite an existing key file at `out` (keygen; default: false)"},
                    "input_dir": {"type": "string", "description": "Directory containing manifest.json, required branch .dylib (`branch.dylib` or `dylib_path`, unless base64 `dylib_bytes` is embedded in manifest.json), and optional annotations.json / Assets.car (pack)"},
                    "bundle": {"type": "string", "description": "Encrypted .xcbr bundle envelope path (unpack)"},
                    "out_dir": {"type": "string", "description": "Output directory for unpacked branch artifacts (unpack)"},
                    "key_file": {"type": "string", "description": "Path to a mode-0600 file containing the 64-character hex 256-bit workspace master key (recommended for pack, unpack; or set XCLOOM_BRANCH_KEY_HEX)"},
                    "key_hex": {"type": "string", "description": "Deprecated: 64-character hex-encoded 256-bit workspace master key (pack, unpack; leaks into chat transcripts, prefer key_file or XCLOOM_BRANCH_KEY_HEX)"},
                    "chunks_dir": {"type": "string", "description": "Optional content-addressed chunk store directory (pack, unpack)"},
                    "sequence": {"type": "integer", "minimum": 1, "description": "Monotonic branch bundle sequence number >= 1 bound into the XCBR envelope (pack)"},
                    "commit": {"type": "string", "description": "Expected head git commit SHA bound into the XCBR envelope (unpack)"},
                    "after_sequence": {"type": "integer", "minimum": 0, "description": "Strict rollback protection floor rejecting bundles with sequence <= this value (unpack; default: 0)"},
                    "root": {"type": "string", "description": "Sandbox workspace root directory (sandbox_init, sandbox_fork, sandbox_reset)"},
                    "seed": {"type": "string", "description": "Baseline seed container directory (sandbox_init; optional override for fork/reset)"},
                    "branch_id": {"type": "string", "description": "Branch sandbox identifier (sandbox_fork, sandbox_reset; alias for `branch` in switch_sim and clean_store)"},
                    "udid": {"type": "string", "description": "Explicit UUID of an iOS Simulator (required and Booted for switch_sim; optional default-cache scope for clean_store; 'booted' alias is rejected)"},
                    "bundle_id": {"type": "string", "description": "Installed iOS app bundle identifier (required for switch_sim; optional default-cache scope with `udid` for clean_store)"},
                    "branch": {"type": "string", "description": "Target branch identifier without traversal (required for unpack, switch_device, and switch_sim unless `recover: true`; optional single-branch removal target for clean_store)"},
                    "store": {"type": "string", "description": "Optional per-app APFS CoW sandbox store directory (switch_sim, clean_store)"},
                    "runtime_dylib": {"type": "string", "description": "Optional precompiled iphonesimulator libXCLoomBranchRuntime.dylib (switch_sim; auto-compiled if omitted)"},
                    "patch_dylib": {"type": "string", "description": "Optional signed branch patch dylib: iphonesimulator (platform 7) with host-verifiable pre-launch branch identity for switch_sim, or signed iphoneos dylib for switch_device in_process_dylib gear"},
                    "backend_url": {"type": "string", "description": "Optional PR backend URL override bound via SIMCTL_CHILD_XCLOOM_BRANCH_BACKEND_URL (switch_sim)"},
                    "preserve_state": {"type": "boolean", "description": "Snapshot outgoing active branch full Data container (`Documents/`, `Library/`, `tmp/`) and live `cfprefsd` UserDefaults before switching with transactional rollback on failure (switch_sim; default: true)"},
                    "timeout_secs": {"type": "integer", "description": "Maximum seconds to wait for live `branch_runtime_init` and post-main `branch_ready` (first active RunLoop tick) confirmation (switch_sim; default: 15)"},
                    "recover": {"type": "boolean", "description": "Recover a schema-verified store stuck in `switching` state by restoring the prior snapshot and syncing `cfprefsd` leniently (reporting readback mismatches as warnings) before resetting `active_branch.json` to `active` with `pid: 0`; refuses without terminating the app if the store marker is missing/mismatched or the store is not in `switching` state (switch_sim; default: false)"},
                    "dry_run": {"type": "boolean", "description": "Preview entries and bytes to reclaim without deleting anything (clean_store; default: false)"},
                    "discard_baseline": {"type": "boolean", "description": "Also delete the seed baseline while a branch is active in the simulator container, losing the only copy of the baseline data (clean_store; default: false)"},
                    "room_id": {"type": "string", "description": "Tunnel room ID created on this host that the device app is paired with (switch_device)"},
                    "gear": {"type": "string", "enum": ["in_process_dylib", "incremental_ota"], "description": "Explicit switch gear instead of classifying `base` against `target` (switch_device)"},
                    "api_base_url": {"type": "string", "description": "Optional https base URL the branch's API requests are rewritten onto (switch_device)"},
                    "api_rewrite_hosts": {"type": "array", "items": {"type": "string"}, "description": "Explicit hostnames allowed for XCLOOM_API_REWRITE_HOSTS backend URL rewriting (switch_sim with backend_url, switch_device with api_base_url)"},
                    "ota_manifest_url": {"type": "string", "description": "Optional https itms-services manifest URL the device opens for the incremental_ota gear (switch_device)"},
                    "agent_session_id": {"type": "string", "description": "Optional agent session identifier recorded on the switch command (switch_device)"},
                    "accept_device": {"type": "string", "description": "Approve the paired device with this key fingerprint without an interactive terminal prompt (switch_device)"},
                    "target_host_uuid": {"type": "string", "description": "LC_UUID of the host binary installed by OTA; required when gear is incremental_ota (switch_device)"},
                    "ack_timeout_secs": {"type": "integer", "description": "Seconds to wait for the device's encrypted switch receipt (switch_device; default: 30)"}
                }
            }
        },
        {
            "name": "xcloom_sandbox",
            "description": "Compile libXCLoomVirtualPeripherals.dylib for macOS or iOS Simulator (`build_peripherals`; `ios` and `ios-device` return XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED), launch an installed iOS Simulator app with real `simctl location` GPS simulation (recovering stale SIGKILL GPS via persisted dirty marker, rejecting unsupported `signal_lost`/`accuracy_m`), targeted in-process `NSURLSession` `protocolClasses` fault injection (`URLSession.shared`, `default`, `ephemeral`; non-matching requests, WebSockets, cookies, and TLS ServerTrust challenges stay 100% native), and optional `simctl push` APNs delivery (`run_sim`; audio and StoreKit report `not_injected`), stitch multi-surface PNG captures into a composite board (`compose_board`), or run an ephemeral local ChaosProxyServer verification (`chaos_check`).",
            "annotations": annotations("Multi-surface sandbox and chaos proxy", false, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["build_peripherals", "run_sim", "compose_board", "chaos_check"], "description": "Sandbox operation to run"},
                    "out": {"type": "string", "description": "Output dylib or composite PNG path (build_peripherals, compose_board)"},
                    "platform": {"type": "string", "enum": ["macos", "ios-simulator", "ios", "ios-device"], "description": "Target platform for libXCLoomVirtualPeripherals.dylib (build_peripherals; default: macos; supports macos and ios-simulator; ios and ios-device return XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED)"},
                    "udid": {"type": "string", "description": "Explicit booted simulator UUID (required for run_sim; implicit \"booted\" is refused on shared machines)"},
                    "bundle_id": {"type": "string", "description": "Installed simulator app bundle identifier (required for run_sim)"},
                    "vp_dylib": {"type": "string", "description": "Optional pre-compiled iphonesimulator libXCLoomVirtualPeripherals.dylib path (run_sim; auto-compiled if omitted)"},
                    "vp_config": {"type": "string", "description": "Optional JSON file configuring simulator GPS lat/lon (run_sim; signal_lost and accuracy_m are rejected as unsupported; audio and StoreKit report not_injected; symlinks and FIFOs refused)"},
                    "chaos_scenario": {"type": "string", "description": "Optional JSON file configuring targeted in-process NSURLSession protocolClasses fault injection: mode (clean|http-fault|blackhole|connection-drop|deterministic-drop), explicit match_hosts (no global * default), path_prefix, status_code, optional latency_ms on http-fault|connection-drop|deterministic-drop (rejected on blackhole), min_app_requests (run_sim; symlinks, FIFOs, and unknown keys refused)"},
                    "apns_payload": {"type": "string", "description": "Optional APNs JSON payload file (<= 4096 bytes, must contain aps) delivered via xcrun simctl push (run_sim; reports apns_simctl_exit_zero; symlinks and FIFOs refused)"},
                    "vp_log": {"type": "string", "description": "Optional destination path to preserve the live vp_init/vp_net JSONL evidence log (run_sim)"},
                    "timeout_secs": {"type": "integer", "description": "Bounded run timeout in seconds (run_sim; default: 15)"},
                    "hold_secs": {"type": "integer", "description": "Keep the app, NSURLSession hooks, and simulated GPS active for up to N seconds, exiting early if the app exits (run_sim; default: 0)"},
                    "grant_location_privacy": {"type": "boolean", "description": "Explicitly run `xcrun simctl privacy <udid> grant location <bundle_id>` before launch and report `location_privacy_mutated: true` (run_sim; default: false)"},
                    "terminate_existing": {"type": "boolean", "description": "Terminate an existing running instance of the app before launching (run_sim; default: false)"},
                    "manifest": {"type": "string", "description": "JSON manifest mapping surface names to PNG paths (compose_board)"},
                    "padding": {"type": "integer", "description": "Pixel padding between stitched surface panels (compose_board; default: 16)"},
                    "mode": {"type": "string", "enum": ["clean", "http-fault", "mid-stream-cut", "blackhole", "tcp-reset"], "description": "ChaosProxyServer fault profile to verify (chaos_check): `blackhole` holds the TCP connection open until the client times out, `tcp-reset` answers with an immediate TCP RST"},
                    "status": {"type": "integer", "description": "HTTP status code in 400..=599 injected for http-fault mode (chaos_check; default: 503)"},
                    "cut_bytes": {"type": "integer", "description": "Byte cutoff before closing the stream in mid-stream-cut mode (chaos_check; default: 64)"}
                }
            }
        }
    ]);
    v.as_array().cloned().unwrap_or_default()
}

#[inline(never)]
fn mcp_tools_schema_wave3() -> Vec<Value> {
    let v = json!([
        {
            "name": "xcloom_frameworks",
            "description": "Detect cross-platform Apple framework projects (`detect`), resolve minimal post-env_clear() build environments (`env`), plan or run deterministic zero-trust pre-build steps (`prepare`), and manage content-addressed APFS clonefile(2) dependency snapshots for Pods/ and node_modules/ (`snapshot_capture`, `snapshot_restore`, `snapshot_verify`, `snapshot_gc`).",
            "annotations": annotations("Cross-platform Apple framework engine", false, true),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["detect", "env", "prepare", "snapshot_capture", "snapshot_restore", "snapshot_verify", "snapshot_gc"], "description": "Framework engine operation to run"},
                    "repo_dir": {"type": "string", "description": "Repository root directory to inspect, prepare, derive snapshot v2 inputs/env_tag from, or confine snapshot_restore targets inside (detect, env, prepare, snapshot_capture, snapshot_restore)"},
                    "dry_run": {"type": "boolean", "description": "Return the deterministic preparation plan without executing subprocesses (prepare; default: false)"},
                    "untrusted_pr": {"type": "boolean", "description": "Experimental best-effort posture (not a security boundary; do not run untrusted code without OS/VM isolation): forbids repo hooks, forces --ignore-scripts, isolates HOME, and disables snapshot store access (prepare, snapshot_*; default: false)"},
                    "allow_repo_shell_hooks": {"type": "boolean", "description": "Explicitly authorize repository shell hooks such as Podfile Ruby, Expo prebuild, Gradle wrapper, and JS scripts (prepare; default: false)"},
                    "timeout_secs": {"type": "integer", "description": "Per-step subprocess execution timeout in seconds (prepare; default: 300)"},
                    "kmp_task": {"type": "string", "description": "Optional KMP Apple framework Gradle task override (prepare)"},
                    "node_override": {"type": "string", "description": "Optional explicit Node.js binary path override (env, prepare, snapshot_capture, snapshot_restore)"},
                    "flutter_root_override": {"type": "string", "description": "Optional explicit Flutter SDK root override (env, prepare, snapshot_capture, snapshot_restore)"},
                    "java_home_override": {"type": "string", "description": "Optional explicit JAVA_HOME directory override (env, prepare, snapshot_capture, snapshot_restore)"},
                    "pod_override": {"type": "string", "description": "Optional explicit CocoaPods binary path override (env, prepare, snapshot_capture, snapshot_restore)"},
                    "store": {"type": "string", "description": "Optional dependency snapshot store root directory (snapshot_capture, snapshot_restore, snapshot_verify, snapshot_gc)"},
                    "kind": {"type": "string", "enum": ["pods", "node_modules"], "description": "Dependency tree kind (snapshot_capture, snapshot_restore)"},
                    "lockfile": {"type": "string", "description": "Lockfile path used for content-addressed snapshot keying and store-side stamp verification (snapshot_capture, snapshot_restore, snapshot_verify)"},
                    "source": {"type": "string", "description": "Source Pods/ or node_modules/ directory to capture (snapshot_capture)"},
                    "target": {"type": "string", "description": "Target Pods/ or node_modules/ directory strictly inside repo_dir to restore into (snapshot_restore)"},
                    "env_tag": {"type": "string", "description": "Optional explicit environment tag override; omit or pass `auto` to derive deterministically from resolved toolchains/versions with v2 patches/, package.json scripts, and RN Pods node_modules key inputs (snapshot_capture, snapshot_restore)"},
                    "node_modules_key": {"type": "string", "description": "Optional explicit node_modules snapshot key chained into React Native / Expo Pods v2 keys; auto-derived from the repo JS lockfile when omitted (snapshot_capture, snapshot_restore)"},
                    "display_path": {"type": "string", "description": "Optional clean relative lockfile path stored in manifest/restore record (snapshot_capture, snapshot_restore)"},
                    "dir": {"type": "string", "description": "Restored dependency directory to verify against its store-side restore record (snapshot_verify)"},
                    "max_bytes": {"type": "integer", "description": "Maximum total bytes to retain during snapshot LRU GC (snapshot_gc)"}
                }
            }
        },
        {
            "name": "xcloom_matrix",
            "description": MATRIX_MCP_DESCRIPTION,
            "annotations": annotations("Standalone 4-state UI matrix sweep", false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "repo_dir": {"type": "string", "description": "Repository root to build when `app` is omitted (default: current working directory)"},
                    "scheme": {"type": "string", "description": "Xcode scheme to build when `app` is omitted (auto-detected when omitted)"},
                    "configuration": {"type": "string", "description": "Xcode build configuration override when `app` is omitted (e.g. Staging, Release; defaults to .xcloom.json / .xcscheme)"},
                    "app": {"type": "string", "description": "Prebuilt iOS Simulator `.app` bundle path to sweep directly without compiling"},
                    "bundle_id": {"type": "string", "description": "Override `CFBundleIdentifier` read from `<app>/Info.plist`"},
                    "tap": {"type": "string", "description": "Optional accessibility identifier or element label to tap before capturing the matrix"},
                    "taps": {"type": "array", "items": {"type": "string"}, "description": "Ordered accessibility identifiers or labels to tap sequentially before capturing (runs after `open_url` and before `wait_for`)"},
                    "open_url": {"type": "string", "description": "Optional deep-link URL opened via `simctl openurl` after app launch and before `tap`/`taps`"},
                    "wait_for": {"type": "string", "description": "Optional accessibility identifier or element label to wait for before capturing the matrix"},
                    "launch_args": {"type": "array", "items": {"type": "string"}, "description": "Arguments passed to the app at launch"},
                    "states": {"type": "string", "description": "Comma-separated states, up to 4: `light`, `dark`, `compact`, `dark-ax-xxxl`, `light-ax-xxxl`, `rtl`, `dark-rtl`, `duo`, or one iPhone Duo cell (`duo-cover-light`, `duo-cover-dark`, `duo-unfolded-light`, `duo-unfolded-dark`, `duo-unfolded-dark-ax-xxxl`, `duo-unfolded-rtl`); default: `light,dark,compact,dark-ax-xxxl`"},
                    "capture": {"type": "string", "enum": ["auto", "screen", "offscreen"], "description": "`auto` (default): real simulator screenshot for every cell that fits the display, offscreen otherwise; `screen`: screenshots only; `offscreen`: in-process rendering (no Liquid Glass or WKWebView content)"},
                    "settle_ms": {"type": "integer", "description": "Longest wait in ms for the screen to stop changing before each capture (default: 3000; 0 captures at once)"},
                    "include_private_views": {"type": "boolean", "description": "Keep findings raised on private UIKit / WebKit views (filtered by default)"},
                    "out": {"type": "string", "description": "Output directory for `composite.png`, per-cell PNGs, and `manifest.json` (default: `<repo>/.xcloom/matrix`)"},
                    "udid": {"type": "string", "description": "Explicit iOS Simulator UUID or model name to boot and sweep (defaults to an available Shutdown iPhone)"},
                    "device_type": {"type": "string", "description": "Simulator device family or model (`iphone-se`, `iphone-pro`, `iphone-pro-max`, `iphone-air`, `iphone-duo`, `ipad`, `ipad-mini`, `ipad-pro`, exact name, or UDID)"},
                    "devices": {"type": "array", "items": {"type": "string"}, "description": "Up to 4 device models/families for a multi-device comparison matrix (e.g. `[\"iphone-se\", \"iphone-pro\", \"ipad\"]`)"},
                    "runtime": {"type": "string", "description": "Optional simulator OS runtime filter (e.g. `27.3` or `latest`)"},
                    "min_os": {"type": "string", "description": "Optional minimum simulator OS version floor (e.g. `27.0`)"},
                    "stock": {"type": "boolean", "description": "Boot simulators in full stock mode (all Apple daemons enabled) instead of slimming (default: false)"},
                    "compact_udid": {"type": "string", "description": "Explicit Shutdown iPhone SE-class (375x667pt) simulator UUID for `compact` cells (otherwise a Shutdown SE simulator on this Mac is reused, creating a temporary one only when none is free)"},
                    "keep_sim": {"type": "boolean", "description": "Keep the simulator booted after a single-shard sweep so later `matrix`, `test`, and `run` calls reuse it without a cold boot (default: false)"},
                    "lease_token": {"type": "string", "description": "Token of a simulator lease you hold (from `xcloom_sim` `lease`; default: XCLOOM_SIM_LEASE_TOKEN)"},
                    "engine": {"type": "string", "enum": ["auto", "direct", "xcodebuild"], "description": "Local build engine when `app` is omitted (default: auto)"},
                    "remote_cas": {"type": "string", "description": "Remote L2 CAS when `app` is omitted (`auto`, `s3://...`, `r2://...`, `file://...`, or `http(s)://...`)"},
                    "remote_cas_read_only": {"type": "boolean", "description": "Pull-only mode for `remote_cas` (default: false)"},
                    "seed": {"type": "string", "description": "Optional saved simulator app snapshot name (`xcloom_sim` `snapshot_save`) to restore before launch"},
                    "parallel": {"type": "integer", "description": "Concurrent slim simulator shards (`1..=8`, default: 1; automatically throttled by 1-minute host load >= 60.0 and active simulator weight waterline 4.0)"},
                    "upload": {"type": "boolean", "description": "Upload the matrix sweep report and composite PNG to XCLoom Cloud (default: false)"},
                    "pr_number": {"type": "integer", "minimum": 1, "description": "Optional pull request number associated with the uploaded matrix audit (with `upload: true`)"},
                    "build_id": {"type": "string", "description": "Optional remote build ID to attach the uploaded matrix audit to (with `upload: true`; defaults to XCLOOM_BUILD_ID)"}
                }
            }
        }
    ]);
    v.as_array().cloned().unwrap_or_default()
}

#[inline(never)]
fn mcp_tools_schema_wave17() -> Vec<Value> {
    let v = json!([
        {
            "name": "xcloom_disk",
            "description": "Audit Apple developer caches, DerivedData, unavailable simulators, CoreSimulator caches, DeviceSupport, Xcode Previews, Archives, SwiftPM caches, and XCLoom CAS (`action: \"scan\"`), or prune reclaimable entries safely (`action: \"prune\"`, defaulting to safe dry-run unless `apply: true`). Never deletes booted simulators, active worktrees (including sibling `git worktree list` entries), or symlinks; Xcode Archives stay protected under ManualReview unless `unsafe_include_archives: true` and explicit `categories: [\"archives\"]` are supplied (setting `safe: false` alone never deletes Archives). Reports `isError: true` whenever prune reports any error.",
            "annotations": annotations("Developer disk audit and safe pruner", true, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["scan", "prune"], "description": "scan: read-only disk audit; prune: plan or delete reclaimable caches (dry-run unless apply=true)"},
                    "repo_dir": {"type": "string", "description": "Optional repository root whose checkout and sibling git worktrees should be protected as active worktrees"},
                    "categories": {"type": "array", "items": {"type": "string"}, "description": "Optional category allowlist (`derived_data`, `sim_devices_unavailable`, `sim_caches`, `ios_device_support`, `xcode_previews`, `archives`, `swiftpm_cache`, `xcloom_cas`)"},
                    "apply": {"type": "boolean", "description": "Execute deletions on disk instead of dry-run preview (prune; default: false)"},
                    "safe": {"type": "boolean", "description": "Restrict pruning strictly to Safe entries and protect Archives (prune; default: true; setting false alone never overrides archive protection without unsafe_include_archives: true)"},
                    "unsafe_include_archives": {"type": "boolean", "description": "Allow pruning ManualReview Xcode Archives when `categories` explicitly includes `archives` (prune; default: false; cannot be combined with `safe: true`)"},
                    "older_than_days": {"type": "integer", "description": "Only prune entries modified more than N days ago (prune; must be a non-negative integer)"},
                    "markdown": {"type": "boolean", "description": "Render audit output as GitHub-Flavored Markdown instead of JSON (scan; default: false)"},
                    "probe_simctl": {"type": "boolean", "description": "Query `xcrun simctl list devices -j` to detect booted and unavailable simulators (default: true)"}
                }
            }
        },
        {
            "name": "xcloom_explain",
            "description": "Explain signing, provisioning, install, simulator, CocoaPods, SwiftPM, linker, build-system, App Store Connect (`ITMS-*`) and XCLoom errors: ranked root causes and the commands that fix them (ordinary Swift compile errors are not covered). Takes `text`, a log `file`, or a cloud `build_id`. `fix: true` previews a safe fix; `apply: true` applies the top one (or `fix_id`) with backups. Read-only unless `apply` is true.",
            "annotations": annotations("Explain Apple build and signing errors", true, true),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "text": {"type": "string", "description": "Raw build, signing, or simulator error text to diagnose (max 4 MiB)"},
                    "file": {"type": "string", "description": "Path to a build log file to read when `text` and `build_id` are omitted (max 4 MiB)"},
                    "build_id": {"type": "string", "description": "Remote XCLoom Cloud build ID whose log (`GET /v1/builds/<build_id>/logs`) to fetch and diagnose when `text` and `file` are omitted"},
                    "server": {"type": "string", "description": "Optional XCLoom Cloud server base URL for `build_id` (defaults to XCLOOM_SERVER_URL, XCLOOM_CLOUD_URL, XCLOOM_URL, or `xcloom login`)"},
                    "repo_dir": {"type": "string", "description": "Repository root inspected for safe auto-fix candidates (default: current working directory; must contain a project marker when `apply: true`)"},
                    "fix": {"type": "boolean", "description": "Return dry-run safe auto-fix plans without mutating files (default: false)"},
                    "apply": {"type": "boolean", "description": "Apply the safe auto-fix for the top-ranked diagnosis (or `fix_id`) with backups (default: false)"},
                    "fix_id": {"type": "string", "description": "Optional specific diagnosis ID from `diagnoses[].id` to target with `fix` or `apply`"}
                }
            }
        },
        {
            "name": "xcloom_diff_ui",
            "description": "Compare UI screenshots, layout audits, runtime feel metrics, and binary size across a git ref range (`range: \"main..HEAD\"`) or two pre-captured artifact directories (`base_dir` + `head_dir`). Supports `.xcloom-ui-baseline.json` ignore masks and per-state tolerances (including `init_baseline: true`), enforces a 0.5% default changed-pixel failure budget when no explicit threshold is configured (unless `no_pixel_budget: true`), fails when baseline states are missing from head, supports waterline-bounded parallel simulator shards (`parallel`), and upserts idempotent GitHub PR health-card comments (`comment_pr` / `dry_run_comment`). Output paths (`out_dir`, `out_md`, `baseline_config` for `init_baseline`) are strictly confined inside `repo_dir` with symlink refusal. Reports `isError: true` when `verdict` is `fail`.",
            "annotations": annotations("Visual, layout, feel, and binary regression diff", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "range": {"type": "string", "description": "Git ref range (`base..head`, `base...head`, or `base` vs `HEAD`) for isolated detached-worktree comparison"},
                    "repo_dir": {"type": "string", "description": "Git repository root (default: current working directory; also confines `out_dir`, `out_md`, and `init_baseline` outputs)"},
                    "scheme": {"type": "string", "description": "Xcode scheme to build in git-range mode (auto-detected when omitted)"},
                    "base_dir": {"type": "string", "description": "Pre-captured baseline artifact directory (PNGs + optional manifest.json, layout.json, feel.json, xray.json)"},
                    "head_dir": {"type": "string", "description": "Pre-captured head artifact directory (PNGs + optional manifest.json, layout.json, feel.json, xray.json)"},
                    "out_dir": {"type": "string", "description": "Output directory confined inside `repo_dir` for per-state diff PNGs, `diff-matrix.png`, and `diff-ui-report.json`"},
                    "out_md": {"type": "string", "description": "Optional file path confined inside `repo_dir` to write the GitHub PR Markdown health card"},
                    "pixel_threshold": {"type": "integer", "description": "Per-channel RGB delta threshold (0..=255; defaults to baseline config or 6)"},
                    "max_changed_pct": {"type": "number", "description": "Maximum allowed changed-pixel percentage (0..=100) before failing the verdict (defaults to baseline config or 0.5% unless `no_pixel_budget` is true)"},
                    "no_pixel_budget": {"type": "boolean", "description": "Explicitly disable the default 0.5% changed-pixel failure budget when no explicit threshold is configured (conflicts with `max_changed_pct`; default: false)"},
                    "states": {"type": "string", "description": "Comma-separated trait/viewport states in git-range mode (default: `light,dark,compact,dark-ax-xxxl`)"},
                    "udid": {"type": "string", "description": "Explicit iOS Simulator UUID or model name to lease in git-range mode"},
                    "device_type": {"type": "string", "description": "Simulator device family or model in git-range mode (`iphone-se`, `iphone-pro`, `iphone-duo`, `ipad`, exact name, or UDID)"},
                    "devices": {"type": "array", "items": {"type": "string"}, "description": "Up to 4 device models/families to diff in git-range mode (e.g. `[\"iphone-se\", \"iphone-pro\", \"ipad\"]`)"},
                    "runtime": {"type": "string", "description": "Optional simulator OS runtime filter in git-range mode (e.g. `27.3` or `latest`)"},
                    "min_os": {"type": "string", "description": "Optional minimum simulator OS version floor in git-range mode (e.g. `27.0`)"},
                    "stock": {"type": "boolean", "description": "Boot simulators in full stock mode (all Apple daemons enabled) instead of slimming (default: false)"},
                    "parallel": {"type": "integer", "description": "Concurrent slim simulator shards in git-range mode (`1..=8`, default: 1; throttled by host load and simulator waterline)"},
                    "baseline_config": {"type": "string", "description": "Path to `.xcloom-ui-baseline.json` ignore masks and per-state tolerances (auto-discovers `<repo_dir>/.xcloom-ui-baseline.json` when omitted)"},
                    "no_baseline_config": {"type": "boolean", "description": "Disable automatic discovery of `<repo_dir>/.xcloom-ui-baseline.json` (default: false)"},
                    "init_baseline": {"type": "boolean", "description": "Write a starter `.xcloom-ui-baseline.json` inside `repo_dir` (refuses to overwrite unless `force: true`) and return immediately"},
                    "force": {"type": "boolean", "description": "Allow `init_baseline` to overwrite an existing baseline config file (default: false)"},
                    "comment_pr": {"type": "integer", "description": "Upsert an idempotent Markdown UI diff health card on GitHub Pull Request `#<N>` via `gh`; when XCLoom Cloud credentials are present and neither `dry_run_comment` nor `composite_image_url` is given, the screenshots and report are first uploaded to XCLoom Cloud so the card links the hosted images"},
                    "gh_repo": {"type": "string", "description": "Explicit GitHub repository (`owner/repo`) used with `comment_pr`"},
                    "dry_run_comment": {"type": "boolean", "description": "Render and return the GitHub PR Markdown health card without posting it with `gh` or uploading to XCLoom Cloud; its image links stay local unless `upload: true` or `composite_image_url` is given (default: false)"},
                    "composite_image_url": {"type": "string", "description": "Optional composite diff matrix image URL or repo-relative path embedded in the PR health card"},
                    "run_url": {"type": "string", "description": "Optional CI workflow run URL linked in the PR health card footer"},
                    "upload": {"type": "boolean", "description": "Upload the UI diff report and diff matrix to XCLoom Cloud (default: false)"},
                    "build_id": {"type": "string", "description": "Optional remote build ID to attach the uploaded UI diff audit to (with `upload: true`; defaults to XCLOOM_BUILD_ID)"}
                }
            }
        }
    ]);
    v.as_array().cloned().unwrap_or_default()
}

#[inline(never)]
fn mcp_tools_schema_wave20() -> Vec<Value> {
    let v = json!([
        {
            "name": "xcloom_crash",
            "description": "Discover, parse, and auto-symbolicate Apple crash reports (`.ips` JSON or legacy `.crash`) from `~/Library/Logs/DiagnosticReports` or an explicit file path. Automatically discovers matching UUID `.dSYM` bundles from DerivedData, Archives, and `search_roots`, lists recent crashes when `target: \"list\"`, and links matching `xcloom explain` hints. Read-only.",
            "annotations": annotations("Analyze and symbolicate Apple crash reports", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "`latest` (default), `list`, or an explicit `.ips`/`.crash` file path"},
                    "app": {"type": "string", "description": "Filter discovered crash reports by process or app name (case-insensitive substring)"},
                    "bundle_id": {"type": "string", "description": "Filter discovered crash reports by bundle identifier"},
                    "reports_dir": {"type": "string", "description": "Optional directory to search for `.ips`/`.crash` reports instead of `~/Library/Logs/DiagnosticReports`"},
                    "dsyms": {"type": "array", "items": {"type": "string"}, "description": "Explicit `.dSYM` bundles, `dSYMs` folders, or `.xcarchive` paths to prefer during UUID symbolication"},
                    "search_roots": {"type": "array", "items": {"type": "string"}, "description": "Extra directories to scan for UUID-matched `.dSYM` bundles"},
                    "full": {"type": "boolean", "description": "Expand collapsed Apple system framework frames on the triggered thread (default: false)"},
                    "include_system": {"type": "boolean", "description": "Let `latest` without `app`/`bundle_id` pick crashes of Apple system processes and command-line tools too (default: false, newest app crash)"},
                    "limit": {"type": "integer", "description": "Maximum crash reports returned when `target` is `list` (default: 10)"}
                }
            }
        },
        {
            "name": "xcloom_logs",
            "description": "Capture a filtered, size-capped iOS Simulator unified log snapshot (`xcrun simctl spawn <udid> log show`) filtered by process, bundle ID, subsystem, minimum level, and lookback duration, with automatic latest matching crash one-liner attachment unless `no_crash_attach: true`. Never boots a simulator when none is booted; rejects non-UUID explicit `udid` values. Read-only.",
            "annotations": annotations("Capture filtered simulator logs", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "udid": {"type": "string", "description": "Explicit 8-4-4-4-12 UUID of an already-booted iOS Simulator (omits auto-select when exactly one simulator is booted)"},
                    "bundle_id": {"type": "string", "description": "Filter log lines and auto-attached crashes by app bundle identifier"},
                    "process": {"type": "string", "description": "Filter log lines and auto-attached crashes by process name"},
                    "since": {"type": "string", "description": "Lookback duration window (`Ns`, `Nm`, `Nh`, or `Nd`; default: `5m`)"},
                    "level": {"type": "string", "enum": ["debug", "info", "default", "error", "fault"], "description": "Minimum unified log severity level (default: `default`)"},
                    "subsystems": {"type": "array", "items": {"type": "string"}, "description": "Optional OSLog subsystem allowlist"},
                    "raw": {"type": "boolean", "description": "Disable Apple system daemon noise filtering and return raw entries (default: false)"},
                    "max_lines": {"type": "integer", "description": "Maximum filtered log lines returned (`1..=10000`, default: 200)"},
                    "no_crash_attach": {"type": "boolean", "description": "Skip auto-attaching the latest matching crash summary (default: false)"},
                    "full_output": {"type": "boolean", "description": "Bypass MCP default context-budget output compaction (default: false)"}
                }
            }
        },
        {
            "name": "xcloom_trace",
            "description": "Analyze build timing bottlenecks, target critical path, slowest source files, and Swift slow type-check warnings from the latest Direct Engine build trace or an Xcode `.xcactivitylog` file, and optionally export a Chrome Trace / Perfetto JSON file (`chrome_trace`, atomic symlink-safe write). Read-only unless `chrome_trace` is set.",
            "annotations": annotations("Analyze build timing trace", true, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "`last` (default) or an explicit `.xcactivitylog` / persisted trace `.json` path"},
                    "last": {"type": "boolean", "description": "Explicitly load the latest build trace for `repo_dir` (default when `target` is omitted)"},
                    "repo_dir": {"type": "string", "description": "Repository root whose latest Direct Engine or DerivedData build trace should be inspected (default: current working directory)"},
                    "diff_against": {"type": "string", "description": "Optional baseline `.xcactivitylog` or persisted trace `.json` path to compare against (`head - base` wall time, critical path, peak RSS, target and file deltas)"},
                    "chrome_trace": {"type": "string", "description": "Optional output file path confined inside `repo_dir` to write Chrome Trace / Perfetto JSON (`chrome://tracing` or `ui.perfetto.dev`)"},
                    "top": {"type": "integer", "description": "Maximum slowest files, peak memory tasks, and slow Swift type-checks included in summary rendering (`1..=100`, default: 10)"}
                }
            }
        },
        {
            "name": "xcloom_e2e",
            "description": "Run declarative YAML E2E flows over the resident low-latency simulator daemon (`action: \"run\"`), or convert Maestro YAML flows into XCLoom E2E YAML with an honest manual-review report (`action: \"import_maestro\"`). Reports `isError: true` when an E2E run fails.",
            "annotations": annotations("Declarative simulator E2E runner and Maestro migrator", false, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["run", "import_maestro"], "description": "run: execute YAML E2E flow(s) over the resident daemon; import_maestro: convert Maestro YAML flows into XCLoom E2E YAML"},
                    "flow": {"type": "string", "description": "YAML E2E flow file or directory of flows (run)"},
                    "udid": {"type": "string", "description": "Simulator UDID or name override (run; default: flow udid or booted simulator)"},
                    "inspect": {"type": "boolean", "description": "Launch apps with the opt-in open-source debug view-hierarchy inspector dylib (run; default: false)"},
                    "fail_fast": {"type": "boolean", "description": "Stop executing remaining flows on the first failure (run; default: false)"},
                    "timeout_ms": {"type": "integer", "description": "Default per-step await timeout in milliseconds (run; default: 8000)"},
                    "artifacts_dir": {"type": "string", "description": "Optional base directory for relative `screenshot` and `diff_ui` outputs (run; default: flow file directory)"},
                    "maestro_path": {"type": "string", "description": "Source Maestro YAML file or directory to convert (import_maestro)"},
                    "out": {"type": "string", "description": "Output directory for converted XCLoom E2E YAML flows (import_maestro)"}
                }
            }
        },
        {
            "name": "xcloom_ux",
            "description": "Explore an app's screens on a simulator and audit them (`explore`: dead taps, crashes, OSLog errors, tap target size, truncation, overlap, viewport overflow; writes `ux-graph.json` and PNGs), drive a step-by-step session with named checkpoints and backtracking (`session_*`), render an offline HTML report with replay flows and an optional `.tar.gz` repro pack (`report`), or verify a repro pack (`verify_pack`). Taps on labels that look destructive or billing-related are skipped by default.",
            "annotations": annotations("Simulator UX explorer and session driver", false, false),
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": {"type": "string", "enum": ["explore", "report", "verify_pack", "session_start", "session_step", "session_checkpoint", "session_backtrack", "session_status", "session_stop"], "description": "explore, report, or verify_pack; session_start, session_step, session_checkpoint, session_backtrack, session_status, and session_stop drive an interactive session"},
                    "graph_path": {"type": "string", "description": "Path to ux-graph.json or directory containing ux-graph.json (report)"},
                    "inline_images": {"type": "boolean", "description": "Embed referenced PNG screenshots as base64 data URIs in index.html instead of copying to assets/ (report; default: false)"},
                    "repro_pack": {"type": "string", "description": "Optional destination path ending in .tar.gz or .tgz for an unencrypted deterministic SHA-256-verified repro archive (report; .xclr is reserved for encrypted xcloom repro capsules)"},
                    "pack_path": {"type": "string", "description": "Path to a UX repro pack (.tar.gz or .tgz) to verify (verify_pack)"},
                    "session_dir": {"type": "string", "description": "Confined session directory storing session.json, ux-graph.json, snapshots/, and assets/ (session_*; default: ./ux-session)"},
                    "step_action": {"type": "string", "enum": ["tap", "swipe", "type", "back", "relaunch"], "description": "Interactive step action kind (session_step)"},
                    "target": {"type": "string", "description": "Selector, @eN ref, or x,y point for tap, or optional target field selector for type (session_step)"},
                    "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "description": "Swipe direction (session_step with step_action: swipe)"},
                    "distance": {"type": "number", "description": "Swipe distance in points (session_step with step_action: swipe; default: 280)"},
                    "text": {"type": "string", "description": "Text to enter (session_step with step_action: type)"},
                    "name": {"type": "string", "description": "Safe checkpoint name matching ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$ (session_checkpoint)"},
                    "snapshot_name": {"type": "string", "description": "Named CoW checkpoint to restore (session_backtrack; default: root)"},
                    "restore_root": {"type": "boolean", "description": "Restore baseline root CoW checkpoint before terminating the app (session_stop; default: false)"},
                    "bundle_id": {"type": "string", "description": "Target app bundle identifier (explore, session_start; optional when `app` is provided)"},
                    "app": {"type": "string", "description": "Optional .app bundle to install once before starting (explore, session_start)"},
                    "udid": {"type": "string", "description": "Explicit already-booted simulator UUID (explore, session_start; omit to auto-lease and shut down on stop/exit)"},
                    "device_type": {"type": "string", "description": "Simulator device family/model when auto-leasing (explore, session_start; default: iPhone)"},
                    "runtime": {"type": "string", "description": "Optional runtime filter when auto-leasing, e.g. 27.3 or latest (explore, session_start)"},
                    "min_os": {"type": "string", "description": "Optional minimum OS floor when auto-leasing, e.g. 27.0 (explore, session_start)"},
                    "stock": {"type": "boolean", "description": "Boot full stock simulator daemons when auto-leasing (explore, session_start; default: false)"},
                    "out_dir": {"type": "string", "description": "Output directory (explore default: ./ux-explore; report default: ./ux-report)"},
                    "strategy": {"type": "string", "enum": ["bfs", "dfs"], "description": "State-tree traversal order: bfs (default) or dfs (explore)"},
                    "max_depth": {"type": "integer", "description": "Maximum exploration depth from root screen (explore; default: 3)"},
                    "max_nodes": {"type": "integer", "description": "Maximum unique discovered screen states (explore; default: 24)"},
                    "max_edges": {"type": "integer", "description": "Maximum explored transition edges (explore; default: 64)"},
                    "max_seconds": {"type": "integer", "description": "Wall-clock exploration budget in seconds (explore; default: 120)"},
                    "deny_patterns": {"type": "array", "items": {"type": "string"}, "description": "Additional label/identifier patterns to skip (explore; supports `*` wildcards)"},
                    "allow_patterns": {"type": "array", "items": {"type": "string"}, "description": "Explicit patterns overriding built-in destructive action guards (explore)"},
                    "check_variants": {"type": "array", "items": {"type": "string"}, "description": "Optional trait variants to re-check on unique nodes: light, dark, ax-xxxl, duo-unfolded (explore)"},
                    "display": display_schema("Optional display: primary (iPhone Duo outer) or primary-1 (iPhone Duo inner), with the same aliases as `xcloom_sim`, or a numeric screen ID (explore, session_start)"),
                    "launch_args": {"type": "array", "items": {"type": "string"}, "description": "Launch arguments passed to the app (explore, session_start)"},
                    "dsym": {"type": "string", "description": "Optional .dSYM path used to symbolicate any captured crashes (explore, session_start)"},
                    "no_cow_snapshots": {"type": "boolean", "description": "Disable APFS CoW snapshots and backtrack via relaunch + replay (explore; default: false)"},
                    "keep_snapshots": {"type": "boolean", "description": "Keep temporary CoW snapshots after finishing (under out_dir/.cow-snapshots, or the relocated APFS CoW path reported in cow_stats.warnings when out_dir is on another volume; explore; default: false)"},
                    "settle_ms": {"type": "integer", "description": "Maximum settle wait per action in milliseconds (explore, session_start; default: 1500)"},
                    "wait_secs": {"type": "integer", "description": "Seconds to wait when auto-leasing a busy simulator pool (explore, session_start; default: 60)"},
                    "ttl_secs": {"type": "integer", "description": "Lease TTL in seconds when auto-leasing (explore, session_start; default: 900)"},
                    "owner_pid": {"type": "integer", "description": "Optional explicit owner PID for auto-leased simulators (session_start; defaults to parent process PID, must be > 0)"},
                    "fail_on_error": {"type": "boolean", "description": "Compat flag (explore reports ok=false and isError=true whenever findings, crashes, dead taps, or unverified runs occur; default: true)"}
                }
            }
        },
        {
            "name": "xcloom_hot",
            "description": "Compile changed or new Swift file(s) via Direct Engine's hot-index.json and deliver the signed hot-patch .dylib (action: \"reload\", default), or control a running `xcloom preview --live` session (`action: \"apply\" | \"wait\" | \"status\"`) using its IPC event stream and structured exit codes.",
            "annotations": annotations("Swift hot reload and live session control", false, false),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["reload", "apply", "wait", "status"], "description": "Operation: reload (default 1-call compile+deliver), apply (flush pending edits on a running preview --live session), wait (block until next settled live hot-reload outcome), or status (inspect running preview --live session)"},
                    "repo_dir": {"type": "string", "description": "Project repository directory (default: current working directory)"},
                    "session": {"type": "string", "description": "Live preview session directory or session_id for action apply|wait|status (default: session for repo_dir)"},
                    "after_gen": {"type": "integer", "description": "Wait for the first settled hot-reload generation strictly greater than N (action: wait)"},
                    "timeout_ms": {"type": "integer", "description": "Maximum milliseconds to wait before returning outcome=\"timeout\" (action: wait or apply with wait=true; default: 60000)"},
                    "wait": {"type": "boolean", "description": "With action=\"apply\", also wait until the triggered hot-reload settles (default: false)"},
                    "file": {"type": "string", "description": "Optional Swift source file to hot-patch (auto-detects modified/new Swift files when omitted)"},
                    "scheme": {"type": "string", "description": "Xcode scheme or target name (default: active hot session or .xcloom.json)"},
                    "platform": {"type": "string", "enum": PLATFORMS, "description": "Target platform (default: active hot session, .xcloom.json, or ios-simulator)"},
                    "udid": {"type": "string", "description": "Optional booted iOS Simulator UDID for relaunch, screenshot, and visible_text capture"},
                    "hot_port": {"type": "integer", "description": "Running app XCLoomHotAgent loopback TCP port (default: saved session port or 8790)"},
                    "screenshot": {"type": "boolean", "description": "Capture a PNG screenshot into .xcloom/hot-reload-latest.png when a simulator or host agent is active (default: false)"},
                    "fallback_rebuild": {"type": "boolean", "description": "Automatically fall back to an incremental Direct Engine rebuild on structural layout changes (default: true)"},
                    "room_id": {"type": "string", "description": "Optional E2EE tunnel room ID for platform=\"ios\" physical-device delivery (default: room saved in .xcloom/hot-session.json)"},
                    "accept_device": {"type": "string", "description": "Optional paired device key fingerprint to approve for the tunnel room when platform=\"ios\""}
                }
            }
        }
    ]);
    v.as_array().cloned().unwrap_or_default()
}
