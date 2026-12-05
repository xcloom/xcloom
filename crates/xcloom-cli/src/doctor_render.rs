//! Human output of `xcloom doctor`, as pure functions over the collected report.
//!
//! Each check prints one line with one status mark. Findings that share a cause (the Command Line
//! Tools selected instead of Xcode breaks xcodebuild, simctl, actool and the simulator checks) are
//! reported once, with one fix; the checks that depend on it read `skipped (needs Xcode)`. Probe
//! internals (paths, slot counts, bridge flags) appear only with `--verbose`; `--json` carries the
//! full report.

use crate::doctor_cli::{DoctorFinding, DoctorHealthSummary, XCODE_SELECT_FULL_XCODE};
use crate::term_style::paint;
use serde::Serialize;
use serde_json::Value;

/// Widest line the default view prints (wrapped at word boundaries).
pub(crate) const DOCTOR_LINE_WIDTH: usize = 100;
const NAME_WIDTH: usize = 18;
const SKIPPED_NEEDS_XCODE: &str = "skipped (needs Xcode)";

/// Checks whose finding names the Xcode selection itself.
const XCODE_ROOT_CHECKS: &[&str] = &["developer_dir", "xcode", "xcode_select"];

/// Findings that follow from a missing or unselected Xcode.
fn needs_xcode(check: &str) -> bool {
    matches!(
        check,
        "host_tool:xcodebuild"
            | "host_tool:xcrun"
            | "ios_simulator_runtimes"
            | "metal_toolchain"
            | "swift_sdk_compatibility"
            | "sim_axe"
    ) || check.starts_with("compiler:")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    Ok,
    Warn,
    Fail,
    /// Not set up, optional, or skipped because something it needs is missing.
    Off,
}

impl Mark {
    fn glyph(self) -> &'static str {
        match self {
            Mark::Ok => "✓",
            Mark::Warn => "!",
            Mark::Fail => "✗",
            Mark::Off => "-",
        }
    }

    fn sgr(self) -> &'static str {
        match self {
            Mark::Ok => "32",
            Mark::Warn => "33",
            Mark::Fail => "31",
            Mark::Off => "2",
        }
    }
}

/// One line of the report; `details` print only with `--verbose`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Check {
    pub(crate) mark: Mark,
    pub(crate) name: &'static str,
    pub(crate) summary: String,
    pub(crate) details: Vec<String>,
}

impl Check {
    fn new(mark: Mark, name: &'static str, summary: impl Into<String>) -> Self {
        Self {
            mark,
            name,
            summary: summary.into(),
            details: Vec::new(),
        }
    }

    fn detail(mut self, line: impl Into<String>) -> Self {
        self.details.push(line.into());
        self
    }
}

/// A problem `doctor` found: the findings (`checks`) it explains and the one command that fixes
/// it. Serialized into `doctor --json` as `root_causes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct RootCause {
    pub(crate) id: String,
    /// `fail` or `warn`: the worst finding it explains.
    pub(crate) severity: &'static str,
    pub(crate) message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) fix: Option<String>,
    pub(crate) checks: Vec<String>,
}

fn xcode_root_cause(root: &DoctorFinding, covered: &[&DoctorFinding]) -> RootCause {
    const CLT_GAP: &str = "the Command Line Tools have no xcodebuild, simctl or iOS SDKs";
    let (message, fix) = match root.check.as_str() {
        "developer_dir" if root.message.contains("Command Line Tools") => (
            format!("DEVELOPER_DIR selects the Command Line Tools, not Xcode; {CLT_GAP}"),
            "unset DEVELOPER_DIR".to_string(),
        ),
        "developer_dir" => (root.message.clone(), "unset DEVELOPER_DIR".to_string()),
        "xcode_select" => (
            format!("xcode-select points at the Command Line Tools, not Xcode; {CLT_GAP}"),
            XCODE_SELECT_FULL_XCODE.to_string(),
        ),
        _ => (
            "no Xcode install found".to_string(),
            root.remediation
                .clone()
                .unwrap_or_else(|| "install Xcode from the App Store".to_string()),
        ),
    };
    RootCause {
        id: root.check.clone(),
        severity: if covered.iter().any(|f| f.severity == "fail") {
            "fail"
        } else {
            "warn"
        },
        message,
        fix: Some(fix),
        checks: covered.iter().map(|f| f.check.clone()).collect(),
    }
}

/// Group health findings by cause: everything a missing or unselected Xcode explains becomes one
/// cause with one fix; every other finding is its own cause. Failures sort before warnings.
pub(crate) fn root_causes(health: &DoctorHealthSummary) -> Vec<RootCause> {
    let all: Vec<&DoctorFinding> = health.failures.iter().chain(&health.warnings).collect();
    let mut causes = Vec::new();
    let mut explained: Vec<&str> = Vec::new();
    if let Some(root) = all
        .iter()
        .find(|f| XCODE_ROOT_CHECKS.contains(&f.check.as_str()))
    {
        let covered: Vec<&DoctorFinding> = all
            .iter()
            .copied()
            .filter(|f| XCODE_ROOT_CHECKS.contains(&f.check.as_str()) || needs_xcode(&f.check))
            .collect();
        explained = covered.iter().map(|f| f.check.as_str()).collect();
        causes.push(xcode_root_cause(root, &covered));
    }
    for f in all {
        if explained.contains(&f.check.as_str()) {
            continue;
        }
        causes.push(RootCause {
            id: f.check.clone(),
            severity: f.severity,
            message: f.message.clone(),
            fix: f.remediation.clone(),
            checks: vec![f.check.clone()],
        });
    }
    causes.sort_by_key(|c| c.severity != "fail");
    causes
}

fn xcode_blocked(causes: &[RootCause]) -> bool {
    causes
        .iter()
        .any(|c| XCODE_ROOT_CHECKS.contains(&c.id.as_str()))
}

/// String field `key` of `v`, empty when absent.
fn field<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}

fn project_checks(report: &Value) -> Vec<Check> {
    let project = &report["project"];
    let mut out = Vec::new();
    if project.is_object() {
        let container = match project["container"].as_str() {
            Some(c) => c.to_string(),
            None if project["swift_package"] == true => "Package.swift".to_string(),
            None => "no Xcode project".to_string(),
        };
        let product_word = if project["container"].is_string() {
            "scheme"
        } else {
            "product"
        };
        let mut check = match project["scheme"].as_str() {
            Some(scheme) => Check::new(
                Mark::Ok,
                "Project",
                format!("{container}, {product_word} {scheme}"),
            )
            .detail(format!(
                "{product_word} from {}",
                field(project, "scheme_source")
            )),
            None if project["config_valid"] == false => Check::new(
                Mark::Fail,
                "Project",
                format!("{container}, config invalid"),
            ),
            None => Check::new(
                Mark::Warn,
                "Project",
                format!("{container}, no {product_word} found"),
            ),
        };
        check = check.detail(format!("root: {}", field(project, "root")));
        if let Some(note) = project["scheme_note"].as_str() {
            check = check.detail(note);
        }
        out.push(check);
    }
    let cfg = if project.is_object() { project } else { report };
    let keys: Vec<String> = project["config"]
        .as_object()
        .map(|m| {
            m.iter()
                .map(|(k, v)| {
                    format!(
                        "{k}={}",
                        v.as_str().map_or_else(|| v.to_string(), str::to_string)
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    match cfg["config_path"].as_str() {
        Some(p) if cfg["config_valid"] == false => out.push(
            Check::new(
                Mark::Fail,
                "Config",
                ".xcloom.json is invalid (see problems)",
            )
            .detail(format!("{p}: {}", field(cfg, "config_error"))),
        ),
        Some(p) if project.is_object() => out.push(
            Check::new(
                Mark::Ok,
                "Config",
                if keys.is_empty() {
                    ".xcloom.json (defaults)".to_string()
                } else {
                    format!(".xcloom.json: {}", keys.join(", "))
                },
            )
            .detail(p),
        ),
        None if project.is_object() => out.push(Check::new(
            Mark::Off,
            "Config",
            "no .xcloom.json (defaults; `xcloom init` writes one)",
        )),
        _ => {}
    }
    out
}

fn tool_names(list: &Value, available: bool) -> Vec<&str> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter(|t| t["available"].as_bool() == Some(available))
        .filter_map(|t| t["name"].as_str())
        .collect()
}

/// `git, xcrun, ...` line: missing tools Xcode explains read `skipped`, other missing tools fail.
pub(crate) fn host_tools_check(tools: &Value, blocked: bool) -> Option<Check> {
    let have = tool_names(tools, true);
    let missing = tool_names(tools, false);
    if have.is_empty() && missing.is_empty() {
        return None;
    }
    let mut check = if missing.is_empty() {
        Check::new(Mark::Ok, "Command tools", have.join(", "))
    } else if blocked
        && missing
            .iter()
            .all(|m| needs_xcode(&format!("host_tool:{m}")))
    {
        Check::new(
            Mark::Off,
            "Command tools",
            format!(
                "{}; {} {SKIPPED_NEEDS_XCODE}",
                have.join(", "),
                missing.join(", ")
            ),
        )
    } else {
        Check::new(
            Mark::Fail,
            "Command tools",
            format!("missing {}", missing.join(", ")),
        )
    };
    for t in tools.as_array().into_iter().flatten() {
        let name = field(t, "name");
        match t["path"].as_str() {
            Some(p) => check = check.detail(format!("{name}: {p}")),
            None => {
                check = check.detail(format!("{name}: not found ({})", field(t, "required_for")));
            }
        }
    }
    Some(check)
}

pub(crate) fn xcode_check(report: &Value) -> Check {
    let dev_err = field(report, "developer_dir_error");
    let build = field(report, "xcode_build");
    let version = field(report, "xcode_version");
    let compat = &report["swift_sdk_compatibility"];
    let mut check = if !dev_err.is_empty() {
        let summary = if dev_err.contains("Command Line Tools") {
            "Command Line Tools selected, not Xcode (DEVELOPER_DIR)"
        } else {
            "DEVELOPER_DIR is not an Xcode install"
        };
        Check::new(Mark::Fail, "Xcode", summary).detail(dev_err)
    } else if build.is_empty() {
        Check::new(Mark::Fail, "Xcode", "not found")
    } else if report["xcode_select_warning"].is_string() {
        Check::new(
            Mark::Warn,
            "Xcode",
            format!("{version} ({build}) installed, but xcode-select picks the Command Line Tools"),
        )
    } else {
        let mut summary = format!("{version} ({build})");
        let mut mark = Mark::Ok;
        if compat.is_object() {
            let (swift, sdk) = (
                field(compat, "host_swift_version"),
                field(compat, "sdk_version"),
            );
            summary.push_str(&format!(", Swift {swift}, SDK {sdk}"));
            if compat["compatible"] == false {
                mark = Mark::Warn;
                summary.push_str(" (mismatch)");
            }
        }
        Check::new(mark, "Xcode", summary)
    };
    if let Some(dir) = report["developer_dir"].as_str().filter(|d| !d.is_empty()) {
        check = check.detail(format!("developer dir: {dir}"));
    }
    let rel = &report["resolved_release_xcode"];
    if dev_err.is_empty() && rel.is_object() && rel["is_clt_only"] != true {
        check = check.detail(format!(
            "release builds: Xcode {} ({}, {})",
            rel["version"].as_str().unwrap_or("?"),
            rel["build_version"].as_str().unwrap_or("?"),
            rel["channel"].as_str().unwrap_or("Release")
        ));
    }
    if let Some(arr) = report["installed_xcodes"]
        .as_array()
        .filter(|a| a.len() > 1)
    {
        let all: Vec<String> = arr
            .iter()
            .map(|x| {
                format!(
                    "{} ({} {})",
                    x["version"].as_str().unwrap_or("?"),
                    x["build_version"].as_str().unwrap_or("?"),
                    x["channel"].as_str().unwrap_or("Release")
                )
            })
            .collect();
        check = check.detail(format!("installed: {}", all.join(", ")));
    }
    let lock = &report["xcode_version_lock"];
    if lock["locked"] == true {
        check = check.detail(format!(
            "repo requires {} ({})",
            field(lock, "requirement"),
            field(lock, "source")
        ));
    }
    if let Some(w) = report["xcode_select_warning"].as_str() {
        check = check.detail(w);
    }
    check
}

pub(crate) fn metal_check(report: &Value, blocked: bool) -> Check {
    if report["metal_toolchain_installed"] == true {
        let path = report["metal_toolchain_path"]
            .as_str()
            .unwrap_or("installed");
        return Check::new(Mark::Ok, "Metal shaders", "toolchain installed").detail(path);
    }
    if blocked {
        return Check::new(Mark::Off, "Metal shaders", SKIPPED_NEEDS_XCODE);
    }
    Check::new(
        Mark::Warn,
        "Metal shaders",
        "toolchain not installed (see warnings)",
    )
}

fn build_cache_check(report: &Value) -> Check {
    let dir = field(report, "embedded_cas_l1_dir");
    if let Some(detail) = report["embedded_cas_detail"].as_str() {
        return Check::new(
            Mark::Warn,
            "Build cache",
            "cannot write the cache (see warnings)",
        )
        .detail(format!("{dir}: {detail}"));
    }
    let plugin = if report["cas_plugin_supported"] == true {
        "CASDBService gRPC plugin supported (Xcode 26+, Direct-CAS L1)"
    } else {
        "Xcode < 26 uses SDKStatCache + DerivedData"
    };
    Check::new(Mark::Ok, "Build cache", "ready")
        .detail(dir)
        .detail(plugin)
}

fn simulator_checks(report: &Value, blocked: bool) -> Vec<Check> {
    let fleet = &report["simulator_fleet"];
    let sim_ready = report["sim_bridge_ready"] == true;
    let axe = report["sim_axe_path"].as_str();
    let boot_notes: Vec<&str> = report["bridge_notes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let bad_hook = boot_notes
        .iter()
        .any(|n| n.starts_with("invalid simulator boot hook"));
    let orphans = fleet["orphan_xcloom_count"].as_u64().unwrap_or(0);

    let mut sims = if blocked {
        Check::new(Mark::Off, "Simulators", SKIPPED_NEEDS_XCODE)
    } else {
        match report["ios_simulator_runtimes_count"].as_u64() {
            Some(0) => Check::new(Mark::Fail, "Simulators", "no iOS runtime installed"),
            Some(n) => {
                let mut summary = format!("{n} iOS runtime{}", if n == 1 { "" } else { "s" });
                if let Some(booted) = fleet["booted_count"].as_u64() {
                    summary.push_str(&format!(", {booted} running"));
                }
                let mut mark = Mark::Ok;
                if orphans > 0 {
                    mark = Mark::Warn;
                    summary.push_str(&format!(", {orphans} left running by xcloom"));
                }
                if bad_hook {
                    mark = Mark::Warn;
                    summary.push_str(", boot hook invalid");
                }
                Check::new(mark, "Simulators", summary)
            }
            None => Check::new(Mark::Off, "Simulators", "not checked"),
        }
    };
    if let Some(line) = fleet["summary"].as_str() {
        sims = sims.detail(format!("fleet: {line}"));
    }
    for n in &boot_notes {
        sims = sims.detail(format!("boots: {n}"));
    }

    // Both the native bridge and `axe` drive simulators through Xcode's CoreSimulator.
    let (input_mark, input_summary) = if blocked {
        (Mark::Off, SKIPPED_NEEDS_XCODE)
    } else if sim_ready {
        (Mark::Ok, "tap, type and screenshot ready")
    } else if axe.is_some() {
        (Mark::Ok, "ready through the `axe` CLI")
    } else {
        (Mark::Warn, "unavailable (see warnings)")
    };
    let mut input = Check::new(input_mark, "Simulator input", input_summary).detail(format!(
        "sim_bridge={} macos_ax_bridge={} devicectl={}",
        sim_ready,
        report["native_macos_bridge_ready"] == true,
        report["devicectl_ready"] == true
    ));
    if let Some(p) = axe {
        input = input.detail(format!("axe: {p}"));
    } else if let Some(hint) = report["sim_axe_install_hint"].as_str() {
        input = input.detail(format!("axe: {hint}"));
    }
    vec![sims, input]
}

fn signing_check(report: &Value) -> Check {
    let has_dev = report["local_apple_development_key"] == true;
    let has_dist = report["local_apple_distribution_key"] == true;
    let profiles = report["cached_provisioning_profiles"].as_u64().unwrap_or(0);
    let mut parts = Vec::new();
    if has_dev {
        parts.push("development identity".to_string());
    }
    if has_dist {
        parts.push("distribution identity".to_string());
    }
    let mut check = if parts.is_empty() {
        Check::new(
            Mark::Off,
            "Signing",
            "no identity yet (devices and App Store need one: `xcloom provision`)",
        )
    } else {
        parts.push(format!("{profiles} profiles"));
        Check::new(Mark::Ok, "Signing", parts.join(", "))
    };
    check = check
        .detail(format!(
            "Keychain distribution: {}",
            report["local_apple_distribution_identity"]
                .as_str()
                .unwrap_or("none")
        ))
        .detail(format!(
            "Keychain development: {}",
            report["local_apple_development_identity"]
                .as_str()
                .unwrap_or("none")
        ))
        .detail(format!(
            "provisioning profiles: {profiles} cached (Xcode + ~/.cache/xcloom/provisioning)"
        ));
    let ss = &report["signing_store_summary"];
    if ss.is_object() {
        let unimported: Vec<&str> = ss["keychain_unimported_teams"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        check = check.detail(format!(
            "XCLoom signing store: {} cert(s), {} profile(s) across {} team(s) (Keychain valid={}{})",
            ss["xcloom_cached_certs"].as_u64().unwrap_or(0),
            ss["xcloom_cached_profiles"].as_u64().unwrap_or(0),
            ss["xcloom_cached_teams"].as_array().map_or(0, Vec::len),
            ss["keychain_valid_identities"].as_u64().unwrap_or(0),
            if unimported.is_empty() {
                String::new()
            } else {
                format!("; unimported Keychain teams: {}", unimported.join(", "))
            }
        ));
    }
    check
}

fn accessibility_check(report: &Value) -> Option<Check> {
    let mut check = if let Some(hint) = report["macos_ax_hint"].as_str() {
        Check::new(
            Mark::Off,
            "Accessibility",
            "not granted (only `xcloom macos-ui` needs it; --verbose shows how)",
        )
        .detail(hint)
    } else if report["macos_ax_trusted"] == true {
        Check::new(Mark::Ok, "Accessibility", "granted")
    } else {
        return None;
    };
    if report["native_bridge_rebuild_needed"] == true {
        check = check.detail(
            "macOS UI bridge: built from older source; the next `xcloom macos-ui` command rebuilds it",
        );
    }
    Some(check)
}

fn asc_check(report: &Value) -> Check {
    if report["asc_api_key_ready"] == true {
        Check::new(Mark::Ok, "App Store Connect", "API key configured")
            .detail("~/.appstoreconnect or ASC_* env")
    } else {
        Check::new(
            Mark::Off,
            "App Store Connect",
            "not set up (only archive, testflight and provision need it)",
        )
    }
}

/// Remote build line. Never claims local Apple builds on Linux.
pub(crate) fn remote_builds_check(
    os: &str,
    configured: bool,
    source: &str,
    has_cloud_server_feature: bool,
    linux_cross_ready: bool,
) -> Check {
    if configured {
        return Check::new(Mark::Ok, "Remote builds", format!("configured ({source})"));
    }
    let summary = if os != "macos" {
        if linux_cross_ready {
            "not set up (Linux cross-builds ready: `xcloom linux-build`; `xcloom login` for macOS builds)"
        } else if cfg!(feature = "linux-cross") {
            "not set up (`xcloom login` for macOS builds; `xcloom toolchain setup-script` for Linux cross-builds)"
        } else {
            "not set up (Linux runs car, sign, preflight, xray, symbolicate, upload-asc and cache \
             locally; `xcloom login` for macOS builds)"
        }
    } else if has_cloud_server_feature {
        "single-host mode (`xcloom login` for cluster mode)"
    } else {
        "local builds only (`xcloom login` for cloud builds)"
    };
    let check = Check::new(Mark::Off, "Remote builds", summary);
    if os == "macos" {
        check.detail("pass `--remote-cas` for an S3/R2/shared-FS L2 cache")
    } else {
        check
    }
}

fn linux_checks(report: &Value) -> Vec<Check> {
    let mut out = Vec::new();
    if cfg!(feature = "cloud-server") {
        out.push(Check::new(
            Mark::Ok,
            "Control plane",
            "ready (`xcloom server`)",
        ));
    }
    let linux_ready = report["linux_cross_ready"] == true;
    if cfg!(feature = "linux-cross") {
        out.push(if linux_ready {
            Check::new(
                Mark::Ok,
                "Linux to iOS",
                "swiftc, clang, ld64.lld and iPhoneOS.sdk ready (`xcloom linux-build`)",
            )
        } else {
            Check::new(
                Mark::Off,
                "Linux to iOS",
                "missing components (`xcloom toolchain setup-script`)",
            )
        });
    } else {
        out.push(Check::new(
            Mark::Ok,
            "Linux tools",
            "car, sign, preflight, xray, symbolicate, upload-asc and cache ready",
        ));
    }
    out
}

/// `doctor_cloud::format_line` as a check: its `[tag]` sets the mark, the rest is the summary.
fn cloud_check(probe: &Value) -> Option<Check> {
    if !probe.is_object() {
        return None;
    }
    let line = crate::doctor_cloud::format_line(probe);
    let tag = line.trim_start().split(']').next().unwrap_or("[--");
    let mark = match tag.trim_start_matches('[') {
        "ok" => Mark::Ok,
        "!!" => Mark::Warn,
        "FAIL" => Mark::Fail,
        _ => Mark::Off,
    };
    let text = line.split_once(": ").map_or(line.as_str(), |(_, t)| t);
    Some(Check::new(mark, "XCLoom Cloud", text))
}

/// Every check line, in print order.
pub(crate) fn doctor_checks(report: &Value, causes: &[RootCause]) -> Vec<Check> {
    let blocked = xcode_blocked(causes);
    let os = field(report, "os");
    let mut checks = project_checks(report);
    if os == "macos" {
        checks.push(xcode_check(report));
    }
    checks.extend(host_tools_check(&report["host_tools"], blocked));
    if os == "macos" {
        let missing = tool_names(&report["toolchain_compilers"], false);
        if !missing.is_empty() {
            checks.push(if blocked {
                Check::new(Mark::Off, "Build tools", SKIPPED_NEEDS_XCODE)
                    .detail(format!("missing: {}", missing.join(", ")))
            } else {
                Check::new(
                    Mark::Fail,
                    "Build tools",
                    format!("missing {}", missing.join(", ")),
                )
            });
        }
        checks.push(metal_check(report, blocked));
        checks.push(build_cache_check(report));
        checks.extend(simulator_checks(report, blocked));
        checks.push(signing_check(report));
        checks.extend(accessibility_check(report));
        checks.push(asc_check(report));
    } else {
        checks.extend(linux_checks(report));
    }
    checks.push(remote_builds_check(
        os,
        report["remote_cluster_configured"] == true,
        report["remote_cluster_source"]
            .as_str()
            .unwrap_or("~/.config/xcloom/config.json"),
        cfg!(feature = "cloud-server"),
        report["linux_cross_ready"] == true,
    ));
    checks.extend(cloud_check(&report["cloud_probe"]));
    checks
}

/// What to run after a healthy `doctor`, from the directory it looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NextStep {
    /// `.xcloom.json` is there.
    Build,
    /// A project is there, not set up yet.
    Init,
    /// No project in this directory.
    FindProject,
}

impl NextStep {
    pub(crate) fn text(self) -> &'static str {
        match self {
            NextStep::Build => "xcloom build",
            NextStep::Init => "xcloom init",
            NextStep::FindProject => "cd to your app's folder, then run `xcloom init`",
        }
    }
}

/// `text` split at spaces into lines of at most `width` characters; the first line follows
/// `first_prefix`, later lines `cont_prefix`. A single word wider than the line stays whole.
fn wrap(text: &str, first_prefix: &str, cont_prefix: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = first_prefix.to_string();
    let mut cur_len = first_prefix.chars().count();
    let mut empty = true;
    for word in text.split(' ').filter(|w| !w.is_empty()) {
        let wlen = word.chars().count();
        if !empty && cur_len + 1 + wlen > width {
            lines.push(std::mem::replace(&mut cur, cont_prefix.to_string()));
            cur_len = cont_prefix.chars().count();
            empty = true;
        }
        if !empty {
            cur.push(' ');
            cur_len += 1;
        }
        cur.push_str(word);
        cur_len += wlen;
        empty = false;
    }
    lines.push(cur);
    lines
}

/// `  <mark> <label><body>`, wrapped; continuation lines start at `cont_indent`.
fn push_marked(
    out: &mut String,
    mark: Mark,
    color: bool,
    label: &str,
    body: &str,
    cont_indent: usize,
) {
    let plain = format!("  {} {label}", mark.glyph());
    let indent = " ".repeat(cont_indent);
    for (i, line) in wrap(body, &plain, &indent, DOCTOR_LINE_WIDTH)
        .into_iter()
        .enumerate()
    {
        if i == 0 && color {
            let painted = format!("  {} ", paint(mark.glyph(), mark.sgr(), true));
            out.push_str(&line.replacen(&format!("  {} ", mark.glyph()), &painted, 1));
        } else {
            out.push_str(&line);
        }
        out.push('\n');
    }
}

/// Error message of a failed human `doctor` run. The report already lists each problem with its
/// fix, so this only sets the exit status and avoids the wording the `explain` footer matches.
pub(crate) fn failure_message(problems: usize) -> String {
    format!(
        "not ready: {problems} problem{} listed above",
        if problems == 1 { "" } else { "s" }
    )
}

/// Inputs of the human report besides the collected JSON.
pub(crate) struct RenderOptions {
    pub(crate) verbose: bool,
    pub(crate) color: bool,
    pub(crate) next_step: NextStep,
}

/// The human `doctor` report: checks, problems and warnings with one fix each, then the verdict
/// and next step. Default lines stay within [`DOCTOR_LINE_WIDTH`]; `verbose` adds probe details.
pub(crate) fn render_doctor_human(
    report: &Value,
    health: &DoctorHealthSummary,
    opts: &RenderOptions,
) -> String {
    let causes = root_causes(health);
    let checks = doctor_checks(report, &causes);
    let mut out = format!(
        "XCLoom v{} ({}/{})\n",
        field(report, "xcloom_version"),
        field(report, "os"),
        field(report, "arch")
    );
    let summary_col = 4 + NAME_WIDTH;
    for c in &checks {
        let label = format!("{:<NAME_WIDTH$}", c.name);
        push_marked(
            &mut out,
            c.mark,
            opts.color,
            &label,
            &c.summary,
            summary_col,
        );
        if opts.verbose {
            for d in &c.details {
                out.push_str(&format!("{}{d}\n", " ".repeat(summary_col)));
            }
        }
    }
    // A legend once something needs attention; `-` lines say in words why they are off.
    let has = |m: Mark| checks.iter().any(|c| c.mark == m);
    if has(Mark::Fail) || has(Mark::Warn) {
        let legend: Vec<&str> = [
            (Mark::Ok, "✓ ok"),
            (Mark::Fail, "✗ problem"),
            (Mark::Warn, "! warning"),
            (Mark::Off, "- not set up, optional or skipped"),
        ]
        .into_iter()
        .filter(|(m, _)| has(*m))
        .map(|(_, text)| text)
        .collect();
        out.push_str(&format!("  ({})\n", legend.join("  ")));
    }

    for (severity, mark, one, many) in [
        ("fail", Mark::Fail, "problem", "problems"),
        ("warn", Mark::Warn, "warning", "warnings"),
    ] {
        let list: Vec<&RootCause> = causes.iter().filter(|c| c.severity == severity).collect();
        if list.is_empty() {
            continue;
        }
        let noun = if list.len() == 1 { one } else { many };
        out.push_str(&format!("\n{} {noun}:\n", list.len()));
        for c in list {
            push_marked(&mut out, mark, opts.color, "", &c.message, 4);
            if let Some(fix) = &c.fix {
                for line in wrap(fix, "    fix: ", "         ", DOCTOR_LINE_WIDTH) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
        }
    }

    let failures = causes.iter().filter(|c| c.severity == "fail").count();
    let warnings = causes.len() - failures;
    out.push('\n');
    out.push_str(&if failures > 0 {
        "not ready: fix the problems above, then run `xcloom doctor` again\n".to_string()
    } else if health.strict && warnings > 0 {
        "not ready: --strict treats the warnings above as failures\n".to_string()
    } else if warnings > 0 {
        format!(
            "ready ({warnings} {}). next: {}\n",
            if warnings == 1 { "warning" } else { "warnings" },
            opts.next_step.text()
        )
    } else {
        format!("ready. next: {}\n", opts.next_step.text())
    });
    out
}

#[cfg(test)]
#[path = "doctor_render_tests.rs"]
mod tests;
