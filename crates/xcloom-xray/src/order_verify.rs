use crate::order_file::{
    arch_label_for_cputype, is_entry_or_launch_symbol, is_hot_startup_symbol, is_orderable_symbol,
    load_slice_func_table, page_size_for_cputype, SliceFuncTable, ARM64_PAGE_BYTES,
    X86_64_PAGE_BYTES,
};
use crate::report::{fmt_bytes, fmt_signed_bytes};
use crate::symbols::{demangle_symbol, parse_xcode_linkmap_ref, LinkMapSymbolRef};
use anyhow::{bail, Context, Result};
#[cfg(any(target_os = "macos", test))]
use plist::Value;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
#[cfg(any(target_os = "macos", test))]
use std::io::Cursor;
use std::path::{Path, PathBuf};

const MAX_LINKMAP_BYTES: u64 = 256 * 1024 * 1024;
const MAX_TRACKED_PAGES_PER_SYMBOL: u64 = 65_536;
const DEFAULT_VERIFY_ROUNDS: usize = 4;
const DEFAULT_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_SIM_SETTLE_MS: u64 = 500;
const TOP_HOT_SYMBOLS_PER_PACKAGE: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageOwnerKind {
    AppTarget,
    CocoaPod,
    SwiftPackage,
    StaticLibrary,
    Framework,
    Module,
    LinkerSynthesized,
}

impl PackageOwnerKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AppTarget => "app",
            Self::CocoaPod => "cocoapod",
            Self::SwiftPackage => "swiftpm",
            Self::StaticLibrary => "static-lib",
            Self::Framework => "framework",
            Self::Module => "module",
            Self::LinkerSynthesized => "linker",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderFileEntry {
    pub arch: Option<String>,
    pub object_file: Option<String>,
    pub symbol: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HotSymbolContribution {
    pub raw_symbol: String,
    pub symbol: String,
    pub address: u64,
    pub bytes: u64,
    pub pages_touched: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackageLaunchContribution {
    pub package: String,
    pub kind: PackageOwnerKind,
    pub total_code_bytes: u64,
    pub hot_startup_bytes: u64,
    pub hot_pages_touched: usize,
    pub cold_bytes: u64,
    pub share_of_startup_pct: f64,
    pub hot_symbol_count: usize,
    pub total_symbol_count: usize,
    pub top_hot_symbols: Vec<HotSymbolContribution>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkMapOrderAnalysis {
    pub arch: String,
    pub page_size_bytes: u64,
    pub hot_symbol_source: String,
    pub total_code_bytes: u64,
    pub hot_symbol_bytes: u64,
    pub hot_pages_before: usize,
    pub hot_pages_after: usize,
    pub estimated_page_reduction: usize,
    pub matched_order_symbols: usize,
    pub unmatched_order_symbols: usize,
    pub package_leaderboard: Vec<PackageLaunchContribution>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbArm {
    Baseline,
    Ordered,
}

impl AbArm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Baseline => "baseline",
            Self::Ordered => "ordered",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbScheduleStep {
    pub round: usize,
    pub first: AbArm,
    pub second: AbArm,
}

impl AbScheduleStep {
    pub fn label(&self) -> &'static str {
        match (self.first, self.second) {
            (AbArm::Baseline, AbArm::Ordered) => "baseline-then-ordered",
            (AbArm::Ordered, AbArm::Baseline) => "ordered-then-baseline",
            (AbArm::Baseline, AbArm::Baseline) => "baseline-then-baseline",
            (AbArm::Ordered, AbArm::Ordered) => "ordered-then-ordered",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LaunchRusageSample {
    pub launch_ms: f64,
    pub exit_code: i32,
    /// `wait4` major page faults (`ru_majflt`). `None` when not collected (e.g. simulator live query).
    pub ru_majflt: Option<u64>,
    /// `wait4` minor page faults (`ru_minflt`). `None` when not collected.
    pub ru_minflt: Option<u64>,
    /// `wait4` maximum resident set size in bytes (`ru_maxrss`). `None` when not collected.
    pub ru_maxrss_bytes: Option<u64>,
    /// macOS `proc_pid_rusage` (`RUSAGE_INFO_V4`) `ri_pageins`.
    pub ri_pageins: Option<u64>,
    /// macOS `proc_pid_rusage` (`RUSAGE_INFO_V4`) `ri_wired_size`.
    pub ri_wired_size: Option<u64>,
    /// macOS `proc_pid_rusage` (`RUSAGE_INFO_V4`) `ri_phys_footprint`.
    pub ri_phys_footprint: Option<u64>,
    /// macOS `proc_pid_rusage` (`RUSAGE_INFO_V4`) `ri_lifetime_max_phys_footprint`.
    pub ri_lifetime_max_phys_footprint: Option<u64>,
}

impl LaunchRusageSample {
    /// Return live `ri_phys_footprint` when nonzero, otherwise `ri_lifetime_max_phys_footprint`.
    pub fn effective_phys_footprint(&self) -> Option<u64> {
        match (self.ri_phys_footprint, self.ri_lifetime_max_phys_footprint) {
            (Some(live), Some(peak)) => Some(live.max(peak)),
            (Some(live), None) => Some(live),
            (None, Some(peak)) => Some(peak),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbRoundMeasurement {
    pub round: usize,
    pub order: String,
    pub baseline: LaunchRusageSample,
    pub ordered: LaunchRusageSample,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MachoOrderLayoutCheck {
    pub arch: String,
    pub page_size_bytes: u64,
    pub total_order_symbols: usize,
    pub matched_baseline_symbols: usize,
    pub matched_ordered_symbols: usize,
    pub unmatched_order_symbols: usize,
    pub hot_symbol_bytes_before: u64,
    pub hot_symbol_bytes_after: u64,
    pub hot_pages_before: usize,
    pub hot_pages_after: usize,
    pub page_reduction: i64,
    pub hot_span_bytes_before: u64,
    pub hot_span_bytes_after: u64,
    pub leading_text_offset_bytes: u64,
    pub order_concordance_pct: f64,
    pub contiguous_leading_verified: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OrderVerifyStatus {
    Verified,
    NoImprovement,
    Unavailable,
}

impl OrderVerifyStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::NoImprovement => "no_improvement",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbVerifyTarget {
    /// Direct macOS Mach-O executable measured via POSIX `waitid(WNOWAIT)` + `proc_pid_rusage` + `wait4`.
    MacosExecutable {
        baseline_binary: PathBuf,
        ordered_binary: PathBuf,
        args: Vec<String>,
        env: BTreeMap<String, String>,
    },
    /// iOS Simulator `.app` bundle on an explicit already-booted simulator UDID.
    /// Never boots an unmanaged simulator itself.
    IosSimulatorApp {
        simulator_udid: String,
        baseline_app: PathBuf,
        ordered_app: PathBuf,
        bundle_id: Option<String>,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        settle_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderVerifyOptions {
    pub target: AbVerifyTarget,
    pub order_file: PathBuf,
    pub linkmap_path: Option<PathBuf>,
    pub rounds: usize,
    pub timeout_ms: u64,
    pub page_size_override: Option<u64>,
}

impl OrderVerifyOptions {
    pub fn macos_executable(
        baseline_binary: PathBuf,
        ordered_binary: PathBuf,
        order_file: PathBuf,
    ) -> Self {
        Self {
            target: AbVerifyTarget::MacosExecutable {
                baseline_binary,
                ordered_binary,
                args: Vec::new(),
                env: BTreeMap::new(),
            },
            order_file,
            linkmap_path: None,
            rounds: DEFAULT_VERIFY_ROUNDS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            page_size_override: None,
        }
    }

    pub fn ios_simulator_app(
        simulator_udid: impl Into<String>,
        baseline_app: PathBuf,
        ordered_app: PathBuf,
        order_file: PathBuf,
    ) -> Self {
        Self {
            target: AbVerifyTarget::IosSimulatorApp {
                simulator_udid: simulator_udid.into(),
                baseline_app,
                ordered_app,
                bundle_id: None,
                args: Vec::new(),
                env: BTreeMap::new(),
                settle_ms: DEFAULT_SIM_SETTLE_MS,
            },
            order_file,
            linkmap_path: None,
            rounds: DEFAULT_VERIFY_ROUNDS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            page_size_override: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrderVerifyReport {
    pub status: OrderVerifyStatus,
    pub status_reason: String,
    pub target_kind: String,
    pub baseline_path: String,
    pub ordered_path: String,
    pub order_file_path: String,
    pub linkmap_path: Option<String>,
    pub page_size_bytes: u64,
    pub hot_pages_before: usize,
    pub hot_pages_after: usize,
    pub page_reduction: i64,
    pub hot_symbol_bytes: u64,
    pub matched_order_symbols: usize,
    pub unmatched_order_symbols: usize,
    pub layout_check: MachoOrderLayoutCheck,
    pub rounds: Vec<AbRoundMeasurement>,
    pub median_pageins_before: Option<f64>,
    pub median_pageins_after: Option<f64>,
    pub median_majflt_before: Option<f64>,
    pub median_majflt_after: Option<f64>,
    pub median_minflt_before: Option<f64>,
    pub median_minflt_after: Option<f64>,
    pub median_phys_footprint_before: Option<f64>,
    pub median_phys_footprint_after: Option<f64>,
    pub median_launch_ms_before: Option<f64>,
    pub median_launch_ms_after: Option<f64>,
    pub linkmap_analysis: Option<LinkMapOrderAnalysis>,
    pub package_leaderboard: Vec<PackageLaunchContribution>,
}

/// Build an alternating ABBA counterbalanced schedule across `rounds` pairs to cancel cache warmup bias.
///
/// Round 1 runs `baseline -> ordered`, round 2 runs `ordered -> baseline`, round 3 runs `baseline -> ordered`, etc.
pub fn build_alternating_schedule(rounds: usize) -> Vec<AbScheduleStep> {
    (0..rounds)
        .map(|idx| {
            let (first, second) = if idx % 2 == 0 {
                (AbArm::Baseline, AbArm::Ordered)
            } else {
                (AbArm::Ordered, AbArm::Baseline)
            };
            AbScheduleStep {
                round: idx + 1,
                first,
                second,
            }
        })
        .collect()
}

fn is_known_arch_prefix(prefix: &str) -> bool {
    matches!(
        prefix,
        "arm64" | "arm64e" | "arm64_32" | "x86_64" | "x86_64h" | "armv7" | "armv7s" | "i386"
    )
}

/// Parse an Apple `ld64` / `ld_prime` `-order_file` into deduplicated symbol entries preserving order.
///
/// Supports comments (`#`), blank lines, optional architecture prefixes (`arm64:_foo`), and optional
/// object-file qualifiers (`foo.o:_bar`), while preserving C++ `::` namespaces and ObjC `[Class sel]`.
pub fn parse_order_file_symbols(text: &str) -> Vec<OrderFileEntry> {
    let mut entries = Vec::new();
    let mut seen: HashSet<(Option<String>, Option<String>, String)> = HashSet::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut rest = trimmed;
        let mut arch: Option<String> = None;
        let mut object_file: Option<String> = None;

        if let Some((prefix, after)) = rest.split_once(':')
            && !after.starts_with(':')
            && is_known_arch_prefix(prefix.trim())
        {
            arch = Some(prefix.trim().to_string());
            rest = after;
        }

        if let Some((prefix, after)) = rest.split_once(':')
            && !after.starts_with(':')
            && prefix.trim().ends_with(".o")
        {
            object_file = Some(prefix.trim().to_string());
            rest = after;
        }

        let symbol = rest.trim();
        if symbol.is_empty() {
            continue;
        }
        let key = (arch.clone(), object_file.clone(), symbol.to_string());
        if seen.insert(key) {
            entries.push(OrderFileEntry {
                arch,
                object_file,
                symbol: symbol.to_string(),
            });
        }
    }

    entries
}

fn clean_archive_package_name(archive_filename: &str) -> String {
    let without_ext = archive_filename
        .strip_suffix(".a")
        .unwrap_or(archive_filename);
    let stripped = without_ext
        .strip_prefix("lib")
        .filter(|s| !s.is_empty())
        .unwrap_or(without_ext);
    stripped.to_string()
}

fn extract_archive_name(path: &str) -> Option<&str> {
    let (before_paren, _) = path.rsplit_once('(')?;
    let fname = before_paren.rsplit('/').next().unwrap_or(before_paren);
    if fname.ends_with(".a") && fname.len() > 2 {
        Some(fname)
    } else {
        None
    }
}

fn extract_innermost_build_target<'a>(segments: &[&'a str]) -> Option<&'a str> {
    for &seg in segments.iter().rev() {
        if let Some(stem) = seg.strip_suffix(".build")
            && !stem.is_empty()
            && stem != "Pods"
        {
            return Some(stem);
        }
    }
    None
}

fn extract_framework_name<'a>(segments: &[&'a str]) -> Option<&'a str> {
    for &seg in segments.iter().rev() {
        if let Some(stem) = seg.strip_suffix(".framework")
            && !stem.is_empty()
        {
            return Some(stem);
        }
        if let Some(stem) = seg.strip_suffix(".xcframework")
            && !stem.is_empty()
        {
            return Some(stem);
        }
    }
    None
}

fn binary_name_from_linkmap_path(linkmap_binary_path: Option<&str>) -> Option<String> {
    let raw = linkmap_binary_path?.trim();
    if raw.is_empty() {
        return None;
    }
    let last = raw.rsplit('/').next()?;
    if last.is_empty() {
        return None;
    }
    Some(last.to_string())
}

/// Classify a LinkMap `# Object files:` entry into its owning package/pod/SwiftPM module/app target.
pub fn classify_linkmap_object(
    obj_path: &str,
    app_target_hint: Option<&str>,
) -> (String, PackageOwnerKind) {
    let trimmed = obj_path.trim();
    if trimmed.is_empty() || trimmed == "linker synthesized" {
        return (
            "linker-synthesized".to_string(),
            PackageOwnerKind::LinkerSynthesized,
        );
    }

    let archive_file = extract_archive_name(trimmed);
    let path_without_member = trimmed.rsplit_once('(').map(|(p, _)| p).unwrap_or(trimmed);
    let segments: Vec<&str> = path_without_member
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    let has_pods_segment = segments
        .iter()
        .any(|&s| s == "Pods" || s == "Pods.build" || s.starts_with("Pods-"));
    if has_pods_segment {
        if let Some(target) = extract_innermost_build_target(&segments) {
            return (target.to_string(), PackageOwnerKind::CocoaPod);
        }
        if let Some(arch) = archive_file {
            return (clean_archive_package_name(arch), PackageOwnerKind::CocoaPod);
        }
        if let Some(pos) = segments.iter().position(|&s| s == "Pods")
            && let Some(&next) = segments.get(pos + 1)
            && !matches!(
                next,
                "Build" | "Headers" | "Target Support Files" | "Local Podspecs" | "Products"
            )
        {
            return (next.to_string(), PackageOwnerKind::CocoaPod);
        }
        if let Some(fw) = extract_framework_name(&segments) {
            return (fw.to_string(), PackageOwnerKind::CocoaPod);
        }
    }

    if let Some(pos) = segments.iter().position(|&s| s == "SourcePackages") {
        if let Some(&sub) = segments.get(pos + 1)
            && matches!(sub, "checkouts" | "artifacts" | "repositories")
            && let Some(&pkg) = segments.get(pos + 2)
            && !pkg.is_empty()
        {
            return (pkg.to_string(), PackageOwnerKind::SwiftPackage);
        }
        if let Some(target) = extract_innermost_build_target(&segments) {
            return (target.to_string(), PackageOwnerKind::SwiftPackage);
        }
        if let Some(arch) = archive_file {
            return (
                clean_archive_package_name(arch),
                PackageOwnerKind::SwiftPackage,
            );
        }
        if let Some(fw) = extract_framework_name(&segments) {
            return (fw.to_string(), PackageOwnerKind::SwiftPackage);
        }
    }

    if segments.contains(&"PackageFrameworks")
        && let Some(fw) = extract_framework_name(&segments)
    {
        return (fw.to_string(), PackageOwnerKind::SwiftPackage);
    }

    if let Some(pos) = segments.iter().position(|&s| s == ".build") {
        if segments.get(pos + 1) == Some(&"checkouts")
            && let Some(&pkg) = segments.get(pos + 2)
            && !pkg.is_empty()
        {
            return (pkg.to_string(), PackageOwnerKind::SwiftPackage);
        }
        if let Some(target) = extract_innermost_build_target(&segments) {
            return (target.to_string(), PackageOwnerKind::SwiftPackage);
        }
        if let Some(arch) = archive_file {
            return (
                clean_archive_package_name(arch),
                PackageOwnerKind::SwiftPackage,
            );
        }
        if let Some(fw) = extract_framework_name(&segments) {
            return (fw.to_string(), PackageOwnerKind::SwiftPackage);
        }
    }

    if let Some(arch) = archive_file {
        let pkg_name = clean_archive_package_name(arch);
        let kind = if pkg_name.starts_with("Pods-") || pkg_name.starts_with("Pods_") {
            PackageOwnerKind::CocoaPod
        } else {
            PackageOwnerKind::StaticLibrary
        };
        return (pkg_name, kind);
    }

    if let Some(fw) = extract_framework_name(&segments) {
        return (fw.to_string(), PackageOwnerKind::Framework);
    }

    if let Some(target) = extract_innermost_build_target(&segments) {
        let kind = if app_target_hint
            .map(|h| h.eq_ignore_ascii_case(target))
            .unwrap_or(false)
        {
            PackageOwnerKind::AppTarget
        } else {
            PackageOwnerKind::Module
        };
        return (target.to_string(), kind);
    }

    let fname = segments.last().copied().unwrap_or(trimmed);
    let stem = fname
        .strip_suffix(".swift.o")
        .or_else(|| fname.strip_suffix(".o"))
        .unwrap_or(fname);
    if let Some(app) = app_target_hint
        && (stem.eq_ignore_ascii_case(app) || stem == "main" || segments.contains(&app))
    {
        return (app.to_string(), PackageOwnerKind::AppTarget);
    }

    (stem.to_string(), PackageOwnerKind::Module)
}

fn page_size_for_arch_str(arch: &str) -> u64 {
    let lower = arch.trim().to_ascii_lowercase();
    if lower.starts_with("x86_64") || lower == "i386" || lower.starts_with("armv7") {
        X86_64_PAGE_BYTES
    } else {
        ARM64_PAGE_BYTES
    }
}

fn signed_delta_i64(after: u64, before: u64) -> i64 {
    let delta = i128::from(after) - i128::from(before);
    delta.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn order_entry_matches_arch(entry_arch: Option<&str>, target_arch: &str) -> bool {
    match entry_arch {
        None => true,
        Some(a) => a.eq_ignore_ascii_case(target_arch),
    }
}

fn clamp_symbol_size_to_text_ranges(
    start: u64,
    size: u64,
    text_ranges: &[(u64, u64)],
    max_span_bytes: u64,
) -> u64 {
    let range_bound = if text_ranges.is_empty() {
        max_span_bytes
    } else {
        text_ranges
            .iter()
            .find(|&&(s, e)| start >= s && start < e)
            .map(|&(_, e)| e.saturating_sub(start))
            .unwrap_or(0)
    };
    size.min(range_bound).min(max_span_bytes)
}

fn pages_spanned_by_range(
    start: u64,
    size: u64,
    page_size: u64,
    max_span_bytes: u64,
    out: &mut BTreeSet<u64>,
) {
    let effective_size = size
        .min(max_span_bytes)
        .min(MAX_TRACKED_PAGES_PER_SYMBOL.saturating_mul(page_size));
    if effective_size == 0 || page_size == 0 {
        return;
    }
    let first = start / page_size;
    let raw_last = start.saturating_add(effective_size).saturating_sub(1) / page_size;
    let last = raw_last.min(first.saturating_add(MAX_TRACKED_PAGES_PER_SYMBOL - 1));
    for p in first..=last {
        out.insert(p);
    }
}

fn merged_interval_bytes(intervals: &[(u64, u64)]) -> u64 {
    if intervals.is_empty() {
        return 0;
    }
    let mut sorted = intervals.to_vec();
    sorted.sort_unstable();
    let mut total = 0u64;
    let (mut cur_s, mut cur_e) = sorted[0];
    for (s, e) in sorted.into_iter().skip(1) {
        if s <= cur_e {
            cur_e = cur_e.max(e);
        } else {
            total = total.saturating_add(cur_e.saturating_sub(cur_s));
            cur_s = s;
            cur_e = e;
        }
    }
    total.saturating_add(cur_e.saturating_sub(cur_s))
}

fn is_static_heuristic_startup_symbol(sym: &str) -> bool {
    (sym.starts_with("+[") && sym.ends_with(" load]"))
        || sym.contains("_GLOBAL__sub_I_")
        || sym.contains("__cxx_global_var_init")
        || is_entry_or_launch_symbol(sym)
        || is_hot_startup_symbol(sym)
}

fn symbol_matches_order_entry(sym_name: &str, entry_sym: &str) -> bool {
    if sym_name == entry_sym {
        return true;
    }
    if !entry_sym.starts_with('_')
        && !entry_sym.starts_with("+[")
        && !entry_sym.starts_with("-[")
        && let Some(stripped) = sym_name.strip_prefix('_')
    {
        return stripped == entry_sym;
    }
    false
}

fn object_path_matches_qualifier(obj_path: &str, qualifier: &str) -> bool {
    if let Some((_, member)) = obj_path.rsplit_once('(') {
        let m = member.trim_end_matches(')');
        if m == qualifier || m.ends_with(&format!("/{qualifier}")) {
            return true;
        }
    }
    let fname = obj_path.rsplit('/').next().unwrap_or(obj_path);
    fname == qualifier || obj_path.ends_with(&format!("/{qualifier}"))
}

/// Analyze a LinkMap with an optional `.order` file and optional Mach-O binary, computing exact
/// static page-locality before vs after ordering and the ranked per-package cold-launch leaderboard.
pub fn analyze_linkmap_order_contribution(
    linkmap_text: &str,
    order_file_text: Option<&str>,
    macho_path: Option<&Path>,
) -> Result<LinkMapOrderAnalysis> {
    let parsed = parse_xcode_linkmap_ref(linkmap_text);
    if parsed.symbols.is_empty() {
        bail!("LinkMap contains no parsed symbols under `# Symbols:`");
    }

    let macho_table = match macho_path {
        Some(p) => Some(load_slice_func_table(p)?),
        None => None,
    };

    let (arch, page_size_bytes) = if let Some(ref tbl) = macho_table {
        (
            arch_label_for_cputype(tbl.cputype, tbl.cpusubtype).to_string(),
            page_size_for_cputype(tbl.cputype),
        )
    } else if let Some(a) = parsed.arch {
        (a.to_string(), page_size_for_arch_str(a))
    } else {
        ("arm64".to_string(), ARM64_PAGE_BYTES)
    };

    let mut text_ranges: Vec<(u64, u64)> = parsed
        .sections
        .iter()
        .filter(|s| s.segment == "__TEXT" && s.section == "__text" && s.size > 0)
        .map(|s| (s.address, s.address.saturating_add(s.size)))
        .collect();
    if text_ranges.is_empty()
        && let Some(ref tbl) = macho_table
        && tbl.text_sect_range.1 > tbl.text_sect_range.0
    {
        text_ranges.push(tbl.text_sect_range);
    }

    let code_symbols: Vec<LinkMapSymbolRef<'_>> = if text_ranges.is_empty() {
        parsed.symbols.clone()
    } else {
        parsed
            .symbols
            .iter()
            .copied()
            .filter(|sym| {
                text_ranges
                    .iter()
                    .any(|&(s, e)| sym.address >= s && sym.address < e)
            })
            .collect()
    };

    if code_symbols.is_empty() {
        bail!("LinkMap contains no executable `__TEXT,__text` symbols");
    }

    let app_hint = binary_name_from_linkmap_path(parsed.path)
        .or_else(|| macho_table.as_ref().map(|t| t.label.clone()));

    let mut obj_owners: HashMap<u32, (String, PackageOwnerKind)> =
        HashMap::with_capacity(parsed.object_files.len());
    for (&idx, &raw_path) in &parsed.object_files {
        obj_owners.insert(idx, classify_linkmap_object(raw_path, app_hint.as_deref()));
    }

    // Build exact & underscore-stripped lookup tables over code symbols for fast O(1) order matching.
    let mut by_exact: HashMap<&str, Vec<usize>> = HashMap::with_capacity(code_symbols.len());
    let mut by_stripped: HashMap<&str, Vec<usize>> = HashMap::with_capacity(code_symbols.len());
    for (idx, sym) in code_symbols.iter().enumerate() {
        by_exact.entry(sym.name).or_default().push(idx);
        if let Some(stripped) = sym.name.strip_prefix('_') {
            by_stripped.entry(stripped).or_default().push(idx);
        }
    }

    let mut hot_indices: Vec<usize> = Vec::new();
    let mut seen_hot_idx: HashSet<usize> = HashSet::new();
    let mut matched_order_symbols = 0usize;
    let mut unmatched_order_symbols = 0usize;
    let hot_symbol_source: String;

    if let Some(order_txt) = order_file_text {
        hot_symbol_source = "order-file".to_string();
        let order_entries = parse_order_file_symbols(order_txt);
        if order_entries.is_empty() {
            bail!("order file contains no orderable symbols");
        }
        for entry in &order_entries {
            if !order_entry_matches_arch(entry.arch.as_deref(), &arch) {
                continue;
            }
            let candidates: Option<&Vec<usize>> =
                by_exact.get(entry.symbol.as_str()).or_else(|| {
                    if !entry.symbol.starts_with('_')
                        && !entry.symbol.starts_with("+[")
                        && !entry.symbol.starts_with("-[")
                    {
                        by_stripped.get(entry.symbol.as_str())
                    } else {
                        None
                    }
                });

            let mut matched_this = false;
            if let Some(idxs) = candidates {
                for &cidx in idxs {
                    let sym = code_symbols[cidx];
                    if !symbol_matches_order_entry(sym.name, &entry.symbol) {
                        continue;
                    }
                    if let Some(ref obj_q) = entry.object_file {
                        let raw_obj = parsed
                            .object_files
                            .get(&sym.file_index)
                            .copied()
                            .unwrap_or("");
                        if !object_path_matches_qualifier(raw_obj, obj_q) {
                            continue;
                        }
                    }
                    matched_this = true;
                    if seen_hot_idx.insert(cidx) {
                        hot_indices.push(cidx);
                    }
                }
            }
            if matched_this {
                matched_order_symbols += 1;
            } else {
                unmatched_order_symbols += 1;
            }
        }
    } else {
        hot_symbol_source = "static-heuristic".to_string();
        for (idx, sym) in code_symbols.iter().enumerate() {
            if is_orderable_symbol(sym.name)
                && is_static_heuristic_startup_symbol(sym.name)
                && seen_hot_idx.insert(idx)
            {
                hot_indices.push(idx);
            }
        }
        matched_order_symbols = hot_indices.len();
    }

    let max_text_span_bytes = text_ranges
        .iter()
        .map(|&(s, e)| e.saturating_sub(s))
        .fold(0u64, u64::saturating_add);
    let max_span_bytes = if max_text_span_bytes > 0 {
        max_text_span_bytes.min(MAX_TRACKED_PAGES_PER_SYMBOL.saturating_mul(page_size_bytes))
    } else {
        MAX_TRACKED_PAGES_PER_SYMBOL.saturating_mul(page_size_bytes)
    };

    let mut before_pages: BTreeSet<u64> = BTreeSet::new();
    let mut hot_intervals: Vec<(u64, u64)> = Vec::with_capacity(hot_indices.len());
    for &idx in &hot_indices {
        let sym = code_symbols[idx];
        let clamped_size =
            clamp_symbol_size_to_text_ranges(sym.address, sym.size, &text_ranges, max_span_bytes);
        pages_spanned_by_range(
            sym.address,
            clamped_size,
            page_size_bytes,
            max_span_bytes,
            &mut before_pages,
        );
        hot_intervals.push((sym.address, sym.address.saturating_add(clamped_size)));
    }
    let hot_symbol_bytes = merged_interval_bytes(&hot_intervals);
    let hot_pages_before = before_pages.len();

    let packed_start = text_ranges.iter().map(|&(s, _)| s).min().unwrap_or(0);
    let hot_pages_after = if hot_symbol_bytes == 0 {
        0
    } else {
        let packed_end = packed_start.saturating_add(hot_symbol_bytes);
        let first_p = packed_start / page_size_bytes;
        let last_p = packed_end.saturating_sub(1) / page_size_bytes;
        usize::try_from(last_p.saturating_sub(first_p).saturating_add(1)).unwrap_or(usize::MAX)
    };
    let estimated_page_reduction = hot_pages_before.saturating_sub(hot_pages_after);

    struct PkgAcc<'a> {
        kind: PackageOwnerKind,
        total_code_bytes: u64,
        total_symbol_count: usize,
        hot_intervals: Vec<(u64, u64)>,
        hot_pages: BTreeSet<u64>,
        hot_symbols: Vec<(u64, u64, &'a str, usize)>,
    }

    let mut pkg_map: HashMap<String, PkgAcc<'_>> = HashMap::new();
    let mut total_code_bytes = 0u64;

    for (idx, sym) in code_symbols.iter().enumerate() {
        let clamped_size =
            clamp_symbol_size_to_text_ranges(sym.address, sym.size, &text_ranges, max_span_bytes);
        total_code_bytes = total_code_bytes.saturating_add(clamped_size);
        let (pkg_name, pkg_kind) = obj_owners
            .get(&sym.file_index)
            .cloned()
            .unwrap_or_else(|| ("unknown".to_string(), PackageOwnerKind::Module));

        let acc = pkg_map.entry(pkg_name).or_insert_with(|| PkgAcc {
            kind: pkg_kind,
            total_code_bytes: 0,
            total_symbol_count: 0,
            hot_intervals: Vec::new(),
            hot_pages: BTreeSet::new(),
            hot_symbols: Vec::new(),
        });
        acc.total_code_bytes = acc.total_code_bytes.saturating_add(clamped_size);
        acc.total_symbol_count += 1;

        if seen_hot_idx.contains(&idx) {
            acc.hot_intervals
                .push((sym.address, sym.address.saturating_add(clamped_size)));
            let mut sym_pages = BTreeSet::new();
            pages_spanned_by_range(
                sym.address,
                clamped_size,
                page_size_bytes,
                max_span_bytes,
                &mut sym_pages,
            );
            acc.hot_pages.extend(sym_pages.iter().copied());
            acc.hot_symbols
                .push((clamped_size, sym.address, sym.name, sym_pages.len()));
        }
    }

    let mut leaderboard: Vec<PackageLaunchContribution> = Vec::with_capacity(pkg_map.len());
    for (package, mut acc) in pkg_map {
        let pkg_hot_bytes = merged_interval_bytes(&acc.hot_intervals);
        let cold_bytes = acc.total_code_bytes.saturating_sub(pkg_hot_bytes);
        let share_of_startup_pct = if hot_symbol_bytes > 0 {
            (pkg_hot_bytes as f64 / hot_symbol_bytes as f64) * 100.0
        } else {
            0.0
        };
        let hot_symbol_count = acc.hot_symbols.len();
        acc.hot_symbols
            .sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.2.cmp(b.2)));
        let top_hot_symbols = acc
            .hot_symbols
            .into_iter()
            .take(TOP_HOT_SYMBOLS_PER_PACKAGE)
            .map(
                |(bytes, address, raw, pages_touched)| HotSymbolContribution {
                    raw_symbol: raw.to_string(),
                    symbol: demangle_symbol(raw),
                    address,
                    bytes,
                    pages_touched,
                },
            )
            .collect();

        leaderboard.push(PackageLaunchContribution {
            package,
            kind: acc.kind,
            total_code_bytes: acc.total_code_bytes,
            hot_startup_bytes: pkg_hot_bytes,
            hot_pages_touched: acc.hot_pages.len(),
            cold_bytes,
            share_of_startup_pct,
            hot_symbol_count,
            total_symbol_count: acc.total_symbol_count,
            top_hot_symbols,
        });
    }

    leaderboard.sort_by(|a, b| {
        b.hot_startup_bytes
            .cmp(&a.hot_startup_bytes)
            .then_with(|| b.hot_pages_touched.cmp(&a.hot_pages_touched))
            .then_with(|| b.total_code_bytes.cmp(&a.total_code_bytes))
            .then_with(|| a.package.cmp(&b.package))
    });

    Ok(LinkMapOrderAnalysis {
        arch,
        page_size_bytes,
        hot_symbol_source,
        total_code_bytes,
        hot_symbol_bytes,
        hot_pages_before,
        hot_pages_after,
        estimated_page_reduction,
        matched_order_symbols,
        unmatched_order_symbols,
        package_leaderboard: leaderboard,
    })
}

/// Read LinkMap (and optional `.order` file) from disk and run [`analyze_linkmap_order_contribution`].
pub fn analyze_linkmap_file_order_contribution(
    linkmap_path: &Path,
    order_file_path: Option<&Path>,
    macho_path: Option<&Path>,
) -> Result<LinkMapOrderAnalysis> {
    let meta = fs::metadata(linkmap_path)
        .with_context(|| format!("stat LinkMap {}", linkmap_path.display()))?;
    if meta.len() > MAX_LINKMAP_BYTES {
        bail!(
            "LinkMap {} exceeds 256 MB safety limit ({} bytes)",
            linkmap_path.display(),
            meta.len()
        );
    }
    let raw_bytes = fs::read(linkmap_path)
        .with_context(|| format!("reading LinkMap {}", linkmap_path.display()))?;
    let linkmap_text = String::from_utf8_lossy(&raw_bytes);

    let order_owned = match order_file_path {
        Some(p) => Some(
            fs::read_to_string(p).with_context(|| format!("reading order file {}", p.display()))?,
        ),
        None => None,
    };

    analyze_linkmap_order_contribution(&linkmap_text, order_owned.as_deref(), macho_path)
}

fn match_order_entries_in_macho_table(
    table: &SliceFuncTable,
    order_entries: &[OrderFileEntry],
    page_size: u64,
) -> (usize, u64, usize, u64, Option<u64>, Vec<u64>) {
    let target_arch = arch_label_for_cputype(table.cputype, table.cpusubtype);
    let max_text_bytes = table
        .text_sect_range
        .1
        .saturating_sub(table.text_sect_range.0)
        .min(MAX_TRACKED_PAGES_PER_SYMBOL.saturating_mul(page_size));
    let mut by_exact: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_stripped: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, span) in table.spans.iter().enumerate() {
        for sym in &span.symbols {
            by_exact.entry(sym.as_str()).or_default().push(idx);
            if let Some(stripped) = sym.strip_prefix('_') {
                by_stripped.entry(stripped).or_default().push(idx);
            }
        }
    }

    let mut matched_entries = 0usize;
    let mut seen_spans: HashSet<usize> = HashSet::new();
    let mut pages: BTreeSet<u64> = BTreeSet::new();
    let mut intervals: Vec<(u64, u64)> = Vec::new();
    let mut min_addr: Option<u64> = None;
    let mut max_end: Option<u64> = None;
    let mut ordered_first_addrs: Vec<u64> = Vec::new();

    for entry in order_entries {
        if !order_entry_matches_arch(entry.arch.as_deref(), target_arch) {
            continue;
        }
        let candidates = by_exact.get(entry.symbol.as_str()).or_else(|| {
            if !entry.symbol.starts_with('_')
                && !entry.symbol.starts_with("+[")
                && !entry.symbol.starts_with("-[")
            {
                by_stripped.get(entry.symbol.as_str())
            } else {
                None
            }
        });

        if let Some(idxs) = candidates
            && !idxs.is_empty()
        {
            matched_entries += 1;
            if let Some(&first_sp) = idxs.first() {
                ordered_first_addrs.push(table.spans[first_sp].start_vm);
            }
            for &sp_idx in idxs {
                if seen_spans.insert(sp_idx) {
                    let sp = &table.spans[sp_idx];
                    let sz = sp.end_vm.saturating_sub(sp.start_vm).min(max_text_bytes);
                    pages_spanned_by_range(sp.start_vm, sz, page_size, max_text_bytes, &mut pages);
                    let end_clamped = sp.start_vm.saturating_add(sz);
                    intervals.push((sp.start_vm, end_clamped));
                    min_addr = Some(min_addr.map_or(sp.start_vm, |m| m.min(sp.start_vm)));
                    max_end = Some(max_end.map_or(end_clamped, |m| m.max(end_clamped)));
                }
            }
        }
    }

    let hot_bytes = merged_interval_bytes(&intervals);
    let span_bytes = match (min_addr, max_end) {
        (Some(lo), Some(hi)) => hi.saturating_sub(lo),
        _ => 0,
    };
    (
        matched_entries,
        hot_bytes,
        pages.len(),
        span_bytes,
        min_addr,
        ordered_first_addrs,
    )
}

fn verify_macho_order_layout_with_digests(
    baseline_path: &Path,
    ordered_path: &Path,
    order_entries: &[OrderFileEntry],
    page_size_override: Option<u64>,
) -> Result<(MachoOrderLayoutCheck, [u8; 32], [u8; 32])> {
    if order_entries.is_empty() {
        bail!("order file contains no orderable symbols");
    }

    let base_table = load_slice_func_table(baseline_path)
        .with_context(|| format!("inspecting baseline Mach-O {}", baseline_path.display()))?;
    let ord_table = load_slice_func_table(ordered_path)
        .with_context(|| format!("inspecting ordered Mach-O {}", ordered_path.display()))?;

    let arch = arch_label_for_cputype(ord_table.cputype, ord_table.cpusubtype).to_string();
    let page_size_bytes =
        page_size_override.unwrap_or_else(|| page_size_for_cputype(ord_table.cputype));
    if page_size_bytes == 0 {
        bail!("page_size_bytes must be greater than zero");
    }

    let (
        matched_baseline_symbols,
        hot_symbol_bytes_before,
        hot_pages_before,
        hot_span_bytes_before,
        _base_min_addr,
        _base_addrs,
    ) = match_order_entries_in_macho_table(&base_table, order_entries, page_size_bytes);

    let (
        matched_ordered_symbols,
        hot_symbol_bytes_after,
        hot_pages_after,
        hot_span_bytes_after,
        ord_min_addr,
        ord_addrs,
    ) = match_order_entries_in_macho_table(&ord_table, order_entries, page_size_bytes);

    let total_order_symbols = order_entries
        .iter()
        .filter(|e| order_entry_matches_arch(e.arch.as_deref(), &arch))
        .count();
    let unmatched_order_symbols = total_order_symbols.saturating_sub(matched_ordered_symbols);
    let page_reduction = signed_delta_i64(hot_pages_before as u64, hot_pages_after as u64);

    let leading_text_offset_bytes = match ord_min_addr {
        Some(min_a) => min_a.saturating_sub(ord_table.text_sect_range.0),
        None => 0,
    };

    let order_concordance_pct = if ord_addrs.len() <= 1 {
        if matched_ordered_symbols > 0 {
            100.0
        } else {
            0.0
        }
    } else {
        let total_pairs = ord_addrs.len() - 1;
        let in_order = ord_addrs.windows(2).filter(|w| w[0] <= w[1]).count();
        (in_order as f64 / total_pairs as f64) * 100.0
    };

    let contiguous_leading_verified = matched_ordered_symbols > 0
        && hot_pages_after <= hot_pages_before
        && hot_span_bytes_after <= hot_span_bytes_before
        && leading_text_offset_bytes < page_size_bytes
        && order_concordance_pct >= 95.0;

    let check = MachoOrderLayoutCheck {
        arch,
        page_size_bytes,
        total_order_symbols,
        matched_baseline_symbols,
        matched_ordered_symbols,
        unmatched_order_symbols,
        hot_symbol_bytes_before,
        hot_symbol_bytes_after,
        hot_pages_before,
        hot_pages_after,
        page_reduction,
        hot_span_bytes_before,
        hot_span_bytes_after,
        leading_text_offset_bytes,
        order_concordance_pct,
        contiguous_leading_verified,
    };
    Ok((
        check,
        base_table.primary_macho_sha256,
        ord_table.primary_macho_sha256,
    ))
}

/// Pure-Rust Mach-O `LC_SYMTAB` + `LC_FUNCTION_STARTS` layout check confirming whether the ordered
/// symbols moved into contiguous leading pages in the relinked binary.
pub fn verify_macho_order_layout(
    baseline_path: &Path,
    ordered_path: &Path,
    order_entries: &[OrderFileEntry],
    page_size_override: Option<u64>,
) -> Result<MachoOrderLayoutCheck> {
    let (check, _, _) = verify_macho_order_layout_with_digests(
        baseline_path,
        ordered_path,
        order_entries,
        page_size_override,
    )?;
    Ok(check)
}

#[cfg(any(target_os = "macos", test))]
fn median_f64(values: &[f64]) -> Option<f64> {
    let mut clean: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if clean.is_empty() {
        return None;
    }
    clean.sort_by(f64::total_cmp);
    let n = clean.len();
    if n % 2 == 1 {
        Some(clean[n / 2])
    } else {
        Some((clean[n / 2 - 1] + clean[n / 2]) / 2.0)
    }
}

#[cfg(any(target_os = "macos", test))]
fn median_opt_u64(values: impl Iterator<Item = Option<u64>>) -> Option<f64> {
    let vals: Vec<f64> = values.flatten().map(|v| v as f64).collect();
    median_f64(&vals)
}

#[cfg(target_os = "macos")]
mod darwin_ffi {
    use std::ffi::{c_int, c_long, c_uint, c_void};

    pub(crate) const P_PID: c_uint = 1;
    pub(crate) const WEXITED: c_int = 0x0000_0004;
    pub(crate) const WNOWAIT: c_int = 0x0000_0020;
    pub(crate) const EINTR: c_int = 4;
    pub(crate) const SIGKILL: c_int = 9;
    pub(crate) const RUSAGE_INFO_V4: c_int = 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Timeval {
        pub tv_sec: c_long,
        pub tv_usec: c_int,
        pub _pad: c_int,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Rusage {
        pub ru_utime: Timeval,
        pub ru_stime: Timeval,
        pub ru_maxrss: c_long,
        pub ru_ixrss: c_long,
        pub ru_idrss: c_long,
        pub ru_isrss: c_long,
        pub ru_minflt: c_long,
        pub ru_majflt: c_long,
        pub ru_nswap: c_long,
        pub ru_inblock: c_long,
        pub ru_oublock: c_long,
        pub ru_msgsnd: c_long,
        pub ru_msgrcv: c_long,
        pub ru_nsignals: c_long,
        pub ru_nvcsw: c_long,
        pub ru_nivcsw: c_long,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct RusageInfoV4 {
        pub ri_uuid: [u8; 16],
        pub ri_user_time: u64,
        pub ri_system_time: u64,
        pub ri_pkg_idle_wkups: u64,
        pub ri_interrupt_wkups: u64,
        pub ri_pageins: u64,
        pub ri_wired_size: u64,
        pub ri_resident_size: u64,
        pub ri_phys_footprint: u64,
        pub ri_proc_start_abstime: u64,
        pub ri_proc_exit_abstime: u64,
        pub ri_child_user_time: u64,
        pub ri_child_system_time: u64,
        pub ri_child_pkg_idle_wkups: u64,
        pub ri_child_interrupt_wkups: u64,
        pub ri_child_pageins: u64,
        pub ri_child_elapsed_abstime: u64,
        pub ri_diskio_bytesread: u64,
        pub ri_diskio_byteswritten: u64,
        pub ri_cpu_time_qos_default: u64,
        pub ri_cpu_time_qos_maintenance: u64,
        pub ri_cpu_time_qos_background: u64,
        pub ri_cpu_time_qos_utility: u64,
        pub ri_cpu_time_qos_legacy: u64,
        pub ri_cpu_time_qos_user_initiated: u64,
        pub ri_cpu_time_qos_user_interactive: u64,
        pub ri_billed_system_time: u64,
        pub ri_serviced_system_time: u64,
        pub ri_logical_writes: u64,
        pub ri_lifetime_max_phys_footprint: u64,
        pub ri_instructions: u64,
        pub ri_cycles: u64,
        pub ri_billed_energy: u64,
        pub ri_serviced_energy: u64,
        pub ri_interval_max_phys_footprint: u64,
        pub ri_runnable_time: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Siginfo {
        pub _opaque: [u64; 13],
    }

    const _: () = {
        assert!(std::mem::size_of::<Rusage>() == 144);
        assert!(std::mem::offset_of!(Rusage, ru_maxrss) == 32);
        assert!(std::mem::offset_of!(Rusage, ru_minflt) == 64);
        assert!(std::mem::offset_of!(Rusage, ru_majflt) == 72);
        assert!(std::mem::size_of::<RusageInfoV4>() == 296);
        assert!(std::mem::offset_of!(RusageInfoV4, ri_pageins) == 48);
        assert!(std::mem::offset_of!(RusageInfoV4, ri_wired_size) == 56);
        assert!(std::mem::offset_of!(RusageInfoV4, ri_phys_footprint) == 72);
        assert!(std::mem::offset_of!(RusageInfoV4, ri_lifetime_max_phys_footprint) == 240);
        assert!(std::mem::size_of::<Siginfo>() == 104);
    };

    pub(crate) fn wifexited(status: c_int) -> bool {
        (status & 0x7f) == 0
    }

    pub(crate) fn wexitstatus(status: c_int) -> c_int {
        (status >> 8) & 0xff
    }

    pub(crate) fn wifsignaled(status: c_int) -> bool {
        let sig = status & 0x7f;
        sig != 0 && sig != 0x7f
    }

    pub(crate) fn wtermsig(status: c_int) -> c_int {
        status & 0x7f
    }

    unsafe extern "C" {
        pub(crate) fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
        pub(crate) fn waitid(
            idtype: c_uint,
            id: c_uint,
            infop: *mut Siginfo,
            options: c_int,
        ) -> c_int;
        pub(crate) fn wait4(
            pid: c_int,
            status: *mut c_int,
            options: c_int,
            rusage: *mut Rusage,
        ) -> c_int;
        pub(crate) fn kill(pid: c_int, sig: c_int) -> c_int;
    }
}

#[cfg(target_os = "macos")]
fn query_proc_pid_rusage(pid: u32) -> Option<darwin_ffi::RusageInfoV4> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let mut info: darwin_ffi::RusageInfoV4 = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        darwin_ffi::proc_pid_rusage(
            pid as std::ffi::c_int,
            darwin_ffi::RUSAGE_INFO_V4,
            (&mut info as *mut darwin_ffi::RusageInfoV4).cast::<std::ffi::c_void>(),
        )
    };
    (rc == 0).then_some(info)
}

#[cfg(target_os = "macos")]
fn measure_macos_executable_launch(
    bin_path: &Path,
    args: &[String],
    env: &BTreeMap<String, String>,
    timeout_ms: u64,
) -> Result<LaunchRusageSample> {
    use std::ffi::c_int;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    let start = Instant::now();
    let child = Command::new(bin_path)
        .args(args)
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("spawning executable {}", bin_path.display()))?;
    let pid = child.id();

    let done = Arc::new((Mutex::new(false), Condvar::new()));
    let timed_out = Arc::new(AtomicBool::new(false));
    let watchdog = {
        let done = Arc::clone(&done);
        let timed_out = Arc::clone(&timed_out);
        let timeout = Duration::from_millis(timeout_ms);
        std::thread::spawn(move || {
            let deadline = Instant::now() + timeout;
            let (lock, cvar) = &*done;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*guard {
                let now = Instant::now();
                if now >= deadline {
                    timed_out.store(true, Ordering::SeqCst);
                    unsafe {
                        darwin_ffi::kill(pid as c_int, darwin_ffi::SIGKILL);
                    }
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                let (next_guard, wait_res) = cvar
                    .wait_timeout(guard, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next_guard;
                if !*guard
                    && (wait_res.timed_out() || Instant::now() >= deadline)
                    && Instant::now() >= deadline
                {
                    timed_out.store(true, Ordering::SeqCst);
                    unsafe {
                        darwin_ffi::kill(pid as c_int, darwin_ffi::SIGKILL);
                    }
                    break;
                }
            }
        })
    };

    // Wait until child exits WITHOUT reaping so we can query `proc_pid_rusage` before `wait4`.
    let mut siginfo: darwin_ffi::Siginfo = unsafe { std::mem::zeroed() };
    loop {
        let rc = unsafe {
            darwin_ffi::waitid(
                darwin_ffi::P_PID,
                pid,
                &mut siginfo,
                darwin_ffi::WEXITED | darwin_ffi::WNOWAIT,
            )
        };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(darwin_ffi::EINTR) {
            continue;
        }
        // Stop watchdog cleanly before attempting final reap.
        {
            let (lock, cvar) = &*done;
            let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
            *finished = true;
            cvar.notify_one();
        }
        let join_res = watchdog.join();
        drop(join_res);
        let mut status: c_int = 0;
        let mut ru: darwin_ffi::Rusage = unsafe { std::mem::zeroed() };
        let _reap_rc = unsafe { darwin_ffi::wait4(pid as c_int, &mut status, 0, &mut ru) };
        drop(child);
        bail!(
            "waitid(WNOWAIT) failed for {} (pid {pid}): {err}",
            bin_path.display()
        );
    }

    let launch_ms = start.elapsed().as_secs_f64() * 1000.0;

    // Join watchdog BEFORE reaping so PID cannot be recycled while watchdog exists.
    {
        let (lock, cvar) = &*done;
        let mut finished = lock.lock().unwrap_or_else(|e| e.into_inner());
        *finished = true;
        cvar.notify_one();
    }
    let join_res = watchdog.join();
    drop(join_res);

    let rusage_info = query_proc_pid_rusage(pid);

    let mut status: c_int = 0;
    let mut ru: darwin_ffi::Rusage = unsafe { std::mem::zeroed() };
    loop {
        let reap_pid = unsafe { darwin_ffi::wait4(pid as c_int, &mut status, 0, &mut ru) };
        if reap_pid == pid as c_int {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(darwin_ffi::EINTR) {
            continue;
        }
        drop(child);
        bail!("wait4 failed for {} (pid {pid}): {err}", bin_path.display());
    }
    drop(child);

    if timed_out.load(Ordering::SeqCst) {
        bail!(
            "executable {} exceeded timeout of {} ms",
            bin_path.display(),
            timeout_ms
        );
    }

    if !darwin_ffi::wifexited(status) {
        let sig = if darwin_ffi::wifsignaled(status) {
            darwin_ffi::wtermsig(status)
        } else {
            -1
        };
        bail!(
            "executable {} terminated abnormally (signal {sig}, raw status {status})",
            bin_path.display()
        );
    }
    let exit_code = darwin_ffi::wexitstatus(status);
    if exit_code != 0 {
        bail!(
            "executable {} exited with non-zero status {exit_code}",
            bin_path.display()
        );
    }

    Ok(LaunchRusageSample {
        launch_ms,
        exit_code,
        ru_majflt: u64::try_from(ru.ru_majflt).ok(),
        ru_minflt: u64::try_from(ru.ru_minflt).ok(),
        ru_maxrss_bytes: u64::try_from(ru.ru_maxrss).ok(),
        ri_pageins: rusage_info.map(|r| r.ri_pageins),
        ri_wired_size: rusage_info.map(|r| r.ri_wired_size),
        ri_phys_footprint: rusage_info.map(|r| r.ri_phys_footprint),
        ri_lifetime_max_phys_footprint: rusage_info.map(|r| r.ri_lifetime_max_phys_footprint),
    })
}

#[cfg(any(target_os = "macos", test))]
fn read_bundle_id_from_app_dir(app_dir: &Path) -> Result<String> {
    for rel in ["Info.plist", "Contents/Info.plist"] {
        let ip = app_dir.join(rel);
        if ip.is_file() {
            let bytes = fs::read(&ip).with_context(|| format!("reading {}", ip.display()))?;
            if let Ok(Value::Dictionary(dict)) = Value::from_reader(Cursor::new(&bytes))
                && let Some(bid) = dict
                    .get("CFBundleIdentifier")
                    .and_then(|v| v.as_string())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            {
                return Ok(bid.to_string());
            }
        }
    }
    bail!(
        "CFBundleIdentifier not found in Info.plist inside {}",
        app_dir.display()
    )
}

#[cfg(any(target_os = "macos", test))]
fn parse_simctl_launch_pid(stdout: &str, bundle_id: &str) -> Option<u32> {
    let prefix = format!("{bundle_id}:");
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix)
            && let Ok(pid) = rest.trim().parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn assert_simulator_is_booted(udid: &str) -> Result<()> {
    let out = xcloom_core::simctl_runner::SimctlCommand::list_devices()
        .output()
        .context("invoking xcrun simctl list devices -j")?;
    if !out.status.success() {
        bail!(
            "xcrun simctl list devices -j failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let json: serde_json::Value = serde_json::from_slice(&out.stdout)
        .context("parsing xcrun simctl list devices -j output")?;
    let Some(devices_obj) = json.get("devices").and_then(|v| v.as_object()) else {
        bail!("xcrun simctl list devices -j returned unexpected JSON shape");
    };

    for list in devices_obj.values() {
        let Some(arr) = list.as_array() else {
            continue;
        };
        for dev in arr {
            if dev.get("udid").and_then(|v| v.as_str()) == Some(udid) {
                let state = dev
                    .get("state")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown");
                if state == "Booted" {
                    return Ok(());
                }
                bail!(
                    "simulator {udid} is in state `{state}` (expected `Booted`); boot a leased simulator before running verify_order_file_ab"
                );
            }
        }
    }

    bail!("simulator UDID `{udid}` not found in `xcrun simctl list devices`")
}

#[cfg(target_os = "macos")]
fn measure_ios_simulator_app_launch(
    udid: &str,
    app_path: &Path,
    bundle_id: &str,
    args: &[String],
    env: &BTreeMap<String, String>,
    settle_ms: u64,
    timeout_ms: u64,
) -> Result<LaunchRusageSample> {
    use std::time::{Duration, Instant};
    use xcloom_core::simctl_runner::SimctlCommand;

    // Best-effort termination of any previously running instance before reinstalling.
    let pre_term = SimctlCommand::terminate(udid, bundle_id)
        .output()
        .context("invoking xcrun simctl terminate before install")?;
    drop(pre_term);

    let install_out = SimctlCommand::install(udid, app_path)
        .output()
        .with_context(|| format!("installing {} on simulator {udid}", app_path.display()))?;
    if !install_out.status.success() {
        bail!(
            "xcrun simctl install {} on {udid} failed: {}",
            app_path.display(),
            String::from_utf8_lossy(&install_out.stderr).trim()
        );
    }

    let start = Instant::now();
    let mut cmd = SimctlCommand::launch(udid, bundle_id);
    cmd.args(args);
    for (k, v) in env {
        cmd.env(format!("SIMCTL_CHILD_{k}"), v);
    }
    let launch_out = cmd
        .output()
        .with_context(|| format!("launching {bundle_id} on simulator {udid}"))?;
    let launch_ms = start.elapsed().as_secs_f64() * 1000.0;
    if !launch_out.status.success() {
        bail!(
            "xcrun simctl launch {bundle_id} on {udid} failed: {}",
            String::from_utf8_lossy(&launch_out.stderr).trim()
        );
    }

    let stdout_str = String::from_utf8_lossy(&launch_out.stdout);
    let pid = parse_simctl_launch_pid(&stdout_str, bundle_id).ok_or_else(|| {
        anyhow::anyhow!(
            "xcrun simctl launch did not report a PID for {bundle_id}: `{}`",
            stdout_str.trim()
        )
    })?;

    let clamped_settle = settle_ms.min(timeout_ms);
    if clamped_settle > 0 {
        std::thread::sleep(Duration::from_millis(clamped_settle));
    }

    let rusage_info = query_proc_pid_rusage(pid);

    let post_term = SimctlCommand::terminate(udid, bundle_id)
        .output()
        .context("invoking xcrun simctl terminate after sampling")?;
    drop(post_term);

    if rusage_info.is_none() {
        bail!(
            "proc_pid_rusage failed for launched simulator app {bundle_id} (pid {pid}) on {udid}"
        );
    }

    Ok(LaunchRusageSample {
        launch_ms,
        exit_code: 0,
        ru_majflt: None,
        ru_minflt: None,
        ru_maxrss_bytes: None,
        ri_pageins: rusage_info.map(|r| r.ri_pageins),
        ri_wired_size: rusage_info.map(|r| r.ri_wired_size),
        ri_phys_footprint: rusage_info.map(|r| r.ri_phys_footprint),
        ri_lifetime_max_phys_footprint: rusage_info.map(|r| r.ri_lifetime_max_phys_footprint),
    })
}

#[cfg(any(target_os = "macos", test))]
#[allow(clippy::too_many_arguments)]
fn classify_order_verify_verdict(
    layout_check: &MachoOrderLayoutCheck,
    rounds_len: usize,
    median_pageins_before: Option<f64>,
    median_pageins_after: Option<f64>,
    median_minflt_before: Option<f64>,
    median_minflt_after: Option<f64>,
    median_launch_ms_before: Option<f64>,
    median_launch_ms_after: Option<f64>,
) -> (OrderVerifyStatus, String) {
    let balanced_abba = rounds_len >= 2 && rounds_len.is_multiple_of(2);
    let layout_improved = layout_check.matched_ordered_symbols > 0
        && layout_check.hot_pages_after < layout_check.hot_pages_before;
    let layout_packing_improved = layout_check.matched_ordered_symbols > 0
        && layout_check.hot_pages_after <= layout_check.hot_pages_before
        && layout_check.hot_span_bytes_after < layout_check.hot_span_bytes_before;
    let measurable_pageins_drop = match (median_pageins_before, median_pageins_after) {
        (Some(before), Some(after)) if before > 0.0 && after < before => {
            let drop = before - after;
            drop >= 2.0 && (drop / before) >= 0.05
        }
        _ => false,
    };

    if balanced_abba && (layout_improved || (layout_packing_improved && measurable_pageins_drop)) {
        let mut parts = vec![format!(
            "Mach-O hot pages packed {} -> {} ({:+} pages, {:.1}% order concordance)",
            layout_check.hot_pages_before,
            layout_check.hot_pages_after,
            signed_delta_i64(
                layout_check.hot_pages_after as u64,
                layout_check.hot_pages_before as u64,
            ),
            layout_check.order_concordance_pct
        )];
        if let (Some(b), Some(a)) = (median_pageins_before, median_pageins_after) {
            parts.push(format!("median pageins {b:.1} -> {a:.1}"));
        }
        if let (Some(b), Some(a)) = (median_minflt_before, median_minflt_after) {
            parts.push(format!("median minflt {b:.1} -> {a:.1}"));
        }
        if let (Some(b), Some(a)) = (median_launch_ms_before, median_launch_ms_after) {
            parts.push(format!("median launch {b:.2} ms -> {a:.2} ms"));
        }
        (
            OrderVerifyStatus::Verified,
            format!(
                "{} across {} balanced alternating rounds",
                parts.join("; "),
                rounds_len
            ),
        )
    } else if !balanced_abba {
        (
            OrderVerifyStatus::NoImprovement,
            format!(
                "unbalanced ABBA schedule ({rounds_len} round(s)); use an even round count >= 2 to verify order-file impact (Mach-O hot pages {} -> {}, median pageins {} -> {})",
                layout_check.hot_pages_before,
                layout_check.hot_pages_after,
                fmt_opt_metric(median_pageins_before, 1),
                fmt_opt_metric(median_pageins_after, 1),
            ),
        )
    } else if layout_check.matched_ordered_symbols == 0 {
        (
            OrderVerifyStatus::NoImprovement,
            format!(
                "0 of {} order symbols matched ordered Mach-O __TEXT,__text; median pageins {} -> {} across {} alternating rounds",
                layout_check.total_order_symbols,
                fmt_opt_metric(median_pageins_before, 1),
                fmt_opt_metric(median_pageins_after, 1),
                rounds_len
            ),
        )
    } else {
        (
            OrderVerifyStatus::NoImprovement,
            format!(
                "no verified hot Mach-O page reduction ({} -> {}, span {} -> {}) or measurable pageins drop ({} -> {}) across {} alternating rounds",
                layout_check.hot_pages_before,
                layout_check.hot_pages_after,
                fmt_bytes(layout_check.hot_span_bytes_before),
                fmt_bytes(layout_check.hot_span_bytes_after),
                fmt_opt_metric(median_pageins_before, 1),
                fmt_opt_metric(median_pageins_after, 1),
                rounds_len
            ),
        )
    }
}

/// Run real cold-launch page-fault, launch-time, Mach-O `LC_SYMTAB` layout, and optional LinkMap
/// A/B verification across `N` alternating ABBA rounds.
pub fn verify_order_file_ab(opts: &OrderVerifyOptions) -> Result<OrderVerifyReport> {
    if opts.rounds == 0 {
        bail!("rounds must be at least 1");
    }
    if opts.timeout_ms < 100 {
        bail!("timeout_ms must be at least 100 ms");
    }
    if !opts.order_file.is_file() {
        bail!("order file does not exist: {}", opts.order_file.display());
    }
    let order_text = fs::read_to_string(&opts.order_file)
        .with_context(|| format!("reading order file {}", opts.order_file.display()))?;
    let order_entries = parse_order_file_symbols(&order_text);
    if order_entries.is_empty() {
        bail!(
            "order file {} contains no orderable symbols",
            opts.order_file.display()
        );
    }

    let (target_kind, baseline_path, ordered_path) = match &opts.target {
        AbVerifyTarget::MacosExecutable {
            baseline_binary,
            ordered_binary,
            ..
        } => {
            if !baseline_binary.is_file() {
                bail!(
                    "baseline binary does not exist: {}",
                    baseline_binary.display()
                );
            }
            if !ordered_binary.is_file() {
                bail!(
                    "ordered binary does not exist: {}",
                    ordered_binary.display()
                );
            }
            (
                "macos-executable".to_string(),
                baseline_binary.as_path(),
                ordered_binary.as_path(),
            )
        }
        AbVerifyTarget::IosSimulatorApp {
            simulator_udid,
            baseline_app,
            ordered_app,
            ..
        } => {
            if simulator_udid.trim().is_empty() {
                bail!("simulator_udid must be non-empty for iOS Simulator A/B verification");
            }
            if !baseline_app.is_dir() {
                bail!(
                    "baseline .app bundle does not exist: {}",
                    baseline_app.display()
                );
            }
            if !ordered_app.is_dir() {
                bail!(
                    "ordered .app bundle does not exist: {}",
                    ordered_app.display()
                );
            }
            (
                "ios-simulator-app".to_string(),
                baseline_app.as_path(),
                ordered_app.as_path(),
            )
        }
    };

    let (layout_check, base_sha256, ord_sha256) = verify_macho_order_layout_with_digests(
        baseline_path,
        ordered_path,
        &order_entries,
        opts.page_size_override,
    )?;

    let linkmap_analysis = match &opts.linkmap_path {
        Some(lm_path) => Some(analyze_linkmap_file_order_contribution(
            lm_path,
            Some(&opts.order_file),
            Some(baseline_path),
        )?),
        None => None,
    };
    let package_leaderboard = linkmap_analysis
        .as_ref()
        .map(|a| a.package_leaderboard.clone())
        .unwrap_or_default();

    let same_canonical_path = fs::canonicalize(baseline_path)
        .ok()
        .zip(fs::canonicalize(ordered_path).ok())
        .is_some_and(|(a, b)| a == b);
    let same_binary_digest = base_sha256 == ord_sha256;
    if same_canonical_path || same_binary_digest {
        let reason = if same_canonical_path {
            "baseline and ordered paths resolve to the same binary; pass a distinct relinked -order_file binary for A/B verification".to_string()
        } else {
            "baseline and ordered Mach-O binaries have identical SHA-256 digests; pass a distinct relinked -order_file binary for A/B verification".to_string()
        };
        return Ok(OrderVerifyReport {
            status: OrderVerifyStatus::Unavailable,
            status_reason: reason,
            target_kind,
            baseline_path: baseline_path.display().to_string(),
            ordered_path: ordered_path.display().to_string(),
            order_file_path: opts.order_file.display().to_string(),
            linkmap_path: opts.linkmap_path.as_ref().map(|p| p.display().to_string()),
            page_size_bytes: layout_check.page_size_bytes,
            hot_pages_before: layout_check.hot_pages_before,
            hot_pages_after: layout_check.hot_pages_after,
            page_reduction: layout_check.page_reduction,
            hot_symbol_bytes: layout_check.hot_symbol_bytes_after,
            matched_order_symbols: layout_check.matched_ordered_symbols,
            unmatched_order_symbols: layout_check.unmatched_order_symbols,
            layout_check,
            rounds: Vec::new(),
            median_pageins_before: None,
            median_pageins_after: None,
            median_majflt_before: None,
            median_majflt_after: None,
            median_minflt_before: None,
            median_minflt_after: None,
            median_phys_footprint_before: None,
            median_phys_footprint_after: None,
            median_launch_ms_before: None,
            median_launch_ms_after: None,
            linkmap_analysis,
            package_leaderboard,
        });
    }

    #[cfg(not(target_os = "macos"))]
    {
        Ok(OrderVerifyReport {
            status: OrderVerifyStatus::Unavailable,
            status_reason: "live macOS/iOS Simulator cold-launch page-fault measurement requires a macOS host; static Mach-O layout and LinkMap analysis completed".to_string(),
            target_kind,
            baseline_path: baseline_path.display().to_string(),
            ordered_path: ordered_path.display().to_string(),
            order_file_path: opts.order_file.display().to_string(),
            linkmap_path: opts.linkmap_path.as_ref().map(|p| p.display().to_string()),
            page_size_bytes: layout_check.page_size_bytes,
            hot_pages_before: layout_check.hot_pages_before,
            hot_pages_after: layout_check.hot_pages_after,
            page_reduction: layout_check.page_reduction,
            hot_symbol_bytes: layout_check.hot_symbol_bytes_after,
            matched_order_symbols: layout_check.matched_ordered_symbols,
            unmatched_order_symbols: layout_check.unmatched_order_symbols,
            layout_check,
            rounds: Vec::new(),
            median_pageins_before: None,
            median_pageins_after: None,
            median_majflt_before: None,
            median_majflt_after: None,
            median_minflt_before: None,
            median_minflt_after: None,
            median_phys_footprint_before: None,
            median_phys_footprint_after: None,
            median_launch_ms_before: None,
            median_launch_ms_after: None,
            linkmap_analysis,
            package_leaderboard,
        })
    }

    #[cfg(target_os = "macos")]
    {
        let schedule = build_alternating_schedule(opts.rounds);
        let mut rounds = Vec::with_capacity(schedule.len());

        match &opts.target {
            AbVerifyTarget::MacosExecutable {
                baseline_binary,
                ordered_binary,
                args,
                env,
            } => {
                for step in &schedule {
                    let run_arm = |arm: AbArm| -> Result<LaunchRusageSample> {
                        let bin = match arm {
                            AbArm::Baseline => baseline_binary,
                            AbArm::Ordered => ordered_binary,
                        };
                        measure_macos_executable_launch(bin, args, env, opts.timeout_ms)
                    };

                    let first_sample = run_arm(step.first)?;
                    let second_sample = run_arm(step.second)?;
                    let (baseline, ordered) = match step.first {
                        AbArm::Baseline => (first_sample, second_sample),
                        AbArm::Ordered => (second_sample, first_sample),
                    };
                    rounds.push(AbRoundMeasurement {
                        round: step.round,
                        order: step.label().to_string(),
                        baseline,
                        ordered,
                    });
                }
            }
            AbVerifyTarget::IosSimulatorApp {
                simulator_udid,
                baseline_app,
                ordered_app,
                bundle_id,
                args,
                env,
                settle_ms,
            } => {
                assert_simulator_is_booted(simulator_udid)?;
                let resolved_bundle_id = match bundle_id {
                    Some(bid) if !bid.trim().is_empty() => bid.trim().to_string(),
                    _ => read_bundle_id_from_app_dir(baseline_app)?,
                };
                if let Ok(ord_bid) = read_bundle_id_from_app_dir(ordered_app)
                    && ord_bid != resolved_bundle_id
                {
                    bail!(
                            "bundle ID mismatch between baseline ({resolved_bundle_id}) and ordered ({ord_bid})"
                        );
                }

                for step in &schedule {
                    let run_arm = |arm: AbArm| -> Result<LaunchRusageSample> {
                        let app = match arm {
                            AbArm::Baseline => baseline_app,
                            AbArm::Ordered => ordered_app,
                        };
                        measure_ios_simulator_app_launch(
                            simulator_udid,
                            app,
                            &resolved_bundle_id,
                            args,
                            env,
                            *settle_ms,
                            opts.timeout_ms,
                        )
                    };

                    let first_sample = run_arm(step.first)?;
                    let second_sample = run_arm(step.second)?;
                    let (baseline, ordered) = match step.first {
                        AbArm::Baseline => (first_sample, second_sample),
                        AbArm::Ordered => (second_sample, first_sample),
                    };
                    rounds.push(AbRoundMeasurement {
                        round: step.round,
                        order: step.label().to_string(),
                        baseline,
                        ordered,
                    });
                }
            }
        }

        let median_pageins_before = median_opt_u64(rounds.iter().map(|r| r.baseline.ri_pageins));
        let median_pageins_after = median_opt_u64(rounds.iter().map(|r| r.ordered.ri_pageins));
        let median_majflt_before = median_opt_u64(rounds.iter().map(|r| r.baseline.ru_majflt));
        let median_majflt_after = median_opt_u64(rounds.iter().map(|r| r.ordered.ru_majflt));
        let median_minflt_before = median_opt_u64(rounds.iter().map(|r| r.baseline.ru_minflt));
        let median_minflt_after = median_opt_u64(rounds.iter().map(|r| r.ordered.ru_minflt));
        let median_phys_footprint_before =
            median_opt_u64(rounds.iter().map(|r| r.baseline.effective_phys_footprint()));
        let median_phys_footprint_after =
            median_opt_u64(rounds.iter().map(|r| r.ordered.effective_phys_footprint()));
        let median_launch_ms_before = median_f64(
            &rounds
                .iter()
                .map(|r| r.baseline.launch_ms)
                .collect::<Vec<_>>(),
        );
        let median_launch_ms_after = median_f64(
            &rounds
                .iter()
                .map(|r| r.ordered.launch_ms)
                .collect::<Vec<_>>(),
        );

        let (status, status_reason) = classify_order_verify_verdict(
            &layout_check,
            rounds.len(),
            median_pageins_before,
            median_pageins_after,
            median_minflt_before,
            median_minflt_after,
            median_launch_ms_before,
            median_launch_ms_after,
        );

        Ok(OrderVerifyReport {
            status,
            status_reason,
            target_kind,
            baseline_path: baseline_path.display().to_string(),
            ordered_path: ordered_path.display().to_string(),
            order_file_path: opts.order_file.display().to_string(),
            linkmap_path: opts.linkmap_path.as_ref().map(|p| p.display().to_string()),
            page_size_bytes: layout_check.page_size_bytes,
            hot_pages_before: layout_check.hot_pages_before,
            hot_pages_after: layout_check.hot_pages_after,
            page_reduction: layout_check.page_reduction,
            hot_symbol_bytes: layout_check.hot_symbol_bytes_after,
            matched_order_symbols: layout_check.matched_ordered_symbols,
            unmatched_order_symbols: layout_check.unmatched_order_symbols,
            layout_check,
            rounds,
            median_pageins_before,
            median_pageins_after,
            median_majflt_before,
            median_majflt_after,
            median_minflt_before,
            median_minflt_after,
            median_phys_footprint_before,
            median_phys_footprint_after,
            median_launch_ms_before,
            median_launch_ms_after,
            linkmap_analysis,
            package_leaderboard,
        })
    }
}

fn fmt_opt_metric(val: Option<f64>, decimals: usize) -> String {
    match val {
        Some(v) => format!("{v:.decimals$}"),
        None => "n/a".to_string(),
    }
}

fn fmt_opt_delta(before: Option<f64>, after: Option<f64>, decimals: usize, suffix: &str) -> String {
    match (before, after) {
        (Some(b), Some(a)) => {
            let d = a - b;
            format!("{d:+.decimals$}{suffix}")
        }
        _ => "n/a".to_string(),
    }
}

fn fmt_opt_bytes(val: Option<f64>) -> String {
    match val {
        Some(v) if v >= 0.0 => fmt_bytes(v.round() as u64),
        _ => "n/a".to_string(),
    }
}

fn fmt_opt_bytes_delta(before: Option<f64>, after: Option<f64>) -> String {
    match (before, after) {
        (Some(b), Some(a)) => fmt_signed_bytes((a - b).round() as i64),
        _ => "n/a".to_string(),
    }
}

fn escape_md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('`', "'").replace('\n', " ")
}

fn page_size_label(page_size_bytes: u64) -> String {
    if page_size_bytes.is_multiple_of(1024) {
        format!("{} KiB", page_size_bytes / 1024)
    } else {
        format!("{page_size_bytes} B")
    }
}

/// Render a standalone Markdown table for [`LinkMapOrderAnalysis`].
pub fn render_linkmap_leaderboard_markdown(analysis: &LinkMapOrderAnalysis) -> String {
    let mut md = String::new();
    let page_lbl = page_size_label(analysis.page_size_bytes);
    md.push_str("## Cold-Launch LinkMap Contribution Leaderboard\n\n");
    md.push_str(&format!(
        "- Arch: `{}` (page size `{}`)\n",
        analysis.arch, page_lbl
    ));
    md.push_str(&format!(
        "- Hot symbol source: `{}` (`{}` matched, `{}` unmatched)\n",
        analysis.hot_symbol_source,
        analysis.matched_order_symbols,
        analysis.unmatched_order_symbols
    ));
    md.push_str(&format!(
        "- Static page locality: `{}` -> `{}` pages (`-{}` estimated pages saved, `{}` hot code / `{}` total code)\n\n",
        analysis.hot_pages_before,
        analysis.hot_pages_after,
        analysis.estimated_page_reduction,
        fmt_bytes(analysis.hot_symbol_bytes),
        fmt_bytes(analysis.total_code_bytes)
    ));

    append_package_leaderboard_table(&mut md, &analysis.package_leaderboard);
    md
}

fn append_package_leaderboard_table(md: &mut String, leaderboard: &[PackageLaunchContribution]) {
    if leaderboard.is_empty() {
        return;
    }
    md.push_str(
        "### Per-Package Cold-Launch Leaderboard\n\n\
         | Rank | Package | Kind | Hot Startup | Startup Share | Hot Pages | Total Code | Cold Code | Top Hot Symbol |\n\
         | ---: | :--- | :--- | ---: | ---: | ---: | ---: | ---: | :--- |\n",
    );
    for (idx, pkg) in leaderboard.iter().enumerate() {
        let top_sym = pkg
            .top_hot_symbols
            .first()
            .map(|s| format!("`{}` ({})", escape_md_cell(&s.symbol), fmt_bytes(s.bytes)))
            .unwrap_or_else(|| "-".to_string());
        md.push_str(&format!(
            "| {} | `{}` | {} | {} | {:.1}% | {} | {} | {} | {} |\n",
            idx + 1,
            escape_md_cell(&pkg.package),
            pkg.kind.as_str(),
            fmt_bytes(pkg.hot_startup_bytes),
            pkg.share_of_startup_pct,
            pkg.hot_pages_touched,
            fmt_bytes(pkg.total_code_bytes),
            fmt_bytes(pkg.cold_bytes),
            top_sym
        ));
    }
    md.push('\n');
}

/// Render [`OrderVerifyReport`] as a concise, human-readable Markdown report.
pub fn render_order_verify_markdown(report: &OrderVerifyReport) -> String {
    let mut md = String::new();
    let page_lbl = page_size_label(report.page_size_bytes);
    let page_delta = signed_delta_i64(
        report.hot_pages_after as u64,
        report.hot_pages_before as u64,
    );
    let span_delta = signed_delta_i64(
        report.layout_check.hot_span_bytes_after,
        report.layout_check.hot_span_bytes_before,
    );

    md.push_str("## Order File Verification Report\n\n");
    md.push_str(&format!("- Status: `{}`\n", report.status.as_str()));
    md.push_str(&format!("- Summary: {}\n", report.status_reason));
    md.push_str(&format!(
        "- Target: `{}` (arch `{}`, page size `{}`)\n",
        report.target_kind, report.layout_check.arch, page_lbl
    ));
    md.push_str(&format!(
        "- Layout check: `{}` / `{}` order symbols matched, `{:.1}%` order concordance, leading offset `{}`\n\n",
        report.layout_check.matched_ordered_symbols,
        report.layout_check.total_order_symbols,
        report.layout_check.order_concordance_pct,
        fmt_bytes(report.layout_check.leading_text_offset_bytes)
    ));

    md.push_str(
        "### Baseline vs Ordered\n\n\
         | Metric | Baseline | Ordered | Delta |\n\
         | :--- | ---: | ---: | ---: |\n",
    );
    md.push_str(&format!(
        "| Hot Startup Pages ({page_lbl}) | {} | {} | {:+} |\n",
        report.hot_pages_before, report.hot_pages_after, page_delta
    ));
    md.push_str(&format!(
        "| Hot Symbol Address Span | {} | {} | {} |\n",
        fmt_bytes(report.layout_check.hot_span_bytes_before),
        fmt_bytes(report.layout_check.hot_span_bytes_after),
        fmt_signed_bytes(span_delta)
    ));
    md.push_str(&format!(
        "| Median Pageins (`ri_pageins`) | {} | {} | {} |\n",
        fmt_opt_metric(report.median_pageins_before, 1),
        fmt_opt_metric(report.median_pageins_after, 1),
        fmt_opt_delta(
            report.median_pageins_before,
            report.median_pageins_after,
            1,
            ""
        )
    ));
    md.push_str(&format!(
        "| Median Major Faults (`ru_majflt`) | {} | {} | {} |\n",
        fmt_opt_metric(report.median_majflt_before, 1),
        fmt_opt_metric(report.median_majflt_after, 1),
        fmt_opt_delta(
            report.median_majflt_before,
            report.median_majflt_after,
            1,
            ""
        )
    ));
    md.push_str(&format!(
        "| Median Minor Faults (`ru_minflt`) | {} | {} | {} |\n",
        fmt_opt_metric(report.median_minflt_before, 1),
        fmt_opt_metric(report.median_minflt_after, 1),
        fmt_opt_delta(
            report.median_minflt_before,
            report.median_minflt_after,
            1,
            ""
        )
    ));
    md.push_str(&format!(
        "| Median Physical Footprint | {} | {} | {} |\n",
        fmt_opt_bytes(report.median_phys_footprint_before),
        fmt_opt_bytes(report.median_phys_footprint_after),
        fmt_opt_bytes_delta(
            report.median_phys_footprint_before,
            report.median_phys_footprint_after
        )
    ));
    md.push_str(&format!(
        "| Median Launch Time | {} | {} | {} |\n\n",
        report
            .median_launch_ms_before
            .map(|v| format!("{v:.2} ms"))
            .unwrap_or_else(|| "n/a".to_string()),
        report
            .median_launch_ms_after
            .map(|v| format!("{v:.2} ms"))
            .unwrap_or_else(|| "n/a".to_string()),
        fmt_opt_delta(
            report.median_launch_ms_before,
            report.median_launch_ms_after,
            2,
            " ms"
        )
    ));

    if !report.rounds.is_empty() {
        md.push_str(
            "### Alternating A/B Rounds\n\n\
             | Round | Schedule | Baseline Launch | Ordered Launch | Baseline Pageins | Ordered Pageins | Baseline Minflt | Ordered Minflt |\n\
             | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n",
        );
        for r in &report.rounds {
            md.push_str(&format!(
                "| {} | `{}` | {:.2} ms | {:.2} ms | {} | {} | {} | {} |\n",
                r.round,
                r.order,
                r.baseline.launch_ms,
                r.ordered.launch_ms,
                r.baseline
                    .ri_pageins
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".to_string()),
                r.ordered
                    .ri_pageins
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".to_string()),
                r.baseline
                    .ru_minflt
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".to_string()),
                r.ordered
                    .ru_minflt
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".to_string()),
            ));
        }
        md.push('\n');
    }

    append_package_leaderboard_table(&mut md, &report.package_leaderboard);
    md
}

/// Serialize [`OrderVerifyReport`] as pretty JSON.
pub fn render_order_verify_json(report: &OrderVerifyReport) -> Result<String> {
    serde_json::to_string_pretty(report).context("serializing OrderVerifyReport as JSON")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_macho_64_for_test(
        cputype: u32,
        text_start: u64,
        text_len: u64,
        syms: &[(u64, &str)],
    ) -> Vec<u8> {
        const LC_SEGMENT_64: u32 = 0x19;
        const LC_SYMTAB: u32 = 0x02;

        let p16 = |s: &str| -> [u8; 16] {
            let mut b = [0u8; 16];
            let n = s.len().min(16);
            b[..n].copy_from_slice(&s.as_bytes()[..n]);
            b
        };

        let text_base: u64 = text_start & !0xffff;
        let code_foff: usize = 0x1000;
        let mut strtab = vec![0u8];
        let mut nlist = Vec::new();
        for &(addr, name) in syms {
            let sx = strtab.len() as u32;
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
            nlist.extend_from_slice(&sx.to_le_bytes());
            nlist.push(0x0f); // N_SECT | N_EXT
            nlist.push(1);
            nlist.extend_from_slice(&0u16.to_le_bytes());
            nlist.extend_from_slice(&addr.to_le_bytes());
        }

        let symoff = code_foff + 0x1000;
        let stroff = symoff + nlist.len();
        let total_len = stroff + strtab.len();

        let mut macho = Vec::with_capacity(total_len);
        macho.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        macho.extend_from_slice(&cputype.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&2u32.to_le_bytes());
        macho.extend_from_slice(&2u32.to_le_bytes());
        macho.extend_from_slice(&(152u32 + 24).to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());

        macho.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        macho.extend_from_slice(&152u32.to_le_bytes());
        macho.extend_from_slice(&p16("__TEXT"));
        macho.extend_from_slice(&text_base.to_le_bytes());
        macho.extend_from_slice(&(text_len + 0x10000).to_le_bytes());
        macho.extend_from_slice(&0u64.to_le_bytes());
        macho.extend_from_slice(&(total_len as u64).to_le_bytes());
        macho.extend_from_slice(&5u32.to_le_bytes());
        macho.extend_from_slice(&5u32.to_le_bytes());
        macho.extend_from_slice(&1u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());

        macho.extend_from_slice(&p16("__text"));
        macho.extend_from_slice(&p16("__TEXT"));
        macho.extend_from_slice(&text_start.to_le_bytes());
        macho.extend_from_slice(&text_len.to_le_bytes());
        macho.extend_from_slice(&(code_foff as u32).to_le_bytes());
        macho.extend_from_slice(&2u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0x8000_0400u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());
        macho.extend_from_slice(&0u32.to_le_bytes());

        macho.extend_from_slice(&LC_SYMTAB.to_le_bytes());
        macho.extend_from_slice(&24u32.to_le_bytes());
        macho.extend_from_slice(&(symoff as u32).to_le_bytes());
        macho.extend_from_slice(&(syms.len() as u32).to_le_bytes());
        macho.extend_from_slice(&(stroff as u32).to_le_bytes());
        macho.extend_from_slice(&(strtab.len() as u32).to_le_bytes());

        macho.resize(symoff, 0);
        macho.extend_from_slice(&nlist);
        macho.extend_from_slice(&strtab);
        macho
    }

    #[test]
    fn classifies_pods_swiftpm_static_libs_frameworks_derived_data_and_app_targets() {
        assert_eq!(
            classify_linkmap_object("linker synthesized", Some("ShopApp")),
            (
                "linker-synthesized".to_string(),
                PackageOwnerKind::LinkerSynthesized
            )
        );
        assert_eq!(
            classify_linkmap_object(
                "/Users/dev/DerivedData/ShopApp-abc/Build/Intermediates.noindex/Pods.build/Release-iphoneos/SDWebImage.build/Objects-normal/arm64/SDWebImageManager.o",
                Some("ShopApp")
            ),
            ("SDWebImage".to_string(), PackageOwnerKind::CocoaPod)
        );
        assert_eq!(
            classify_linkmap_object(
                "/Users/dev/Shop/Pods/Alamofire/Source/Session.o",
                Some("ShopApp")
            ),
            ("Alamofire".to_string(), PackageOwnerKind::CocoaPod)
        );
        assert_eq!(
            classify_linkmap_object(
                "/Users/dev/DerivedData/ShopApp-abc/SourcePackages/checkouts/swift-collections/Sources/OrderedCollections/OrderedSet.o",
                Some("ShopApp")
            ),
            (
                "swift-collections".to_string(),
                PackageOwnerKind::SwiftPackage
            )
        );
        assert_eq!(
            classify_linkmap_object(
                "/Users/dev/Shop/.build/arm64-apple-macosx/release/NIOCore.build/EventLoop.swift.o",
                Some("ShopApp")
            ),
            ("NIOCore".to_string(), PackageOwnerKind::SwiftPackage)
        );
        assert_eq!(
            classify_linkmap_object(
                "/Users/dev/Shop/.build/arm64-apple-macosx/release/libCrypto.a(AES.o)",
                Some("ShopApp")
            ),
            ("Crypto".to_string(), PackageOwnerKind::SwiftPackage)
        );
        assert_eq!(
            classify_linkmap_object(
                "/opt/vendor/libWebRTC.a(peer_connection.o)",
                Some("ShopApp")
            ),
            ("WebRTC".to_string(), PackageOwnerKind::StaticLibrary)
        );
        assert_eq!(
            classify_linkmap_object(
                "/opt/vendor/StripeCore.framework/StripeCore(STPAPIClient.o)",
                Some("ShopApp")
            ),
            ("StripeCore".to_string(), PackageOwnerKind::Framework)
        );
        assert_eq!(
            classify_linkmap_object(
                "/Users/dev/DerivedData/ShopApp-abc/Build/Intermediates.noindex/ShopApp.build/Release-iphoneos/ShopApp.build/Objects-normal/arm64/AppDelegate.o",
                Some("ShopApp")
            ),
            ("ShopApp".to_string(), PackageOwnerKind::AppTarget)
        );
        assert_eq!(
            classify_linkmap_object(
                "/Users/dev/DerivedData/ShopApp-abc/Build/Intermediates.noindex/ShopApp.build/Release-iphoneos/FeedCore.build/Objects-normal/arm64/FeedView.o",
                Some("ShopApp")
            ),
            ("FeedCore".to_string(), PackageOwnerKind::Module)
        );
    }

    #[test]
    fn parses_order_file_comments_arch_object_prefixes_and_cpp_namespaces() {
        let order = "\
# comment line

_main
arm64:_hot_alpha
foo.o:_hot_beta
arm64:bar.o:__ZN4core4initEv
-[AppDelegate application:didFinishLaunchingWithOptions:]
_main
";
        let entries = parse_order_file_symbols(order);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].symbol, "_main");
        assert_eq!(entries[1].arch.as_deref(), Some("arm64"));
        assert_eq!(entries[1].symbol, "_hot_alpha");
        assert_eq!(entries[2].object_file.as_deref(), Some("foo.o"));
        assert_eq!(entries[2].symbol, "_hot_beta");
        assert_eq!(entries[3].arch.as_deref(), Some("arm64"));
        assert_eq!(entries[3].object_file.as_deref(), Some("bar.o"));
        assert_eq!(entries[3].symbol, "__ZN4core4initEv");
        assert_eq!(
            entries[4].symbol,
            "-[AppDelegate application:didFinishLaunchingWithOptions:]"
        );
    }

    #[test]
    fn alternating_schedule_counterbalances_abba_pairs() {
        let sched = build_alternating_schedule(4);
        assert_eq!(sched.len(), 4);
        assert_eq!(
            (sched[0].first, sched[0].second),
            (AbArm::Baseline, AbArm::Ordered)
        );
        assert_eq!(
            (sched[1].first, sched[1].second),
            (AbArm::Ordered, AbArm::Baseline)
        );
        assert_eq!(
            (sched[2].first, sched[2].second),
            (AbArm::Baseline, AbArm::Ordered)
        );
        assert_eq!(
            (sched[3].first, sched[3].second),
            (AbArm::Ordered, AbArm::Baseline)
        );
        assert_eq!(sched[0].label(), "baseline-then-ordered");
        assert_eq!(sched[1].label(), "ordered-then-baseline");
    }

    #[test]
    fn analyzes_linkmap_page_locality_and_ranks_per_package_leaderboard() {
        let linkmap = "\
# Path: /Build/Products/Release-iphoneos/ShopApp.app/ShopApp
# Arch: arm64
# Object files:
[  0] linker synthesized
[  1] /DerivedData/ShopApp/Build/Intermediates.noindex/ShopApp.build/Release-iphoneos/ShopApp.build/Objects-normal/arm64/AppDelegate.o
[  2] /DerivedData/ShopApp/Build/Intermediates.noindex/Pods.build/Release-iphoneos/Alamofire.build/Objects-normal/arm64/Session.o
[  3] /DerivedData/ShopApp/SourcePackages/checkouts/swift-log/Sources/Logging/Logging.o
[  4] /Vendor/libWebRTC.a(peer.o)
# Sections:
# Address\tSize\tSegment\tSection
0x100004000\t0x00020000\t__TEXT\t__text
0x100024000\t0x00001000\t__DATA\t__data
# Symbols:
# Address\tSize\tFile\tName
0x100004000\t0x00000400\t[  1] _main
0x100004400\t0x00003C00\t[  1] _cold_app_ui
0x100008000\t0x00001000\t[  2] _AlamofireBoot
0x100009000\t0x00003000\t[  2] _AlamofireColdUpload
0x10000C000\t0x00000800\t[  3] _SwiftLogInit
0x10000C800\t0x00003800\t[  3] _SwiftLogColdFormat
0x100010000\t0x00000200\t[  4] _WebRTCBootstrap
0x100010200\t0x00004000\t[  4] _WebRTCColdCodec
0x100024000\t0x00000200\t[  1] _global_data_ignored_in_text
# Dead Stripped Symbols:
<<dead>>\t0x00001000\t[  2] _AlamofireDead
";
        let order = "_main\n_AlamofireBoot\n_SwiftLogInit\n_WebRTCBootstrap\n_missing_symbol\n";

        let analysis = analyze_linkmap_order_contribution(linkmap, Some(order), None).unwrap();
        assert_eq!(analysis.arch, "arm64");
        assert_eq!(analysis.page_size_bytes, 16_384);
        assert_eq!(analysis.hot_symbol_source, "order-file");
        assert_eq!(analysis.matched_order_symbols, 4);
        assert_eq!(analysis.unmatched_order_symbols, 1);
        assert_eq!(analysis.hot_symbol_bytes, 0x400 + 0x1000 + 0x800 + 0x200);
        // Scattered across 4 distinct 16 KiB pages (0x100004000, 0x100008000, 0x10000C000, 0x100010000).
        assert_eq!(analysis.hot_pages_before, 4);
        // Packed contiguously starting at 0x100004000 (7,680 B < 16 KiB) -> 1 page!
        assert_eq!(analysis.hot_pages_after, 1);
        assert_eq!(analysis.estimated_page_reduction, 3);

        // Leaderboard ranked by hot_startup_bytes DESC: Alamofire (0x1000), swift-log (0x800), ShopApp (0x400), WebRTC (0x200).
        assert_eq!(analysis.package_leaderboard.len(), 4);
        assert_eq!(analysis.package_leaderboard[0].package, "Alamofire");
        assert_eq!(
            analysis.package_leaderboard[0].kind,
            PackageOwnerKind::CocoaPod
        );
        assert_eq!(analysis.package_leaderboard[0].hot_startup_bytes, 0x1000);
        assert_eq!(analysis.package_leaderboard[0].cold_bytes, 0x3000);
        assert_eq!(analysis.package_leaderboard[0].hot_pages_touched, 1);

        assert_eq!(analysis.package_leaderboard[1].package, "swift-log");
        assert_eq!(
            analysis.package_leaderboard[1].kind,
            PackageOwnerKind::SwiftPackage
        );
        assert_eq!(analysis.package_leaderboard[2].package, "ShopApp");
        assert_eq!(
            analysis.package_leaderboard[2].kind,
            PackageOwnerKind::AppTarget
        );
        assert_eq!(analysis.package_leaderboard[3].package, "WebRTC");
        assert_eq!(
            analysis.package_leaderboard[3].kind,
            PackageOwnerKind::StaticLibrary
        );

        let total_share: f64 = analysis
            .package_leaderboard
            .iter()
            .map(|p| p.share_of_startup_pct)
            .sum();
        assert!((total_share - 100.0).abs() < 0.01);

        let md = render_linkmap_leaderboard_markdown(&analysis);
        assert!(md.contains("Alamofire"));
        assert!(md.contains("swift-log"));
        assert!(md.contains("16 KiB"));
    }

    #[test]
    fn supports_x86_64_4kib_page_size_in_linkmap_and_macho_layout() {
        let linkmap = "\
# Arch: x86_64
# Object files:
[  1] /Build/Core.build/Objects-normal/x86_64/Core.o
# Sections:
0x100001000\t0x00004000\t__TEXT\t__text
# Symbols:
0x100001000\t0x00000100\t[  1] _hot_a
0x100001100\t0x00000F00\t[  1] _cold_a
0x100002000\t0x00000100\t[  1] _hot_b
0x100002100\t0x00000F00\t[  1] _cold_b
0x100003000\t0x00000100\t[  1] _hot_c
";
        let order = "_hot_a\n_hot_b\n_hot_c\n";
        let analysis = analyze_linkmap_order_contribution(linkmap, Some(order), None).unwrap();
        assert_eq!(analysis.page_size_bytes, 4_096);
        assert_eq!(analysis.hot_pages_before, 3);
        assert_eq!(analysis.hot_pages_after, 1);
        assert_eq!(analysis.estimated_page_reduction, 2);
    }

    #[test]
    fn verifies_macho_symtab_packing_and_renders_markdown_and_json() {
        let tmp = tempfile::tempdir().unwrap();
        let base_bin = tmp.path().join("base");
        let ord_bin = tmp.path().join("ordered");

        let base_macho = build_macho_64_for_test(
            0x0100_000c,
            0x1_0000_4000,
            0x1_4000,
            &[
                (0x1_0000_4000, "_cold_0"),
                (0x1_0000_4080, "_hot_1"),
                (0x1_0000_4100, "_cold_1"),
                (0x1_0000_8080, "_hot_2"),
                (0x1_0000_8100, "_cold_2"),
                (0x1_0000_C080, "_hot_3"),
                (0x1_0000_C100, "_cold_3"),
                (0x1_0001_0080, "_hot_4"),
                (0x1_0001_0100, "_cold_4"),
            ],
        );
        let ord_macho = build_macho_64_for_test(
            0x0100_000c,
            0x1_0000_4000,
            0x1_4000,
            &[
                (0x1_0000_4000, "_hot_1"),
                (0x1_0000_4080, "_hot_2"),
                (0x1_0000_4100, "_hot_3"),
                (0x1_0000_4180, "_hot_4"),
                (0x1_0000_4200, "_cold_0"),
                (0x1_0000_8000, "_cold_1"),
                (0x1_0000_C000, "_cold_2"),
                (0x1_0001_0000, "_cold_3"),
                (0x1_0001_4000, "_cold_4"),
            ],
        );
        fs::write(&base_bin, &base_macho).unwrap();
        fs::write(&ord_bin, &ord_macho).unwrap();

        let entries = parse_order_file_symbols("_hot_1\n_hot_2\n_hot_3\n_hot_4\n");
        let check = verify_macho_order_layout(&base_bin, &ord_bin, &entries, None).unwrap();
        assert_eq!(check.page_size_bytes, 16_384);
        assert_eq!(check.hot_pages_before, 4);
        assert_eq!(check.hot_pages_after, 1);
        assert_eq!(check.page_reduction, 3);
        assert_eq!(check.leading_text_offset_bytes, 0);
        assert!((check.order_concordance_pct - 100.0).abs() < 0.01);
        assert!(check.contiguous_leading_verified);

        let report = OrderVerifyReport {
            status: OrderVerifyStatus::Verified,
            status_reason: "Mach-O hot pages packed 4 -> 1".to_string(),
            target_kind: "macos-executable".to_string(),
            baseline_path: base_bin.display().to_string(),
            ordered_path: ord_bin.display().to_string(),
            order_file_path: "startup.order".to_string(),
            linkmap_path: None,
            page_size_bytes: check.page_size_bytes,
            hot_pages_before: check.hot_pages_before,
            hot_pages_after: check.hot_pages_after,
            page_reduction: check.page_reduction,
            hot_symbol_bytes: check.hot_symbol_bytes_after,
            matched_order_symbols: check.matched_ordered_symbols,
            unmatched_order_symbols: check.unmatched_order_symbols,
            layout_check: check,
            rounds: Vec::new(),
            median_pageins_before: None,
            median_pageins_after: None,
            median_majflt_before: None,
            median_majflt_after: None,
            median_minflt_before: None,
            median_minflt_after: None,
            median_phys_footprint_before: None,
            median_phys_footprint_after: None,
            median_launch_ms_before: None,
            median_launch_ms_after: None,
            linkmap_analysis: None,
            package_leaderboard: Vec::new(),
        };
        let md = render_order_verify_markdown(&report);
        assert!(md.contains("## Order File Verification Report"));
        assert!(md.contains("| Hot Startup Pages (16 KiB) | 4 | 1 | -3 |"));
        let json_str = render_order_verify_json(&report).unwrap();
        let roundtrip: OrderVerifyReport = serde_json::from_str(&json_str).unwrap();
        assert_eq!(roundtrip.status, OrderVerifyStatus::Verified);
        assert_eq!(roundtrip.hot_pages_before, 4);
        assert_eq!(roundtrip.hot_pages_after, 1);
    }

    #[test]
    fn rejects_missing_binary_empty_order_file_zero_rounds_and_empty_sim_udid() {
        let tmp = tempfile::tempdir().unwrap();
        let existing_bin = tmp.path().join("bin");
        fs::write(&existing_bin, b"not-even-used-yet").unwrap();
        let valid_order = tmp.path().join("valid.order");
        fs::write(&valid_order, "_main\n").unwrap();
        let empty_order = tmp.path().join("empty.order");
        fs::write(&empty_order, "# comments only\n\n").unwrap();

        // Missing baseline binary
        let mut opts = OrderVerifyOptions::macos_executable(
            tmp.path().join("missing_base"),
            existing_bin.clone(),
            valid_order.clone(),
        );
        let err = verify_order_file_ab(&opts).unwrap_err();
        assert!(err.to_string().contains("baseline binary does not exist"));

        // Missing ordered binary
        opts = OrderVerifyOptions::macos_executable(
            existing_bin.clone(),
            tmp.path().join("missing_ordered"),
            valid_order.clone(),
        );
        let err = verify_order_file_ab(&opts).unwrap_err();
        assert!(err.to_string().contains("ordered binary does not exist"));

        // Empty order file
        opts = OrderVerifyOptions::macos_executable(
            existing_bin.clone(),
            existing_bin.clone(),
            empty_order,
        );
        let err = verify_order_file_ab(&opts).unwrap_err();
        assert!(err.to_string().contains("no orderable symbols"));

        // Zero rounds
        opts = OrderVerifyOptions::macos_executable(
            existing_bin.clone(),
            existing_bin.clone(),
            valid_order.clone(),
        );
        opts.rounds = 0;
        let err = verify_order_file_ab(&opts).unwrap_err();
        assert!(err.to_string().contains("rounds must be at least 1"));

        // Empty simulator UDID
        let sim_app = tmp.path().join("App.app");
        fs::create_dir_all(&sim_app).unwrap();
        let sim_opts =
            OrderVerifyOptions::ios_simulator_app("   ", sim_app.clone(), sim_app, valid_order);
        let err = verify_order_file_ab(&sim_opts).unwrap_err();
        assert!(err.to_string().contains("simulator_udid must be non-empty"));
    }

    #[test]
    fn parses_simctl_launch_pid_and_bundle_id() {
        assert_eq!(
            parse_simctl_launch_pid("com.example.App: 42195\n", "com.example.App"),
            Some(42195)
        );
        assert_eq!(
            parse_simctl_launch_pid("other.App: 123\n", "com.example.App"),
            None
        );
        assert_eq!(
            parse_simctl_launch_pid("com.example.App: 0\n", "com.example.App"),
            None
        );
    }

    #[test]
    fn linkmap_without_order_file_uses_static_heuristic_and_respects_object_qualifiers() {
        let linkmap = "\
# Path: /Build/ShopApp.app/ShopApp
# Arch: arm64
# Object files:
[  1] /Build/ShopApp.build/Objects-normal/arm64/Startup.o
[  2] /Vendor/libPods-ShopApp.a(Pods-ShopApp-umbrella.o)
[  3] /Build/Alpha.build/Objects-normal/arm64/foo.o
[  4] /Build/Beta.build/Objects-normal/arm64/bar.o
# Sections:
0x100004000\t0x00010000\t__TEXT\t__text
# Symbols:
0x100004000\t0x00000400\t[  1] _main
0x100004400\t0x00003C00\t[  1] _cold_worker
0x100008000\t0x00000200\t[  2] +[PodsLoader load]
0x10000C000\t0x00000300\t[  3] _shared_helper
0x100010000\t0x00000500\t[  4] _shared_helper
";
        let static_analysis = analyze_linkmap_order_contribution(linkmap, None, None).unwrap();
        assert_eq!(static_analysis.hot_symbol_source, "static-heuristic");
        assert_eq!(static_analysis.matched_order_symbols, 2);
        assert_eq!(static_analysis.hot_pages_before, 2);
        assert_eq!(static_analysis.hot_pages_after, 1);
        let pods_pkg = static_analysis
            .package_leaderboard
            .iter()
            .find(|p| p.package == "Pods-ShopApp")
            .unwrap();
        assert_eq!(pods_pkg.kind, PackageOwnerKind::CocoaPod);

        // Object-qualified `.order` entry must match only `bar.o`, not `foo.o`.
        let qualified =
            analyze_linkmap_order_contribution(linkmap, Some("bar.o:_shared_helper\n"), None)
                .unwrap();
        assert_eq!(qualified.matched_order_symbols, 1);
        assert_eq!(qualified.hot_symbol_bytes, 0x500);
        assert_eq!(qualified.package_leaderboard[0].package, "Beta");
        assert_eq!(qualified.package_leaderboard[0].hot_startup_bytes, 0x500);
    }

    #[test]
    fn linkmap_analysis_detects_x86_64_page_size_from_optional_macho_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let macho_path = tmp.path().join("IntelApp");
        let macho = build_macho_64_for_test(
            0x0100_0007, // x86_64
            0x1_0000_1000,
            0x4000,
            &[(0x1_0000_1000, "_main"), (0x1_0000_2000, "_hot_init")],
        );
        fs::write(&macho_path, &macho).unwrap();

        // LinkMap omits `# Arch:` and `# Sections:`, so Mach-O supplies x86_64 4 KiB page size!
        let linkmap = "\
# Object files:
[  1] /Build/IntelApp.build/Objects-normal/x86_64/main.o
# Symbols:
0x100001000\t0x00000200\t[  1] _main
0x100002000\t0x00000200\t[  1] _hot_init
";
        let analysis = analyze_linkmap_order_contribution(
            linkmap,
            Some("_main\n_hot_init\n"),
            Some(&macho_path),
        )
        .unwrap();
        assert_eq!(analysis.arch, "x86_64");
        assert_eq!(analysis.page_size_bytes, 4_096);
        assert_eq!(analysis.hot_pages_before, 2);
        assert_eq!(analysis.hot_pages_after, 1);
    }

    #[test]
    fn order_file_dedupes_by_arch_and_filters_macho_and_linkmap_by_slice_arch() {
        let order = "\
arm64:_hot_arm
x86_64:_hot_arm
x86_64:_hot_x86
arm64:_hot_arm
";
        let entries = parse_order_file_symbols(order);
        assert_eq!(
            entries.len(),
            3,
            "same symbol with distinct arch prefixes must not be collapsed"
        );
        assert_eq!(entries[0].arch.as_deref(), Some("arm64"));
        assert_eq!(entries[1].arch.as_deref(), Some("x86_64"));
        assert_eq!(entries[2].arch.as_deref(), Some("x86_64"));

        let linkmap = "\
# Arch: arm64
# Object files:
[  1] /Build/App.build/Objects-normal/arm64/main.o
# Sections:
0x100004000\t0x00010000\t__TEXT\t__text
# Symbols:
0x100004000\t0x00000200\t[  1] _hot_arm
0x100008000\t0x00000200\t[  1] _hot_x86
";
        let analysis = analyze_linkmap_order_contribution(linkmap, Some(order), None).unwrap();
        assert_eq!(
            analysis.matched_order_symbols, 1,
            "x86_64-only entry must not match an arm64 LinkMap"
        );
        assert_eq!(analysis.unmatched_order_symbols, 0);
        assert_eq!(analysis.hot_pages_before, 1);

        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("ArmApp");
        let macho = build_macho_64_for_test(
            0x0100_000c,
            0x1_0000_4000,
            0x1_0000,
            &[(0x1_0000_4000, "_hot_arm"), (0x1_0000_8000, "_hot_x86")],
        );
        fs::write(&bin, &macho).unwrap();
        let check = verify_macho_order_layout(&bin, &bin, &entries, None).unwrap();
        assert_eq!(check.total_order_symbols, 1);
        assert_eq!(check.matched_ordered_symbols, 1);
        assert_eq!(check.hot_pages_after, 1);
    }

    #[test]
    fn malformed_huge_symbol_sizes_are_clamped_without_oom_or_overflow() {
        let mut pages = BTreeSet::new();
        pages_spanned_by_range(
            0x1_0000_0000,
            u64::MAX,
            ARM64_PAGE_BYTES,
            u64::MAX,
            &mut pages,
        );
        assert!(pages.len() as u64 <= MAX_TRACKED_PAGES_PER_SYMBOL);

        assert_eq!(signed_delta_i64(u64::MAX, 0), i64::MAX);
        assert_eq!(signed_delta_i64(0, u64::MAX), i64::MIN);
        assert_eq!(signed_delta_i64(10, 25), -15);

        let huge_linkmap = "\
# Arch: arm64
# Object files:
[  1] /Build/Evil.build/Objects-normal/arm64/evil.o
# Sections:
0x100004000\t0x00008000\t__TEXT\t__text
# Symbols:
0x100004000\t0xFFFFFFFFFFFF0000\t[  1] _main
0x100004100\t0xFFFFFFFFFFFF0000\t[  1] _other
";
        let lm_analysis =
            analyze_linkmap_order_contribution(huge_linkmap, Some("_main\n"), None).unwrap();
        assert!(lm_analysis.hot_pages_before <= 4);
        let sym_summary = crate::symbols::parse_xcode_linkmap(huge_linkmap, 5).unwrap();
        assert_eq!(sym_summary.total_attributed_bytes, u64::MAX);
    }

    #[test]
    fn identical_binary_path_or_sha256_returns_unavailable_never_verified() {
        let tmp = tempfile::tempdir().unwrap();
        let bin_a = tmp.path().join("BaseApp");
        let bin_b = tmp.path().join("CopiedApp");
        let order = tmp.path().join("startup.order");
        let macho = build_macho_64_for_test(
            0x0100_000c,
            0x1_0000_4000,
            0x8000,
            &[(0x1_0000_4000, "_main")],
        );
        fs::write(&bin_a, &macho).unwrap();
        fs::write(&bin_b, &macho).unwrap();
        fs::write(&order, "_main\n").unwrap();

        let opts_same_path =
            OrderVerifyOptions::macos_executable(bin_a.clone(), bin_a.clone(), order.clone());
        let rep_same = verify_order_file_ab(&opts_same_path).unwrap();
        assert_eq!(rep_same.status, OrderVerifyStatus::Unavailable);
        assert!(rep_same.rounds.is_empty());
        assert!(rep_same.status_reason.contains("same binary"));

        let opts_same_hash = OrderVerifyOptions::macos_executable(bin_a, bin_b, order);
        let rep_copy = verify_order_file_ab(&opts_same_hash).unwrap();
        assert_eq!(rep_copy.status, OrderVerifyStatus::Unavailable);
        assert!(rep_copy.rounds.is_empty());
        assert!(rep_copy.status_reason.contains("identical SHA-256"));
    }

    #[test]
    fn verdict_guards_against_noise_unbalanced_rounds_and_requires_layout_gain() {
        let base_layout = MachoOrderLayoutCheck {
            arch: "arm64".into(),
            page_size_bytes: ARM64_PAGE_BYTES,
            total_order_symbols: 4,
            matched_baseline_symbols: 4,
            matched_ordered_symbols: 4,
            unmatched_order_symbols: 0,
            hot_symbol_bytes_before: 1024,
            hot_symbol_bytes_after: 1024,
            hot_pages_before: 4,
            hot_pages_after: 4,
            page_reduction: 0,
            hot_span_bytes_before: 65_536,
            hot_span_bytes_after: 65_536,
            leading_text_offset_bytes: 0,
            order_concordance_pct: 100.0,
            contiguous_leading_verified: true,
        };

        // Same layout + 1-pagein noise drop must NOT be Verified.
        let (st_noise, _) = classify_order_verify_verdict(
            &base_layout,
            4,
            Some(50.0),
            Some(49.0),
            None,
            None,
            None,
            None,
        );
        assert_eq!(st_noise, OrderVerifyStatus::NoImprovement);

        // Layout improved + odd unbalanced rounds must NOT be Verified.
        let mut improved_layout = base_layout.clone();
        improved_layout.hot_pages_after = 1;
        improved_layout.page_reduction = 3;
        let (st_odd, reason_odd) = classify_order_verify_verdict(
            &improved_layout,
            3,
            Some(50.0),
            Some(40.0),
            None,
            None,
            None,
            None,
        );
        assert_eq!(st_odd, OrderVerifyStatus::NoImprovement);
        assert!(reason_odd.contains("unbalanced ABBA"));

        // Layout improved + balanced even rounds => Verified.
        let (st_ok, _) = classify_order_verify_verdict(
            &improved_layout,
            4,
            Some(50.0),
            Some(50.0),
            None,
            None,
            None,
            None,
        );
        assert_eq!(st_ok, OrderVerifyStatus::Verified);

        // Non-zero span packing + measurable pagein drop (>= 2 and >= 5%) + even rounds => Verified.
        let mut packed_span = base_layout;
        packed_span.hot_span_bytes_after = 12_000;
        let (st_span_noise, _) = classify_order_verify_verdict(
            &packed_span,
            4,
            Some(100.0),
            Some(99.0),
            None,
            None,
            None,
            None,
        );
        assert_eq!(st_span_noise, OrderVerifyStatus::NoImprovement);
        let (st_span_ok, _) = classify_order_verify_verdict(
            &packed_span,
            4,
            Some(100.0),
            Some(90.0),
            None,
            None,
            None,
            None,
        );
        assert_eq!(st_span_ok, OrderVerifyStatus::Verified);

        // Exercise median and bundle-id helpers so cfg(any(macos, test)) stays warning-free on Linux.
        assert_eq!(median_f64(&[10.0, 2.0, 6.0]), Some(6.0));
        assert_eq!(median_f64(&[1.0, 3.0]), Some(2.0));
        assert_eq!(
            median_opt_u64([Some(4), None, Some(8)].into_iter()),
            Some(6.0)
        );
        let tmp = tempfile::tempdir().unwrap();
        let app_dir = tmp.path().join("Demo.app");
        fs::create_dir_all(&app_dir).unwrap();
        fs::write(
            app_dir.join("Info.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.xcloom.unit</string>
</dict></plist>"#,
        )
        .unwrap();
        assert_eq!(
            read_bundle_id_from_app_dir(&app_dir).unwrap(),
            "io.xcloom.unit"
        );
    }
}
