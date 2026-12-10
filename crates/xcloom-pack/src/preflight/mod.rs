pub mod guideline_252;
pub mod itms_rules;
pub(crate) mod nested_versions;
pub mod privacy_manifest;
pub mod purpose_strings;
mod render;
pub mod signing_checks;
pub(crate) mod third_party_sdks;

#[cfg(test)]
mod privacy_manifest_tests;
#[cfg(test)]
mod sim_mode_tests;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(test)]
mod third_party_sdks_tests;

use crate::diff_oracle::{
    ensure_no_symlink_ancestors, validate_confined_zip_rel_path, APPLE_DOUBLE_MAGIC,
};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;
use xcloom_core::config::ExportMethod;
use xcloom_core::zip_read::ZipArchiveReader;

use guideline_252::collect_archive_dsyms_252_issues_with_limits;
pub use guideline_252::{
    collect_appstore_252_issues, collect_appstore_252_issues_with_limits,
    enforce_appstore_252_hard_gate, enforce_appstore_preflight, enforce_appstore_upload_gates,
    enforce_archive_dsyms_252_hard_gate, require_appstore_preflight_ok, require_upload_possible,
    scan_macho_coverage_instrumentation_symbols, upload_impossible_issues,
};
use itms_rules::{preflight_single_app_bundle, scan_bundle_for_illegal_symlinks};
pub use privacy_manifest::{
    audit_app_privacy_manifests, scan_macho_bytes_required_reason_apis,
    scan_macho_file_required_reason_apis, PrivacyApiCategory,
};
pub use render::{format_preflight_human, format_preflight_human_with, run_preflight_cmd};
pub use signing_checks::is_upload_impossible_issue;
pub(crate) use third_party_sdks::{
    ITMS_91065_UNCHECKED_BOUNDARY, THIRD_PARTY_SDK_STATIC_LINK_BOUNDARY,
};

// Preflight extraction & traversal limits.
//
// These caps exist to stop decompression bombs and pathological trees, not to judge app size, so
// they are sized to admit every build App Store Connect itself accepts:
// - Total inflated bytes: Apple's documented maximum uncompressed size for iOS / iPadOS / tvOS /
//   visionOS builds is 4 GB ("Maximum build file sizes", App Store Connect Help; watchOS is lower). A
//   `.ipa` that inflates past 4 GiB would be rejected by Apple anyway, so failing here is not a
//   false positive. One member may use the whole budget (large game asset packs are single files).
// - Entry count: Apple documents no file-count limit. 1,000,000 members is several times the largest
//   React Native / Unity / Flutter payloads seen in practice (tens to a few hundred thousand files);
//   each member costs >= 76 bytes of ZIP headers, so the cap also bounds central-directory memory.
// - Expansion ratio: DEFLATE cannot expand more than 1032:1 (a 258-byte match costs at least two bits
//   per symbol), so a member whose declared size exceeds that ratio has a forged header. Members are
//   streamed to disk with the declared size and CRC-32 enforced, and overlapping members (the
//   "overlapped-file" zip bomb that reuses one compressed stream for many entries) are rejected.
// Breaching any cap is an error (fail-closed); nothing is silently skipped. The bundle walk only reads
// the content of files that need inspection (Mach-O candidates by magic, plists, entitlements,
// provisioning profiles); other resources are counted and sniffed for a 16-byte magic only.
pub const MAX_PREFLIGHT_IPA_ENTRIES: usize = 1_000_000;
pub const MAX_PREFLIGHT_TOTAL_EXTRACTED_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_PREFLIGHT_SINGLE_ENTRY_BYTES: u64 = MAX_PREFLIGHT_TOTAL_EXTRACTED_BYTES;
pub const MAX_DEFLATE_EXPANSION_RATIO: u64 = 1032;

/// What the `XCLOOM-252-*` scan covers, quoted in gate errors so nobody reads it as a general
/// Guideline 2.5.2 (downloaded / interpreted code) detector.
pub const SCOPE_252: &str = "scope: XCLoom development-time residue only (XCLoom hot-reload / tunnel agents and their config keys, SanitizerCoverage / LLVM profile instrumentation symbols, Swift dynamic-replacement sections and chain entries, get-task-allow); it does not detect dlopen of downloaded code, JIT, or script interpreters";

/// Scope summary emitted in [`PreflightReport::scope`] and human preflight output so readers do
/// not treat offline binary checks as full App Review policy clearance.
pub const PREFLIGHT_SCOPE_NOTE: &str = "Offline binary, signing, ITMS-*, privacy manifest, purpose-string presence, and XCLoom 2.5.2 residue checks only; App Review policy, metadata, and third-party dynamic code require manual or xcloom-appstore-review skill review.";

pub const MAX_252_WALK_DEPTH: usize = 24;
/// Files plus directories visited by the bundle walk: every ZIP member plus one directory per member.
pub const MAX_252_WALK_VISITED: usize = 2 * MAX_PREFLIGHT_IPA_ENTRIES;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreflightIssue {
    pub code: String,
    pub severity: String, // "error" | "warning"
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PreflightSummary {
    pub passed: usize,
    pub errors: usize,
    pub warnings: usize,
    pub deferred: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub ok: bool,
    pub target: String,
    pub method: String,
    pub bundle_id: String,
    pub short_version: String,
    pub build_version: String,
    pub checks_passed: usize,
    #[serde(default)]
    pub summary: PreflightSummary,
    pub issues: Vec<PreflightIssue>,
    pub elapsed_ms: f64,
    /// Set when the simulator precheck ran: issues only a signed device archive can satisfy are
    /// kept with severity `deferred` and do not fail the report.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub simulator_precheck: bool,
    /// Set when the precheck was chosen automatically: no distribution method was named and every
    /// app in the target is a simulator build.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub simulator_precheck_auto: bool,
    /// Every app's main executable targets only Simulator platforms (`LC_BUILD_VERSION`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub simulator_build: bool,
    /// Scope statement describing what offline preflight checks cover and what still needs manual
    /// or `xcloom-appstore-review` review.
    #[serde(default)]
    pub scope: String,
    /// Explicit coverage boundaries that could not be verified from this target (for example,
    /// statically linked third-party SDKs or `ITMS-91065` vendor `.xcframework` signatures on
    /// `.app`/`.ipa` inputs without archive `Signatures/` metadata).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchecked_boundaries: Vec<String>,
}

/// Options for [`preflight_artifact_with_options`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PreflightOptions {
    /// Check a Debug simulator `.app` before a release archive exists: device-signing and
    /// simulator-slice issues become `deferred` instead of `error`. Fails on non-simulator builds.
    pub simulator_precheck: bool,
    /// Run the simulator precheck when every app in the target is a simulator build, and the full
    /// rules otherwise. Set it only when the user named no distribution method: a simulator build
    /// can never be uploaded, so App Store rules on it report only what the archive will fix.
    /// App Store gates (`archive`, `testflight`, `upload-asc`) never set it.
    pub auto_simulator_precheck: bool,
}

/// Warning for a simulator-only build checked against a device distribution method.
pub const SIMULATOR_BUILD_CODE: &str = "XCLOOM-PREFLIGHT-SIMULATOR-BUILD";

/// Severity used for issues deferred by `--simulator-precheck`.
pub const SEVERITY_DEFERRED: &str = "deferred";

/// Issues a simulator build always has and a signed device archive must fix: code signature and
/// entitlements (`ITMS-90035/90045/90046/90047/90165`), the missing or non-distribution profile
/// (`ITMS-90174/90161`), the `ITMS-90347` `TeamIdentifier` mismatch between host and extension
/// signatures, and the simulator slice itself (`ITMS-90087`, `ITMS-90208` simulator platform).
/// Findings a simulator build already decides stay errors: the `ITMS-90347` extension/Watch/Clip
/// bundle-identifier prefix (read from `Info.plist`), Watch/App Clip nested version parity
/// (`ITMS-90473`), third-party SDK privacy manifests (`ITMS-91061`), vendor `.xcframework`
/// signature failures (`ITMS-91065`, when checking an `.xcarchive` with `Signatures/`), and other
/// `ITMS-90208` causes (bad `MinimumOSVersion`).
///
/// `XCLOOM-252-SYM` Swift dynamic-replacement chain entries are deferred too: XCLoom's hot-reload
/// Debug builds (`-enable-implicit-dynamic`) emit one per function, and the scanner cannot tell
/// them from explicitly `dynamic` declarations, so only the Release archive (built without that
/// flag) can decide them. Every other `XCLOOM-252-*` finding stays an error.
fn is_device_archive_only_issue(issue: &PreflightIssue) -> bool {
    match issue.code.as_str() {
        "ITMS-90035" | "ITMS-90045" | "ITMS-90046" | "ITMS-90047" | "ITMS-90161" | "ITMS-90165"
        | "ITMS-90174" => true,
        "ITMS-90347" => issue.message.contains("TeamIdentifier"),
        "ITMS-90087" | "ITMS-90208" => issue.message.contains("simulator"),
        "XCLOOM-252-SYM" => guideline_252::swift_dynamic_replacement_symbol(issue).is_some(),
        _ => false,
    }
}

pub(crate) fn push_unique_preflight_issue(out: &mut Vec<PreflightIssue>, issue: PreflightIssue) {
    if !out
        .iter()
        .any(|x| x.code == issue.code && x.message == issue.message)
    {
        out.push(issue);
    }
}

/// `< 200ms` Offline App Store `ITMS-*` & Guideline `2.5.2` Preflight Validator (`.ipa`, `.app`, `.xcarchive`, or `.xcframework`).
/// Scans **every** `*.app` bundle in `Payload/` or `Products/Applications/`, `.xcarchive/dSYMs/*.dSYM`,
/// `.xcarchive/Signatures/*.signature`, and standalone `.xcframework` wrappers.
pub fn preflight_artifact(target: &Path, method_str: &str) -> Result<PreflightReport> {
    preflight_artifact_with_options(target, method_str, PreflightOptions::default())
}

/// A preflight `method`: a distribution method from [`ExportMethod::from_str`], optionally
/// followed by `-strict` (`app-store-strict`), which also reports the strict-mode findings.
/// Every caller (`--method`, the MCP `method` argument) parses through here, so a typo is an
/// error naming the closest method rather than a run of the App Store rules.
pub fn parse_preflight_method(
    raw: &str,
) -> std::result::Result<(ExportMethod, bool), xcloom_core::config::UnknownExportMethod> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    match lower.strip_suffix("-strict") {
        Some(base) if !base.is_empty() => Ok((base.parse()?, true)),
        _ => Ok((trimmed.parse()?, false)),
    }
}

/// Why `xcloom preflight` could not read its target, so the CLI reports
/// `input_file_not_found` or `invalid_input` with a next step instead of a generic failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightInputError {
    /// Nothing exists at the path.
    NotFound(PathBuf),
    /// The path exists but is not an `.ipa`, `.app`, `.xcarchive`, or `.xcframework`.
    Unsupported(PathBuf),
}

impl PreflightInputError {
    /// The first [`PreflightInputError`] in `err`'s chain.
    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }

    /// The CLI error code: `input_file_not_found` or `invalid_input`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound(_) => "input_file_not_found",
            Self::Unsupported(_) => "invalid_input",
        }
    }
}

impl std::fmt::Display for PreflightInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(p) => write!(f, "preflight target does not exist: {}", p.display()),
            Self::Unsupported(p) => write!(
                f,
                "unsupported preflight target {} (expected .ipa, .app, .xcarchive, or .xcframework)",
                p.display()
            ),
        }
    }
}

impl std::error::Error for PreflightInputError {}

pub fn preflight_artifact_with_options(
    target: &Path,
    method_str: &str,
    opts: PreflightOptions,
) -> Result<PreflightReport> {
    let t0 = Instant::now();
    let target_sm = match fs::symlink_metadata(target) {
        Ok(m) => m,
        Err(_) => return Err(PreflightInputError::NotFound(target.to_path_buf()).into()),
    };
    let (method, strict_mode) = parse_preflight_method(method_str)?;
    let method_label = method.as_str().to_string();

    let target_ext = target
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !target_sm.file_type().is_symlink() && target_sm.is_dir() && target_ext == "xcframework" {
        if opts.simulator_precheck {
            bail!(
                "XCLOOM-PREFLIGHT-NOT-SIMULATOR: --simulator-precheck only applies to simulator .app builds; {} is an .xcframework",
                target.display()
            );
        }
        let (issues, checks_passed) = third_party_sdks::audit_xcframework_wrapper(target, method);
        let summary = PreflightSummary {
            passed: checks_passed,
            errors: issues.iter().filter(|i| i.severity == "error").count(),
            warnings: issues.iter().filter(|i| i.severity == "warning").count(),
            deferred: 0,
        };
        return Ok(PreflightReport {
            ok: summary.errors == 0,
            target: target.display().to_string(),
            method: method_label,
            bundle_id: target
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string(),
            short_version: String::new(),
            build_version: String::new(),
            checks_passed,
            summary,
            issues,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            simulator_precheck: false,
            simulator_precheck_auto: false,
            simulator_build: false,
            scope: PREFLIGHT_SCOPE_NOTE.to_string(),
            unchecked_boundaries: Vec::new(),
        });
    }

    let mut stage_tmp: Option<tempfile::TempDir> = None;
    let app_dirs = resolve_app_bundles_for_preflight(target, &mut stage_tmp)?;

    let mut issues: Vec<PreflightIssue> = Vec::new();
    let mut checks_passed = 0usize;
    let mut primary_bundle_id = String::new();
    let mut primary_short_version = String::new();
    let mut primary_build_version = String::new();
    let mut all_simulator_builds = !app_dirs.is_empty();
    let mut any_macos_bundle = false;
    let mut simulator_apps: Vec<String> = Vec::new();

    let is_xcarchive = target_sm.is_dir() && target_ext == "xcarchive";
    if is_xcarchive {
        for sym_err in scan_bundle_for_illegal_symlinks(target, false) {
            push_unique_preflight_issue(
                &mut issues,
                PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "error".into(),
                    message: sym_err,
                },
            );
        }
    }

    for (idx, app_dir) in app_dirs.iter().enumerate() {
        let single =
            preflight_single_app_bundle(target, app_dir, method, strict_mode, !is_xcarchive)?;
        if idx == 0 {
            primary_bundle_id = single.bundle_id;
            primary_short_version = single.short_version;
            primary_build_version = single.build_version;
        }
        checks_passed += single.checks_passed;
        all_simulator_builds &= single.is_simulator_build;
        any_macos_bundle |= single.is_macos_bundle;
        if single.is_simulator_build {
            simulator_apps.push(
                app_dir
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            );
        }
        for iss in single.issues {
            push_unique_preflight_issue(&mut issues, iss);
        }
    }

    let mut signatures_dir_checked = false;
    if is_xcarchive {
        let (sig_issues, sig_checks, sig_present) =
            third_party_sdks::audit_xcarchive_sdk_signatures(target, method, any_macos_bundle);
        signatures_dir_checked = sig_present;
        checks_passed += sig_checks;
        for iss in sig_issues {
            push_unique_preflight_issue(&mut issues, iss);
        }
    }

    if method == ExportMethod::AppStore && is_xcarchive {
        let dsym_issues = collect_archive_dsyms_252_issues_with_limits(
            target,
            MAX_252_WALK_DEPTH,
            MAX_252_WALK_VISITED,
        )?;
        for iss in dsym_issues {
            push_unique_preflight_issue(&mut issues, iss);
        }
    }

    let mut unchecked_boundaries = vec![THIRD_PARTY_SDK_STATIC_LINK_BOUNDARY.to_string()];
    if !signatures_dir_checked {
        unchecked_boundaries.push(ITMS_91065_UNCHECKED_BOUNDARY.to_string());
    }

    let precheck_auto = opts.auto_simulator_precheck
        && !opts.simulator_precheck
        && method == ExportMethod::AppStore
        && all_simulator_builds;
    let precheck = opts.simulator_precheck || precheck_auto;

    // App Store runs already fail simulator slices (`ITMS-90087`); the other methods install on
    // devices too, so say plainly that this build cannot.
    if method != ExportMethod::AppStore && !precheck && !simulator_apps.is_empty() {
        issues.push(PreflightIssue {
            code: SIMULATOR_BUILD_CODE.into(),
            severity: "warning".into(),
            message: format!(
                "{} {} built for the iOS Simulator only and cannot be installed on a device with {method_label} distribution; build for the device (`xcloom archive --platform ios`) before installing or exporting",
                simulator_apps.join(", "),
                if simulator_apps.len() == 1 { "is" } else { "are" },
            ),
        });
    }

    if precheck {
        if !all_simulator_builds {
            bail!(
                "XCLOOM-PREFLIGHT-NOT-SIMULATOR: --simulator-precheck only applies to simulator builds; {} contains a device executable, so run the full preflight",
                target.display()
            );
        }
        for iss in issues.iter_mut() {
            if iss.severity == "error" && is_device_archive_only_issue(iss) {
                iss.severity = SEVERITY_DEFERRED.into();
            }
        }
    }
    let summary = PreflightSummary {
        passed: checks_passed,
        errors: issues.iter().filter(|i| i.severity == "error").count(),
        warnings: issues.iter().filter(|i| i.severity == "warning").count(),
        deferred: issues
            .iter()
            .filter(|i| i.severity == SEVERITY_DEFERRED)
            .count(),
    };
    Ok(PreflightReport {
        ok: summary.errors == 0,
        target: target.display().to_string(),
        method: method_label,
        bundle_id: primary_bundle_id,
        short_version: primary_short_version,
        build_version: primary_build_version,
        checks_passed,
        summary,
        issues,
        elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        simulator_precheck: precheck,
        simulator_precheck_auto: precheck_auto,
        simulator_build: all_simulator_builds,
        scope: PREFLIGHT_SCOPE_NOTE.to_string(),
        unchecked_boundaries,
    })
}

fn collect_sorted_app_bundles_in_dir(
    search_dir: &Path,
    context_label: &str,
) -> Result<Vec<PathBuf>> {
    let sm = fs::symlink_metadata(search_dir).map_err(|e| {
        anyhow::anyhow!(
            "missing {context_label} directory '{}': {e}",
            search_dir.display()
        )
    })?;
    if sm.file_type().is_symlink() || !sm.is_dir() {
        bail!(
            "{context_label} path '{}' must be a real directory, not a symlink",
            search_dir.display()
        );
    }
    let mut apps = Vec::new();
    for entry_res in fs::read_dir(search_dir)? {
        let entry = entry_res?;
        let p = entry.path();
        let esm = fs::symlink_metadata(&p)?;
        if p.extension().and_then(|s| s.to_str()) == Some("app") {
            if esm.file_type().is_symlink() || !esm.is_dir() {
                bail!(
                    "refusing symlinked or non-directory .app bundle '{}' inside {context_label}",
                    p.display()
                );
            }
            apps.push(p);
        }
    }
    apps.sort();
    Ok(apps)
}

/// Extract an `.ipa` / `.zip` for preflight with bounded memory: every member is streamed to disk
/// (never buffered whole), its inflated length must equal the central-directory size and its CRC-32
/// must match, members may not overlap, and the declared expansion ratio may not exceed DEFLATE's
/// physical maximum. See the limit constants at the top of this module for the rationale.
pub fn unpack_ipa_streaming_for_preflight(
    ipa_path: &Path,
    stage_dir: &Path,
    max_entries: usize,
    max_single_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<()> {
    use std::io::Write;

    let mut zr = ZipArchiveReader::open(ipa_path)?;
    let entries = zr.entries().to_vec();
    if entries.len() > max_entries {
        bail!(
            "IPA archive '{}' has {} entries (exceeds safety limit {max_entries})",
            ipa_path.display(),
            entries.len()
        );
    }
    if let Ok(rm) = fs::symlink_metadata(stage_dir)
        && rm.file_type().is_symlink()
    {
        bail!(
            "refusing symlinked IPA staging directory '{}'",
            stage_dir.display()
        );
    }
    fs::create_dir_all(stage_dir)?;

    // Members may not share bytes (overlapped-file zip bomb) or run into the central directory.
    if zr.has_overlapping_entries()? {
        bail!(
            "IPA archive '{}' has overlapping members (overlapped-file zip bomb)",
            ipa_path.display()
        );
    }

    let mut total_unpacked = 0u64;
    for meta in &entries {
        let rel = validate_confined_zip_rel_path(&meta.name)?;
        if meta.is_symlink() {
            bail!(
                "unsafe symlink entry '{}' rejected in IPA archive '{}'",
                meta.name,
                ipa_path.display()
            );
        }
        // Nothing is skipped by name: this gate must scan every member, including a Mach-O that is
        // merely named like Finder metadata. Real AppleDouble sidecars are dropped after extraction,
        // once their content proves what they are.
        let base_name = rel
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let dst = stage_dir.join(&rel);
        if meta.is_dir() {
            ensure_no_symlink_ancestors(stage_dir, &dst)?;
            match fs::symlink_metadata(&dst) {
                Ok(existing) if existing.file_type().is_symlink() || !existing.is_dir() => bail!(
                    "IPA directory entry '{}' collides with non-directory at '{}'",
                    meta.name,
                    dst.display()
                ),
                Ok(_) => {}
                Err(_) => fs::create_dir_all(&dst)?,
            }
            continue;
        }

        let remaining_total = max_total_bytes.saturating_sub(total_unpacked);
        let entry_cap = remaining_total.min(max_single_entry_bytes);
        if meta.uncompressed_size > entry_cap {
            bail!(
                "IPA archive '{}' entry '{}' exceeds extraction budget ({} > {entry_cap} bytes; Apple's maximum uncompressed build size is 4 GB)",
                ipa_path.display(),
                meta.name,
                meta.uncompressed_size
            );
        }
        match meta.method {
            0 if meta.compressed_size != meta.uncompressed_size => bail!(
                "stored ZIP member '{}' declares compressed size {} != uncompressed size {}",
                meta.name,
                meta.compressed_size,
                meta.uncompressed_size
            ),
            8 if meta.uncompressed_size
                > meta
                    .compressed_size
                    .saturating_mul(MAX_DEFLATE_EXPANSION_RATIO)
                    .saturating_add(1024) =>
            {
                bail!(
                    "ZIP member '{}' declares an expansion ratio above DEFLATE's {MAX_DEFLATE_EXPANSION_RATIO}:1 maximum ({} -> {} bytes)",
                    meta.name,
                    meta.compressed_size,
                    meta.uncompressed_size
                )
            }
            0 | 8 => {}
            other => bail!(
                "unsupported ZIP compression method {other} on '{}'",
                meta.name
            ),
        }

        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        ensure_no_symlink_ancestors(stage_dir, &dst)?;
        if let Ok(existing) = fs::symlink_metadata(&dst)
            && (existing.file_type().is_symlink() || existing.is_dir())
        {
            bail!(
                "IPA file entry '{}' collides with symlink or directory at '{}'",
                meta.name,
                dst.display()
            );
        }

        let mut out = std::io::BufWriter::with_capacity(256 * 1024, fs::File::create(&dst)?);
        // Fails when the member inflates past or short of its declared size or its CRC-32 differs.
        let written = zr.copy_member_verified(meta, &mut out)?;
        out.flush()?;
        drop(out);
        total_unpacked += written;
        if base_name.starts_with("._") {
            let mut magic = [0u8; 4];
            let is_apple_double = fs::File::open(&dst)
                .and_then(|mut f| f.read_exact(&mut magic))
                .map(|_| magic == APPLE_DOUBLE_MAGIC)
                .unwrap_or(false);
            if is_apple_double {
                fs::remove_file(&dst)?;
                continue;
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let unix_mode = (meta.external_attr >> 16) & 0o777;
            let mode = if unix_mode & 0o111 != 0 { 0o755 } else { 0o644 };
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}

pub(crate) fn resolve_app_bundles_for_preflight(
    target: &Path,
    stage_tmp: &mut Option<tempfile::TempDir>,
) -> Result<Vec<PathBuf>> {
    let sm = fs::symlink_metadata(target).map_err(|e| {
        anyhow::anyhow!("preflight target '{}' is unreadable: {e}", target.display())
    })?;
    if sm.file_type().is_symlink() {
        bail!(
            "preflight target '{}' must not be a symbolic link",
            target.display()
        );
    }
    let ext = target
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if sm.is_dir() && ext == "app" {
        return Ok(vec![target.to_path_buf()]);
    }
    if sm.is_dir() && ext == "xcarchive" {
        let products = target.join("Products");
        if let Ok(psm) = fs::symlink_metadata(&products)
            && psm.file_type().is_symlink()
        {
            bail!(
                "archive Products directory '{}' must not be a symlink",
                products.display()
            );
        }
        let apps_dir = products.join("Applications");
        let apps = collect_sorted_app_bundles_in_dir(&apps_dir, "Products/Applications")?;
        if apps.is_empty() {
            bail!(
                "no .app found in {}/Products/Applications",
                target.display()
            );
        }
        return Ok(apps);
    }
    if sm.is_file() && (ext == "ipa" || ext == "zip") {
        let td = tempfile::tempdir()?;
        unpack_ipa_streaming_for_preflight(
            target,
            td.path(),
            MAX_PREFLIGHT_IPA_ENTRIES,
            MAX_PREFLIGHT_SINGLE_ENTRY_BYTES,
            MAX_PREFLIGHT_TOTAL_EXTRACTED_BYTES,
        )?;
        let payload = td.path().join("Payload");
        let search_root = if payload.exists() {
            payload
        } else {
            td.path().to_path_buf()
        };
        let apps = collect_sorted_app_bundles_in_dir(&search_root, "Payload")?;
        *stage_tmp = Some(td);
        if apps.is_empty() {
            bail!("no Payload/*.app found in {}", target.display());
        }
        return Ok(apps);
    }
    Err(PreflightInputError::Unsupported(target.to_path_buf()).into())
}
