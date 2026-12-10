use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use xcloom_feel::{
    compile_feel_probe_dylib_for_platform, compile_feel_sancov_runtime_object,
    feel_body_coverage_clang_flags, feel_body_coverage_swift_flags,
    probe_ios_simulator_source_sha256, probe_source_sha256, sancov_runtime_source_sha256,
    validate_feel_probe_platform, FeelAuditReport, FeelBudget, FrameSequenceAnalyzer, MetricState,
    TraitSweepMatrix,
};
use xcloom_sim::verify_ios_simulator_dylib_file;
use xcloom_sym::DsymIndex;

#[derive(Subcommand, Debug, Clone)]
pub enum FeelSub {
    /// Analyze sequential PNG frames in a directory for transient luminance flicker and sibling jitter
    AuditFrames {
        /// Directory containing sequential PNG frames sorted by filename
        frames_dir: PathBuf,
        /// Capture frame rate in frames per second used to compute frame timestamps
        #[arg(long, default_value_t = 120)]
        fps: u32,
    },
    /// Compile libXCLoomFeelProbe.dylib for macOS or iOS Simulator via Apple clang
    BuildProbe {
        /// Destination path for the compiled probe dynamic library
        #[arg(long)]
        out: PathBuf,
        /// Target platform (`macos` or `ios-simulator`; `ios` and `ios-device` return XCLOOM-FEEL-PLATFORM-UNSUPPORTED)
        #[arg(long, default_value = "macos")]
        platform: String,
    },
    /// Compile xcloom_sancov_body_rt.o and print Swift/Clang SanitizerCoverage body-eval build flags
    BuildSancovRt {
        /// Destination path for compiled xcloom_sancov_body_rt.o (optional when --print-flags is set)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Target platform (`macos` or `ios-simulator`)
        #[arg(long, default_value = "macos")]
        platform: String,
        /// Emit Swift/Clang SanitizerCoverage body-coverage compiler flags without compiling an object file
        #[arg(long = "print-flags")]
        print_flags: bool,
    },
    /// Emit the canonical single-process TraitSweepMatrix combinations
    TraitMatrix {
        /// Viewport width in points
        #[arg(long, default_value_t = 393)]
        width: u32,
        /// Viewport height in points
        #[arg(long, default_value_t = 852)]
        height: u32,
    },
    /// Parse, validate, and summarize a FeelAuditReport JSON or raw probe JSONL file
    InspectReport {
        /// Path to a serialized FeelAuditReport JSON file or raw feel probe JSONL log
        report_json: PathBuf,
        /// Evaluate against the 60 Hz hitch threshold instead of the strict 120 Hz budget
        #[arg(long = "sixty-hz")]
        sixty_hz: bool,
        /// Optional dSYM bundle, .xcarchive, or DWARF path(s) to symbolicate hitch frames and SanitizerCoverage SwiftUI body.getter counts (repeatable)
        #[arg(long = "dsym", value_name = "PATH")]
        dsym: Vec<PathBuf>,
    },
}

/// Decode any standard PNG file into tightly packed 8-bit RGBA (`width * height * 4` bytes).
pub(crate) fn decode_png_file_to_rgba8(path: &Path) -> Result<(u32, u32, Vec<u8>)> {
    let file = File::open(path).with_context(|| format!("opening PNG {}", path.display()))?;
    let mut decoder = png::Decoder::new(BufReader::new(file));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder
        .read_info()
        .with_context(|| format!("reading PNG header {}", path.display()))?;
    let out_size = reader
        .output_buffer_size()
        .ok_or_else(|| anyhow::anyhow!("PNG output buffer size overflow {}", path.display()))?;
    let mut buf = vec![0u8; out_size];
    let info = reader
        .next_frame(&mut buf)
        .with_context(|| format!("decoding PNG pixel data {}", path.display()))?;
    let raw = &buf[..info.buffer_size()];
    let width = info.width;
    let height = info.height;
    let pixels = (width as usize)
        .checked_mul(height as usize)
        .context("PNG pixel count overflow")?;

    let rgba = match info.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(pixels * 4);
            for &[r, g, b] in raw.as_chunks::<3>().0 {
                out.extend_from_slice(&[r, g, b, 255]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(pixels * 4);
            for &g in raw {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(pixels * 4);
            for &[g, a] in raw.as_chunks::<2>().0 {
                out.extend_from_slice(&[g, g, g, a]);
            }
            out
        }
        png::ColorType::Indexed => {
            bail!(
                "PNG {} remained indexed after EXPAND transformation",
                path.display()
            );
        }
    };

    if rgba.len() != pixels * 4 {
        bail!(
            "decoded RGBA length {} did not match {}x{}x4 for {}",
            rgba.len(),
            width,
            height,
            path.display()
        );
    }
    Ok((width, height, rgba))
}

pub fn run_feel_sub(sub: FeelSub, as_json: bool) -> Result<()> {
    match sub {
        FeelSub::AuditFrames { frames_dir, fps } => {
            let (report, failure_err) = execute_audit_frames(&frames_dir, fps)?;
            if as_json {
                let failure = failure_err.as_ref().map(|fail| match fail {
                    AuditFramesFailure::Unavailable(r) => {
                        format!("feel frame audit unavailable: {r}")
                    }
                    AuditFramesFailure::Unstable(r) => format!("feel frame audit failed: {r}"),
                });
                crate::output::emit_json_report(
                    &report,
                    failure.as_deref().map(|m| ("runtime_error", m)),
                )?;
            } else if let Some(ref fail) = failure_err {
                match fail {
                    AuditFramesFailure::Unavailable(reason) => {
                        eprintln!("xcloom feel audit-frames: unavailable ({reason})");
                    }
                    AuditFramesFailure::Unstable(reason) => {
                        eprintln!("xcloom feel audit-frames: failed ({reason})");
                    }
                }
            } else {
                let flickers = report["visual_stability"]["value"]["flickers"]
                    .as_array()
                    .map(Vec::len)
                    .unwrap_or(0);
                let frame_count = report["visual_stability"]["value"]["frame_count"]
                    .as_u64()
                    .unwrap_or(0);
                let jitter_state = report["jitter_state"]
                    .as_str()
                    .or_else(|| report["jitter"]["state"].as_str())
                    .unwrap_or("unavailable");
                let flicker_stable = report["flicker_stable"].as_bool().unwrap_or(false);
                let stable_scope = report["stable_scope"].as_str().unwrap_or("flicker_only");
                let stable_label = match report["stable"].as_bool() {
                    Some(true) => "true",
                    Some(false) => "false",
                    None => "null",
                };
                println!(
                    "xcloom feel audit-frames: analyzed {frame_count} frame(s) at {fps} Hz; flickers={flickers}, flicker_stable={flicker_stable}, jitter={jitter_state}, stable={stable_label} (scope={stable_scope})"
                );
            }
            if let Some(fail) = failure_err {
                match fail {
                    AuditFramesFailure::Unavailable(reason) => {
                        bail!("feel frame audit unavailable: {reason}");
                    }
                    AuditFramesFailure::Unstable(reason) => {
                        bail!("feel frame audit failed: {reason}");
                    }
                }
            }
            Ok(())
        }
        FeelSub::BuildProbe { out, platform } => {
            let report = execute_build_probe(&out, &platform)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom feel build-probe: compiled {} (platform={}, sha256={})",
                    report["dylib_path"].as_str().unwrap_or(""),
                    report["platform"].as_str().unwrap_or("macos"),
                    report["sha256"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        FeelSub::BuildSancovRt {
            out,
            platform,
            print_flags,
        } => {
            let report = execute_build_sancov_rt(out.as_deref(), &platform, print_flags)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if let Some(obj_path) = report["object_path"].as_str() {
                println!(
                    "xcloom feel build-sancov-rt: compiled {} (platform={}, sha256={})",
                    obj_path,
                    report["platform"].as_str().unwrap_or("macos"),
                    report["sha256"].as_str().unwrap_or("")
                );
            } else {
                println!(
                    "xcloom feel build-sancov-rt: swift_flags={:?} clang_flags={:?}",
                    report["swift_flags"], report["clang_flags"]
                );
            }
            Ok(())
        }
        FeelSub::TraitMatrix { width, height } => {
            let report = execute_trait_matrix(width, height)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                print!("{}", format_trait_matrix_text(&report, width, height));
            }
            Ok(())
        }
        FeelSub::InspectReport {
            report_json,
            sixty_hz,
            dsym,
        } => {
            let (report, failure_reason) = execute_inspect_report(&report_json, sixty_hz, &dsym)?;
            if as_json {
                crate::output::emit_json_report(
                    &report,
                    failure_reason.as_deref().map(|m| ("runtime_error", m)),
                )?;
            } else {
                println!(
                    "xcloom feel inspect-report: passed={} measured_domains={} violations={} unavailable={}",
                    report["evaluation"]["passed"],
                    report["evaluation"]["measured_domains"],
                    report["evaluation"]["violations"]
                        .as_array()
                        .map(Vec::len)
                        .unwrap_or(0),
                    report["evaluation"]["unavailable_metrics"]
                        .as_array()
                        .map(Vec::len)
                        .unwrap_or(0),
                );
            }
            if let Some(reason) = failure_reason {
                bail!("{reason}");
            }
            Ok(())
        }
    }
}

fn format_trait_matrix_text(report: &Value, width: u32, height: u32) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "xcloom feel trait-matrix: {} combinations ({width}x{height} pt)",
        report["combination_count"]
    );
    if let Some(arr) = report["protocol"]["batches"].as_array() {
        for b in arr {
            let w = b["viewport"][0]
                .as_u64()
                .or_else(|| b["width_pt"].as_u64())
                .unwrap_or(u64::from(width));
            let h = b["viewport"][1]
                .as_u64()
                .or_else(|| b["height_pt"].as_u64())
                .unwrap_or(u64::from(height));
            let _ = writeln!(
                out,
                "  - {}: {} / {} / {} ({w}x{h})",
                b["id"].as_str().unwrap_or(""),
                b["style"].as_str().unwrap_or(""),
                b["dynamic_type"].as_str().unwrap_or(""),
                b["direction"].as_str().unwrap_or(""),
            );
        }
    }
    out
}

/// Natural numeric filename comparator (`frame-2.png` < `frame-10.png`).
fn natural_cmp(a: &str, b: &str) -> Ordering {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let (mut i, mut j) = (0usize, 0usize);

    while i < ab.len() && j < bb.len() {
        let a_digit = ab[i].is_ascii_digit();
        let b_digit = bb[j].is_ascii_digit();
        if a_digit && b_digit {
            let a_start = i;
            while i < ab.len() && ab[i].is_ascii_digit() {
                i += 1;
            }
            let b_start = j;
            while j < bb.len() && bb[j].is_ascii_digit() {
                j += 1;
            }
            let a_run = &ab[a_start..i];
            let b_run = &bb[b_start..j];
            let a_trim = &a_run[a_run.iter().position(|&c| c != b'0').unwrap_or(a_run.len())..];
            let b_trim = &b_run[b_run.iter().position(|&c| c != b'0').unwrap_or(b_run.len())..];
            let ord = a_trim
                .len()
                .cmp(&b_trim.len())
                .then_with(|| a_trim.cmp(b_trim))
                .then_with(|| a_run.len().cmp(&b_run.len()));
            if ord != Ordering::Equal {
                return ord;
            }
        } else {
            let ord = ab[i].cmp(&bb[j]);
            if ord != Ordering::Equal {
                return ord;
            }
            i += 1;
            j += 1;
        }
    }

    ab.len().cmp(&bb.len()).then_with(|| a.cmp(b))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AuditFramesFailure {
    Unavailable(String),
    Unstable(String),
}

fn execute_audit_frames(
    frames_dir: &Path,
    frame_rate_hz: u32,
) -> Result<(Value, Option<AuditFramesFailure>)> {
    if frame_rate_hz == 0 {
        bail!("--fps must be > 0");
    }
    if !frames_dir.is_dir() {
        let reason = format!(
            "frames directory does not exist or is not a directory: {}",
            frames_dir.display()
        );
        let state: MetricState<xcloom_feel::VisualStabilityReport> =
            MetricState::unavailable(&reason);
        let jitter: MetricState<Vec<xcloom_feel::SiblingJitterEvent>> =
            MetricState::unavailable(&reason);
        return Ok((
            json!({
                "ok": false,
                "frames_dir": frames_dir,
                "frame_rate_hz": frame_rate_hz,
                "valid_png_count": 0,
                "stable": false,
                "flicker_stable": false,
                "stable_scope": "unavailable",
                "jitter_state": "unavailable",
                "jitter": jitter,
                "visual_stability": state,
            }),
            Some(AuditFramesFailure::Unavailable(reason)),
        ));
    }

    let mut png_paths: Vec<PathBuf> = fs::read_dir(frames_dir)
        .with_context(|| format!("reading frames directory {}", frames_dir.display()))?
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
        })
        .collect();
    png_paths.sort_by(|a, b| {
        let an = a.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let bn = b.file_name().and_then(|s| s.to_str()).unwrap_or("");
        natural_cmp(an, bn).then_with(|| a.cmp(b))
    });

    // Stream decoded PNG frames one by one into a bounded-window analyzer so RAM stays O(1).
    // Any corrupt/undecodable PNG immediately fails the audit instead of silently dropping frames.
    let mut analyzer = FrameSequenceAnalyzer::new();
    let mut decoded_count = 0usize;
    for path in &png_paths {
        match decode_png_file_to_rgba8(path) {
            Ok((w, h, rgba)) => {
                analyzer.push_rgba(w, h, &rgba, &[]);
                decoded_count += 1;
            }
            Err(err) => {
                let reason = format!("corrupt or undecodable PNG frame {}: {err}", path.display());
                let state: MetricState<xcloom_feel::VisualStabilityReport> =
                    MetricState::unavailable(&reason);
                let jitter: MetricState<Vec<xcloom_feel::SiblingJitterEvent>> =
                    MetricState::unavailable(&reason);
                return Ok((
                    json!({
                        "ok": false,
                        "frames_dir": frames_dir,
                        "frame_rate_hz": frame_rate_hz,
                        "valid_png_count": decoded_count,
                        "decode_errors": [reason.clone()],
                        "stable": false,
                        "flicker_stable": false,
                        "stable_scope": "unavailable",
                        "jitter_state": "unavailable",
                        "jitter": jitter,
                        "visual_stability": state,
                    }),
                    Some(AuditFramesFailure::Unavailable(reason)),
                ));
            }
        }
    }

    let state = analyzer.finish();
    match &state {
        MetricState::Measured { value } | MetricState::Partial { value, .. } => {
            let jitter_state = if value.jitter.is_measured() {
                "measured"
            } else {
                "unavailable"
            };
            let measurement_state = match &state {
                MetricState::Measured { .. } => "measured",
                MetricState::Partial { .. } => "partial",
                MetricState::Unavailable { .. } => "unavailable",
            };
            let flicker_stable = value.is_flicker_stable();
            let overall_stable = value.overall_stable();
            let stable_ok = flicker_stable && overall_stable != Some(false);
            let failure_reason = if stable_ok {
                None
            } else {
                Some(AuditFramesFailure::Unstable(format!(
                    "visual instability detected ({} flicker(s); overall stability: {}; measurement: {measurement_state})",
                    value.flickers.len(),
                    match overall_stable {
                        Some(true) => "stable",
                        Some(false) => "unstable",
                        None => "not measured",
                    }
                )))
            };
            Ok((
                json!({
                    "ok": stable_ok,
                    "frames_dir": frames_dir,
                    "frame_rate_hz": frame_rate_hz,
                    "valid_png_count": decoded_count,
                    "decode_errors": Vec::<String>::new(),
                    "stable": overall_stable,
                    "flicker_stable": flicker_stable,
                    "stable_scope": value.stable_scope(),
                    "measurement_state": measurement_state,
                    "jitter_state": jitter_state,
                    "flicker_count": value.flickers.len(),
                    "jitter": value.jitter,
                    "visual_stability": state,
                }),
                failure_reason,
            ))
        }
        MetricState::Unavailable { reason } => Ok((
            json!({
                "ok": false,
                "frames_dir": frames_dir,
                "frame_rate_hz": frame_rate_hz,
                "valid_png_count": decoded_count,
                "decode_errors": Vec::<String>::new(),
                "stable": false,
                "flicker_stable": false,
                "stable_scope": "unavailable",
                "jitter_state": "unavailable",
                "jitter": MetricState::<Vec<xcloom_feel::SiblingJitterEvent>>::unavailable(reason),
                "visual_stability": state,
            }),
            Some(AuditFramesFailure::Unavailable(reason.clone())),
        )),
    }
}

fn execute_build_probe(out: &Path, platform: &str) -> Result<Value> {
    let target_platform = validate_feel_probe_platform(platform)?;
    let scratch = tempfile::tempdir().context("creating temporary feel probe build dir")?;
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }

    match target_platform {
        "macos" => {
            let compiled = compile_feel_probe_dylib_for_platform(scratch.path(), target_platform)?;
            fs::copy(&compiled, out).with_context(|| {
                format!(
                    "copying compiled probe {} to {}",
                    compiled.display(),
                    out.display()
                )
            })?;
            let bytes = fs::read(out).with_context(|| format!("reading {}", out.display()))?;
            let digest = hex::encode(Sha256::digest(&bytes));
            Ok(json!({
                "ok": true,
                "platform": target_platform,
                "dylib_path": out,
                "bytes": bytes.len(),
                "sha256": digest,
                "source_sha256": probe_source_sha256(),
            }))
        }
        "ios-simulator" => {
            let compiled = compile_feel_probe_dylib_for_platform(scratch.path(), target_platform)?;
            fs::copy(&compiled, out).with_context(|| {
                format!(
                    "copying compiled ios-simulator probe {} to {}",
                    compiled.display(),
                    out.display()
                )
            })?;
            let ver = verify_ios_simulator_dylib_file(out)?;
            let arch = if cfg!(target_arch = "x86_64") {
                "x86_64"
            } else {
                "arm64"
            };
            let target_triple = format!("{arch}-apple-ios17.0-simulator");
            let bytes = fs::read(out).with_context(|| format!("reading {}", out.display()))?;
            let digest = hex::encode(Sha256::digest(&bytes));
            Ok(json!({
                "ok": true,
                "platform": target_platform,
                "dylib_path": out,
                "bytes": bytes.len(),
                "sha256": digest,
                "source_sha256": probe_ios_simulator_source_sha256(),
                "scroll_sensor_enabled": true,
                "arch": arch,
                "target_triple": target_triple,
                "macho_platform": ver.platform,
                "macho_platform_id": ver.platform.platform_id(),
                "minos": ver.minos,
                "sdk_version": ver.sdk,
                "adhoc_signed": true,
            }))
        }
        other => bail!("XCLOOM-FEEL-PLATFORM-UNSUPPORTED: unsupported target platform '{other}'"),
    }
}

fn execute_build_sancov_rt(out: Option<&Path>, platform: &str, print_flags: bool) -> Result<Value> {
    let target_platform = validate_feel_probe_platform(platform)?;
    let swift_flags = feel_body_coverage_swift_flags();
    let clang_flags = feel_body_coverage_clang_flags();
    let source_sha256 = sancov_runtime_source_sha256(target_platform);

    let Some(out_path) = out else {
        if !print_flags {
            bail!("`xcloom feel build-sancov-rt` requires `--out <path.o>` or `--print-flags`");
        }
        return Ok(json!({
            "ok": true,
            "platform": target_platform,
            "object_path": Value::Null,
            "source_sha256": source_sha256,
            "swift_flags": swift_flags,
            "clang_flags": clang_flags,
        }));
    };

    let scratch = tempfile::tempdir().context("creating temporary feel sancov build dir")?;
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }
    let compiled = compile_feel_sancov_runtime_object(scratch.path(), target_platform)?;
    fs::copy(&compiled, out_path).with_context(|| {
        format!(
            "copying compiled sancov runtime {} to {}",
            compiled.display(),
            out_path.display()
        )
    })?;
    let bytes = fs::read(out_path).with_context(|| format!("reading {}", out_path.display()))?;
    let digest = hex::encode(Sha256::digest(&bytes));
    Ok(json!({
        "ok": true,
        "platform": target_platform,
        "object_path": out_path,
        "bytes": bytes.len(),
        "sha256": digest,
        "source_sha256": source_sha256,
        "swift_flags": swift_flags,
        "clang_flags": clang_flags,
    }))
}

fn execute_trait_matrix(width: u32, height: u32) -> Result<Value> {
    if width == 0 || height == 0 {
        bail!("trait-matrix viewport dimensions must be > 0 (got {width}x{height})");
    }
    let matrix = TraitSweepMatrix::standard((width, height));
    let protocol_json = matrix.to_probe_protocol_json()?;
    let protocol: Value = serde_json::from_str(&protocol_json)?;
    Ok(json!({
        "ok": true,
        "viewport": [width, height],
        "combination_count": matrix.overrides.len(),
        "overrides": matrix.overrides,
        "protocol": protocol,
    }))
}

fn load_feel_dsym_index(dsym_paths: &[PathBuf]) -> Result<Option<DsymIndex>> {
    if dsym_paths.is_empty() {
        return Ok(None);
    }
    for p in dsym_paths {
        if !p.exists() {
            bail!("--dsym path does not exist: {}", p.display());
        }
    }
    let index = DsymIndex::load_paths(dsym_paths);
    if index.uuid_count() == 0 {
        bail!(
            "no valid DWARF / Mach-O UUIDs found in --dsym path(s): {:?}",
            dsym_paths
        );
    }
    Ok(Some(index))
}

fn execute_inspect_report(
    path: &Path,
    sixty_hz: bool,
    dsym_paths: &[PathBuf],
) -> Result<(Value, Option<String>)> {
    let budget = if sixty_hz {
        FeelBudget::sixty_hz()
    } else {
        FeelBudget::strict()
    };
    let dsym_index = load_feel_dsym_index(dsym_paths)?;
    let dsym_loaded_uuids = dsym_index.as_ref().map(DsymIndex::uuid_count).unwrap_or(0);

    if !path.is_file() {
        let report = FeelAuditReport::from_probe_report_path(path);
        let evaluation = budget.evaluate(&report);
        let reason = format!("feel report file not found: {}", path.display());
        return Ok((
            json!({
                "ok": false,
                "path": path,
                "input_format": "missing",
                "dsym_paths": dsym_paths,
                "dsym_loaded_uuids": dsym_loaded_uuids,
                "budget": budget,
                "evaluation": evaluation,
                "report": report,
            }),
            Some(reason),
        ));
    }

    let raw = fs::read_to_string(path)
        .with_context(|| format!("reading feel report {}", path.display()))?;
    let (report, input_format) =
        if let Ok(mut parsed) = serde_json::from_str::<FeelAuditReport>(&raw) {
            if let Some(ref dsym) = dsym_index {
                parsed.resolve_with_dsym(dsym);
            }
            (parsed, "feel_audit_report_json")
        } else if let Some(ref dsym) = dsym_index {
            (
                FeelAuditReport::from_probe_jsonl_with_dsym(&raw, dsym)?,
                "probe_jsonl",
            )
        } else {
            (FeelAuditReport::from_probe_jsonl(&raw)?, "probe_jsonl")
        };

    let evaluation = budget.evaluate(&report);
    let failure_reason = if evaluation.passed {
        None
    } else {
        let codes: Vec<&str> = evaluation
            .violations
            .iter()
            .map(|v| v.code.as_str())
            .collect();
        Some(format!(
            "feel report failed budget evaluation (measured_domains={}, violations=[{}])",
            evaluation.measured_domains,
            codes.join(", ")
        ))
    };

    Ok((
        json!({
            "ok": evaluation.passed,
            "path": path,
            "input_format": input_format,
            "dsym_paths": dsym_paths,
            "dsym_loaded_uuids": dsym_loaded_uuids,
            "budget": budget,
            "evaluation": evaluation,
            "report": report,
        }),
        failure_reason,
    ))
}

fn opt_u32_arg(args: &Value, key: &str, default: u32) -> Result<u32> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => {
            let raw = v.as_u64().ok_or_else(|| {
                anyhow::anyhow!("argument `{key}` must be a non-negative integer, got {v}")
            })?;
            u32::try_from(raw).with_context(|| format!("argument `{key}` ({raw}) out of u32 range"))
        }
    }
}

pub fn run_mcp_feel(args: &Value) -> Result<String> {
    let action = args["action"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("xcloom_feel requires `action`"))?;
    match action {
        "audit_frames" => {
            let frames_dir = args["frames_dir"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| anyhow::anyhow!("xcloom_feel(audit_frames) requires `frames_dir`"))?;
            let rate_hz = opt_u32_arg(args, "fps", 120)?;
            let (report, failure_err) = execute_audit_frames(&frames_dir, rate_hz)?;
            if failure_err.is_some() {
                bail!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "build_probe" => {
            let out = args["out"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| anyhow::anyhow!("xcloom_feel(build_probe) requires `out`"))?;
            let platform = match args.get("platform") {
                None | Some(Value::Null) => "macos",
                Some(v) => v.as_str().ok_or_else(|| {
                    anyhow::anyhow!("argument `platform` must be a string, got {v}")
                })?,
            };
            let report = execute_build_probe(&out, platform)?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "build_sancov_rt" => {
            let out = args
                .get("out")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from);
            let platform = match args.get("platform") {
                None | Some(Value::Null) => "macos",
                Some(v) => v.as_str().ok_or_else(|| {
                    anyhow::anyhow!("argument `platform` must be a string, got {v}")
                })?,
            };
            let print_flags = args["print_flags"].as_bool().unwrap_or(out.is_none());
            let report = execute_build_sancov_rt(out.as_deref(), platform, print_flags)?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "trait_matrix" => {
            let width = opt_u32_arg(args, "width", 393)?;
            let height = opt_u32_arg(args, "height", 852)?;
            let report = execute_trait_matrix(width, height)?;
            Ok(serde_json::to_string_pretty(&report)?)
        }
        "inspect_report" => {
            let report_path = args["report_path"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .ok_or_else(|| {
                    anyhow::anyhow!("xcloom_feel(inspect_report) requires `report_path`")
                })?;
            let sixty_hz = args["sixty_hz"].as_bool().unwrap_or(false);
            let mut dsym_paths = Vec::new();
            match args.get("dsym") {
                Some(Value::String(s)) if !s.trim().is_empty() => {
                    dsym_paths.push(PathBuf::from(s));
                }
                Some(Value::Array(arr)) => {
                    for item in arr {
                        if let Some(s) = item.as_str().filter(|v| !v.trim().is_empty()) {
                            dsym_paths.push(PathBuf::from(s));
                        }
                    }
                }
                _ => {}
            }
            let (report, failure_reason) =
                execute_inspect_report(&report_path, sixty_hz, &dsym_paths)?;
            if failure_reason.is_some() {
                bail!("{}", serde_json::to_string_pretty(&report)?);
            }
            Ok(serde_json::to_string_pretty(&report)?)
        }
        other => bail!(
            "xcloom_feel unknown action '{other}'; expected one of: audit_frames | build_probe | build_sancov_rt | trait_matrix | inspect_report"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use xcloom_sandbox::{encode_rgba_to_png, RgbaFrame as SandboxRgbaFrame};

    fn write_solid_png(path: &Path, w: u32, h: u32, r: u8, g: u8, b: u8) {
        let mut rgba = Vec::with_capacity((w * h * 4) as usize);
        for _ in 0..(w * h) {
            rgba.extend_from_slice(&[r, g, b, 255]);
        }
        let frame = SandboxRgbaFrame::new(w, h, rgba).unwrap();
        let png = encode_rgba_to_png(&frame).unwrap();
        fs::write(path, png).unwrap();
    }

    #[test]
    fn inspect_report_fails_nonzero_and_mcp_error_on_missing_invalid_or_failed_report() {
        // 02-5: Missing file -> CLI Err & MCP Err (isError=true).
        let td = TempDir::new().unwrap();
        let missing = td.path().join("missing.jsonl");
        assert!(run_feel_sub(
            FeelSub::InspectReport {
                report_json: missing.clone(),
                sixty_hz: false,
                dsym: Vec::new(),
            },
            true,
        )
        .is_err());
        let mcp_missing = run_mcp_feel(&json!({
            "action": "inspect_report",
            "report_path": missing,
        }))
        .unwrap_err();
        let missing_json: Value = serde_json::from_str(&mcp_missing.to_string()).unwrap();
        assert_eq!(missing_json["ok"], false);
        assert_eq!(missing_json["evaluation"]["passed"], false);

        // 02-5: Invalid JSONL -> CLI Err & MCP Err.
        let invalid = td.path().join("bad.jsonl");
        fs::write(&invalid, "not-valid-json\n").unwrap();
        assert!(run_feel_sub(
            FeelSub::InspectReport {
                report_json: invalid.clone(),
                sixty_hz: false,
                dsym: Vec::new(),
            },
            false,
        )
        .is_err());
        assert!(run_mcp_feel(&json!({
            "action": "inspect_report",
            "report_path": invalid,
        }))
        .is_err());

        // 02-5: Valid JSONL that fails budget (probe_init only) -> CLI Err & MCP Err.
        let init_only = td.path().join("init_only.jsonl");
        fs::write(
            &init_only,
            "{\"event\":\"probe_init\",\"pid\":1,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":150.0,\"body_counter_state\":\"unsupported_abi\",\"discovered_body_symbols\":0,\"scanned_user_images\":1,\"skipped_shared_cache_images\":10,\"mach_arch\":\"arm64\"}\n",
        )
        .unwrap();
        assert!(run_feel_sub(
            FeelSub::InspectReport {
                report_json: init_only.clone(),
                sixty_hz: false,
                dsym: Vec::new(),
            },
            false,
        )
        .is_err());
        assert!(run_mcp_feel(&json!({
            "action": "inspect_report",
            "report_path": init_only,
        }))
        .is_err());

        // Passing report -> CLI Ok & MCP Ok.
        let clean = td.path().join("clean.jsonl");
        fs::write(
            &clean,
            concat!(
                "{\"event\":\"probe_init\",\"pid\":2,\"hitch_budget_ms\":8.33,\"idle_settle_ms\":150.0,",
                "\"body_counter_state\":\"measured\",\"discovered_body_symbols\":1,",
                "\"scanned_user_images\":1,\"skipped_shared_cache_images\":10,\"mach_arch\":\"arm64\",",
                "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":10,",
                "\"scroll_hook_calls\":2,\"interaction_hook_calls\":1}\n",
                "{\"event\":\"probe_summary\",\"total_hitches\":0,\"max_hitch_ms\":0.0,",
                "\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
                "\"total_body_evals\":1,\"discovered_body_symbols\":1,\"scroll_jump_count\":0,",
                "\"dead_tap_count\":0,\"idle_spin_count\":0,\"idle_quiescence_checked\":true,\"idle_quiescent\":true,",
                "\"observer_active\":true,\"watcher_active\":true,\"runloop_iterations\":10,",
                "\"scroll_hook_calls\":2,\"interaction_hook_calls\":1}\n"
            ),
        )
        .unwrap();
        assert!(run_feel_sub(
            FeelSub::InspectReport {
                report_json: clean.clone(),
                sixty_hz: false,
                dsym: Vec::new(),
            },
            false,
        )
        .is_ok());
        let ok_out: Value = serde_json::from_str(
            &run_mcp_feel(&json!({
                "action": "inspect_report",
                "report_path": clean,
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(ok_out["ok"], true);
        assert_eq!(ok_out["evaluation"]["passed"], true);
    }

    #[test]
    fn audit_frames_fails_on_any_corrupt_png_instead_of_dropping_it() {
        // 02-6: 3 valid PNGs + 1 corrupt PNG (where the flicker frame was corrupt) MUST fail,
        // never silently drop the corrupt frame and report flickers=0 stable=true.
        let td = TempDir::new().unwrap();
        let dir = td.path().join("frames_corrupt");
        fs::create_dir_all(&dir).unwrap();
        write_solid_png(&dir.join("frame-0.png"), 12, 12, 20, 20, 20);
        fs::write(dir.join("frame-1.png"), b"not-a-valid-png").unwrap();
        write_solid_png(&dir.join("frame-2.png"), 12, 12, 20, 20, 20);
        write_solid_png(&dir.join("frame-3.png"), 12, 12, 20, 20, 20);

        assert!(run_feel_sub(
            FeelSub::AuditFrames {
                frames_dir: dir.clone(),
                fps: 120,
            },
            false,
        )
        .is_err());

        let err = run_mcp_feel(&json!({
            "action": "audit_frames",
            "frames_dir": dir,
            "fps": 120,
        }))
        .unwrap_err();
        let payload: Value = serde_json::from_str(&err.to_string()).unwrap();
        assert_eq!(payload["ok"], false);
        assert_eq!(payload["stable"], false);
        assert_eq!(payload["visual_stability"]["state"], "unavailable");
        assert!(!payload["decode_errors"].as_array().unwrap().is_empty());
    }

    #[test]
    fn audit_frames_sorts_unpadded_ffmpeg_names_naturally_and_marks_jitter_unavailable() {
        // 02-7 & 02-8: Unpadded frame-0..frame-11 monotonic ramp must sort naturally
        // (frame-2 < frame-10) so it produces 0 false flickers, and jitter must be Unavailable.
        let td = TempDir::new().unwrap();
        let dir = td.path().join("frames_natural");
        fs::create_dir_all(&dir).unwrap();
        for i in 0..12u8 {
            let v = i * 22; // monotonic ramp 0..242
            write_solid_png(&dir.join(format!("frame-{i}.png")), 12, 12, v, v, v);
        }

        let res: Value = serde_json::from_str(
            &run_mcp_feel(&json!({
                "action": "audit_frames",
                "frames_dir": dir,
                "fps": 120,
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["valid_png_count"], 12);
        assert_eq!(res["flicker_count"], 0);
        assert_eq!(res["jitter"]["state"], "unavailable");
        assert_eq!(
            res["visual_stability"]["value"]["jitter"]["state"],
            "unavailable"
        );
    }

    #[test]
    fn audit_frames_returns_ok_false_and_error_when_flicker_detected() {
        let td = TempDir::new().unwrap();
        let dir = td.path().join("frames_flicker");
        fs::create_dir_all(&dir).unwrap();
        // Alternating black/white frames produce severe flicker instability.
        write_solid_png(&dir.join("frame-0.png"), 12, 12, 10, 10, 10);
        write_solid_png(&dir.join("frame-1.png"), 12, 12, 245, 245, 245);
        write_solid_png(&dir.join("frame-2.png"), 12, 12, 10, 10, 10);
        write_solid_png(&dir.join("frame-3.png"), 12, 12, 245, 245, 245);

        let (rep, err_opt) = execute_audit_frames(&dir, 120).unwrap();
        assert_eq!(rep["ok"], false, "flicker must set ok=false: {rep}");
        assert_eq!(rep["flicker_stable"], false);
        let Some(AuditFramesFailure::Unstable(reason)) = &err_opt else {
            panic!("flicker must return an instability reason: {err_opt:?}");
        };
        assert!(
            reason.contains("overall stability: ") && !reason.contains("Some("),
            "{reason}"
        );
        assert!(run_feel_sub(
            FeelSub::AuditFrames {
                frames_dir: dir.clone(),
                fps: 120,
            },
            false,
        )
        .is_err());
        assert!(run_mcp_feel(&json!({
            "action": "audit_frames",
            "frames_dir": dir,
            "fps": 120,
        }))
        .is_err());
    }

    #[test]
    fn mcp_feel_rejects_out_of_range_u32_arguments() {
        // 02-10: width=4294967689 (2^32 + 393) must fail u32::try_from instead of truncating to 393.
        let err = run_mcp_feel(&json!({
            "action": "trait_matrix",
            "width": 4_294_967_689u64,
            "height": 852,
        }))
        .unwrap_err();
        assert!(
            err.to_string().contains("u32"),
            "expected u32 range error, got: {err}"
        );

        assert!(run_mcp_feel(&json!({
            "action": "trait_matrix",
            "width": 393,
            "height": -1,
        }))
        .is_err());
    }

    #[test]
    fn trait_matrix_cli_text_formats_viewport_dimensions_and_accessibility_xxxl() {
        // 02-12: Text formatting must print (393x852) and accessibility_xxxl (never nullxnull or accessibility_x_x_x_l).
        let report = execute_trait_matrix(393, 852).unwrap();
        let text = format_trait_matrix_text(&report, 393, 852);
        assert!(text.contains("(393x852)"), "got:\n{text}");
        assert!(!text.contains("null"), "got:\n{text}");
        assert!(text.contains("accessibility_xxxl"), "got:\n{text}");
        assert!(!text.contains("accessibility_x_x_x_l"), "got:\n{text}");
    }

    #[test]
    fn inspect_report_rejects_forged_feel_audit_report_json_cli_and_mcp() {
        // Finding #1 (02-1): Hand-crafted FeelAuditReport JSON with probe_metadata=unavailable,
        // hitches=measured([]), and forged passed=true must fail BOTH CLI and MCP.
        let td = TempDir::new().unwrap();
        let forged_path = td.path().join("forged.json");
        let forged = json!({
            "probe_metadata": { "state": "unavailable", "reason": "not run" },
            "hitches": {
                "state": "measured",
                "value": { "budget_ms": 8.33, "max_hitch_ms": 0.0, "hitches": [] }
            },
            "body_evaluations": { "state": "unavailable", "reason": "not run" },
            "discovered_body_symbols": [],
            "scroll_jumps": { "state": "unavailable", "reason": "not run" },
            "dead_interactions": { "state": "unavailable", "reason": "not run" },
            "idle_quiescence": { "state": "unavailable", "reason": "not run" },
            "visual_stability": { "state": "unavailable", "reason": "not run" },
            "keyboard_geometry": { "state": "unavailable", "reason": "not run" },
            "trait_sweeps": [],
            "passed": true
        });
        fs::write(&forged_path, serde_json::to_vec_pretty(&forged).unwrap()).unwrap();

        assert!(
            run_feel_sub(
                FeelSub::InspectReport {
                    report_json: forged_path.clone(),
                    sixty_hz: false,
                    dsym: Vec::new(),
                },
                true,
            )
            .is_err(),
            "CLI inspect-report must fail on forged FeelAuditReport JSON"
        );

        let mcp_err = run_mcp_feel(&json!({
            "action": "inspect_report",
            "report_path": forged_path,
        }))
        .expect_err(
            "MCP xcloom_feel(inspect_report) must return Err on forged FeelAuditReport JSON",
        );
        let payload: Value = serde_json::from_str(&mcp_err.to_string()).unwrap();
        assert_eq!(payload["ok"], false);
        assert_eq!(payload["evaluation"]["passed"], false);
        assert_eq!(payload["evaluation"]["measured_domains"], 0);
        assert!(
            payload["evaluation"]["violations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["code"] == "UNVERIFIED_PROBE_EVIDENCE"),
            "expected UNVERIFIED_PROBE_EVIDENCE violation, got: {payload}"
        );

        // Forged FeelAuditReport JSON claiming hitch_budget_ms=16.67 in probe_metadata while
        // self-reporting budget_ms=8.33 in hitches must fail strict 120Hz with HITCH_BUDGET_MISMATCH.
        let loose_meta_path = td.path().join("loose_meta.json");
        let loose_meta = json!({
            "probe_metadata": {
                "state": "measured",
                "value": {
                    "pid": 99,
                    "hitch_budget_ms": 16.67,
                    "idle_settle_ms": 150.0,
                    "body_counter_state": "unsupported_abi",
                    "discovered_body_symbols": 0,
                    "scanned_user_images": 1,
                    "skipped_shared_cache_images": 10,
                    "mach_arch": "arm64",
                    "observer_active": true,
                    "watcher_active": true,
                    "runloop_iterations": 12,
                    "scroll_hook_calls": 0,
                    "interaction_hook_calls": 0
                }
            },
            "hitches": {
                "state": "measured",
                "value": { "budget_ms": 8.33, "max_hitch_ms": 0.0, "hitches": [] }
            },
            "body_evaluations": { "state": "unavailable", "reason": "none" },
            "discovered_body_symbols": [],
            "scroll_jumps": { "state": "unavailable", "reason": "none" },
            "dead_interactions": { "state": "unavailable", "reason": "none" },
            "idle_quiescence": { "state": "unavailable", "reason": "none" },
            "visual_stability": { "state": "unavailable", "reason": "none" },
            "keyboard_geometry": { "state": "unavailable", "reason": "none" },
            "trait_sweeps": [],
            "passed": true
        });
        fs::write(
            &loose_meta_path,
            serde_json::to_vec_pretty(&loose_meta).unwrap(),
        )
        .unwrap();
        let loose_err = run_mcp_feel(&json!({
            "action": "inspect_report",
            "report_path": loose_meta_path,
        }))
        .expect_err("loose probe_metadata.hitch_budget_ms must fail strict 120Hz budget");
        let loose_payload: Value = serde_json::from_str(&loose_err.to_string()).unwrap();
        assert_eq!(loose_payload["evaluation"]["passed"], false);
        assert!(
            loose_payload["evaluation"]["violations"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["code"] == "HITCH_BUDGET_MISMATCH"),
            "expected HITCH_BUDGET_MISMATCH, got: {loose_payload}"
        );
    }

    #[test]
    fn audit_frames_reports_null_stable_and_flicker_only_scope_when_jitter_unavailable() {
        // Finding #3: Raw PNG audit has no element bounding boxes (jitter=unavailable),
        // so clean frames must report stable=null, flicker_stable=true, stable_scope="flicker_only".
        let td = TempDir::new().unwrap();
        let dir = td.path().join("clean_frames");
        fs::create_dir_all(&dir).unwrap();
        write_solid_png(&dir.join("frame-0.png"), 12, 12, 40, 40, 40);
        write_solid_png(&dir.join("frame-1.png"), 12, 12, 40, 40, 40);
        write_solid_png(&dir.join("frame-2.png"), 12, 12, 40, 40, 40);

        let res: Value = serde_json::from_str(
            &run_mcp_feel(&json!({
                "action": "audit_frames",
                "frames_dir": dir,
                "fps": 120,
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["flicker_count"], 0);
        assert!(
            res["stable"].is_null(),
            "expected stable=null when jitter unavailable, got: {res}"
        );
        assert_eq!(res["flicker_stable"], true);
        assert_eq!(res["stable_scope"], "flicker_only");
        assert_eq!(res["jitter_state"], "unavailable");
    }

    #[test]
    fn build_probe_rejects_unsupported_platforms_cli_and_mcp() {
        // Requesting ios, ios-device, or unknown platforms must fail immediately with
        // XCLOOM-FEEL-PLATFORM-UNSUPPORTED on both CLI and MCP without writing a dylib.
        use clap::Parser;
        let td = TempDir::new().unwrap();
        let out = td.path().join("probe.dylib");
        let parsed = crate::Cli::try_parse_from([
            "xcloom",
            "feel",
            "build-probe",
            "--out",
            out.to_str().unwrap(),
            "--platform",
            "ios-simulator",
            "--json",
        ])
        .expect("CLI must accept --platform ios-simulator");
        assert!(parsed.json);

        for platform in ["ios", "ios-device", "tvos"] {
            let cli_err = run_feel_sub(
                FeelSub::BuildProbe {
                    out: out.clone(),
                    platform: platform.to_string(),
                },
                true,
            )
            .expect_err("CLI build-probe must reject unsupported platform");
            assert!(
                cli_err
                    .to_string()
                    .contains("XCLOOM-FEEL-PLATFORM-UNSUPPORTED"),
                "expected XCLOOM-FEEL-PLATFORM-UNSUPPORTED for CLI {platform}, got: {cli_err}"
            );
            assert!(
                !out.exists(),
                "unsupported CLI platform must not write a dylib"
            );

            let mcp_err = run_mcp_feel(&json!({
                "action": "build_probe",
                "out": out,
                "platform": platform,
            }))
            .expect_err("MCP build_probe must reject unsupported platform");
            assert!(
                mcp_err
                    .to_string()
                    .contains("XCLOOM-FEEL-PLATFORM-UNSUPPORTED"),
                "expected XCLOOM-FEEL-PLATFORM-UNSUPPORTED for MCP {platform}, got: {mcp_err}"
            );
            assert!(
                !out.exists(),
                "unsupported MCP platform must not write a dylib"
            );
        }
    }

    #[test]
    fn inspect_report_cli_and_mcp_report_scroll_jumps_unavailable_with_hitch_ts_ms_and_body_counts()
    {
        let td = TempDir::new().unwrap();
        let clean_probe = td.path().join("hitch_core_clean.jsonl");
        fs::write(
            &clean_probe,
            concat!(
                "{\"event\":\"probe_init\",\"ts_ms\":0.000,\"epoch_ms\":1763560000000,\"pid\":303,",
                "\"hitch_budget_ms\":16.670,\"idle_settle_ms\":150.000,\"body_counter_state\":\"measured\",",
                "\"discovered_body_symbols\":2,\"scanned_user_images\":1,\"skipped_shared_cache_images\":40,",
                "\"mach_arch\":\"arm64\",\"observer_active\":true,\"watcher_active\":true,",
                "\"runloop_iterations\":64,\"interaction_hook_calls\":0}\n",
                "{\"event\":\"body_eval_summary\",\"ts_ms\":1200.500,\"state\":\"measured\",\"reason\":null,",
                "\"total_evals\":2,\"discovered_body_symbols\":2,",
                "\"discovered_body_symbol_names\":[\"_$s7DemoApp11ContentViewV4bodyQrvg\"],",
                "\"per_view\":{\"ContentView\":2}}\n",
                "{\"event\":\"probe_summary\",\"ts_ms\":1200.500,\"epoch_ms\":1763560001200,",
                "\"total_hitches\":0,\"hitches_truncated\":false,\"hitches_dropped\":0,\"ring_dropped\":0,",
                "\"max_hitch_ms\":0.000,\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
                "\"total_body_evals\":2,\"discovered_body_symbols\":2,\"dead_tap_count\":0,\"idle_spin_count\":0,",
                "\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,",
                "\"watcher_active\":true,\"runloop_iterations\":64,\"interaction_hook_calls\":0}\n"
            ),
        )
        .unwrap();

        let (cli_json, cli_err) = execute_inspect_report(&clean_probe, true, &[]).unwrap();
        assert!(
            cli_err.is_none(),
            "clean probe should pass 60Hz budget: {cli_err:?}"
        );
        let mcp_json: Value = serde_json::from_str(
            &run_mcp_feel(&json!({
                "action": "inspect_report",
                "report_path": clean_probe,
                "sixty_hz": true,
            }))
            .unwrap(),
        )
        .unwrap();

        for (label, payload) in [("CLI", &cli_json), ("MCP", &mcp_json)] {
            assert_eq!(payload["ok"], true, "{label} ok");
            assert_eq!(
                payload["report"]["probe_metadata"]["value"]["ts_ms"], 0.0,
                "{label} init ts_ms"
            );
            assert_eq!(
                payload["report"]["probe_metadata"]["value"]["summary_ts_ms"], 1200.5,
                "{label} summary ts_ms"
            );
            assert_eq!(
                payload["report"]["hitches"]["state"], "measured",
                "{label} hitches measured"
            );
            assert_eq!(
                payload["report"]["body_evaluations"]["state"], "measured",
                "{label} body measured"
            );
            assert_eq!(
                payload["report"]["body_evaluations"]["value"]["total_evals"], 2,
                "{label} total_evals"
            );
            assert_eq!(
                payload["report"]["body_evaluations"]["value"]["per_view"]["ContentView"], 2,
                "{label} per_view"
            );
            assert_eq!(
                payload["report"]["scroll_jumps"]["state"], "unavailable",
                "{label} scroll_jumps must be unavailable"
            );
            assert_eq!(
                payload["report"]["scroll_jumps"]["reason"],
                xcloom_feel::SCROLL_JUMPS_UNAVAILABLE_REASON,
                "{label} scroll_jumps reason"
            );
            assert!(
                payload["report"]["scroll_jumps"].get("value").is_none(),
                "{label} scroll_jumps must never fabricate a numeric 0 or empty array value"
            );
            let unavail_list = payload["evaluation"]["unavailable_metrics"]
                .as_array()
                .unwrap();
            assert!(
                unavail_list.iter().any(|v| v.as_str().is_some_and(|s| {
                    s.contains("scroll_jumps")
                        && s.contains(xcloom_feel::SCROLL_JUMPS_UNAVAILABLE_REASON)
                })),
                "{label} evaluation.unavailable_metrics must list scroll_jumps: {unavail_list:?}"
            );
        }

        // Also verify hitch stack frames + monotonic ts_ms surface on BOTH CLI and MCP when a hitch occurs.
        let hitch_probe = td.path().join("hitch_core_stall.jsonl");
        fs::write(
            &hitch_probe,
            concat!(
                "{\"event\":\"probe_init\",\"ts_ms\":0.000,\"epoch_ms\":1763560000000,\"pid\":304,",
                "\"hitch_budget_ms\":16.670,\"idle_settle_ms\":150.000,\"body_counter_state\":\"measured\",",
                "\"discovered_body_symbols\":1,\"scanned_user_images\":1,\"skipped_shared_cache_images\":40,",
                "\"mach_arch\":\"arm64\",\"observer_active\":true,\"watcher_active\":true,",
                "\"runloop_iterations\":32,\"interaction_hook_calls\":0}\n",
                "{\"event\":\"hitch\",\"ts_ms\":412.250,\"code\":\"MAIN_THREAD_HITCH\",\"duration_ms\":38.500,",
                "\"budget_ms\":16.670,\"sample_overhead_us\":7.500,",
                "\"frames\":[{\"address\":\"0x4000\",\"symbol\":\"_$s4Host27simulateExpensiveSqliteStepyyF\",\"image\":\"Host\"}]}\n",
                "{\"event\":\"body_eval_summary\",\"ts_ms\":900.000,\"state\":\"measured\",\"reason\":null,",
                "\"total_evals\":1,\"discovered_body_symbols\":1,\"discovered_body_symbol_names\":[],",
                "\"per_view\":{\"FeedView\":1}}\n",
                "{\"event\":\"probe_summary\",\"ts_ms\":900.000,\"epoch_ms\":1763560000900,",
                "\"total_hitches\":1,\"hitches_truncated\":false,\"hitches_dropped\":0,\"ring_dropped\":0,",
                "\"max_hitch_ms\":38.500,\"body_counter_state\":\"measured\",\"body_counter_reason\":null,",
                "\"total_body_evals\":1,\"discovered_body_symbols\":1,\"dead_tap_count\":0,\"idle_spin_count\":0,",
                "\"idle_quiescence_checked\":false,\"idle_quiescent\":false,\"observer_active\":true,",
                "\"watcher_active\":true,\"runloop_iterations\":32,\"interaction_hook_calls\":0}\n"
            ),
        )
        .unwrap();

        let (cli_hitch, cli_hitch_err) = execute_inspect_report(&hitch_probe, true, &[]).unwrap();
        assert!(cli_hitch_err.is_some());
        let mcp_hitch_err = run_mcp_feel(&json!({
            "action": "inspect_report",
            "report_path": hitch_probe,
            "sixty_hz": true,
        }))
        .unwrap_err();
        let mcp_hitch: Value = serde_json::from_str(&mcp_hitch_err.to_string()).unwrap();

        for (label, payload) in [("CLI", &cli_hitch), ("MCP", &mcp_hitch)] {
            assert_eq!(payload["ok"], false, "{label}");
            assert_eq!(
                payload["report"]["scroll_jumps"]["state"], "unavailable",
                "{label}"
            );
            assert_eq!(
                payload["report"]["scroll_jumps"]["reason"],
                xcloom_feel::SCROLL_JUMPS_UNAVAILABLE_REASON,
                "{label}"
            );
            let h0 = &payload["report"]["hitches"]["value"]["hitches"][0];
            assert_eq!(h0["ts_ms"], 412.25, "{label} hitch ts_ms");
            assert!(
                h0["frames"][0]["demangled_symbol"]
                    .as_str()
                    .is_some_and(|s| s.contains("simulateExpensiveSqliteStep")),
                "{label} demangled frame: {h0}"
            );
        }
    }

    #[test]
    fn build_sancov_rt_and_inspect_report_dsym_cli_wiring() {
        use clap::Parser;

        let td = TempDir::new().unwrap();
        let report_p = td.path().join("probe.jsonl");
        let missing_dsym = td.path().join("Missing.dSYM");
        let parsed = crate::Cli::try_parse_from([
            "xcloom",
            "feel",
            "inspect-report",
            report_p.to_str().unwrap(),
            "--dsym",
            missing_dsym.to_str().unwrap(),
            "--json",
        ])
        .expect("CLI must accept feel inspect-report --dsym");
        assert!(parsed.json);

        let err = execute_inspect_report(&report_p, false, &[missing_dsym]).unwrap_err();
        assert!(
            err.to_string().contains("--dsym path does not exist"),
            "missing --dsym must fail explicitly, got: {err}"
        );

        let flags_rep = execute_build_sancov_rt(None, "ios-simulator", true).unwrap();
        assert_eq!(flags_rep["ok"], true);
        assert_eq!(flags_rep["platform"], "ios-simulator");
        assert_eq!(
            flags_rep["swift_flags"],
            json!(feel_body_coverage_swift_flags())
        );
        assert_eq!(
            flags_rep["clang_flags"],
            json!(feel_body_coverage_clang_flags())
        );

        let mcp_flags: Value = serde_json::from_str(
            &run_mcp_feel(&json!({
                "action": "build_sancov_rt",
                "platform": "macos",
                "print_flags": true,
            }))
            .unwrap(),
        )
        .unwrap();
        assert_eq!(mcp_flags["ok"], true);
        assert_eq!(
            mcp_flags["swift_flags"],
            json!(feel_body_coverage_swift_flags())
        );

        #[cfg(target_os = "macos")]
        {
            let obj_out = td.path().join("xcloom_sancov_body_rt.o");
            let built = execute_build_sancov_rt(Some(&obj_out), "macos", false).unwrap();
            assert_eq!(built["ok"], true);
            assert!(obj_out.is_file());
            assert!(built["bytes"].as_u64().unwrap_or(0) > 0);
        }
    }

    // T1: compiles the real ios-simulator feel probe with clang.
    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    #[test]
    fn build_probe_ios_simulator_includes_scroll_sensor_and_exports_sweep_pause_hook() {
        let td = TempDir::new().unwrap();
        let out = td.path().join("libXCLoomFeelProbe.dylib");
        let rep = execute_build_probe(&out, "ios-simulator").unwrap();
        assert_eq!(rep["ok"], true);
        assert_eq!(rep["platform"], "ios-simulator");
        assert_eq!(rep["scroll_sensor_enabled"], true);
        assert_eq!(
            rep["source_sha256"].as_str(),
            Some(probe_ios_simulator_source_sha256().as_str())
        );
        assert_eq!(rep["macho_platform_id"], 7);

        let nm_out = std::process::Command::new("/usr/bin/nm")
            .args(["-gU"])
            .arg(&out)
            .output()
            .expect("nm -gU on compiled ios-simulator feel probe");
        assert!(nm_out.status.success());
        let syms = String::from_utf8_lossy(&nm_out.stdout);
        assert!(
            syms.contains("xcloom_feel_set_sweep_paused"),
            "ios-simulator feel probe must export xcloom_feel_set_sweep_paused; got:\n{syms}"
        );
        assert!(
            syms.contains("xcloom_feel_is_sweep_paused"),
            "ios-simulator feel probe must export xcloom_feel_is_sweep_paused; got:\n{syms}"
        );
        // Verify scroll_sensor.m was compiled & linked (UIKit/QuartzCore linked).
        let otool_l = std::process::Command::new("/usr/bin/otool")
            .args(["-L"])
            .arg(&out)
            .output()
            .expect("otool -L on compiled ios-simulator feel probe");
        assert!(otool_l.status.success());
        let libs = String::from_utf8_lossy(&otool_l.stdout);
        assert!(
            libs.contains("UIKit") && libs.contains("QuartzCore"),
            "ios-simulator feel probe must link UIKit & QuartzCore from scroll_sensor.m; got:\n{libs}"
        );
    }
}
