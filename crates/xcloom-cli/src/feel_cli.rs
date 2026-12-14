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
#[path = "feel_cli_tests.rs"]
mod tests;
