//! Artifact inspection & optimization handlers: `xray`, `car`, `order-profile`, `symbolicate`.

use crate::args::{CarSub, OrderProfileArgs, SymbolicateArgs, XrayArgs};
use crate::output::Output;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_car::{
    compile_xcassets_multi_with_alternate_icons, inspect_car, CompileXcassetsOptions,
};
use xcloom_sym::{
    parse_hex_or_dec_u64, read_crash_file_bounded, DsymDiscoveryOptions, DsymIndex,
    DEFAULT_CRASH_READ_CAP_BYTES,
};
use xcloom_xray::{
    analyze_linkmap_file_order_contribution, analyze_target_with_inputs,
    analyze_target_with_linkmap, diff_reports, generate_startup_order_file,
    parse_apple_sample_output, parse_order_file_symbols, profile_process_order,
    render_linkmap_leaderboard_markdown, render_order_verify_markdown,
    report::{
        build_compact_summary_json, render_compact_summary, render_html_treemap,
        render_markdown_report, render_terminal_summary,
    },
    resolve_raw_pc_trace, sanitizer_coverage_build_flags, verify_macho_order_layout,
    verify_order_file_ab, write_order_probe_c, LiveSampleOrderOptions, OrderVerifyOptions,
    OrderVerifyReport, OrderVerifyStatus, SampleContext, TracedOrderReport, XrayInputs,
    MIN_SAMPLED_ORDER_SYMBOLS,
};

/// What one `xray` run produced.
pub(crate) struct XrayOutcome {
    report: xcloom_xray::XrayReport,
    diff: Option<xcloom_xray::XrayDiffReport>,
    traced: Option<TracedOrderReport>,
    order_file_mode: String,
    order_symbols: Option<usize>,
    /// `--dsym` inputs whose UUIDs match no binary of the target (not used).
    unmatched_dsyms: Vec<PathBuf>,
}

/// Runs `xcloom xray` / MCP `xcloom_xray`: optional trace and order file, the analysis, the
/// baseline diff and the HTML map. Rendering is left to the caller. An analysis error is an
/// error even when the order file was already written.
pub(crate) fn execute_xray(x: &XrayArgs) -> Result<XrayOutcome> {
    if x.target.as_os_str().is_empty() {
        bail!("xray needs a target (.ipa, .xcarchive or .app)");
    }
    let traced = match &x.trace_order {
        Some(tr_path) => {
            let raw_tr = fs::read_to_string(tr_path)
                .with_context(|| format!("reading --trace-order {}", tr_path.display()))?;
            Some(resolve_raw_pc_trace(&x.target, &raw_tr)?)
        }
        None => None,
    };
    let order_file_mode = match &traced {
        Some(tr) => tr.mode.clone(),
        None => xcloom_xray::order_file::STATIC_ORDER_FILE_MODE.to_string(),
    };
    let mut order_symbols = None;
    if let Some(order_path) = &x.emit_order_file {
        let order_body = match &traced {
            Some(tr) => tr.order_file_text.clone(),
            None => generate_startup_order_file(&x.target)?,
        };
        order_symbols = Some(
            order_body
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                .count(),
        );
        if let Some(parent) = order_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(order_path, &order_body)?;
    }
    let inputs = XrayInputs {
        linkmap: x.linkmap.clone().filter(|p| !p.as_os_str().is_empty()),
        dsyms: x.dsym.clone(),
    };
    // Never report `ok: true` for a failed analysis because the order file or trace worked.
    let report =
        analyze_target_with_inputs(&x.target, &inputs).map_err(|e| match &x.emit_order_file {
            Some(op) => e.context(format!(
                "xray target analysis failed after writing order file {}",
                op.display()
            )),
            None => e,
        })?;
    let diff = match &x.baseline {
        Some(base_path) => Some(diff_reports(
            &analyze_target_with_linkmap(base_path, x.baseline_linkmap.as_deref())?,
            &report,
        )),
        None => None,
    };
    if let Some(html_path) = &x.html {
        if let Some(parent) = html_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(html_path, render_html_treemap(&report))?;
    }
    let used: Vec<&String> = report
        .symbol_attribution
        .as_ref()
        .map(|s| s.dsym_paths.iter().collect())
        .unwrap_or_default();
    let unmatched_dsyms = x
        .dsym
        .iter()
        .filter(|d| {
            let d = d.to_string_lossy();
            !used.iter().any(|u| u.starts_with(d.as_ref()))
        })
        .cloned()
        .collect();
    Ok(XrayOutcome {
        report,
        diff,
        traced,
        order_file_mode,
        order_symbols,
        unmatched_dsyms,
    })
}

fn unmatched_dsym_note(d: &Path) -> String {
    format!(
        "--dsym {} matches no binary of the target (its UUIDs differ), so it was not used",
        d.display()
    )
}

/// The `--json` document of `xray` and the result of MCP `xcloom_xray` (`summary` gives the
/// compact totals and top findings instead of the full report).
pub(crate) fn xray_json_document(x: &XrayArgs, o: &XrayOutcome) -> Value {
    let rep = &o.report;
    let mut doc = json!({
        "ok": true,
        "report": if x.summary { build_compact_summary_json(rep) } else { json!(rep) },
        "diff": o.diff,
        "traced_order": o.traced,
        "order_file": x.emit_order_file,
        "order_file_mode": x.emit_order_file.as_ref().map(|_| &o.order_file_mode),
        "order_symbols": o.order_symbols,
        "warnings": o.unmatched_dsyms.iter().map(|d| unmatched_dsym_note(d)).collect::<Vec<_>>(),
    });
    if x.summary {
        doc["summary"] = json!(true);
        doc["total_bytes"] = json!(if rep.total_bytes > 0 {
            rep.total_bytes
        } else {
            rep.uncompressed_bytes
        });
        doc["uncompressed_bytes"] = json!(rep.uncompressed_bytes);
        doc["compressed_bytes"] = json!(rep.compressed_bytes);
    }
    doc
}

fn maybe_upload_xray(x: &XrayArgs, report: &xcloom_xray::XrayReport) -> Result<Option<Value>> {
    if !x.upload {
        return Ok(None);
    }
    let build_id =
        crate::cloud_cli::resolve_upload_build_id(x.build_id.as_deref()).ok_or_else(|| {
            anyhow::anyhow!("xcloom xray --upload requires --build-id <id> or XCLOOM_BUILD_ID")
        })?;
    let url_override = x
        .url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let token_override = x
        .token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let base_branch = x
        .base_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let report_clone = report.clone();
    let uploaded = std::thread::spawn(move || -> Result<Value> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("building tokio runtime for xray upload")?;
        rt.block_on(crate::cloud_cli::upload_build_xray(
            &build_id,
            url_override.as_deref(),
            token_override.as_deref(),
            &report_clone,
            base_branch.as_deref(),
        ))
    })
    .join()
    .map_err(|_| anyhow::anyhow!("xray upload worker thread panicked"))??;
    Ok(Some(uploaded))
}

/// MCP `xcloom_xray`: the `--json` document, or the Markdown report when `markdown` is set.
pub(crate) fn run_mcp_xray(args: &Value) -> Result<String> {
    let x: XrayArgs = serde_json::from_value(args.clone())
        .context("xcloom_xray: `dsym` must be an array of paths and the other paths strings")?;
    let o = execute_xray(&x)?;
    let cloud_upload = maybe_upload_xray(&x, &o.report)?;
    if x.markdown {
        return Ok(render_markdown_report(&o.report, o.diff.as_ref()));
    }
    let mut doc = xray_json_document(&x, &o);
    if let Some(up) = cloud_upload {
        doc["cloud_upload"] = up;
    }
    Ok(serde_json::to_string_pretty(&doc)?)
}

pub(crate) fn run_xray_cmd(x: XrayArgs, out: Output) -> Result<()> {
    let as_json = out.json_with(x.json);
    let o = execute_xray(&x)?;
    let cloud_upload = maybe_upload_xray(&x, &o.report)?;

    if as_json {
        let mut doc = xray_json_document(&x, &o);
        if let Some(up) = cloud_upload {
            doc["cloud_upload"] = up;
        }
        crate::emit_json_line(serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }
    if let Some(ref up) = cloud_upload {
        let bid = up["build_id"].as_str().unwrap_or("");
        let base_branch = up["diff"]["baseline_branch"].as_str().unwrap_or("main");
        if let Some(delta) = up["diff"]["delta_bytes"].as_i64() {
            let signed = xcloom_core::units::format_signed_bytes(delta);
            eprintln!(
                "xcloom xray: uploaded size report for build {bid} ({signed} vs {base_branch})"
            );
        } else {
            eprintln!("xcloom xray: uploaded size report for build {bid} (first baseline on {base_branch})");
        }
    }
    for d in &o.unmatched_dsyms {
        eprintln!("xcloom xray: warning: {}", unmatched_dsym_note(d));
    }
    if let (Some(op), Some(cnt)) = (&x.emit_order_file, o.order_symbols) {
        eprintln!(
            "xcloom xray: wrote order file {} ({cnt} symbols, mode: {}{})",
            op.display(),
            o.order_file_mode,
            if o.traced.is_none() {
                "; guessed from names and sections, not measured"
            } else {
                ""
            }
        );
    }
    let rep = &o.report;
    if x.summary {
        print!("{}", render_compact_summary(rep, o.diff.as_ref()));
        return Ok(());
    }
    if x.markdown || o.diff.is_some() {
        print!("{}", render_markdown_report(rep, o.diff.as_ref()));
        return Ok(());
    }
    print!("{}", render_terminal_summary(rep));
    for (car_name, car_sum) in &rep.asset_catalogs {
        if !car_sum.asset_breakdown.is_empty() {
            println!("  Assets.car Facets ({car_name}):");
            for fb in car_sum.asset_breakdown.iter().take(6) {
                println!(
                    "    {:<36} {:>9} B  ({} {}, {} renditions)",
                    fb.facet_name,
                    fb.total_bytes,
                    fb.asset_type,
                    car_sum.platform,
                    fb.rendition_count
                );
            }
        }
        for dup in car_sum.duplicate_renditions.iter().take(4) {
            println!(
                "    [CAR DUP] {}x {} B ({} B wasted) -> {}",
                dup.count,
                dup.each_bytes,
                dup.wasted_bytes,
                dup.facet_names.join(", ")
            );
        }
    }
    if let Some(tr) = &o.traced {
        println!(
            "  Runtime Order Trace ({}): {} hot symbols{}",
            tr.mode,
            tr.hot_symbol_count,
            order_page_summary(tr)
        );
    }
    if let (Some(op), Some(cnt)) = (&x.emit_order_file, o.order_symbols) {
        println!(
            "  Startup Order File: {} ({cnt} ordered symbols)",
            op.display()
        );
    }
    Ok(())
}

/// Page-count suffix of an order report: the 16 KB page estimate for a complete trace, or why a
/// sample has none.
fn order_page_summary(rep: &TracedOrderReport) -> String {
    match (
        rep.hot_functions_before_pages,
        rep.hot_functions_after_pages,
        rep.saved_pages_estimate,
    ) {
        (Some(before), Some(after), Some(saved)) => format!(
            "; 16 KB pages {before} -> {after} (saved ~{saved} pages / {} KB)",
            saved * 16
        ),
        _ => match &rep.sample {
            Some(ctx) => format!(
                "; sampled ({}), no page estimate",
                ctx.source.split(':').next().unwrap_or("sample")
            ),
            None => String::new(),
        },
    }
}

fn write_optional_markdown(out_md: Option<&std::path::Path>, body: &str) -> Result<()> {
    if let Some(p) = out_md {
        if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, body).with_context(|| format!("writing Markdown report {}", p.display()))?;
    }
    Ok(())
}

/// Request parameters for `xcloom order-profile --verify` and `--linkmap`.
pub(crate) struct OrderVerifyCliRequest {
    pub(crate) app: Option<PathBuf>,
    pub(crate) ordered_app: Option<PathBuf>,
    pub(crate) order_file: Option<PathBuf>,
    pub(crate) linkmap: Option<PathBuf>,
    pub(crate) rounds: usize,
    pub(crate) udid: Option<String>,
    pub(crate) out_md: Option<PathBuf>,
}

fn is_macos_app_bundle(path: &std::path::Path) -> bool {
    path.is_dir() && path.join("Contents").join("MacOS").is_dir()
}

fn resolve_macos_bundle_executable(app_bundle: &std::path::Path) -> Result<PathBuf> {
    let info_p = app_bundle.join("Contents").join("Info.plist");
    if info_p.is_file()
        && let Ok((dict, _)) = xcloom_core::plist_ext::read_plist_preserving_format(&info_p)
        && let Some(exec) = dict
            .get("CFBundleExecutable")
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let cand = app_bundle.join("Contents").join("MacOS").join(exec);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    let macos_dir = app_bundle.join("Contents").join("MacOS");
    if let Ok(rd) = fs::read_dir(&macos_dir) {
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file())
            .collect();
        files.sort();
        if let Some(first) = files.into_iter().next() {
            return Ok(first);
        }
    }
    bail!(
        "could not locate Mach-O executable inside macOS app bundle {}",
        app_bundle.display()
    )
}

pub(crate) fn execute_order_verify_value(req: &OrderVerifyCliRequest) -> Result<(Value, String)> {
    if req.ordered_app.is_none() {
        if let Some(ref lm_path) = req.linkmap
            && req.app.is_none()
        {
            return execute_linkmap_leaderboard_value(
                lm_path,
                req.order_file.as_deref(),
                None,
                req.out_md.as_deref(),
            );
        }
        bail!(
            "--verify requires explicit `--ordered-app <path>` alongside `--app <path>` (refusing to default `--ordered-app` to the baseline binary; omit `--app` with `--linkmap <path>` for static-only LinkMap analysis)"
        );
    }
    let baseline = req.app.clone().ok_or_else(|| {
        anyhow::anyhow!("--verify requires `--app <path>` (or `--binary <path>`)")
    })?;
    let ordered = req
        .ordered_app
        .clone()
        .expect("checked ordered_app is Some above");
    let order_file = req
        .order_file
        .clone()
        .ok_or_else(|| anyhow::anyhow!("--verify requires `--order-file <path>`"))?;
    let rounds = req.rounds.max(1);

    let report = if baseline.is_dir() && !is_macos_app_bundle(&baseline) {
        if let Some(raw_udid) = req.udid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let resolved_udid = xcloom_sim::boot::resolve_target_udid(raw_udid, true)?;
            let mut opts =
                OrderVerifyOptions::ios_simulator_app(resolved_udid, baseline, ordered, order_file);
            opts.linkmap_path = req.linkmap.clone();
            opts.rounds = rounds;
            verify_order_file_ab(&opts)?
        } else {
            // Static Mach-O LC_SYMTAB + LinkMap verification without booting an unmanaged simulator.
            let order_text = fs::read_to_string(&order_file)
                .with_context(|| format!("reading order file {}", order_file.display()))?;
            let entries = parse_order_file_symbols(&order_text);
            if entries.is_empty() {
                bail!(
                    "order file {} contains no orderable symbols",
                    order_file.display()
                );
            }
            let layout_check = verify_macho_order_layout(&baseline, &ordered, &entries, None)?;
            let linkmap_analysis = match &req.linkmap {
                Some(lm) => Some(analyze_linkmap_file_order_contribution(
                    lm,
                    Some(&order_file),
                    Some(&baseline),
                )?),
                None => None,
            };
            let package_leaderboard = linkmap_analysis
                .as_ref()
                .map(|a| a.package_leaderboard.clone())
                .unwrap_or_default();
            OrderVerifyReport {
                status: OrderVerifyStatus::Unavailable,
                status_reason: "iOS Simulator live cold-launch A/B timing requires an explicit already-booted simulator UUID via `--udid`; static Mach-O layout and LinkMap analysis completed".to_string(),
                target_kind: "ios-simulator-app".to_string(),
                baseline_path: baseline.display().to_string(),
                ordered_path: ordered.display().to_string(),
                order_file_path: order_file.display().to_string(),
                linkmap_path: req.linkmap.as_ref().map(|p| p.display().to_string()),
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
            }
        }
    } else {
        let base_bin = if is_macos_app_bundle(&baseline) {
            resolve_macos_bundle_executable(&baseline)?
        } else {
            baseline
        };
        let ord_bin = if is_macos_app_bundle(&ordered) {
            resolve_macos_bundle_executable(&ordered)?
        } else {
            ordered
        };
        let mut opts = OrderVerifyOptions::macos_executable(base_bin, ord_bin, order_file);
        opts.linkmap_path = req.linkmap.clone();
        opts.rounds = rounds;
        verify_order_file_ab(&opts)?
    };

    let md = render_order_verify_markdown(&report);
    write_optional_markdown(req.out_md.as_deref(), &md)?;
    let verify_ok = matches!(report.status, OrderVerifyStatus::Verified);
    let mut val = serde_json::to_value(&report)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("ok".to_string(), json!(verify_ok));
        if let Some(ref md_p) = req.out_md {
            obj.insert("out_md".to_string(), json!(md_p));
        }
    }
    Ok((val, md))
}

pub(crate) fn execute_linkmap_leaderboard_value(
    linkmap: &std::path::Path,
    order_file: Option<&std::path::Path>,
    binary: Option<&std::path::Path>,
    out_md: Option<&std::path::Path>,
) -> Result<(Value, String)> {
    let analysis = analyze_linkmap_file_order_contribution(linkmap, order_file, binary)?;
    let md = render_linkmap_leaderboard_markdown(&analysis);
    write_optional_markdown(out_md, &md)?;
    let val = json!({
        "ok": true,
        "status": "static_only",
        "linkmap_path": linkmap,
        "order_file": order_file,
        "out_md": out_md,
        "linkmap_analysis": analysis,
        "package_leaderboard": analysis.package_leaderboard,
    });
    Ok((val, md))
}

pub(crate) fn run_order_profile_entry(o: OrderProfileArgs, out_ctx: Output) -> Result<()> {
    let OrderProfileArgs {
        binary,
        trace_offsets,
        emit_probe,
        print_flags,
        sample,
        sample_file,
        duration_secs,
        out,
        verify,
        app,
        ordered_app,
        linkmap,
        order_file,
        rounds,
        udid,
        out_md,
        json: sub_json,
    } = o;
    let as_json = out_ctx.json_with(sub_json);

    if verify {
        let req = OrderVerifyCliRequest {
            app: app.or(binary),
            ordered_app,
            order_file: order_file.or(out),
            linkmap,
            rounds,
            udid,
            out_md,
        };
        let (val, md) = execute_order_verify_value(&req)?;
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&val)?);
        } else {
            print!("{md}");
        }
        if val["ok"].as_bool() == Some(false) {
            let st = val["status"].as_str().unwrap_or("failed");
            let reason = val["status_reason"]
                .as_str()
                .unwrap_or("order-file verification did not confirm improvement");
            return Err(crate::output::CliError::err(
                "order_verify_failed",
                format!("order-profile --verify status={st}: {reason}"),
            ));
        }
        return Ok(());
    }

    let has_profile_op = emit_probe.is_some()
        || print_flags
        || trace_offsets.is_some()
        || sample.is_some()
        || sample_file.is_some();

    if !has_profile_op && let Some(ref lm_path) = linkmap {
        let (val, md) = execute_linkmap_leaderboard_value(
            lm_path,
            order_file.as_deref(),
            app.as_deref().or(binary.as_deref()),
            out_md.as_deref(),
        )?;
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&val)?);
        } else {
            print!("{md}");
        }
        return Ok(());
    }

    run_order_profile_cmd(
        binary.or(app),
        trace_offsets,
        emit_probe,
        print_flags,
        sample,
        sample_file,
        duration_secs,
        out,
        linkmap,
        order_file,
        out_md,
        as_json,
    )?;

    Ok(())
}

/// Error code for `symbolicate --crash --dsym` when the given dSYM and discovery resolve nothing.
pub(crate) const DSYM_MISMATCH_CODE: &str = "dsym_mismatch";

/// Read an `.ips` / `.crash` report and symbolicate it (see [`xcloom_sym::symbolicate_crash_text`]).
pub(crate) fn symbolicate_crash_with_auto_dsym(
    crash_path: &Path,
    dsym: Option<&Path>,
    search_roots: &[PathBuf],
) -> Result<xcloom_sym::CrashSymbolication> {
    let (raw, _size_bytes) = read_crash_file_bounded(crash_path, DEFAULT_CRASH_READ_CAP_BYTES)?;
    let opts = DsymDiscoveryOptions {
        search_roots: search_roots.to_vec(),
        ..DsymDiscoveryOptions::default()
    };
    xcloom_sym::symbolicate_crash_text(&raw, dsym, &opts)
}

pub(crate) fn run_symbolicate_cmd(s: SymbolicateArgs, out: Output) -> Result<()> {
    let SymbolicateArgs {
        dsym,
        crash,
        addr,
        addrs,
        load_addr,
        image,
        json: sub_json,
    } = s;
    let as_json = out.json_with(sub_json);
    if let Some(crash_path) = crash {
        let sym = symbolicate_crash_with_auto_dsym(&crash_path, dsym.as_deref(), &[])?;
        for w in &sym.warnings {
            eprintln!("xcloom symbolicate: warning: {w}");
        }
        let failure = sym.explicit_dsym_failure(dsym.as_deref());
        if as_json {
            crate::output::emit_json_report(
                &sym,
                failure.as_deref().map(|m| (DSYM_MISMATCH_CODE, m)),
            )?;
        } else {
            let (cr, auto_disc) = (&sym.report, &sym.discovery);
            println!(
                "XCLoom Symbolicator — {} [{}] ({:.1} ms)",
                cr.app_name, cr.exception_summary, cr.elapsed_ms
            );
            if !cr.matched_dsyms.is_empty() {
                println!("  Matched dSYMs: {}", cr.matched_dsyms.join(", "));
            } else if let Some(prov) = auto_disc.as_ref().filter(|_| failure.is_none())
                && !prov.missing_uuids.is_empty()
            {
                println!(
                    "  Auto-discovered 0 matching dSYMs (missing UUIDs: {}; pass --dsym <path>)",
                    prov.missing_uuids.join(", ")
                );
            }
            for th in &cr.threads {
                let mark = if th.triggered { " [CRASHED]" } else { "" };
                let tn = th.name.as_deref().unwrap_or("").trim();
                if tn.is_empty() {
                    println!("\nThread {}{mark}:", th.index);
                } else {
                    println!("\nThread {}{mark} ({tn}):", th.index);
                }
                for line in &th.frames {
                    println!("  {line}");
                }
            }
        }
        if let Some(msg) = failure {
            return Err(crate::output::CliError::err(DSYM_MISMATCH_CODE, msg));
        }
        return Ok(());
    }

    let addrs: Vec<String> = addr.into_iter().chain(addrs).collect();
    if addrs.is_empty() {
        bail!("pass --crash <report.ips>, --addr <0x...>, or --addrs <0x...,0x...>");
    }
    let dsym_path = dsym.ok_or_else(|| {
        anyhow::anyhow!(
            "--dsym <path> is required when symbolicating raw addresses (omit --dsym only with --crash <report.ips> for UUID auto-discovery)"
        )
    })?;
    let res = symbolicate_addresses(&dsym_path, &addrs, &load_addr, image.as_deref())?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&res.document)?);
    } else {
        // `atos -i` order: one line per frame, inlined callees first, no blank lines between
        // addresses.
        for loc in &res.results {
            for line in loc.display_lines() {
                println!("{line}");
            }
        }
    }
    match res.failure {
        Some(msg) => Err(crate::output::CliError::err(SYMBOL_NOT_FOUND, msg)),
        None => Ok(()),
    }
}

/// Error code when a raw address does not resolve in the dSYM.
const SYMBOL_NOT_FOUND: &str = "symbol_not_found";

/// Result of [`symbolicate_addresses`]: the `--json` / MCP document (with `ok`), the locations
/// for text output, and why the run failed when an address did not resolve.
pub(crate) struct AddressSymbolication {
    pub(crate) document: Value,
    pub(crate) results: Vec<xcloom_sym::SymbolicatedLocation>,
    pub(crate) failure: Option<String>,
}

/// Raw-address symbolication shared by `xcloom symbolicate --addr/--addrs` and MCP
/// `xcloom_symbolicate` (`address` / `addresses`). An address no symbol or DWARF range covers
/// makes the run fail (`ok: false`, `symbol_not_found`), since that usually means a wrong load
/// address or a dSYM from another build.
pub(crate) fn symbolicate_addresses(
    dsym: &Path,
    addrs: &[String],
    load_addr: &str,
    image: Option<&str>,
) -> Result<AddressSymbolication> {
    let idx = DsymIndex::load(dsym)?;
    let rt_load = parse_hex_or_dec_u64(load_addr)?;
    let mut parsed = Vec::with_capacity(addrs.len());
    for a in addrs {
        parsed.push(parse_hex_or_dec_u64(a)?);
    }
    let results = idx.symbolicate_batch_with_image(&parsed, rt_load, image)?;
    let unresolved: Vec<&str> = results
        .iter()
        .filter(|l| !l.resolved)
        .map(|l| l.query_address.as_str())
        .collect();
    let failure = (!unresolved.is_empty()).then(|| {
        format!(
            "{} of {} address(es) did not resolve ({}): no symbol or DWARF range in {} covers them; check the load address ({load_addr}) and that the dSYM UUID matches the binary that ran",
            unresolved.len(),
            results.len(),
            unresolved.join(", "),
            dsym.display()
        )
    });
    let document = crate::output::json_status_document(
        json!({
            "load_address": load_addr,
            "unresolved_count": unresolved.len(),
            "results": results,
        }),
        failure.as_deref().map(|m| (SYMBOL_NOT_FOUND, m)),
    );
    Ok(AddressSymbolication {
        document,
        results,
        failure,
    })
}

pub(crate) fn car_compile_json(res: &xcloom_car::CompiledAssetCatalog) -> Value {
    let plist_keys: Vec<String> = res.partial_info_plist.keys().cloned().collect();
    let car_path = (!res.car_bytes.is_empty()).then_some(&res.car_path);
    json!({
        "car_path": car_path,
        "car_bytes": res.car_bytes.len(),
        "rendition_count": res.rendition_count,
        "facet_names": res.facet_names,
        "generated_files": res.generated_files,
        "partial_info_plist_keys": plist_keys,
        "unsupported_assets": res.unsupported_assets,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_car_compile(
    xcassets: &[PathBuf],
    out_dir: &std::path::Path,
    platform: String,
    app_icon: Option<String>,
    include_all_app_icons: bool,
    alternate_app_icons: &[String],
    min_deployment_target: String,
    allow_unsupported: bool,
) -> Result<xcloom_car::CompiledAssetCatalog> {
    let clean_alternate_icons: Vec<String> = alternate_app_icons
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    compile_xcassets_multi_with_alternate_icons(
        xcassets,
        out_dir,
        &CompileXcassetsOptions {
            platform,
            minimum_deployment_target: min_deployment_target,
            app_icon_name: app_icon.filter(|s| !s.trim().is_empty()),
        },
        allow_unsupported,
        include_all_app_icons,
        &clean_alternate_icons,
    )
}

pub(crate) fn run_car_sub(sub: CarSub, out: Output) -> Result<()> {
    match sub {
        CarSub::Compile {
            xcassets,
            out: out_dir,
            platform,
            app_icon,
            include_all_app_icons,
            alternate_app_icons,
            min_deployment_target,
            allow_unsupported,
            json: as_json,
        } => {
            let emit_json = out.json_with(as_json);
            let res = execute_car_compile(
                &xcassets,
                &out_dir,
                platform,
                app_icon,
                include_all_app_icons,
                &alternate_app_icons,
                min_deployment_target,
                allow_unsupported,
            )?;
            if emit_json {
                crate::emit_json_line(serde_json::to_string_pretty(&car_compile_json(&res))?);
            } else {
                for u in &res.unsupported_assets {
                    eprintln!(
                        "warning: unsupported asset catalog entry (--allow-unsupported): {u}"
                    );
                }
                if res.car_bytes.is_empty() {
                    println!(
                        "xcloom car compile: no Assets.car written (0 bytes, {} renditions across {} facets)",
                        res.rendition_count,
                        res.facet_names.len()
                    );
                } else {
                    println!(
                        "xcloom car compile: {} ({} bytes, {} renditions across {} facets)",
                        res.car_path.display(),
                        res.car_bytes.len(),
                        res.rendition_count,
                        res.facet_names.len()
                    );
                }
                for gf in &res.generated_files {
                    println!("  generated: {}", gf.display());
                }
            }
        }
        CarSub::Inspect {
            car_path,
            json: as_json,
        } => {
            let emit_json = out.json_with(as_json);
            let rep = inspect_car(&car_path)?;
            if emit_json {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "XCLoom CAR Inspector: {} ({} bytes, {} {}+)",
                    car_path.display(),
                    rep.total_bytes,
                    rep.header.platform,
                    rep.header.platform_version
                );
                println!(
                    "  Facets: {} | Renditions: {} | Uncompressed Bitmaps: {} B | Duplicate Waste: {} B",
                    rep.facet_names.len(),
                    rep.renditions.len(),
                    rep.uncompressed_bitmap_bytes,
                    rep.total_duplicate_wasted_bytes
                );
                for r in rep.renditions.iter().take(12) {
                    println!(
                        "    {:<34} {:<10} {:>4}x{:<4} @{}x {:<10} {:<6} {:>8} B",
                        r.name,
                        r.asset_type,
                        r.width,
                        r.height,
                        r.scale,
                        r.idiom,
                        r.compression,
                        r.size_on_disk
                    );
                }
                for dup in &rep.duplicate_groups {
                    println!(
                        "  [DUPLICATE] {}x {} B ({} B wasted): {}",
                        dup.count,
                        dup.each_size_on_disk,
                        dup.wasted_bytes,
                        dup.facet_names.join(", ")
                    );
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_order_profile_value(
    binary: Option<PathBuf>,
    trace_offsets: Option<PathBuf>,
    emit_probe: Option<PathBuf>,
    print_flags: bool,
    sample: Option<String>,
    sample_file: Option<PathBuf>,
    duration_secs: f64,
    out: Option<PathBuf>,
) -> Result<Value> {
    if let Some(ref probe_p) = emit_probe {
        write_order_probe_c(probe_p)?;
    }
    let flags = if print_flags || emit_probe.is_some() {
        Some(sanitizer_coverage_build_flags())
    } else {
        None
    };

    let mut report_opt: Option<TracedOrderReport> = None;
    if let Some(ref trace_p) = trace_offsets {
        let bin_p = binary
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--trace-offsets requires --binary <path>"))?;
        let raw_trace = fs::read_to_string(trace_p)
            .with_context(|| format!("reading trace file {}", trace_p.display()))?;
        report_opt = Some(resolve_raw_pc_trace(bin_p, &raw_trace)?);
    } else if let Some(ref sf_p) = sample_file {
        let bin_p = binary
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("--sample-file requires --binary <path>"))?;
        let raw_sample = fs::read_to_string(sf_p)
            .with_context(|| format!("reading sample file {}", sf_p.display()))?;
        report_opt = Some(parse_apple_sample_output(
            bin_p,
            &raw_sample,
            SampleContext::sample_file(sf_p),
        )?);
    } else if let Some(ref samp_arg) = sample {
        let trimmed = samp_arg.trim();
        let dur_u32 = duration_secs.ceil().max(1.0) as u32;
        let opts = if let Ok(pid) = trimmed.parse::<u32>() {
            let bin_p = binary.clone().ok_or_else(|| {
                anyhow::anyhow!("--sample <PID> requires --binary <path_to_app_or_macho>")
            })?;
            LiveSampleOrderOptions::for_pid(bin_p, pid, dur_u32)
        } else {
            let bin_p = binary.clone().unwrap_or_else(|| PathBuf::from(trimmed));
            LiveSampleOrderOptions {
                target_binary_or_app: bin_p,
                attach_pid: None,
                launch_command: vec![trimmed.to_string()],
                duration_secs: dur_u32,
                interval_ms: 1,
            }
        };
        report_opt = Some(profile_process_order(&opts)?);
    }
    if let Some(rep) = report_opt.as_ref().filter(|r| r.sample.is_some())
        && rep.hot_symbol_count < MIN_SAMPLED_ORDER_SYMBOLS
    {
        return Err(crate::output::CliError::err(
            "sample_too_small",
            format!(
                "{}; no order file was written",
                rep.warnings.first().cloned().unwrap_or_else(|| format!(
                    "the sample hit only {} app function(s)",
                    rep.hot_symbol_count
                ))
            ),
        ));
    }

    if let (Some(out_p), Some(rep)) = (&out, &report_opt) {
        if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_p, &rep.order_file_text)?;
    }

    if emit_probe.is_none() && !print_flags && report_opt.is_none() {
        bail!(
            "specify `--emit-probe <path>`, `--print-flags`, `--trace-offsets <file> --binary <path>`, or `--sample <bin_or_pid>`"
        );
    }

    Ok(json!({
        "probe_path": emit_probe,
        "build_flags": flags,
        "order_file": out,
        "report": report_opt,
    }))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_order_profile_cmd(
    binary: Option<PathBuf>,
    trace_offsets: Option<PathBuf>,
    emit_probe: Option<PathBuf>,
    print_flags: bool,
    sample: Option<String>,
    sample_file: Option<PathBuf>,
    duration_secs: f64,
    out: Option<PathBuf>,
    linkmap: Option<PathBuf>,
    order_file: Option<PathBuf>,
    out_md: Option<PathBuf>,
    as_json: bool,
) -> Result<()> {
    let mut val = execute_order_profile_value(
        binary.clone(),
        trace_offsets,
        emit_probe.clone(),
        print_flags,
        sample,
        sample_file,
        duration_secs,
        out.clone(),
    )?;
    let mut lm_md: Option<String> = None;
    if let Some(ref lm_path) = linkmap {
        let effective_order = order_file.as_deref().or(out.as_deref());
        let analysis =
            analyze_linkmap_file_order_contribution(lm_path, effective_order, binary.as_deref())?;
        let rendered = render_linkmap_leaderboard_markdown(&analysis);
        write_optional_markdown(out_md.as_deref(), &rendered)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "package_leaderboard".to_string(),
                serde_json::to_value(&analysis.package_leaderboard)?,
            );
            obj.insert(
                "linkmap_analysis".to_string(),
                serde_json::to_value(&analysis)?,
            );
            if let Some(ref mp) = out_md {
                obj.insert("out_md".to_string(), json!(mp));
            }
        }
        lm_md = Some(rendered);
    }
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&val)?);
        return Ok(());
    }
    if let Some(ref pp) = emit_probe {
        println!(
            "xcloom order-profile: wrote SanitizerCoverage C probe to {}",
            pp.display()
        );
    }
    if print_flags {
        let bf = sanitizer_coverage_build_flags();
        println!("  Swift flags : {}", bf.swiftc_flags.join(" "));
        println!("  Clang flags : {}", bf.clang_flags.join(" "));
        println!(
            "  Linker flags: {}",
            bf.linker_order_flags_template.join(" ")
        );
        println!("  Trace env   : {}=/tmp/xcloom.trace", bf.probe_env_var);
    }
    if let Ok(rep) = serde_json::from_value::<TracedOrderReport>(val["report"].clone()) {
        println!(
            "xcloom order-profile ({}): {} hot symbols / {} ordered ({} B hot code){}",
            rep.mode,
            rep.hot_symbol_count,
            rep.total_ordered_symbols,
            rep.hot_code_bytes,
            order_page_summary(&rep)
        );
        for w in &rep.warnings {
            eprintln!("warning: {w}");
        }
        if let Some(ref out_p) = out {
            let kind = if rep.sample.is_some() {
                "sampled"
            } else {
                "startup"
            };
            println!("  wrote {kind} order file : {}", out_p.display());
        } else {
            print!("{}", rep.order_file_text);
        }
    }
    if let Some(md) = lm_md {
        println!("\n{md}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcloom_test_support::PlistWriteNoSyncExt;

    #[cfg(target_os = "macos")]
    #[test]
    fn order_profile_refuses_a_sample_with_too_few_app_functions() {
        // A small system Mach-O; a sample that never shows it hits no app function.
        let td = tempfile::tempdir().unwrap();
        let sample = td.path().join("idle.sample.txt");
        fs::write(
            &sample,
            "Call graph:\n    10 Thread_1\n    + 10 mach_msg2_trap  (in libsystem_kernel.dylib) + 8  [0x190001000]\n",
        )
        .unwrap();
        let out = td.path().join("app.order");
        let err = execute_order_profile_value(
            Some(PathBuf::from("/usr/bin/true")),
            None,
            None,
            false,
            None,
            Some(sample),
            1.0,
            Some(out.clone()),
        )
        .unwrap_err();
        assert_eq!(crate::output::error_code(&err), "sample_too_small");
        assert!(format!("{err:#}").contains("no order file was written"));
        assert!(!out.exists());
    }

    #[test]
    fn order_verify_refuses_to_default_ordered_app_to_baseline() {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("BaseApp");
        let ord_file = td.path().join("startup.order");
        fs::write(&app, b"placeholder").unwrap();
        fs::write(&ord_file, "_main\n").unwrap();

        let err = execute_order_verify_value(&OrderVerifyCliRequest {
            app: Some(app),
            ordered_app: None,
            order_file: Some(ord_file),
            linkmap: None,
            rounds: 2,
            udid: None,
            out_md: None,
        })
        .expect_err(
            "must require explicit --ordered-app instead of comparing baseline against itself",
        );
        assert!(
            format!("{err:#}").contains("--ordered-app"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn order_verify_with_linkmap_only_runs_static_leaderboard() {
        let td = tempfile::tempdir().unwrap();
        let lm = td.path().join("LinkMap.txt");
        fs::write(
            &lm,
            "# Path: /tmp/Sample\n\
             # Arch: arm64\n\
             # Object files:\n\
             [  0] linker synthesized\n\
             [  1] /tmp/Pods/Alamofire/Request.o\n\
             # Sections:\n\
             # Address\tSize\tSegment\tSection\n\
             0x100004000\t0x00000400\t__TEXT\t__text\n\
             # Symbols:\n\
             # Address\tSize\tFile\tName\n\
             0x100004000\t0x00000400\t[  1]\t_af_request\n",
        )
        .unwrap();

        let (val, md) = execute_order_verify_value(&OrderVerifyCliRequest {
            app: None,
            ordered_app: None,
            order_file: None,
            linkmap: Some(lm),
            rounds: 2,
            udid: None,
            out_md: None,
        })
        .expect("linkmap-only verify should run static leaderboard");
        assert_eq!(
            val["status"],
            json!("static_only"),
            "linkmap-only verify must emit status=static_only: {val}"
        );
        assert_eq!(val["ok"], json!(true));
        assert!(!val["package_leaderboard"].as_array().unwrap().is_empty());
        assert!(!md.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symbolicate_crash_with_auto_dsym_refuses_symlinks_and_fifos() {
        let td = tempfile::tempdir().unwrap();
        let target = td.path().join("real.ips");
        fs::write(&target, "{}").unwrap();
        let link = td.path().join("link.ips");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = symbolicate_crash_with_auto_dsym(&link, None, &[]).unwrap_err();
        assert!(format!("{err:#}").contains("symlink"), "{err:#}");

        let fifo = td.path().join("crash.fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo should succeed");
        let fifo_err = symbolicate_crash_with_auto_dsym(&fifo, None, &[]).unwrap_err();
        assert!(
            format!("{fifo_err:#}").contains("non-regular"),
            "{fifo_err:#}"
        );
    }

    #[test]
    fn xray_json_payload_includes_top_level_ok_true() {
        let td = tempfile::tempdir().unwrap();
        let app = td.path().join("Demo.app");
        fs::create_dir_all(&app).unwrap();
        let mut info = plist::Dictionary::new();
        info.insert(
            "CFBundleIdentifier".into(),
            plist::Value::String("io.xcloom.demo".into()),
        );
        info.insert("CFBundleName".into(), plist::Value::String("Demo".into()));
        info.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String("1.0".into()),
        );
        info.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
        plist::Value::Dictionary(info)
            .write_xml_nosync(app.join("Info.plist"))
            .unwrap();
        fs::write(app.join("README.txt"), b"hello").unwrap();

        // CLI and MCP share the options, the run and the document.
        let stray_dsym = td.path().join("Other.app.dSYM");
        fs::create_dir_all(&stray_dsym).unwrap();
        let x: XrayArgs = serde_json::from_value(json!({
            "target": app,
            "dsym": [stray_dsym],
        }))
        .unwrap();
        let o = execute_xray(&x).unwrap();
        let doc = xray_json_document(&x, &o);
        assert_eq!(doc["ok"], json!(true));
        assert_eq!(doc["report"]["bundle_id"], json!("io.xcloom.demo"));
        let warn = doc["warnings"][0].as_str().unwrap();
        assert!(warn.contains("matches no binary"), "{warn}");
        let mcp: Value =
            serde_json::from_str(&run_mcp_xray(&json!({"target": app})).unwrap()).unwrap();
        assert_eq!(mcp["ok"], json!(true));
        assert_eq!(mcp["report"]["bundle_id"], json!("io.xcloom.demo"));
        let summary = xray_json_document(&XrayArgs { summary: true, ..x }, &o);
        assert_eq!(summary["summary"], json!(true));
        assert!(summary["total_bytes"].is_u64(), "{summary}");

        // MCP xcloom_xray wires upload/build_id/url/base_branch cleanly (requires build_id when upload=true).
        let upload_err = run_mcp_xray(&json!({
            "target": app,
            "upload": true,
            "build_id": "",
            "url": "https://cloud.xcloom.dev",
            "base_branch": "main",
        }))
        .unwrap_err();
        assert!(
            format!("{upload_err:#}").contains("--build-id"),
            "unexpected upload error: {upload_err:#}"
        );
    }

    /// Tiny valid 64-bit arm64 Mach-O executable written into `dir` so `xray` / `order-profile`
    /// tests run identically on Linux and macOS without relying on host `/usr/bin/true` format.
    fn small_test_macho_path(dir: &Path) -> PathBuf {
        let mut bin = vec![0u8; 0x8000];
        // mach_header_64 (arm64, MH_EXECUTE, 2 LC_SEGMENT_64 commands)
        bin[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        bin[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // CPU_TYPE_ARM64
        bin[8..12].copy_from_slice(&0u32.to_le_bytes());
        bin[12..16].copy_from_slice(&2u32.to_le_bytes()); // MH_EXECUTE
        bin[16..20].copy_from_slice(&2u32.to_le_bytes()); // ncmds
        bin[20..24].copy_from_slice(&(152u32 + 72u32).to_le_bytes());
        bin[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        // LC_SEGMENT_64 __TEXT with 1 section (__text)
        let c0 = 32usize;
        bin[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c0 + 4..c0 + 8].copy_from_slice(&152u32.to_le_bytes());
        bin[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        bin[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        bin[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 40..c0 + 48].copy_from_slice(&0u64.to_le_bytes());
        bin[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());
        bin[c0 + 64..c0 + 68].copy_from_slice(&1u32.to_le_bytes());
        let s0 = c0 + 72;
        bin[s0..s0 + 6].copy_from_slice(b"__text");
        bin[s0 + 16..s0 + 22].copy_from_slice(b"__TEXT");
        bin[s0 + 32..s0 + 40].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
        bin[s0 + 40..s0 + 48].copy_from_slice(&4u64.to_le_bytes());
        bin[s0 + 48..s0 + 52].copy_from_slice(&0x1000u32.to_le_bytes());
        bin[s0 + 52..s0 + 56].copy_from_slice(&2u32.to_le_bytes());
        bin[s0 + 64..s0 + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes());
        bin[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes()); // arm64 `ret`

        // LC_SEGMENT_64 __LINKEDIT
        let c1 = 184usize;
        bin[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        bin[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        bin[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        bin[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        bin[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        bin[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        bin[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

        let out = dir.join("small_test_arm64.macho");
        fs::write(&out, &bin).unwrap();
        out
    }

    #[test]
    fn xray_does_not_swallow_analysis_error_when_emit_order_file_succeeds() {
        let td = tempfile::tempdir().unwrap();
        let exe = small_test_macho_path(td.path());
        let out_order = td.path().join("startup.order");
        let missing_linkmap = td.path().join("does-not-exist.linkmap");

        let err = run_xray_cmd(
            XrayArgs {
                target: exe,
                linkmap: Some(missing_linkmap),
                emit_order_file: Some(out_order.clone()),
                ..Default::default()
            },
            Output::new(false),
        )
        .expect_err(
            "G12: xray must not return Ok(()) when target analysis fails after writing order file",
        );
        assert!(out_order.is_file(), "order file should have been written");
        assert!(
            format!("{err:#}").contains("xray target analysis failed"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn order_verify_unavailable_sets_ok_false_and_cli_fails_closed() {
        let td = tempfile::tempdir().unwrap();
        let exe = small_test_macho_path(td.path());
        let make_sim_app = |name: &str| {
            let app = td.path().join(name);
            fs::create_dir_all(&app).unwrap();
            let mut info = plist::Dictionary::new();
            info.insert(
                "CFBundleExecutable".into(),
                plist::Value::String("demo".into()),
            );
            info.insert(
                "CFBundleIdentifier".into(),
                plist::Value::String("io.xcloom.demo".into()),
            );
            plist::Value::Dictionary(info)
                .write_xml_nosync(app.join("Info.plist"))
                .unwrap();
            fs::copy(&exe, app.join("demo")).unwrap();
            app
        };
        let base_app = make_sim_app("Base.app");
        let ordered_app = make_sim_app("Ordered.app");
        let order_file = td.path().join("startup.order");
        fs::write(&order_file, "_main\n").unwrap();

        let (val, _md) = execute_order_verify_value(&OrderVerifyCliRequest {
            app: Some(base_app.clone()),
            ordered_app: Some(ordered_app.clone()),
            order_file: Some(order_file.clone()),
            linkmap: None,
            rounds: 1,
            udid: None,
            out_md: None,
        })
        .expect("static simulator bundle verify returns unavailable report");
        assert_eq!(val["status"], json!("unavailable"));
        assert_eq!(
            val["ok"],
            json!(false),
            "G13: unavailable verify status must set ok=false: {val}"
        );

        let err = run_order_profile_entry(
            OrderProfileArgs {
                binary: None,
                trace_offsets: None,
                emit_probe: None,
                print_flags: false,
                sample: None,
                sample_file: None,
                duration_secs: 1.0,
                out: None,
                verify: true,
                app: Some(base_app),
                ordered_app: Some(ordered_app),
                linkmap: None,
                order_file: Some(order_file),
                rounds: 1,
                udid: None,
                out_md: None,
                json: false,
            },
            Output::new(false),
        )
        .expect_err("G13: order-profile --verify must exit non-zero on unavailable status");
        assert!(
            format!("{err:#}").contains("status=unavailable"),
            "unexpected error: {err:#}"
        );
    }

    #[test]
    fn car_compile_cli_wires_alternate_app_icons_and_include_all_flag() {
        let td = tempfile::tempdir().unwrap();
        let xcassets = td.path().join("Assets.xcassets");
        // Every size the iOS compiler renders (60x60 @2x/@3x, 76x76@2x, 1024x1024) has its own
        // image, as in an Xcode "All Sizes" icon set, so nothing is resampled up to 1024 px.
        let make_icon_set = |name: &str, rgb: [u8; 3]| {
            let dir = xcassets.join(format!("{name}.appiconset"));
            fs::create_dir_all(&dir).unwrap();
            let mut images = Vec::new();
            for (px, size, scale) in [
                (120u32, "60x60", "2x"),
                (180, "60x60", "3x"),
                (152, "76x76", "2x"),
                (1024, "1024x1024", "1x"),
            ] {
                let rgba = [rgb[0], rgb[1], rgb[2], 255].repeat((px * px) as usize);
                let frame = xcloom_sandbox::RgbaFrame::new(px, px, rgba).unwrap();
                let png = xcloom_sandbox::encode_rgba_to_png(&frame).unwrap();
                let filename = format!("icon{px}.png");
                fs::write(dir.join(&filename), png).unwrap();
                images.push(json!({
                    "filename": filename,
                    "idiom": "universal",
                    "platform": "ios",
                    "scale": scale,
                    "size": size,
                }));
            }
            fs::write(
                dir.join("Contents.json"),
                json!({"images": images, "info": {"author": "xcode", "version": 1}}).to_string(),
            )
            .unwrap();
        };
        make_icon_set("AppIcon", [20, 40, 200]);
        make_icon_set("DarkIcon", [10, 10, 10]);
        make_icon_set("GoldIcon", [230, 190, 40]);

        // Explicit --alternate-app-icon registers only DarkIcon (not GoldIcon) in CFBundleAlternateIcons.
        let out_one = td.path().join("out_one");
        let res_one = execute_car_compile(
            std::slice::from_ref(&xcassets),
            &out_one,
            "iphoneos".to_string(),
            Some("AppIcon".to_string()),
            false,
            &["DarkIcon".to_string()],
            "17.0".to_string(),
            false,
        )
        .expect("car compile --alternate-app-icon must succeed");
        let alt_one = res_one
            .partial_info_plist
            .get("CFBundleIcons")
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("CFBundleAlternateIcons"))
            .and_then(|v| v.as_dictionary())
            .expect("CFBundleAlternateIcons must be emitted for --alternate-app-icon");
        assert!(alt_one.contains_key("DarkIcon"), "alt_one={alt_one:?}");
        assert!(!alt_one.contains_key("GoldIcon"), "alt_one={alt_one:?}");
        assert!(out_one.join("Assets.car").is_file());

        // --include-all-app-icons registers every alternate icon set in CFBundleAlternateIcons.
        let out_all = td.path().join("out_all");
        let res_all = execute_car_compile(
            std::slice::from_ref(&xcassets),
            &out_all,
            "iphoneos".to_string(),
            Some("AppIcon".to_string()),
            true,
            &[],
            "17.0".to_string(),
            false,
        )
        .expect("car compile --include-all-app-icons must succeed");
        let alt_all = res_all
            .partial_info_plist
            .get("CFBundleIcons")
            .and_then(|v| v.as_dictionary())
            .and_then(|d| d.get("CFBundleAlternateIcons"))
            .and_then(|v| v.as_dictionary())
            .expect("CFBundleAlternateIcons must be emitted for --include-all-app-icons");
        assert!(alt_all.contains_key("DarkIcon"), "alt_all={alt_all:?}");
        assert!(alt_all.contains_key("GoldIcon"), "alt_all={alt_all:?}");

        // run_car_sub rejects an unknown --alternate-app-icon through the CLI path.
        let missing_err = run_car_sub(
            CarSub::Compile {
                xcassets: vec![xcassets],
                out: td.path().join("out_bad"),
                platform: "iphoneos".to_string(),
                app_icon: Some("AppIcon".to_string()),
                include_all_app_icons: false,
                alternate_app_icons: vec!["NoSuchIcon".to_string()],
                min_deployment_target: "17.0".to_string(),
                allow_unsupported: false,
                json: false,
            },
            Output::new(false),
        )
        .expect_err("unknown --alternate-app-icon must fail explicitly");
        assert!(
            format!("{missing_err:#}").contains("NoSuchIcon"),
            "unexpected error: {missing_err:#}"
        );
    }
}
