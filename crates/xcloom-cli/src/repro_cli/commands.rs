//! `slice-sqlite`, `pack`, `unpack`, and repro shim build commands.

use super::*;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_repro::{
    compile_repro_shim_dylib, compile_repro_shim_dylib_for_platform,
    compile_sqlite_trace_dylib_for_platform, materialize_repro_sandbox,
    read_set_from_vfs_trace_json, scrub_json_str_if_valid, seal_capsule, slice_sqlite_database,
    unseal_capsule, write_sandbox_file_nofollow, SqliteReadSet, XCLOOM_REPRO_SHIM_C,
    XCLOOM_SQLITE_TRACE_C,
};
use xcloom_sim::{parse_otool_build_version, verify_ios_simulator_dylib_file, MachOBuildPlatform};

pub(super) fn execute_slice_sqlite(
    source: &Path,
    out: &Path,
    queries: &[String],
    table_rowids: &[String],
    trace_json: Option<&Path>,
) -> Result<Value> {
    let mut read_set = if let Some(trace_path) = trace_json {
        let raw_trace = fs::read_to_string(trace_path)
            .with_context(|| format!("reading --trace-json {}", trace_path.display()))?;
        read_set_from_vfs_trace_json(source, &raw_trace)
            .with_context(|| format!("resolving SQLite trace JSON {}", trace_path.display()))?
    } else {
        SqliteReadSet::new()
    };
    for q in queries {
        if !q.trim().is_empty() {
            read_set.record_query(q.trim());
        }
    }
    for spec in table_rowids {
        let (table, ids_str) = spec.split_once(':').ok_or_else(|| {
            anyhow::anyhow!("invalid --table-rowids '{spec}'; expected table:1,2")
        })?;
        let table = table.trim();
        if table.is_empty() {
            bail!("empty table name in --table-rowids '{spec}'");
        }
        let mut parsed = Vec::new();
        for tok in ids_str.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            let rowid: i64 = tok
                .parse()
                .with_context(|| format!("invalid rowid '{tok}' in --table-rowids '{spec}'"))?;
            parsed.push(rowid);
        }
        read_set.record_rowids(table, parsed);
    }
    if read_set.is_empty() {
        bail!(
            "slice-sqlite requires at least one --query, --table-rowids, or --trace-json selector"
        );
    }

    let slice_report = slice_sqlite_database(source, out, &read_set)?;
    let scrubbed_queries: Vec<String> = read_set
        .recorded_queries
        .iter()
        .map(|q| scrub_json_str_if_valid(q))
        .collect();
    Ok(json!({
        "ok": true,
        "source": source,
        "out": out,
        "trace_json": trace_json,
        "scrubbed_queries": scrubbed_queries,
        "slice_report": slice_report,
    }))
}

pub(super) fn execute_pack(input_dir: &Path, out: &Path, key: &[u8; 32]) -> Result<Value> {
    let payload = load_capsule_payload_from_dir(input_dir)?;
    let sealed = seal_capsule(&payload, key)?;
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating output directory {}", parent.display()))?;
    }
    fs::write(out, &sealed).with_context(|| format!("writing capsule {}", out.display()))?;
    Ok(json!({
        "ok": true,
        "input_dir": input_dir,
        "out": out,
        "capsule_bytes": sealed.len(),
        "sqlite_slice_count": payload.sqlite_slices.len(),
        "network_exchange_count": payload.network_exchanges.len(),
        "breadcrumb_count": payload.ui_breadcrumbs.len(),
        "keychain_shadow_entries": payload.keychain_shadow.entries.len(),
    }))
}

pub(super) fn execute_unpack(
    capsule: &Path,
    out_dir: &Path,
    key: &[u8; 32],
    base_container: Option<&Path>,
) -> Result<Value> {
    let raw =
        fs::read(capsule).with_context(|| format!("reading capsule {}", capsule.display()))?;
    let payload = unseal_capsule(&raw, key)?;
    let sandbox = materialize_repro_sandbox(&payload, base_container, out_dir)?;
    let exchanges_path = write_sandbox_file_nofollow(
        out_dir,
        Path::new("repro/network_exchanges.json"),
        &serde_json::to_vec_pretty(&payload.network_exchanges)?,
    )
    .context("writing repro/network_exchanges.json")?;

    Ok(json!({
        "ok": true,
        "capsule": capsule,
        "out_dir": sandbox.root_dir,
        "used_apfs_clonefile": sandbox.used_apfs_clonefile,
        "sqlite_slice_count": sandbox.sqlite_paths.len(),
        "sqlite_paths": sandbox.sqlite_paths,
        "user_defaults_path": sandbox.user_defaults_path,
        "keychain_shadow_json_path": sandbox.keychain_shadow_json_path,
        "keychain_shadow_tsv_path": sandbox.keychain_shadow_tsv_path,
        "virtual_clock_path": sandbox.virtual_clock_path,
        "breadcrumbs_path": sandbox.breadcrumbs_path,
        "network_exchanges_path": exchanges_path,
        "virtual_clock": sandbox.virtual_clock,
    }))
}

pub(super) fn execute_build_shims(out_dir: &Path) -> Result<Value> {
    if !cfg!(target_os = "macos") {
        bail!("compiling Darwin repro shims requires macOS with Apple clang and libsqlite3");
    }
    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating shim output directory {}", out_dir.display()))?;

    let repro_shim_c = out_dir.join("xcloom_repro_shim.c");
    let sqlite_trace_c = out_dir.join("xcloom_sqlite_trace.c");
    fs::write(&repro_shim_c, XCLOOM_REPRO_SHIM_C)
        .with_context(|| format!("writing {}", repro_shim_c.display()))?;
    fs::write(&sqlite_trace_c, XCLOOM_SQLITE_TRACE_C)
        .with_context(|| format!("writing {}", sqlite_trace_c.display()))?;

    let dylib_path = out_dir.join("libXCLoomReproShim.dylib");
    compile_repro_shim_dylib(&dylib_path)?;

    let trace_dylib = out_dir.join("libXCLoomSqliteTrace.dylib");
    compile_sqlite_trace_dylib_for_platform(&trace_dylib, "macos")?;

    let trace_obj = out_dir.join("xcloom_sqlite_trace.o");
    let out = Command::new("clang")
        .args(["-c", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
        .arg(&trace_obj)
        .arg(&sqlite_trace_c)
        .output()
        .context("invoking clang to compile xcloom_sqlite_trace.c")?;
    if !out.status.success() {
        bail!(
            "clang failed compiling xcloom_sqlite_trace.c (status={}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    Ok(json!({
        "ok": true,
        "out_dir": out_dir,
        "repro_shim_source": repro_shim_c,
        "repro_shim_dylib": dylib_path,
        "sqlite_trace_source": sqlite_trace_c,
        "sqlite_trace_object": trace_obj,
        "sqlite_trace_dylib": trace_dylib,
    }))
}

pub(super) fn validate_build_shim_platform(platform: &str) -> Result<&'static str> {
    match platform.trim().to_ascii_lowercase().as_str() {
        "macos" => Ok("macos"),
        "ios-simulator" => Ok("ios-simulator"),
        "ios-device" | "ios" => bail!(
            "unsupported platform '{}' for `xcloom repro build-shim`: physical iOS device dylib injection is forbidden without dev signing; use `--platform ios-simulator` or `--platform macos`",
            platform.trim()
        ),
        other => bail!(
            "unsupported platform '{other}' for `xcloom repro build-shim`; expected `macos` or `ios-simulator`"
        ),
    }
}

fn resolve_build_shim_paths(
    out: Option<&Path>,
    out_dir: Option<&Path>,
) -> Result<(PathBuf, Option<PathBuf>)> {
    match (out, out_dir) {
        (Some(_), Some(_)) => bail!("pass either `--out` or `--out-dir`, not both"),
        (None, None) => {
            bail!("`xcloom repro build-shim` requires `--out <path.dylib>` or `--out-dir <dir>`")
        }
        (Some(p), None) => {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !name.ends_with(".dylib") {
                bail!(
                    "repro shim output path '{}' must end with `.dylib`",
                    p.display()
                );
            }
            Ok((p.to_path_buf(), None))
        }
        (None, Some(dir)) => {
            let dylib = dir.join("libXCLoomReproShim.dylib");
            let source = dir.join("xcloom_repro_shim.c");
            Ok((dylib, Some(source)))
        }
    }
}

pub(super) fn execute_build_shim(
    platform: &str,
    out: Option<&Path>,
    out_dir: Option<&Path>,
    sqlite_trace_out: Option<&Path>,
) -> Result<Value> {
    let canonical_platform = validate_build_shim_platform(platform)?;
    let (dylib_path, source_opt) = resolve_build_shim_paths(out, out_dir)?;

    if !cfg!(target_os = "macos") {
        bail!(
            "compiling libXCLoomReproShim.dylib for `{canonical_platform}` requires macOS with Apple clang/Xcode"
        );
    }

    if let Some(ref src_path) = source_opt {
        if let Some(parent) = src_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating shim output dir {}", parent.display()))?;
        }
        fs::write(src_path, XCLOOM_REPRO_SHIM_C)
            .with_context(|| format!("writing {}", src_path.display()))?;
    } else if let Some(parent) = dylib_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating shim parent dir {}", parent.display()))?;
    }

    let built_sqlite_trace: Option<PathBuf> = if let Some(trace_out) = sqlite_trace_out {
        let name = trace_out.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if !name.ends_with(".dylib") {
            bail!(
                "sqlite trace output path '{}' must end with `.dylib`",
                trace_out.display()
            );
        }
        Some(compile_sqlite_trace_dylib_for_platform(
            trace_out,
            canonical_platform,
        )?)
    } else {
        None
    };

    match canonical_platform {
        "ios-simulator" => {
            let built = compile_repro_shim_dylib_for_platform(&dylib_path, "ios-simulator")?;
            let ver = verify_ios_simulator_dylib_file(&built)?;
            if let Some(ref trace_dylib) = built_sqlite_trace {
                let _ = verify_ios_simulator_dylib_file(trace_dylib)?;
            }
            let arch = if cfg!(target_arch = "x86_64") {
                "x86_64"
            } else {
                "arm64"
            };
            let target_triple = format!("{arch}-apple-ios17.0-simulator");
            Ok(json!({
                "ok": true,
                "platform": "ios-simulator",
                "macho_platform": ver.platform,
                "macho_platform_id": ver.platform.platform_id(),
                "arch": arch,
                "target_triple": target_triple,
                "minos": ver.minos,
                "sdk_version": ver.sdk,
                "adhoc_signed": true,
                "repro_shim_dylib": built,
                "repro_shim_source": source_opt,
                "sqlite_trace_dylib": built_sqlite_trace,
            }))
        }
        "macos" => {
            let built = compile_repro_shim_dylib(&dylib_path)?;
            let otool_out = Command::new("/usr/bin/otool")
                .arg("-l")
                .arg(&built)
                .output()
                .context("verifying macOS shim Mach-O platform via otool -l")?;
            if !otool_out.status.success() {
                bail!(
                    "otool -l failed on {}: {}",
                    built.display(),
                    String::from_utf8_lossy(&otool_out.stderr).trim()
                );
            }
            let ver = parse_otool_build_version(&String::from_utf8_lossy(&otool_out.stdout))?;
            if ver.platform != MachOBuildPlatform::MacOs {
                bail!(
                    "expected macOS LC_BUILD_VERSION platform 1 (MACOS), found {:?} (id={:?})",
                    ver.platform,
                    ver.platform.platform_id()
                );
            }
            Ok(json!({
                "ok": true,
                "platform": "macos",
                "macho_platform": ver.platform,
                "macho_platform_id": ver.platform.platform_id(),
                "minos": ver.minos,
                "sdk_version": ver.sdk,
                "repro_shim_dylib": built,
                "repro_shim_source": source_opt,
                "sqlite_trace_dylib": built_sqlite_trace,
            }))
        }
        _ => unreachable!(),
    }
}
