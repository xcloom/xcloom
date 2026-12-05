//! Simulator / hot-reload Debug builds versus App Store rules: automatic precheck selection, the
//! `XCLOOM-252-SYM` Swift dynamic-replacement boundary, and the collapsed human report.

use super::guideline_252::swift_dynamic_replacement_symbol;
use super::render::readable_swift_name;
use super::tests::{make_valid_appstore_app, pack_apple_ver, write_exec_file};
use super::*;
use xcloom_core::macho::{PLATFORM_IOS, PLATFORM_IOSSIMULATOR};

/// Chain entries `-enable-implicit-dynamic` emits (copied from a real hot-reload Debug build of
/// `tests/fixtures/bench-showcase`).
const TX_SYMBOLS: &[&str] = &[
    "_$s13BenchShowcase0aB3AppV4bodyQrvgTX",
    "_$s13BenchShowcase0aB3AppVACycfCTX",
    "_$s13BenchShowcase0aB5LogicO15normalizedTitleyS2SFZTX",
    "_$s13BenchShowcase0B13SummaryIntentV9itemCountSivgTX",
];

/// arm64 `MH_EXECUTE` with `LC_BUILD_VERSION` for `platform`, a `__DATA,__data` section, and an
/// `LC_SYMTAB` defining each of `syms` in that section (as the Swift compiler places `TX` entries).
fn macho_with_data_symbols(platform: u32, syms: &[&str]) -> Vec<u8> {
    const DATA_OFF: usize = 0x4000;
    const SYM_OFF: usize = 0x5000;
    const STR_OFF: usize = 0x6000;
    let mut m = vec![0u8; 0x8000];
    let put32 =
        |m: &mut Vec<u8>, off: usize, v: u32| m[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let put64 =
        |m: &mut Vec<u8>, off: usize, v: u64| m[off..off + 8].copy_from_slice(&v.to_le_bytes());
    let name16 =
        |m: &mut Vec<u8>, off: usize, n: &str| m[off..off + n.len()].copy_from_slice(n.as_bytes());

    // mach_header_64: 4 load commands, 72 + 152 + 24 + 24 bytes.
    put32(&mut m, 0, 0xFEED_FACF);
    put32(&mut m, 4, 0x0100_000C);
    put32(&mut m, 12, 2);
    put32(&mut m, 16, 4);
    put32(&mut m, 20, 72 + 152 + 24 + 24);
    put32(&mut m, 24, 0x0020_0085);

    // LC_SEGMENT_64 __TEXT, no sections.
    let mut c = 32;
    put32(&mut m, c, 0x19);
    put32(&mut m, c + 4, 72);
    name16(&mut m, c + 8, "__TEXT");
    put64(&mut m, c + 24, 0x1_0000_0000);
    put64(&mut m, c + 32, DATA_OFF as u64);
    put64(&mut m, c + 48, DATA_OFF as u64);
    put32(&mut m, c + 56, 5);
    put32(&mut m, c + 60, 5);

    // LC_SEGMENT_64 __DATA with section 1 = __data.
    c += 72;
    put32(&mut m, c, 0x19);
    put32(&mut m, c + 4, 152);
    name16(&mut m, c + 8, "__DATA");
    put64(&mut m, c + 24, 0x1_0000_4000);
    put64(&mut m, c + 32, 0x4000);
    put64(&mut m, c + 40, DATA_OFF as u64);
    put64(&mut m, c + 48, 0x1000);
    put32(&mut m, c + 56, 3);
    put32(&mut m, c + 60, 3);
    put32(&mut m, c + 64, 1);
    let s = c + 72;
    name16(&mut m, s, "__data");
    name16(&mut m, s + 16, "__DATA");
    put64(&mut m, s + 32, 0x1_0000_4000);
    put64(&mut m, s + 40, 0x100);
    put32(&mut m, s + 48, DATA_OFF as u32);

    // LC_SYMTAB: external symbols defined in section 1.
    c += 152;
    let mut strtab = vec![0u8];
    for (i, sym) in syms.iter().enumerate() {
        let p = SYM_OFF + i * 16;
        put32(&mut m, p, strtab.len() as u32);
        m[p + 4] = 0x0f;
        m[p + 5] = 1;
        put64(&mut m, p + 8, 0x1_0000_4000 + 8 * i as u64);
        strtab.extend_from_slice(sym.as_bytes());
        strtab.push(0);
    }
    m[STR_OFF..STR_OFF + strtab.len()].copy_from_slice(&strtab);
    put32(&mut m, c, 0x02);
    put32(&mut m, c + 4, 24);
    put32(&mut m, c + 8, SYM_OFF as u32);
    put32(&mut m, c + 12, syms.len() as u32);
    put32(&mut m, c + 16, STR_OFF as u32);
    put32(&mut m, c + 20, strtab.len() as u32);

    // LC_BUILD_VERSION.
    c += 24;
    put32(&mut m, c, 0x32);
    put32(&mut m, c + 4, 24);
    put32(&mut m, c + 8, platform);
    put32(&mut m, c + 12, pack_apple_ver(18, 0, 0));
    put32(&mut m, c + 16, pack_apple_ver(18, 5, 0));
    m
}

fn app_with_executable(dir: &Path, name: &str, platform: u32, syms: &[&str]) -> PathBuf {
    let app = make_valid_appstore_app(dir, name);
    write_exec_file(
        &app.join("ValidApp"),
        &macho_with_data_symbols(platform, syms),
    );
    app
}

fn auto() -> PreflightOptions {
    PreflightOptions {
        auto_simulator_precheck: true,
        ..Default::default()
    }
}

fn dynamic_replacement_issues(rep: &PreflightReport) -> Vec<&PreflightIssue> {
    rep.issues
        .iter()
        .filter(|i| swift_dynamic_replacement_symbol(i).is_some())
        .collect()
}

fn lines_with<'a>(text: &'a str, needle: &str) -> Vec<&'a str> {
    text.lines().filter(|l| l.contains(needle)).collect()
}

#[test]
fn hot_reload_simulator_build_runs_precheck_automatically_with_no_errors() {
    let td = tempfile::tempdir().unwrap();
    let app = app_with_executable(td.path(), "HotSim", PLATFORM_IOSSIMULATOR, TX_SYMBOLS);

    let rep = preflight_artifact_with_options(&app, "app-store", auto()).unwrap();
    assert!(rep.simulator_build && rep.simulator_precheck && rep.simulator_precheck_auto);
    assert!(rep.ok, "{:?}", rep.issues);
    assert_eq!(rep.summary.errors, 0, "{:?}", rep.issues);
    let dyn_issues = dynamic_replacement_issues(&rep);
    assert_eq!(dyn_issues.len(), TX_SYMBOLS.len(), "JSON keeps every entry");
    assert!(dyn_issues.iter().all(|i| i.severity == SEVERITY_DEFERRED));

    // The explicit `--simulator-precheck` defers them the same way.
    let explicit = PreflightOptions {
        simulator_precheck: true,
        ..Default::default()
    };
    let pre = preflight_artifact_with_options(&app, "app-store", explicit).unwrap();
    assert!(pre.ok && !pre.simulator_precheck_auto, "{:?}", pre.issues);
    assert_eq!(pre.summary.errors, 0);

    let human = format_preflight_human(&rep);
    let first = human.lines().next().unwrap();
    assert!(
        first.starts_with("preflight passed (simulator precheck): "),
        "{first}"
    );
    assert!(!first.contains("fail"), "{first}");
    let deferred_lines = lines_with(&human, "[DEFERRED]").len();
    assert!(
        first.contains(&format!(
            "{deferred_lines} deferred to the Release archive ({} findings)",
            rep.summary.deferred
        )),
        "{first}"
    );
    assert_eq!(lines_with(&human, "XCLOOM-252-SYM").len(), 1, "{human}");
    assert_eq!(lines_with(&human, "[ERROR]").len(), 0, "{human}");
    assert!(
        human.contains("4 Swift dynamic-replacement entries (e.g. "),
        "{human}"
    );
    assert!(human.contains("note: this is a simulator build, so the simulator precheck ran"));
    assert!(human.contains("`xcloom archive`"), "{human}");
}

#[test]
fn device_build_keeps_dynamic_replacement_entries_as_app_store_errors() {
    let td = tempfile::tempdir().unwrap();
    let app = app_with_executable(td.path(), "DeviceDyn", PLATFORM_IOS, TX_SYMBOLS);

    // Auto mode never applies to a device build: the 2.5.2 scan stays a hard error.
    let rep = preflight_artifact_with_options(&app, "app-store", auto()).unwrap();
    assert!(!rep.simulator_build && !rep.simulator_precheck && !rep.simulator_precheck_auto);
    assert!(!rep.ok);
    let dyn_issues = dynamic_replacement_issues(&rep);
    assert_eq!(dyn_issues.len(), TX_SYMBOLS.len(), "{:?}", rep.issues);
    assert!(dyn_issues.iter().all(|i| i.severity == "error"));

    // The App Store gates use the default options and see the same errors.
    let gate = preflight_artifact(&app, "app-store").unwrap();
    assert_eq!(dynamic_replacement_issues(&gate).len(), TX_SYMBOLS.len());
    assert!(require_appstore_preflight_ok(&gate).is_err());

    let human = format_preflight_human(&rep);
    assert!(
        human.starts_with("preflight failed (app-store rules): "),
        "{human}"
    );
    assert!(
        human.contains("remove `dynamic` from shipped code"),
        "a device build gets the Release-build advice: {human}"
    );
}

#[test]
fn explicit_app_store_method_on_a_simulator_build_keeps_errors_but_collapses_them() {
    let td = tempfile::tempdir().unwrap();
    let app = app_with_executable(td.path(), "ForcedSim", PLATFORM_IOSSIMULATOR, TX_SYMBOLS);

    // `--method app-store` given: no automatic precheck, nothing weakened.
    let rep =
        preflight_artifact_with_options(&app, "app-store", PreflightOptions::default()).unwrap();
    assert!(rep.simulator_build && !rep.simulator_precheck);
    assert!(!rep.ok);
    assert!(dynamic_replacement_issues(&rep)
        .iter()
        .all(|i| i.severity == "error"));
    let json = serde_json::to_value(&rep).unwrap();
    assert_eq!(json["simulator_build"], true);
    assert!(json.get("simulator_precheck_auto").is_none());

    let human = format_preflight_human(&rep);
    let first = human.lines().next().unwrap();
    assert!(
        first.starts_with("preflight failed (app-store rules): "),
        "{first}"
    );
    assert!(first.contains("block App Store upload"), "{first}");
    let sym_lines = lines_with(&human, "XCLOOM-252-SYM");
    assert_eq!(sym_lines.len(), 1, "{human}");
    assert!(
        sym_lines[0].starts_with("  [ERROR] XCLOOM-252-SYM: 4 Swift dynamic-replacement entries")
    );
    assert!(sym_lines[0].contains("this is a Debug simulator build"));
    assert!(sym_lines[0].contains("--verbose lists all"));
    assert!(
        human.contains("drop `--method` for the simulator precheck"),
        "{human}"
    );
    // Each problem is one line: the verdict counts the collapsed group once.
    let error_lines = lines_with(&human, "[ERROR]").len();
    assert!(
        first.contains(&format!(
            "{error_lines} problems ({} findings)",
            rep.summary.errors
        )),
        "{first}"
    );

    let verbose = format_preflight_human_with(&rep, true);
    assert_eq!(
        lines_with(&verbose, "XCLOOM-252-SYM").len(),
        TX_SYMBOLS.len(),
        "{verbose}"
    );
}

#[test]
fn dynamic_replacement_symbol_is_read_only_from_chain_entry_findings() {
    let chain = PreflightIssue {
        code: "XCLOOM-252-SYM".into(),
        severity: "error".into(),
        message: "'A.app/A' (swift_implicit_dynamic) [arm64] Swift dynamic-replacement chain entry '_$s1A3FooVTX' in __DATA,__data; emitted for every function".into(),
    };
    assert_eq!(
        swift_dynamic_replacement_symbol(&chain),
        Some("_$s1A3FooVTX")
    );
    assert!(is_device_archive_only_issue(&chain));

    let hot_symbol = PreflightIssue {
        message: "'A.app/A' (symtab_hot_symbol) [arm64] LC_SYMTAB contains XCLoom development-time runtime/probe symbol '_xcloom_hot_rebind_macho'".into(),
        ..chain.clone()
    };
    assert_eq!(swift_dynamic_replacement_symbol(&hot_symbol), None);
    assert!(!is_device_archive_only_issue(&hot_symbol));

    let other_code = PreflightIssue {
        code: "XCLOOM-252-DYLIB".into(),
        ..chain
    };
    assert_eq!(swift_dynamic_replacement_symbol(&other_code), None);
}

#[test]
fn collapsed_line_names_swift_declarations_not_mangled_symbols() {
    assert_eq!(
        readable_swift_name("_$s13BenchShowcase0aB3AppV4bodyQrvgTX"),
        "BenchShowcaseApp.body.getter"
    );
    assert_eq!(readable_swift_name("_not_swift"), "_not_swift");
}
