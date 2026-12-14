use super::*;

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn real_swiftc_sanitizer_coverage_trace_relinks_functions_ahead_of_cold_code() {
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let probe_c = tmp.path().join("xcloom_order_probe.c");
    let probe_o = tmp.path().join("xcloom_order_probe.o");
    let app_swift = tmp.path().join("OrderTarget.swift");
    let traced_bin = tmp.path().join("OrderTargetTraced");
    let trace_out = tmp.path().join("startup.trace");
    let order_path = tmp.path().join("startup.order");
    let optimized_bin = tmp.path().join("OrderTargetOrdered");

    write_order_probe_c(&probe_c).unwrap();
    let flags = sanitizer_coverage_build_flags();
    assert_eq!(flags.probe_env_var, "XCLOOM_ORDER_OUT");

    // Place `coldUnusedHelper` FIRST in source so default compilation puts it BEFORE the hot functions!
    let swift_src = r#"
@inline(never)
func coldUnusedHelper(_ x: Int) -> Int {
    var acc = x
    for i in 1...16 {
        acc = (acc &* 31) &+ i
    }
    return acc
}

@inline(never)
private func stepThreeRender(_ val: Int) -> Int {
    return val + 300
}

@inline(never)
func stepTwoFetch<T: BinaryInteger>(_ seed: T) -> Int {
    return stepThreeRender(Int(seed) + 20)
}

@inline(never)
func stepOneBoot() -> Int {
    return stepTwoFetch(1)
}

let res = stepOneBoot()
if CommandLine.arguments.contains("--never-run-cold") {
    print(coldUnusedHelper(res))
}
"#;
    fs::write(&app_swift, swift_src).unwrap();

    // 1. Compile C probe
    let st_c = Command::new("/usr/bin/clang")
        .args(["-c", "-O2"])
        .arg(&probe_c)
        .arg("-o")
        .arg(&probe_o)
        .status()
        .expect("running clang");
    assert!(st_c.success(), "clang probe compile failed");

    // 2. Compile Swift binary with `-module-name OrderTarget -sanitize=fuzzer-no-link -sanitize-coverage=func` + `probe.o`
    let st_sw = Command::new("/usr/bin/swiftc")
        .args(["-module-name", "OrderTarget"])
        .args(&flags.swiftc_flags)
        .arg("-Onone")
        .arg(&app_swift)
        .arg(&probe_o)
        .arg("-o")
        .arg(&traced_bin)
        .status()
        .expect("running swiftc instrumented");
    assert!(st_sw.success(), "swiftc instrumented build failed");

    // 3. Execute instrumented binary to record chronological PC trace!
    let st_run = Command::new(&traced_bin)
        .env("XCLOOM_ORDER_OUT", &trace_out)
        .status()
        .expect("running instrumented binary");
    assert!(st_run.success(), "instrumented run failed");

    let raw_trace = fs::read_to_string(&trace_out).expect("reading XCLOOM_ORDER_OUT");
    let report = resolve_raw_pc_trace(&traced_bin, &raw_trace).unwrap();
    assert!(
        report.hot_symbol_count >= 4,
        "expected >=4 traced symbols, got: {:?}",
        report.ordered_symbols
    );
    let (before, after) = (
        report.hot_functions_before_pages.unwrap(),
        report.hot_functions_after_pages.unwrap(),
    );
    assert!(after <= before);
    assert!(after >= 1);

    // Verify chronological execution order: stepOneBoot -> stepTwoFetch -> stepThreeRender, and coldUnusedHelper NOT in hot trace!
    let find_pos = |needle: &str| -> Option<usize> {
        report
            .ordered_symbols
            .iter()
            .position(|s| s.contains(needle))
    };
    let p1 = find_pos("stepOneBoot").expect("missing stepOneBoot in traced symbols");
    let p2 = find_pos("stepTwoFetch").expect("missing generic stepTwoFetch in traced symbols");
    let p3 =
        find_pos("stepThreeRender").expect("missing private stepThreeRender in traced symbols");
    assert!(
        p1 < p2 && p2 < p3,
        "expected chronological order p1 < p2 < p3, got {p1}, {p2}, {p3}: {:?}",
        report.ordered_symbols
    );
    assert!(
        find_pos("coldUnusedHelper").is_none(),
        "coldUnusedHelper was never executed and must not appear in hot trace"
    );

    fs::write(&order_path, &report.order_file_text).unwrap();

    // 4. Relink production Swift binary (without sanitizer overhead) using `-Xlinker -order_file`!
    let st_relink = Command::new("/usr/bin/swiftc")
        .args(["-module-name", "OrderTarget", "-Onone"])
        .arg(&app_swift)
        .args(["-Xlinker", "-order_file", "-Xlinker"])
        .arg(&order_path)
        .arg("-o")
        .arg(&optimized_bin)
        .status()
        .expect("relinking with -order_file");
    assert!(st_relink.success(), "swiftc -order_file relink failed");

    // 5. Verify via `nm -n` (numeric address sort) that `stepOneBoot`, `stepTwoFetch`, and `stepThreeRender`
    //    are physically packed BEFORE `coldUnusedHelper` in `__TEXT,__text`!
    let nm_out = Command::new("/usr/bin/nm")
        .arg("-n")
        .arg(&optimized_bin)
        .output()
        .expect("running nm -n");
    assert!(nm_out.status.success());
    let nm_txt = String::from_utf8_lossy(&nm_out.stdout);
    let nm_lines: Vec<&str> = nm_txt.lines().collect();
    let nm_idx = |needle: &str| -> usize {
        nm_lines
            .iter()
            .position(|l| l.contains(" t ") || l.contains(" T "))
            .and_then(|_| {
                nm_lines
                    .iter()
                    .position(|l| (l.contains(" t ") || l.contains(" T ")) && l.contains(needle))
            })
            .unwrap_or_else(|| panic!("symbol `{needle}` not found in nm -n:\n{nm_txt}"))
    };

    let addr_idx_1 = nm_idx("stepOneBoot");
    let addr_idx_2 = nm_idx("stepTwoFetch");
    let addr_idx_3 = nm_idx("stepThreeRender");
    let addr_idx_cold = nm_idx("coldUnusedHelper");

    assert!(
            addr_idx_1 < addr_idx_2 && addr_idx_2 < addr_idx_3 && addr_idx_3 < addr_idx_cold,
            "expected hot functions packed ahead of coldUnusedHelper in Mach-O __text! indices=({addr_idx_1}, {addr_idx_2}, {addr_idx_3}) vs cold={addr_idx_cold}\n{nm_txt}"
        );
}

#[test]
fn sample_parser_computes_16kb_page_footprint_reduction_cross_platform() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_path = tmp.path().join("ScatteredApp");

    // Build a Mach-O with 4 small 128-byte hot functions scattered across 4 distinct 16 KB pages (`0x4000` stride)!
    // Total hot code = 512 bytes -> 4 pages before ordering, 1 single 16 KB page after ordering!
    let p16 = |s: &str| -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..s.len().min(16)].copy_from_slice(&s.as_bytes()[..s.len().min(16)]);
        b
    };

    let code_foff: usize = 0x1000;
    let code_len: usize = 0x1_4000; // 80 KB `__TEXT,__text`
    let text_base: u64 = 0x1_0000_0000;
    let code_vm = text_base + code_foff as u64;

    let syms: &[(u64, &str)] = &[
        (code_vm, "_coldPage0"),
        (code_vm + 0x0080, "_hotStepA"), // Page 0 (`0x100001080`)
        (code_vm + 0x0100, "_coldGap0"),
        (code_vm + 0x4080, "_hotStepB"), // Page 1 (`0x100005080`)
        (code_vm + 0x4100, "_coldGap1"),
        (code_vm + 0x8080, "_hotStepC"), // Page 2 (`0x100009080`)
        (code_vm + 0x8100, "_coldGap2"),
        (code_vm + 0xC080, "_hotStepD"), // Page 3 (`0x10000D080`)
        (code_vm + 0xC100, "_coldTail"),
    ];

    let mut strtab = vec![0u8];
    let mut nlist = Vec::new();
    for &(addr, name) in syms {
        let sx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        nlist.extend_from_slice(&sx.to_le_bytes());
        nlist.push(0x0e); // local non-external symbol!
        nlist.push(1);
        nlist.extend_from_slice(&0u16.to_le_bytes());
        nlist.extend_from_slice(&addr.to_le_bytes());
    }

    let symoff = code_foff + code_len;
    let stroff = symoff + nlist.len();
    let total_len = stroff + strtab.len();

    let mut macho = Vec::with_capacity(total_len);
    macho.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho.extend_from_slice(&0x0100_000cu32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&2u32.to_le_bytes());
    macho.extend_from_slice(&3u32.to_le_bytes()); // LC_UUID + LC_SEGMENT_64 + LC_SYMTAB
    macho.extend_from_slice(&(24u32 + 152 + 24).to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    macho.extend_from_slice(&LC_UUID.to_le_bytes());
    macho.extend_from_slice(&24u32.to_le_bytes());
    macho.extend_from_slice(&[0x77; 16]);

    macho.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
    macho.extend_from_slice(&152u32.to_le_bytes());
    macho.extend_from_slice(&p16("__TEXT"));
    macho.extend_from_slice(&text_base.to_le_bytes());
    macho.extend_from_slice(&0x2_0000u64.to_le_bytes());
    macho.extend_from_slice(&0u64.to_le_bytes());
    macho.extend_from_slice(&(total_len as u64).to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&1u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    macho.extend_from_slice(&p16("__text"));
    macho.extend_from_slice(&p16("__TEXT"));
    macho.extend_from_slice(&code_vm.to_le_bytes());
    macho.extend_from_slice(&(code_len as u64).to_le_bytes());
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

    macho.resize(code_foff, 0);
    macho.resize(symoff, 0xC0);
    macho.extend_from_slice(&nlist);
    macho.extend_from_slice(&strtab);
    fs::write(&bin_path, &macho).unwrap();

    // Runtime ASLR load base = `0x104000000`
    let sample_txt = "\
Call graph:
    250 Thread_101   DispatchQueue_1: com.apple.main-thread  (serial)
    + 250 start  (in dyld) + 2476  [0x190001000]
    +   250 ???  (in ScatteredApp)  load address 0x104000000 + 0x1090  [0x104001090]
    +     250 ???  (in ScatteredApp)  load address 0x104000000 + 0x5094  [0x104005094]
    +       250 ???  (in ScatteredApp)  load address 0x104000000 + 0x9098  [0x104009098]
    +         250 ???  (in ScatteredApp)  load address 0x104000000 + 0xd09c  [0x10400d09c]

Binary Images:
       0x104000000 -        0x104020000 +ScatteredApp arm64  <77777777777777777777777777777777> /Applications/ScatteredApp
";
    let ctx = SampleContext {
        source: "attached_pid".into(),
        pid: Some(4242),
        duration_secs: Some(1),
        started_at: Some("2026-11-25 10:00:00 +0700".into()),
    };
    let rep = parse_apple_sample_output(&bin_path, sample_txt, ctx.clone()).unwrap();
    assert_eq!(
        rep.ordered_symbols,
        vec!["_hotStepA", "_hotStepB", "_hotStepC", "_hotStepD"]
    );
    assert_eq!(rep.hot_code_bytes, 512);
    // A sample is not a startup trace: no page estimate, a title that says so, and a
    // warning because 4 functions are too few.
    assert_eq!(rep.hot_functions_before_pages, None);
    assert_eq!(rep.saved_pages_estimate, None);
    assert_eq!(rep.sample, Some(ctx));
    assert!(rep
        .order_file_text
        .starts_with("# XCLoom X-Ray Sampled Order File"));
    assert!(!rep.order_file_text.contains("Startup"));
    assert!(rep
        .order_file_text
        .contains("attached to running pid 4242; startup had already run"));
    assert!(rep
        .order_file_text
        .contains("sampled 1 s from 2026-11-25 10:00:00 +0700"));
    assert_eq!(rep.warnings.len(), 1);
    assert!(rep.warnings[0].contains("only 4 app function(s)"));
}

#[test]
fn raw_pc_trace_deduplicates_chronological_hits_and_handles_boundary_spanning_functions() {
    let tmp = tempfile::tempdir().unwrap();
    let bin_path = tmp.path().join("BoundaryApp");
    let p16 = |s: &str| -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..s.len().min(16)].copy_from_slice(&s.as_bytes()[..s.len().min(16)]);
        b
    };

    let code_foff: usize = 0x1000;
    let code_len: usize = 0x1_0000;
    let text_base: u64 = 0x1_0000_0000;
    let code_vm = text_base + code_foff as u64;

    // `_spanAcrossPage` starts at `0x100003f80` and ends at `0x100004080` (256B straddling the `0x4000` 16KB page boundary -> 2 pages before ordering!)
    // `_secondHot` is at `0x100008100` (128B on page 2 -> 1 page before ordering; together 384B = 1 single 16KB page after ordering!)
    let syms: &[(u64, &str)] = &[
        (code_vm, "_coldHead"),
        (text_base + 0x3f80, "_spanAcrossPage"),
        (text_base + 0x4080, "_coldMid"),
        (text_base + 0x8100, "_secondHot"),
        (text_base + 0x8180, "_coldEnd"),
    ];

    let mut strtab = vec![0u8];
    let mut nlist = Vec::new();
    for &(addr, name) in syms {
        let sx = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        nlist.extend_from_slice(&sx.to_le_bytes());
        nlist.push(0x0f);
        nlist.push(1);
        nlist.extend_from_slice(&0u16.to_le_bytes());
        nlist.extend_from_slice(&addr.to_le_bytes());
    }
    let symoff = code_foff + code_len;
    let stroff = symoff + nlist.len();
    let total_len = stroff + strtab.len();

    let mut macho = Vec::with_capacity(total_len);
    macho.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
    macho.extend_from_slice(&0x0100_000cu32.to_le_bytes());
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
    macho.extend_from_slice(&0x2_0000u64.to_le_bytes());
    macho.extend_from_slice(&0u64.to_le_bytes());
    macho.extend_from_slice(&(total_len as u64).to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&5u32.to_le_bytes());
    macho.extend_from_slice(&1u32.to_le_bytes());
    macho.extend_from_slice(&0u32.to_le_bytes());

    macho.extend_from_slice(&p16("__text"));
    macho.extend_from_slice(&p16("__TEXT"));
    macho.extend_from_slice(&code_vm.to_le_bytes());
    macho.extend_from_slice(&(code_len as u64).to_le_bytes());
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

    macho.resize(symoff, 0x90);
    macho.extend_from_slice(&nlist);
    macho.extend_from_slice(&strtab);
    fs::write(&bin_path, &macho).unwrap();

    // Hit `_secondHot` FIRST (`+0x8110`), then `_spanAcrossPage` (`+0x3f90`), then duplicate `_secondHot` (`+0x8120`) and out-of-range garbage:
    let raw_trace = "# xcloom-sancov-trace v1 count=4\n0x8110\n0x3f90\n0x8120\n0xdeadbeef\n";
    let rep = resolve_raw_pc_trace(&bin_path, raw_trace).unwrap();
    assert_eq!(rep.ordered_symbols, vec!["_secondHot", "_spanAcrossPage"]);
    assert_eq!(rep.hot_code_bytes, 128 + 256);
    assert_eq!(rep.hot_functions_before_pages, Some(3)); // 2 pages for _spanAcrossPage + 1 page for _secondHot
    assert_eq!(rep.hot_functions_after_pages, Some(1));
    assert_eq!(rep.saved_pages_estimate, Some(2));
}

use proptest::prelude::*;
proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_16kb_page_packing_never_increases_page_footprint(
        fn_sizes_words in proptest::collection::vec(1u32..512u32, 1..20),
        cold_gaps_pages in proptest::collection::vec(0u32..3u32, 1..20)
    ) {
        let mut spans = Vec::new();
        let mut cur_vm = 0x1_0000_1000u64;
        let mut indices = Vec::new();
        for (idx, &words) in fn_sizes_words.iter().enumerate() {
            let sz = (words as u64) * 4;
            let gap = (cold_gaps_pages[idx % cold_gaps_pages.len()] as u64) * 0x4000;
            cur_vm += gap;
            indices.push(spans.len());
            spans.push(ResolvedFuncSpan {
                start_vm: cur_vm,
                end_vm: cur_vm + sz,
                symbols: vec![format!("_hotFn{idx}")],
            });
            cur_vm += sz + 64;
        }
        let table = SliceFuncTable {
            label: "PropApp".into(),
            uuid_norm: "AABB".into(),
            primary_macho_sha256: [0u8; 32],
            cputype: 0x0100_000c,
            cpusubtype: 0,
            text_vmaddr: 0x1_0000_0000,
            text_sect_range: (0x1_0000_1000, cur_vm),
            spans,
            by_clean_name: HashMap::new(),
        };
        let rep = table.build_traced_report("prop", &indices, None);
        let min_pages = rep.hot_code_bytes.div_ceil(16_384) as usize;
        let before = rep.hot_functions_before_pages.unwrap();
        let after = rep.hot_functions_after_pages.unwrap();
        prop_assert!(after >= min_pages);
        prop_assert!(after <= before);
        prop_assert_eq!(rep.saved_pages_estimate, Some(before - after));
    }
}
