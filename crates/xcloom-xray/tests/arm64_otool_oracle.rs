#![cfg(target_os = "macos")]
//! T1 Real Apple Oracle Test for `xcloom-xray`'s `yaxpeax-arm` ARM64 instruction decoder:
//! compiles real arm64 Mach-O binaries via `/usr/bin/clang` and `/usr/bin/xcrun swiftc`,
//! runs Apple's `/usr/bin/otool -tV` (plus `nm -n` for symbol-to-VMAddr resolution),
//! and verifies every direct branch/call (`b`, `bl`, `b.<cond>`, `cbz`, `cbnz`, `tbz`, `tbnz`),
//! `adr`/`adrp` page target, and `adrp + add/ldr/ldrsw/prfm` pair matches Apple's `otool -tV`!

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use xcloom_xray::{
    analyze_macho_reachability, decode_arm64_stream_targets, Arm64DecodedTarget, Arm64TargetKind,
};

const CLANG_BIN: &str = "/usr/bin/clang";
const OTOOL_BIN: &str = "/usr/bin/otool";
const NM_BIN: &str = "/usr/bin/nm";
const XCRUN_BIN: &str = "/usr/bin/xcrun";

fn require_oracle_binaries() {
    for bin in [CLANG_BIN, OTOOL_BIN, NM_BIN, XCRUN_BIN] {
        assert!(
            Path::new(bin).is_file(),
            "required Apple oracle binary missing: {bin} (skipping is forbidden)"
        );
    }
}

fn run_checked(bin: &str, args: &[&str]) -> String {
    let out = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to spawn {bin}: {e}"));
    assert!(
        out.status.success(),
        "{bin} {:?} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Extract the `(__TEXT, __text)` section bytes and starting VMAddr from a 64-bit Mach-O.
fn extract_section_bytes(macho: &[u8], want_seg: &str, want_sect: &str) -> Option<(u64, Vec<u8>)> {
    if macho.len() < 32 {
        return None;
    }
    let magic = u32::from_le_bytes(macho[0..4].try_into().ok()?);
    if magic != 0xfeed_facf {
        return None;
    }
    let ncmds = u32::from_le_bytes(macho[16..20].try_into().ok()?) as usize;
    let mut off = 32usize;
    let cstr = |b: &[u8]| {
        let end = b.iter().position(|&x| x == 0).unwrap_or(b.len());
        String::from_utf8_lossy(&b[..end]).into_owned()
    };
    for _ in 0..ncmds {
        if off + 8 > macho.len() {
            break;
        }
        let cmd = u32::from_le_bytes(macho[off..off + 4].try_into().ok()?);
        let cmdsize = u32::from_le_bytes(macho[off + 4..off + 8].try_into().ok()?) as usize;
        if cmdsize < 8 || off + cmdsize > macho.len() {
            break;
        }
        if cmd == 0x19 && cmdsize >= 72 {
            let nsects = u32::from_le_bytes(macho[off + 64..off + 68].try_into().ok()?) as usize;
            for i in 0..nsects {
                let sp = off + 72 + i * 80;
                if sp + 80 > off + cmdsize {
                    break;
                }
                let sect = cstr(&macho[sp..sp + 16]);
                let seg = cstr(&macho[sp + 16..sp + 32]);
                if seg == want_seg && sect == want_sect {
                    let vm = u64::from_le_bytes(macho[sp + 32..sp + 40].try_into().ok()?);
                    let sz = u64::from_le_bytes(macho[sp + 40..sp + 48].try_into().ok()?) as usize;
                    let foff =
                        u32::from_le_bytes(macho[sp + 48..sp + 52].try_into().ok()?) as usize;
                    let bytes = macho.get(foff..foff.saturating_add(sz))?.to_vec();
                    return Some((vm, bytes));
                }
            }
        }
        off += cmdsize;
    }
    None
}

fn parse_nm_symbols(bin: &Path) -> HashMap<String, u64> {
    let out = run_checked(NM_BIN, &["-n", bin.to_str().unwrap()]);
    let mut map = HashMap::new();
    for line in out.lines() {
        let mut parts = line.split_whitespace();
        let (Some(addr_s), Some(_kind), Some(sym)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if let Ok(addr) = u64::from_str_radix(addr_s, 16) {
            map.entry(sym.to_string()).or_insert(addr);
        }
    }
    map
}

fn parse_hex_u64(tok: &str) -> Option<u64> {
    let clean = tok
        .trim()
        .trim_end_matches(',')
        .trim_start_matches('#')
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    u64::from_str_radix(clean, 16).ok()
}

fn parse_signed_hex_or_dec_i64(tok: &str) -> Option<i64> {
    let s = tok
        .trim()
        .trim_end_matches(',')
        .trim_end_matches(']')
        .trim_start_matches('#');
    if let Some(rest) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
        i64::from_str_radix(rest, 16).ok().map(|v| -v)
    } else if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i64::from_str_radix(rest, 16).ok()
    } else {
        s.parse::<i64>().ok()
    }
}

fn parse_xreg_num(tok: &str) -> Option<usize> {
    let s = tok
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(',')
        .trim_end_matches(']');
    let rest = s.strip_prefix('x')?;
    let n: usize = rest.parse().ok()?;
    (n < 31).then_some(n)
}

#[derive(Debug, Default)]
struct OtoolOracleStats {
    direct_branches_checked: usize,
    direct_calls_checked: usize,
    adrp_pages_checked: usize,
    adrp_add_pairs_checked: usize,
    adrp_mem_pairs_checked: usize,
    adr_checked: usize,
}

/// Differentially compare our `yaxpeax-arm` decoder against Apple's `/usr/bin/otool -tV`
/// across every instruction in `(__TEXT, __text)` of a real arm64 Mach-O binary.
fn verify_binary_against_otool(bin: &Path) -> OtoolOracleStats {
    let raw = fs::read(bin).expect("read compiled Mach-O");
    let (text_vm, text_bytes) =
        extract_section_bytes(&raw, "__TEXT", "__text").expect("Mach-O must have __TEXT,__text");
    let mut syms = parse_nm_symbols(bin);

    let decoded = decode_arm64_stream_targets(&text_bytes, text_vm);
    let mut by_pc: HashMap<u64, Vec<Arm64DecodedTarget>> = HashMap::new();
    for item in decoded {
        by_pc.entry(item.pc).or_default().push(item);
    }

    let otool_out = run_checked(OTOOL_BIN, &["-tV", bin.to_str().unwrap()]);
    let lines: Vec<&str> = otool_out.lines().collect();

    // First pass: capture label lines (`_foo:` followed by `<hex_pc>\t...`) so local labels also resolve.
    for w in lines.windows(2) {
        let l0 = w[0].trim();
        if let Some(label) = l0.strip_suffix(':')
            && let Some(pc_tok) = w[1].split('\t').next()
            && let Ok(pc) = u64::from_str_radix(pc_tok.trim(), 16)
        {
            syms.entry(label.to_string()).or_insert(pc);
        }
    }

    let mut stats = OtoolOracleStats::default();
    let mut otool_reg_page: [Option<u64>; 31] = [None; 31];

    for line in &lines {
        let mut tab_parts = line.split('\t');
        let Some(pc_str) = tab_parts.next() else {
            continue;
        };
        let Ok(pc) = u64::from_str_radix(pc_str.trim(), 16) else {
            continue;
        };
        let Some(mnem_raw) = tab_parts.next() else {
            continue;
        };
        let mnem = mnem_raw.trim().to_ascii_lowercase();
        let rest_full = tab_parts.collect::<Vec<_>>().join("\t");
        let (ops_part, comment_part) = match rest_full.split_once(';') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (rest_full.trim(), None),
        };

        let resolve_otool_target = |tok: &str| -> Option<u64> {
            let t = tok.trim().trim_end_matches(',');
            if t.starts_with("0x") || t.starts_with("0X") {
                parse_hex_u64(t)
            } else {
                syms.get(t).copied()
            }
        };

        let got_at_pc = by_pc.get(&pc).map(Vec::as_slice).unwrap_or(&[]);

        if mnem == "bl" {
            if let Some(expected) = resolve_otool_target(ops_part) {
                assert!(
                    got_at_pc
                        .iter()
                        .any(|t| t.kind == Arm64TargetKind::DirectCall && t.target == expected),
                    "otool mismatch on BL at 0x{pc:x} (`{line}`): expected 0x{expected:x}, got {got_at_pc:?}"
                );
                stats.direct_calls_checked += 1;
            }
            for r in &mut otool_reg_page[0..=18] {
                *r = None;
            }
            otool_reg_page[30] = None;
        } else if mnem == "b" || mnem.starts_with("b.") || mnem.starts_with("bc.") {
            if let Some(expected) = resolve_otool_target(ops_part) {
                assert!(
                    got_at_pc
                        .iter()
                        .any(|t| t.kind == Arm64TargetKind::DirectBranch && t.target == expected),
                    "otool mismatch on {mnem} at 0x{pc:x} (`{line}`): expected 0x{expected:x}, got {got_at_pc:?}"
                );
                stats.direct_branches_checked += 1;
            }
        } else if matches!(mnem.as_str(), "cbz" | "cbnz" | "tbz" | "tbnz") {
            let last_tok = ops_part.split(',').next_back().unwrap_or("");
            if let Some(expected) = resolve_otool_target(last_tok) {
                assert!(
                    got_at_pc
                        .iter()
                        .any(|t| t.kind == Arm64TargetKind::DirectBranch && t.target == expected),
                    "otool mismatch on {mnem} at 0x{pc:x} (`{line}`): expected 0x{expected:x}, got {got_at_pc:?}"
                );
                stats.direct_branches_checked += 1;
            }
        } else if mnem == "adrp" {
            let rd = ops_part.split(',').next().and_then(parse_xreg_num);
            let page_from_comment = comment_part
                .and_then(|c| c.split_whitespace().next())
                .and_then(parse_hex_u64);
            if let Some(expected_page) = page_from_comment {
                assert!(
                    got_at_pc
                        .iter()
                        .any(|t| t.kind == Arm64TargetKind::AdrpPage && t.target == expected_page),
                    "otool mismatch on ADRP at 0x{pc:x} (`{line}`): expected 0x{expected_page:x}, got {got_at_pc:?}"
                );
                if let Some(r) = rd {
                    otool_reg_page[r] = Some(expected_page);
                }
                stats.adrp_pages_checked += 1;
            }
        } else if mnem == "adr" {
            let last_tok = ops_part.split(',').next_back().unwrap_or("").trim();
            let expected_opt = if last_tok.starts_with('#') {
                parse_signed_hex_or_dec_i64(last_tok).map(|off| pc.wrapping_add_signed(off))
            } else {
                resolve_otool_target(last_tok)
            };
            if let Some(expected) = expected_opt {
                assert!(
                    got_at_pc
                        .iter()
                        .any(|t| t.kind == Arm64TargetKind::PcRelAddress && t.target == expected),
                    "otool mismatch on ADR at 0x{pc:x} (`{line}`): expected 0x{expected:x}, got {got_at_pc:?}"
                );
                if let Some(r) = ops_part.split(',').next().and_then(parse_xreg_num) {
                    otool_reg_page[r] = Some(expected);
                }
                stats.adr_checked += 1;
            }
        } else if mnem == "add" {
            let ops: Vec<&str> = ops_part.split(',').map(str::trim).collect();
            let rd = ops.first().and_then(|s| parse_xreg_num(s));
            let rn = ops.get(1).and_then(|s| parse_xreg_num(s));
            let imm = ops.get(2).and_then(|s| parse_signed_hex_or_dec_i64(s));
            let shift12 = ops
                .get(3)
                .is_some_and(|s| s.contains("#12") || s.contains("#0xc"));
            if let (Some(rn_i), Some(imm_v)) = (rn, imm)
                && let Some(base_page) = otool_reg_page[rn_i]
            {
                let off = if shift12 { imm_v << 12 } else { imm_v };
                let expected = base_page.wrapping_add_signed(off);
                assert!(
                        got_at_pc.iter().any(|t| {
                            t.kind == Arm64TargetKind::PcRelAddress && t.target == expected
                        }),
                        "otool mismatch on ADRP+ADD at 0x{pc:x} (`{line}`): expected 0x{expected:x}, got {got_at_pc:?}"
                    );
                if let Some(rd_i) = rd {
                    otool_reg_page[rd_i] = Some(expected);
                }
                stats.adrp_add_pairs_checked += 1;
                continue;
            }
            if let Some(rd_i) = rd {
                otool_reg_page[rd_i] = None;
            }
        } else if matches!(mnem.as_str(), "ldr" | "ldrsw" | "ldur" | "prfm") {
            let ops: Vec<&str> = ops_part.split(',').map(str::trim).collect();
            let rt = ops.first().and_then(|s| parse_xreg_num(s));
            if let Some(bracket_idx) = ops_part.find('[') {
                let inside = ops_part[bracket_idx + 1..].split(']').next().unwrap_or("");
                let mparts: Vec<&str> = inside.split(',').map(str::trim).collect();
                let rn = mparts.first().and_then(|s| parse_xreg_num(s));
                let imm = match mparts.get(1) {
                    None => Some(0i64),
                    Some(tok) if tok.starts_with('#') => parse_signed_hex_or_dec_i64(tok),
                    Some(_) => None,
                };
                if let (Some(rn_i), Some(off)) = (rn, imm)
                    && let Some(base_page) = otool_reg_page[rn_i]
                {
                    let expected = base_page.wrapping_add_signed(off);
                    assert!(
                            got_at_pc.iter().any(|t| {
                                t.kind == Arm64TargetKind::PcRelLoad && t.target == expected
                            }),
                            "otool mismatch on ADRP+{mnem} at 0x{pc:x} (`{line}`): expected 0x{expected:x}, got {got_at_pc:?}"
                        );
                    stats.adrp_mem_pairs_checked += 1;
                }
            }
            if mnem != "prfm"
                && let Some(rt_i) = rt
            {
                otool_reg_page[rt_i] = None;
            }
        } else if matches!(
            mnem.as_str(),
            "blr" | "blraa" | "blrab" | "blraaz" | "blrabz"
        ) {
            for r in &mut otool_reg_page[0..=18] {
                *r = None;
            }
            otool_reg_page[30] = None;
        } else if !matches!(
            mnem.as_str(),
            "str" | "stp" | "strb" | "strh" | "stur" | "cmp" | "cmn" | "tst" | "nop" | "ret"
        ) {
            // Conservatively drop page tracking on any other register-writing instruction.
            if let Some(rd_i) = ops_part.split(',').next().and_then(parse_xreg_num) {
                otool_reg_page[rd_i] = None;
            }
        }
    }

    stats
}

#[test]
fn t1_yaxpeax_arm_matches_apple_otool_tv_on_real_clang_arm64_binary() {
    require_oracle_binaries();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("oracle.c");
    let bin = tmp.path().join("oracle_arm64");

    // Real arm64 C program exercising direct calls, tail calls, conditional branches
    // (B.cond, CBZ, CBNZ, TBZ, TBNZ), ADRP+ADD, ADRP+LDR, ADRP+LDRSW, ADRP+PRFM,
    // ADR (inline asm), indirect call BLR, and __stubs (printf).
    let c_code = r#"
#include <stdint.h>
#include <stdio.h>

static volatile int32_t g_signed_table[8] = { -11, 22, -33, 44, -55, 66, -77, 88 };
static const char g_banner[] = "xcloom-otool-oracle-banner";

__attribute__((noinline))
static int64_t leaf_add(int64_t a, int64_t b) {
    return a + b + (int64_t)g_signed_table[a & 7];
}

__attribute__((noinline))
static int64_t branch_dispatcher(int64_t x) {
    __builtin_prefetch((const void *)g_signed_table, 0, 3);
    if (x == 0) {
        return leaf_add(1, 2);
    }
    if (x & 8) {
        return leaf_add(3, 4);
    }
    if ((x & 16) == 0) {
        return leaf_add(5, 6);
    }
    if (x > 100) {
        return leaf_add(x, 7);
    }
    return (int64_t)g_signed_table[x & 7];
}

__attribute__((noinline))
static int64_t adr_and_indirect(int64_t x) {
    int64_t (*volatile fp)(int64_t, int64_t) = leaf_add;
    const void *local_label = NULL;
    __asm__ volatile("adr %0, 1f\n1:\n" : "=r"(local_label));
    return fp(x, (int64_t)(uintptr_t)local_label & 0xff);
}

__attribute__((used, noinline))
static int64_t truly_dead_oracle_fn(int64_t x) {
    int64_t acc = x;
    for (int i = 0; i < 8; i++) {
        acc = (acc * 13) ^ (int64_t)g_signed_table[i];
    }
    return acc;
}

int main(int argc, char **argv) {
    (void)argv;
    int64_t v = branch_dispatcher(argc) + adr_and_indirect(argc);
    printf("%s:%lld\n", g_banner, (long long)v);
    return 0;
}
"#;
    fs::write(&src, c_code).unwrap();
    run_checked(
        CLANG_BIN,
        &[
            "-O1",
            "-arch",
            "arm64",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ],
    );

    let stats = verify_binary_against_otool(&bin);
    assert!(
        stats.direct_branches_checked >= 3,
        "expected >= 3 direct branches verified against otool -tV, got {stats:?}"
    );
    assert!(
        stats.direct_calls_checked >= 3,
        "expected >= 3 direct BL calls verified against otool -tV, got {stats:?}"
    );
    assert!(
        stats.adrp_pages_checked >= 3,
        "expected >= 3 ADRP page targets verified against otool -tV, got {stats:?}"
    );
    assert!(
        stats.adrp_add_pairs_checked >= 2,
        "expected >= 2 ADRP+ADD pairs verified against otool -tV, got {stats:?}"
    );
    assert!(
        stats.adr_checked >= 1,
        "expected >= 1 ADR target verified against otool -tV, got {stats:?}"
    );

    // Also verify `(__TEXT,__stubs)` decoding against `otool -s __TEXT __stubs -vV`.
    let raw = fs::read(&bin).unwrap();
    if let Some((stubs_vm, stubs_bytes)) = extract_section_bytes(&raw, "__TEXT", "__stubs") {
        let stub_targets = decode_arm64_stream_targets(&stubs_bytes, stubs_vm);
        let otool_stubs = run_checked(
            OTOOL_BIN,
            &["-s", "__TEXT", "__stubs", "-vV", bin.to_str().unwrap()],
        );
        let mut stub_adrps_checked = 0usize;
        for line in otool_stubs.lines() {
            let mut parts = line.split('\t');
            let Some(pc_s) = parts.next() else { continue };
            let Ok(pc) = u64::from_str_radix(pc_s.trim(), 16) else {
                continue;
            };
            let Some(mnem) = parts.next() else { continue };
            if mnem.trim() == "adrp" {
                let rest = parts.collect::<Vec<_>>().join("\t");
                if let Some((_, cmt)) = rest.split_once(';')
                    && let Some(expected_page) =
                        cmt.split_whitespace().next().and_then(parse_hex_u64)
                {
                    assert!(
                            stub_targets.iter().any(|t| {
                                t.pc == pc
                                    && t.kind == Arm64TargetKind::AdrpPage
                                    && t.target == expected_page
                            }),
                            "__stubs ADRP mismatch at 0x{pc:x}: expected 0x{expected_page:x}, got {stub_targets:?}"
                        );
                    stub_adrps_checked += 1;
                }
            }
        }
        assert!(
            stub_adrps_checked >= 1,
            "expected >= 1 __stubs ADRP verified against otool, got 0"
        );
    }

    // Verify full reachability marks live helpers reachable and `truly_dead_oracle_fn` dead.
    let reach = analyze_macho_reachability(&raw, &HashSet::new(), &HashSet::new())
        .expect("reachability analysis must succeed");
    assert!(
        reach
            .dead_functions
            .iter()
            .any(|f| f.symbol.contains("truly_dead_oracle_fn")),
        "expected truly_dead_oracle_fn in dead_functions: {:?}",
        reach.dead_functions
    );
    assert!(
        !reach.dead_functions.iter().any(|f| {
            f.symbol.contains("leaf_add")
                || f.symbol.contains("branch_dispatcher")
                || f.symbol.contains("adr_and_indirect")
        }),
        "live functions must not be flagged dead: {:?}",
        reach.dead_functions
    );
}

#[test]
fn t1_yaxpeax_arm_matches_apple_otool_tv_on_real_swiftc_arm64_binary() {
    require_oracle_binaries();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("SwiftOracle.swift");
    let bin = tmp.path().join("SwiftOracle");

    let swift_code = r#"
struct Item {
    let title: String
    let value: Int
}

@inline(never)
func computeScore(_ items: [Item], flag: Bool) -> Int {
    var total = 0
    for item in items {
        if flag && item.value > 0 {
            total += item.value * 3
        } else {
            total += item.value
        }
    }
    return total
}

let list = [Item(title: "alpha", value: 7), Item(title: "beta", value: 11)]
print(computeScore(list, flag: CommandLine.argc > 0))
"#;
    fs::write(&src, swift_code).unwrap();
    run_checked(
        XCRUN_BIN,
        &[
            "swiftc",
            "-O",
            "-target",
            "arm64-apple-macos14.0",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ],
    );

    let stats = verify_binary_against_otool(&bin);
    assert!(
        stats.direct_branches_checked >= 5
            && stats.direct_calls_checked >= 5
            && stats.adrp_pages_checked >= 5,
        "expected rich Swift arm64 coverage against otool -tV, got {stats:?}"
    );
}

#[test]
fn t1_yaxpeax_arm_matches_apple_otool_tv_on_real_clang_arm64e_pac_and_auth_stubs() {
    require_oracle_binaries();
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("oracle_arm64e.c");
    let bin = tmp.path().join("oracle_arm64e");

    let c_code = r#"
#include <stdio.h>
__attribute__((noinline)) static int pac_target(int x) { return x * 5 + 3; }
int main(int argc, char **argv) {
    (void)argv;
    int (*volatile fp)(int) = pac_target;
    printf("%d\n", fp(argc));
    return 0;
}
"#;
    fs::write(&src, c_code).unwrap();
    run_checked(
        CLANG_BIN,
        &[
            "-O1",
            "-arch",
            "arm64e",
            src.to_str().unwrap(),
            "-o",
            bin.to_str().unwrap(),
        ],
    );

    let stats = verify_binary_against_otool(&bin);
    assert!(
        stats.direct_calls_checked >= 1
            && stats.adrp_pages_checked >= 2
            && stats.adrp_add_pairs_checked >= 2,
        "expected arm64e PAC coverage against otool -tV, got {stats:?}"
    );

    // Verify `(__TEXT,__auth_stubs)` ADRP+ADD+LDR+BRAA trampoline matches Apple's `otool`.
    let raw = fs::read(&bin).unwrap();
    let (auth_vm, auth_bytes) = extract_section_bytes(&raw, "__TEXT", "__auth_stubs")
        .expect("arm64e binary must contain __TEXT,__auth_stubs");
    let decoded = decode_arm64_stream_targets(&auth_bytes, auth_vm);
    let otool_auth = run_checked(
        OTOOL_BIN,
        &["-s", "__TEXT", "__auth_stubs", "-vV", bin.to_str().unwrap()],
    );
    let mut auth_adrps = 0usize;
    let mut saw_braa = false;
    for line in otool_auth.lines() {
        let mut parts = line.split('\t');
        let Some(pc_s) = parts.next() else { continue };
        let Ok(pc) = u64::from_str_radix(pc_s.trim(), 16) else {
            continue;
        };
        let Some(mnem) = parts.next() else { continue };
        let mnem = mnem.trim();
        if mnem == "adrp" {
            let rest = parts.collect::<Vec<_>>().join("\t");
            if let Some((_, cmt)) = rest.split_once(';')
                && let Some(expected_page) = cmt.split_whitespace().next().and_then(parse_hex_u64)
            {
                assert!(
                        decoded.iter().any(|t| {
                            t.pc == pc
                                && t.kind == Arm64TargetKind::AdrpPage
                                && t.target == expected_page
                        }),
                        "__auth_stubs ADRP mismatch at 0x{pc:x}: expected 0x{expected_page:x}, got {decoded:?}"
                    );
                auth_adrps += 1;
            }
        } else if mnem == "braa" {
            saw_braa = true;
        }
    }
    assert!(
        auth_adrps >= 1 && saw_braa,
        "expected real __auth_stubs ADRP + BRAA verified against otool: auth_adrps={auth_adrps}, saw_braa={saw_braa}\n{otool_auth}"
    );
    assert!(
        decoded.iter().any(|t| t.kind == Arm64TargetKind::PcRelLoad),
        "expected __auth_stubs ADRP+ADD+LDR resolved slot: {decoded:?}"
    );
}
