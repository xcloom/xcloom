//! Differential regression tests against Apple's `atos -i` for every output path of the
//! symbolicator: one address (`--addr`, `symbolicate_runtime_address` + `display_lines`), a batch
//! (`--addrs`, `DsymIndex::symbolicate_batch_with_image`, the Rayon path) and a synthesised `.ips`
//! crash report (`--crash`, structured `rich_frames` and the text `frames`).
//!
//! Inputs are real `clang` / `swiftc` + `dsymutil` products: C with DWARF 5 (arm64) and DWARF 4
//! (x86_64, whose functions are padded with `nop`s up to 16-byte boundaries), plus optimised Swift.
//! Every address of `__text` is compared frame by frame: resolved or not, function names, file
//! and line of the innermost frame, and the call-site line atos prints for each outer frame.
//! A missing Apple tool fails the test (no skip on macOS).

use super::*;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

const LOAD: u64 = 0x1_0000_0000;

const C_SRC: &str = r#"static volatile int sink;
static inline __attribute__((always_inline)) int leaf_mul(int x) {
    sink = x * 3;
    return sink + 1;
}
static inline __attribute__((always_inline)) int mid_add(int x) {
    int y = leaf_mul(x + 7);
    sink = y;
    return y * 2;
}
static inline __attribute__((always_inline)) int top_wrap(int x) {
    int z = mid_add(x ^ 5);
    sink = z;
    return z - 4;
}
__attribute__((noinline)) int outer_entry(int x) {
    int r = top_wrap(x);
    sink = r;
    return r + top_wrap(r);
}
__attribute__((noinline)) int __dunder_helper(int x) {
    sink = x;
    return x + 3;
}
int __nodbg_helper(int x);
int main(int argc, char **argv) {
    (void)argv;
    return outer_entry(argc) + __dunder_helper(argc) + __nodbg_helper(argc);
}
"#;

/// Linked without `-g`: its names only exist in the Mach-O symbol table.
const C_NODEBUG_SRC: &str = r#"static volatile int sink2;
__attribute__((noinline)) int __nodbg_helper(int x) {
    sink2 = x;
    return x * 5;
}
"#;

const SWIFT_SRC: &str = r#"import Darwin
@inline(never) func opaque(_ x: Int) -> Int { return x ^ 0x5a }
@inline(__always) func leafStep(_ x: Int) -> Int { return opaque(x &* 3) &+ 1 }
@inline(__always) func midStep(_ x: Int) -> Int { let y = leafStep(x &+ 7); return opaque(y) &* 2 }
@inline(never) func outerEntry(_ x: Int) -> Int { let r = midStep(x); return r &+ midStep(r) }
@inline(never) func boxed(_ x: Int) -> Int { var a: [Any] = []; a.append(x); return a.count }
exit(Int32(truncatingIfNeeded: outerEntry(Int(CommandLine.argc)) &+ boxed(3)))
"#;

struct Variant {
    arch: &'static str,
    dsym: PathBuf,
    dwarf_file: PathBuf,
    uuid: String,
    text_start: u64,
    text_end: u64,
    /// Address step through `__text`: 1 byte on x86_64 (variable-length code and padding).
    step: usize,
    swift: bool,
}

struct Fixture {
    _dir: tempfile::TempDir,
    c_dwarf5_arm64: Variant,
    c_dwarf4_x86_64: Variant,
    swift_arm64: Variant,
}

fn run(cmd: &mut Command) -> String {
    let out = cmd.output().expect("spawn Apple developer tool (xcrun)");
    assert!(
        out.status.success(),
        "{cmd:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn xcrun(args: &[&str], paths: &[&Path]) -> String {
    let mut cmd = Command::new("xcrun");
    cmd.args(args);
    for p in paths {
        cmd.arg(p);
    }
    run(&mut cmd)
}

fn hex_field(line: &str) -> u64 {
    let v = line.split_whitespace().last().unwrap_or("");
    u64::from_str_radix(v.trim_start_matches("0x"), 16).unwrap()
}

fn finish_variant(bin: &Path, arch: &'static str, step: usize, swift: bool) -> Variant {
    let dsym = bin.with_extension("dSYM");
    run(Command::new("xcrun")
        .arg("dsymutil")
        .arg(bin)
        .arg("-o")
        .arg(&dsym));
    let name = bin.file_name().unwrap();
    let dwarf_file = dsym.join("Contents/Resources/DWARF").join(name);
    let otool = xcrun(&["otool", "-l"], &[&dwarf_file]);
    let lines: Vec<&str> = otool.lines().map(str::trim).collect();
    let pos = lines
        .iter()
        .position(|l| *l == "sectname __text")
        .expect("__text section in dSYM");
    let text_start = hex_field(lines[pos + 2]);
    let text_end = text_start + hex_field(lines[pos + 3]);
    let uuid = LoadedDsymSlice::load_from_macho_file(&dwarf_file).unwrap()[0]
        .uuid
        .clone();
    Variant {
        arch,
        dsym,
        dwarf_file,
        uuid,
        text_start,
        text_end,
        step,
        swift,
    }
}

fn build_c(dir: &Path, tag: &str, arch: &'static str, dwarf: &[&str], step: usize) -> Variant {
    let obj = dir.join(format!("{tag}.o"));
    let nodbg = dir.join(format!("{tag}-nodbg.o"));
    let bin = dir.join(tag);
    let mut cc = Command::new("xcrun");
    cc.args(["clang", "-arch", arch, "-g", "-O1"]).args(dwarf);
    run(cc.arg("-c").arg(dir.join("inl.c")).arg("-o").arg(&obj));
    run(Command::new("xcrun")
        .args(["clang", "-arch", arch, "-O1", "-c"])
        .arg(dir.join("nodbg.c"))
        .arg("-o")
        .arg(&nodbg));
    run(Command::new("xcrun")
        .args(["clang", "-arch", arch])
        .arg(&obj)
        .arg(&nodbg)
        .arg("-o")
        .arg(&bin));
    finish_variant(&bin, arch, step, false)
}

fn build_swift(dir: &Path) -> Variant {
    let obj = dir.join("sw.o");
    let bin = dir.join("sw");
    run(Command::new("xcrun")
        .args(["swiftc", "-O", "-g", "-module-name", "sw", "-c"])
        .arg(dir.join("sw.swift"))
        .arg("-o")
        .arg(&obj));
    run(Command::new("xcrun")
        .arg("swiftc")
        .arg(&obj)
        .arg("-o")
        .arg(&bin));
    finish_variant(&bin, "arm64", 4, true)
}

fn fixture() -> &'static Fixture {
    static FIX: OnceLock<Fixture> = OnceLock::new();
    FIX.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("inl.c"), C_SRC).unwrap();
        fs::write(dir.path().join("nodbg.c"), C_NODEBUG_SRC).unwrap();
        fs::write(dir.path().join("sw.swift"), SWIFT_SRC).unwrap();
        let p = dir.path();
        let (c5, c4, sw) = std::thread::scope(|s| {
            let c5 = s.spawn(|| build_c(p, "c5", "arm64", &[], 4));
            let c4 = s.spawn(|| build_c(p, "c4x", "x86_64", &["-gdwarf-4"], 1));
            let sw = build_swift(p);
            (c5.join().unwrap(), c4.join().unwrap(), sw)
        });
        Fixture {
            _dir: dir,
            c_dwarf5_arm64: c5,
            c_dwarf4_x86_64: c4,
            swift_arm64: sw,
        }
    })
}

/// `(function, file basename, line)` per frame, innermost first; empty = unresolved.
/// Line 0 and a missing line both mean "no line information".
type Frame = (String, Option<String>, Option<u32>);

fn basename(f: Option<&str>) -> Option<String> {
    f.map(|p| p.rsplit('/').next().unwrap_or(p).to_string())
}

fn parse_atos_frame(line: &str) -> Frame {
    let (name, rest) = line.split_once(" (in ").expect("atos frame shape");
    let loc = rest
        .rsplit_once(") (")
        .map(|(_, l)| l.trim_end_matches(')'))
        .and_then(|l| l.rsplit_once(':'))
        .map(|(f, ln)| (f.to_string(), ln.parse::<u32>().ok().filter(|&l| l > 0)));
    match loc {
        Some((f, ln)) => (name.to_string(), basename(Some(&f)), ln),
        None => (name.to_string(), None, None),
    }
}

fn atos(v: &Variant, addrs: &[u64]) -> Vec<Vec<Frame>> {
    let mut cmd = Command::new("xcrun");
    cmd.args(["atos", "-arch", v.arch, "-i", "-o"])
        .arg(&v.dwarf_file)
        .args(["-l", &format!("0x{LOAD:x}")]);
    for a in addrs {
        cmd.arg(format!("0x{a:x}"));
    }
    let out = run(&mut cmd);
    // `atos -i` ends every address with a blank line; an unresolved address is only that line.
    let mut groups: Vec<Vec<Frame>> = out
        .split("\n\n")
        .map(|g| {
            g.lines()
                .filter(|l| !l.is_empty())
                .map(parse_atos_frame)
                .collect()
        })
        .collect();
    assert_eq!(groups.pop().map(|g| g.is_empty()), Some(true), "{out}");
    assert_eq!(groups.len(), addrs.len(), "atos output: {out}");
    groups
}

fn frames_of(loc: &SymbolicatedLocation) -> Vec<Frame> {
    if !loc.resolved {
        return Vec::new();
    }
    if loc.frames.is_empty() {
        return vec![(
            loc.symbol.clone(),
            basename(loc.file.as_deref()),
            loc.line.filter(|&l| l > 0),
        )];
    }
    loc.frames
        .iter()
        .map(|f| {
            (
                f.function.clone(),
                basename(f.file.as_deref()),
                f.line.filter(|&l| l > 0),
            )
        })
        .collect()
}

/// Swift: atos prints the simplified `specialized Array.append(_:)`, XCLoom the full demangled
/// `generic specialization <...> of Swift.Array.append(...)` (the differential suite normalises
/// that), so a Swift name matches when every word of atos's name before its parameter list occurs
/// in XCLoom's. Plain C identifiers (helpers such as
/// `__swift_instantiateConcreteTypeFromMangledNameV2`, `main`) must match exactly.
fn same_name(v: &Variant, apple: &str, ours: &str) -> bool {
    let c_identifier = apple
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !v.swift || c_identifier {
        return apple == ours;
    }
    let head = apple.split('(').next().unwrap_or(apple);
    let head = head.strip_prefix("specialized ").unwrap_or(head);
    // Generic argument lists are spelled differently by the two demanglers.
    let mut depth = 0usize;
    let head: String = head
        .chars()
        .filter(|&c| match c {
            '<' => {
                depth += 1;
                false
            }
            '>' => {
                depth = depth.saturating_sub(1);
                false
            }
            _ => depth == 0,
        })
        .collect();
    head.split(['.', ' '])
        .filter(|w| !w.is_empty())
        .all(|w| ours.contains(w))
}

fn assert_frames(v: &Variant, path: &str, addr: u64, apple: &[Frame], ours: &[Frame]) {
    let ctx = || format!("{path} 0x{addr:x}: atos {apple:?}, xcloom {ours:?}");
    assert_eq!(
        apple.len(),
        ours.len(),
        "resolution / inline depth, {}",
        ctx()
    );
    for (a, o) in apple.iter().zip(ours) {
        assert!(same_name(v, &a.0, &o.0), "function name, {}", ctx());
        assert_eq!(
            (&a.1, a.2),
            (&o.1, o.2),
            "file:line (call site for outer frames), {}",
            ctx()
        );
    }
}

/// The text line of one frame must end with the `(file:line)` atos reports for it.
fn assert_text_line(path: &str, addr: u64, text: &str, apple: &Frame) {
    if let (Some(f), Some(l)) = (&apple.1, apple.2) {
        assert!(
            text.ends_with(&format!("{f}:{l})")),
            "{path} 0x{addr:x}: text line {text:?} must end with {f}:{l} (atos {apple:?})"
        );
    }
}

fn make_ips(v: &Variant, addrs: &[u64]) -> String {
    let header = serde_json::json!({"app_name": "fixture", "bug_type": "309",
                                    "os_version": "macOS 26.0 (25A000)"});
    let frames: Vec<Value> = addrs
        .iter()
        .map(|a| serde_json::json!({"imageIndex": 0, "imageOffset": a - LOAD}))
        .collect();
    let body = serde_json::json!({
        "procName": "fixture",
        "cpuType": if v.arch == "x86_64" { "X86-64" } else { "ARM-64" },
        "faultingThread": 0,
        "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV"},
        "usedImages": [{"uuid": v.uuid.to_lowercase(), "name": "fixture", "arch": v.arch,
                        "base": LOAD}],
        "threads": [{"triggered": true, "frames": frames}],
    });
    format!("{header}\n{body}")
}

#[derive(Default)]
struct Coverage {
    inline_chains: usize,
    unresolved_inside_text: usize,
    leading_double_underscore: usize,
}

fn check_all_paths(v: &Variant) -> Coverage {
    let mut addrs: Vec<u64> = (v.text_start..v.text_end + 0x20).step_by(v.step).collect();
    addrs.push(v.text_end + 0x400);
    let expected = atos(v, &addrs);
    let mut cov = Coverage::default();

    // --addr: one address at a time, structured + text.
    let slices = LoadedDsymSlice::load_from_macho_file(&v.dwarf_file).unwrap();
    let ds = slices.iter().find(|s| s.uuid == v.uuid).unwrap();
    for (addr, exp) in addrs.iter().zip(&expected) {
        let loc = ds.symbolicate_runtime_address(*addr, LOAD);
        assert_frames(v, "--addr", *addr, exp, &frames_of(&loc));
        let text = loc.display_lines();
        if exp.is_empty() {
            assert!(
                text.len() == 1 && text[0].contains("unresolved"),
                "{text:?}"
            );
        } else {
            assert_eq!(text.len(), exp.len(), "--addr 0x{addr:x} text {text:?}");
            for (t, e) in text.iter().zip(exp) {
                assert_text_line("--addr", *addr, t, e);
            }
        }
        if exp.len() >= 3 {
            cov.inline_chains += 1;
        }
        if exp.is_empty() && *addr < v.text_end {
            cov.unresolved_inside_text += 1;
        }
        if exp.iter().any(|f| f.0.starts_with("__")) {
            cov.leading_double_underscore += 1;
        }
    }

    // --addrs: the batch (Rayon) path through the dSYM index.
    let idx = DsymIndex::load(&v.dsym).unwrap();
    let batch = idx
        .symbolicate_batch_with_image(&addrs, LOAD, None)
        .unwrap();
    assert_eq!(batch.len(), addrs.len());
    for ((addr, exp), loc) in addrs.iter().zip(&expected).zip(&batch) {
        assert_eq!(loc.uuid, v.uuid);
        assert_frames(v, "--addrs", *addr, exp, &frames_of(loc));
    }

    // --crash: a synthesised `.ips` v2 report, structured frames and text lines.
    let report = idx.symbolicate_ips_crash(&make_ips(v, &addrs)).unwrap();
    let thread = &report.threads[0];
    assert_eq!(thread.rich_frames.len(), addrs.len());
    for (i, ((addr, exp), loc)) in addrs
        .iter()
        .zip(&expected)
        .zip(&thread.rich_frames)
        .enumerate()
    {
        assert_frames(v, "--crash", *addr, exp, &frames_of(loc));
        let prefix = format!("#{i:<2} ");
        let text: Vec<&String> = thread
            .frames
            .iter()
            .filter(|l| l.starts_with(&prefix))
            .collect();
        assert_eq!(
            text.len(),
            exp.len().max(1),
            "--crash 0x{addr:x} text {text:?}"
        );
        for (t, e) in text.iter().zip(exp) {
            assert_text_line("--crash", *addr, t, e);
        }
    }
    cov
}

#[test]
fn atos_paths_c_dwarf5_arm64_call_sites_and_names_agree_on_every_path() {
    let cov = check_all_paths(&fixture().c_dwarf5_arm64);
    assert!(cov.inline_chains > 0, "fixture must exercise inline chains");
    assert!(
        cov.leading_double_underscore > 0,
        "fixture must exercise `__name` C symbols"
    );
}

#[test]
fn atos_paths_c_dwarf4_x86_64_padding_and_names_agree_on_every_path() {
    let cov = check_all_paths(&fixture().c_dwarf4_x86_64);
    assert!(cov.inline_chains > 0, "fixture must exercise inline chains");
    assert!(
        cov.leading_double_underscore > 0,
        "fixture must exercise `__name` C symbols"
    );
    assert!(
        cov.unresolved_inside_text > 0,
        "fixture must exercise inter-function padding that atos leaves unresolved"
    );
}

#[test]
fn atos_paths_swift_arm64_call_sites_and_c_helpers_agree_on_every_path() {
    let cov = check_all_paths(&fixture().swift_arm64);
    assert!(cov.inline_chains > 0, "fixture must exercise inline chains");
    assert!(
        cov.leading_double_underscore > 0,
        "fixture must exercise __swift_instantiateConcreteTypeFromMangledName*"
    );
}
