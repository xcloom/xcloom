//! `xcrun` host-tool accelerator shim materialized for trusted shell script phases.

use super::script_xcrun_shim_enabled;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const SCRIPT_XCRUN_SHIM_PY: &str = r##"#!/usr/bin/python3
import ctypes
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

REAL_XCRUN = os.environ.get("XCLOOM_REAL_XCRUN", "/usr/bin/xcrun")
CAS_ROOT = os.environ.get("XCLOOM_SCRIPT_TOOL_CAS", "")
TC_BUILD = os.environ.get("XCLOOM_TOOLCHAIN_BUILD", "")


def passthrough():
    os.execv(REAL_XCRUN, [REAL_XCRUN] + sys.argv[1:])


if not CAS_ROOT or not os.path.isfile(REAL_XCRUN):
    passthrough()


def _clonefile(src, dst):
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        if os.path.lexists(dst):
            os.unlink(dst)
        rc = libc.clonefile(os.fsencode(src), os.fsencode(dst), ctypes.c_uint32(0))
        return rc == 0
    except Exception:
        return False


def clone_or_copy(src, dst):
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    if not _clonefile(src, dst):
        tmp = f"{dst}.xctmp.{os.getpid()}"
        shutil.copy2(src, tmp)
        os.replace(tmp, dst)


def write_if_changed(dst, data):
    os.makedirs(os.path.dirname(os.path.abspath(dst)), exist_ok=True)
    if os.path.isfile(dst):
        try:
            with open(dst, "rb") as f:
                if f.read() == data:
                    return
        except OSError:
            pass
    tmp = f"{dst}.xctmp.{os.getpid()}"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, dst)


def parse_xcrun_prefix(argv):
    i = 0
    sdk = None
    while i < len(argv):
        a = argv[i]
        if a in ("--sdk", "-sdk") and i + 1 < len(argv):
            sdk = argv[i + 1]
            i += 2
        elif a.startswith("--sdk="):
            sdk = a.split("=", 1)[1]
            i += 1
        elif a.startswith("-"):
            return None, None, None
        else:
            return sdk, a, argv[i + 1 :]
    return None, None, None


def handle_host_swiftc(sdk, tool_args):
    if sdk not in (None, "macosx"):
        passthrough()
    disallowed = {
        "-c", "-S", "-emit-object", "-emit-module", "-emit-library",
        "-emit-dependencies", "-parse", "-typecheck", "-dump-ast",
        "-v", "--version", "-h", "--help", "-import-objc-header",
        "-Xcc", "-Xlinker", "-I", "-L", "-F", "-Fsystem",
    }
    out_path = None
    swift_inputs = []
    norm_flags = []
    i = 0
    while i < len(tool_args):
        a = tool_args[i]
        if a in disallowed or a.startswith("@") or a.startswith("-I") or a.startswith("-F") or a.startswith("-L"):
            passthrough()
        if a == "-o" and i + 1 < len(tool_args):
            out_path = tool_args[i + 1]
            i += 2
            continue
        if a == "-module-cache-path" and i + 1 < len(tool_args):
            i += 2
            continue
        if a.startswith("-"):
            norm_flags.append(a)
            if a in ("-target", "-sdk", "-swift-version", "-D", "-framework", "-module-name") and i + 1 < len(tool_args):
                norm_flags.append(tool_args[i + 1])
                i += 2
                continue
            i += 1
            continue
        if a.endswith(".swift") and os.path.isfile(a):
            swift_inputs.append(a)
            i += 1
            continue
        passthrough()
    if not out_path or not swift_inputs:
        passthrough()

    h = hashlib.sha256()
    h.update(b"xcloom-shim-swiftc-host-v1\0")
    h.update(TC_BUILD.encode())
    h.update(b"\0")
    h.update((sdk or "").encode())
    h.update(b"\0")
    for fl in norm_flags:
        h.update(fl.encode())
        h.update(b"\0")
    for sf in swift_inputs:
        with open(sf, "rb") as f:
            raw = f.read()
        h.update(os.path.basename(sf).encode())
        h.update(b"\0")
        if b"#file" in raw:
            h.update(os.path.abspath(sf).encode())
            h.update(b"\0")
        h.update(hashlib.sha256(raw).digest())
    key = h.hexdigest()

    cache_dir = os.path.join(CAS_ROOT, "swiftc-host")
    os.makedirs(cache_dir, exist_ok=True)
    cached_bin = os.path.join(cache_dir, key)
    if os.path.isfile(cached_bin):
        clone_or_copy(cached_bin, out_path)
        os.chmod(out_path, 0o755)
        sys.exit(0)

    mod_cache = os.path.join(CAS_ROOT, "host-module-cache")
    os.makedirs(mod_cache, exist_ok=True)
    rewritten = []
    if sdk is not None:
        rewritten.extend(["--sdk", sdk])
    rewritten.extend(["swiftc", "-module-cache-path", mod_cache])
    j = 0
    while j < len(tool_args):
        if tool_args[j] == "-module-cache-path" and j + 1 < len(tool_args):
            j += 2
            continue
        rewritten.append(tool_args[j])
        j += 1

    res = subprocess.run([REAL_XCRUN] + rewritten)
    if res.returncode == 0 and os.path.isfile(out_path):
        tmp_c = f"{cached_bin}.tmp.{os.getpid()}"
        try:
            clone_or_copy(out_path, tmp_c)
            os.chmod(tmp_c, 0o755)
            os.replace(tmp_c, cached_bin)
        except OSError:
            pass
    sys.exit(res.returncode)


def handle_host_swift_script(sdk, tool_args):
    if sdk != "macosx" or not tool_args:
        passthrough()
    script_path = tool_args[0]
    if script_path.startswith("-") or not script_path.endswith(".swift") or not os.path.isfile(script_path):
        passthrough()
    script_args = tool_args[1:]
    with open(script_path, "rb") as f:
        raw = f.read()
    # Skip compiling scripts with shebangs or non-standard swift-driver directives cleanly.
    if raw.startswith(b"#!"):
        passthrough()

    h = hashlib.sha256()
    h.update(b"xcloom-shim-swift-script-v1\0")
    h.update(TC_BUILD.encode())
    h.update(b"\0")
    if b"#file" in raw:
        h.update(os.path.abspath(script_path).encode())
        h.update(b"\0")
    h.update(hashlib.sha256(raw).digest())
    key = h.hexdigest()

    cache_dir = os.path.join(CAS_ROOT, "swift-script")
    os.makedirs(cache_dir, exist_ok=True)
    cached_bin = os.path.join(cache_dir, key)
    if not os.path.isfile(cached_bin):
        mod_cache = os.path.join(CAS_ROOT, "host-module-cache")
        os.makedirs(mod_cache, exist_ok=True)
        tmp_bin = f"{cached_bin}.tmp.{os.getpid()}"
        comp = subprocess.run(
            [REAL_XCRUN, "--sdk", "macosx", "swiftc", "-O", "-module-cache-path", mod_cache, script_path, "-o", tmp_bin],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if comp.returncode != 0 or not os.path.isfile(tmp_bin):
            try:
                if os.path.exists(tmp_bin):
                    os.unlink(tmp_bin)
            except OSError:
                pass
            passthrough()
        os.chmod(tmp_bin, 0o755)
        os.replace(tmp_bin, cached_bin)

    os.execv(cached_bin, [script_path] + script_args)


DEFAULT_LOC_ROUTINES = [
    b"NSLocalizedString",
    b"CFCopyLocalizedString",
    b"CFCopyLocalizedStringFromTable",
    b"CFCopyLocalizedStringFromTableInBundle",
    b"CFCopyLocalizedStringWithDefaultValue",
]


def routine_signature_hex(raw, routines):
    if not any(r in raw for r in routines):
        return "EMPTY"
    # Fail closed to full-file hash if a macro/typealias aliases any routine name or raw string
    # literals (`#"..."#`) appear alongside a routine.
    if b"#define" in raw or b"typealias" in raw or b'#"' in raw or b'"""' in raw:
        return "FULL:" + hashlib.sha256(raw).hexdigest()

    text = raw.decode("utf-8", errors="surrogateescape")
    routine_strs = [r.decode("ascii") for r in routines]
    ident_pat = re.compile(r"\b(?:" + "|".join(re.escape(r) for r in routine_strs) + r")\b")
    spans = []
    # Include preprocessor directives because `#if` can gate localized strings.
    for line in text.splitlines():
        s = line.lstrip()
        if s.startswith("#if") or s.startswith("#else") or s.startswith("#elseif") or s.startswith("#endif"):
            spans.append("DIR:" + s)

    n = len(text)
    i = 0
    in_str = None
    in_line_comment = False
    in_block_comment = False
    comment_depth = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue
        if in_block_comment:
            if ch == "/" and nxt == "*":
                comment_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                comment_depth -= 1
                i += 2
                if comment_depth == 0:
                    in_block_comment = False
            else:
                i += 1
            continue
        if in_str is not None:
            if ch == "\\":
                i += 2
            elif ch == in_str:
                in_str = None
                i += 1
            else:
                i += 1
            continue
        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            comment_depth = 1
            i += 2
            continue
        if ch in ('"', "'"):
            in_str = ch
            i += 1
            continue
        m = ident_pat.match(text, i)
        if m:
            start = i
            j = m.end()
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] == "(":
                depth = 0
                s_in = None
                lc = False
                bc = 0
                while j < n:
                    c2 = text[j]
                    n2 = text[j + 1] if j + 1 < n else ""
                    if lc:
                        if c2 == "\n":
                            lc = False
                        j += 1
                        continue
                    if bc > 0:
                        if c2 == "/" and n2 == "*":
                            bc += 1
                            j += 2
                        elif c2 == "*" and n2 == "/":
                            bc -= 1
                            j += 2
                        else:
                            j += 1
                        continue
                    if s_in is not None:
                        if c2 == "\\":
                            j += 2
                        elif c2 == s_in:
                            s_in = None
                            j += 1
                        else:
                            j += 1
                        continue
                    if c2 == "/" and n2 == "/":
                        lc = True
                        j += 2
                        continue
                    if c2 == "/" and n2 == "*":
                        bc = 1
                        j += 2
                        continue
                    if c2 in ('"', "'"):
                        s_in = c2
                        j += 1
                        continue
                    if c2 == "(":
                        depth += 1
                    elif c2 == ")":
                        depth -= 1
                        if depth == 0:
                            j += 1
                            break
                    j += 1
                if depth != 0 or s_in is not None or bc != 0:
                    return "FULL:" + hashlib.sha256(raw).hexdigest()
                spans.append("CALL:" + text[start:j])
                i = j
                continue
            else:
                spans.append("REF:" + m.group(0))
                i = m.end()
                continue
        i += 1

    h = hashlib.sha256()
    h.update(b"xcloom-locsig-v1\0")
    for sp in spans:
        h.update(sp.encode("utf-8", errors="surrogateescape"))
        h.update(b"\0")
    return "SIG:" + h.hexdigest()


def handle_extract_loc_strings(tool_args):
    routines = list(DEFAULT_LOC_ROUTINES)
    out_dir = None
    norm_flags = []
    files = []
    i = 0
    while i < len(tool_args):
        a = tool_args[i]
        if a == "-a":
            # Append mode depends on pre-existing output files; run real tool directly.
            passthrough()
        elif a == "-s" and i + 1 < len(tool_args):
            routines.append(tool_args[i + 1].encode("utf-8"))
            norm_flags.extend(["-s", tool_args[i + 1]])
            i += 2
        elif a == "-o" and i + 1 < len(tool_args):
            out_dir = tool_args[i + 1]
            i += 2
        elif a in ("-q", "-u", "-SwiftUI", "--skip-comments", "-littleEndian", "-bigEndian"):
            norm_flags.append(a)
            i += 1
        elif a.startswith("-"):
            passthrough()
        else:
            files.append(a)
            i += 1
    if not out_dir or len(files) < 16:
        passthrough()

    abs_files = [os.path.abspath(f) for f in files]
    try:
        common_root = os.path.commonpath(abs_files)
    except ValueError:
        passthrough()
    if os.path.isfile(common_root):
        common_root = os.path.dirname(common_root)
    rel_files = [os.path.relpath(f, common_root) for f in abs_files]

    kh = hashlib.sha256()
    kh.update(b"xcloom-extractloc-v2\0")
    kh.update(TC_BUILD.encode())
    kh.update(b"\0")
    for fl in norm_flags:
        kh.update(fl.encode())
        kh.update(b"\0")
    for rf in sorted(rel_files):
        kh.update(rf.encode())
        kh.update(b"\0")
    list_key = kh.hexdigest()[:32]

    entry_dir = os.path.join(CAS_ROOT, "extractloc", list_key)
    out_cache = os.path.join(entry_dir, "out")
    idx_path = os.path.join(entry_dir, "index.json")

    prev = None
    if os.path.isfile(idx_path) and os.path.isdir(out_cache):
        try:
            with open(idx_path, "r", encoding="utf-8") as f:
                prev = json.load(f)
        except Exception:
            prev = None

    prev_files = prev.get("files", {}) if isinstance(prev, dict) else {}
    same_root = isinstance(prev, dict) and prev.get("common_root") == common_root
    cur_files = {}
    all_sig_match = prev is not None and isinstance(prev.get("outputs"), list)
    for af, rf in zip(abs_files, rel_files):
        try:
            st = os.stat(af)
        except OSError:
            passthrough()
        pe = prev_files.get(rf)
        if same_root and pe is not None and len(pe) == 4 and pe[0] == st.st_size and pe[1] == st.st_mtime_ns:
            file_sha = pe[2]
            sig = pe[3]
        else:
            try:
                with open(af, "rb") as f:
                    raw = f.read()
            except OSError:
                passthrough()
            file_sha = hashlib.sha256(raw).hexdigest()
            if pe is not None and len(pe) == 4 and pe[2] == file_sha:
                sig = pe[3]
            else:
                sig = routine_signature_hex(raw, routines)
        cur_files[rf] = [st.st_size, st.st_mtime_ns, file_sha, sig]
        if pe is None or len(pe) != 4 or pe[3] != sig:
            all_sig_match = False

    if all_sig_match:
        outputs = prev["outputs"]
        if all(os.path.isfile(os.path.join(out_cache, name)) for name in outputs):
            os.makedirs(out_dir, exist_ok=True)
            for name in outputs:
                with open(os.path.join(out_cache, name), "rb") as f:
                    data = f.read()
                write_if_changed(os.path.join(out_dir, name), data)
            # Refresh index stat cache if common_root moved (e.g. wt1 -> wt2)
            if not same_root:
                tmp_idx = f"{idx_path}.tmp.{os.getpid()}.{os.urandom(4).hex()}"
                try:
                    with open(tmp_idx, "w", encoding="utf-8") as f:
                        json.dump({"common_root": common_root, "outputs": outputs, "files": cur_files}, f)
                    os.replace(tmp_idx, idx_path)
                except OSError:
                    try:
                        os.unlink(tmp_idx)
                    except OSError:
                        pass
            sys.exit(0)

    os.makedirs(out_dir, exist_ok=True)
    res = subprocess.run([REAL_XCRUN] + sys.argv[1:])
    if res.returncode == 0:
        nonce = f"{os.getpid()}.{os.urandom(4).hex()}"
        tmp_out = os.path.join(entry_dir, f"out.tmp.{nonce}")
        tmp_idx = f"{idx_path}.tmp.{nonce}"
        old_tmp = os.path.join(entry_dir, f"out.old.{nonce}")
        try:
            os.makedirs(entry_dir, exist_ok=True)
            if os.path.exists(tmp_out):
                shutil.rmtree(tmp_out)
            os.makedirs(tmp_out, exist_ok=True)
            outputs = sorted(
                name
                for name in os.listdir(out_dir)
                if name.endswith(".strings") and os.path.isfile(os.path.join(out_dir, name))
            )
            for name in outputs:
                shutil.copy2(os.path.join(out_dir, name), os.path.join(tmp_out, name))
            if os.path.isdir(out_cache):
                try:
                    os.replace(out_cache, old_tmp)
                except OSError:
                    old_tmp = ""
                try:
                    os.replace(tmp_out, out_cache)
                except OSError:
                    if old_tmp and os.path.isdir(old_tmp) and not os.path.exists(out_cache):
                        try:
                            os.replace(old_tmp, out_cache)
                        except OSError:
                            pass
                    raise
                if old_tmp:
                    shutil.rmtree(old_tmp, ignore_errors=True)
            else:
                os.replace(tmp_out, out_cache)
            with open(tmp_idx, "w", encoding="utf-8") as f:
                json.dump({"common_root": common_root, "outputs": outputs, "files": cur_files}, f)
            os.replace(tmp_idx, idx_path)
        except OSError:
            shutil.rmtree(tmp_out, ignore_errors=True)
            try:
                os.unlink(tmp_idx)
            except OSError:
                pass
    sys.exit(res.returncode)


sdk, tool, tool_args = parse_xcrun_prefix(sys.argv[1:])
if tool == "swiftc":
    handle_host_swiftc(sdk, tool_args)
elif tool == "swift":
    handle_host_swift_script(sdk, tool_args)
elif tool == "extractLocStrings" and sdk is None:
    handle_extract_loc_strings(tool_args)
else:
    passthrough()
"##;

static XCRUN_SHIM_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Materialize the executable `xcrun` host-tool accelerator shim in `<cache_dir>/script-tool-shim/`
/// (written only when missing or content hash differs).
pub(super) fn ensure_script_xcrun_shim(cache_dir: &Path) -> Option<PathBuf> {
    if !script_xcrun_shim_enabled() || !Path::new("/usr/bin/python3").is_file() {
        return None;
    }
    let shim_dir = cache_dir.join("script-tool-shim");
    let shim_path = shim_dir.join("xcrun");
    let expected = Sha256::digest(SCRIPT_XCRUN_SHIM_PY.as_bytes());
    let up_to_date = shim_path.is_file()
        && fs::read(&shim_path)
            .ok()
            .is_some_and(|b| Sha256::digest(&b) == expected);
    if !up_to_date {
        fs::create_dir_all(&shim_dir).ok()?;
        let seq = XCRUN_SHIM_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = shim_dir.join(format!("xcrun.tmp.{}.{seq}", std::process::id()));
        if fs::write(&tmp, SCRIPT_XCRUN_SHIM_PY.as_bytes()).is_err() {
            let _ = fs::remove_file(&tmp);
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
        }
        if fs::rename(&tmp, &shim_path).is_err() {
            let _ = fs::remove_file(&tmp);
            return None;
        }
    }
    Some(shim_dir)
}
