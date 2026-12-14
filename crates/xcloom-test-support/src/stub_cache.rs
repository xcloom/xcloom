use std::fs;
use std::path::Path;

#[cfg(unix)]
use sha2::{Digest, Sha256};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
const NOOP_SH_SCRIPT: &str = "#!/bin/sh\nexit 0\n";

#[cfg(unix)]
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
unsafe extern "C" {
    // POSIX `geteuid()` takes no arguments, cannot fail, and is thread-safe.
    safe fn geteuid() -> u32;
}

#[cfg(unix)]
fn current_euid() -> u32 {
    geteuid()
}

/// Create a Unix named pipe (FIFO) at `path` with mode `0600` without spawning a subprocess.
#[cfg(unix)]
pub fn mkfifo(path: &Path) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c = CString::new(path.as_os_str().as_bytes())
        .expect("FIFO test path must not contain interior NUL bytes");
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600 as libc::mode_t) };
    assert_eq!(
        rc,
        0,
        "mkfifo({}) failed: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

/// Computes lowercase 64-character SHA-256 hex via the workspace `sha2` crate.
///
/// Used to content-address cached executable trampolines and immutable stubs so two
/// different stub versions can never collide or overwrite one another in the cache.
#[cfg(unix)]
fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Parses line 1 (`#!<interp> [optional-arg]`) of `body` and builds the matching
/// trampoline script that executes `${0}.xcloom_body` under the declared interpreter.
///
/// Returns `None` when the shebang is absent, contains carriage returns or control
/// characters, uses unsafe/shell-metacharacter tokens, or has an exotic form that
/// should be written directly to disk for the OS kernel to handle verbatim.
#[cfg(any(unix, test))]
pub(crate) fn parse_shebang_trampoline(body: &str) -> Option<String> {
    let first_line = body.split('\n').next()?;
    if first_line.contains('\r') || first_line.contains('\0') {
        return None;
    }
    let rest = first_line.strip_prefix("#!")?;
    let mut tokens = rest.split([' ', '\t']).filter(|tok| !tok.is_empty());

    let interp = tokens.next()?;
    let arg = tokens.next();
    if tokens.next().is_some() {
        return None;
    }

    if !is_safe_interp_path(interp) {
        return None;
    }

    match arg {
        None if interp == "/usr/bin/env" => None,
        None => Some(format!(
            "#!/bin/sh\nexec {interp} \"${{0}}.xcloom_body\" \"$@\"\n"
        )),
        Some(opt) if interp == "/usr/bin/env" => {
            if !is_safe_env_tool(opt) {
                return None;
            }
            Some(format!(
                "#!/bin/sh\nexec /usr/bin/env {opt} \"${{0}}.xcloom_body\" \"$@\"\n"
            ))
        }
        Some(flag) => {
            if !is_safe_short_flag(flag) {
                return None;
            }
            Some(format!(
                "#!/bin/sh\nexec {interp} {flag} \"${{0}}.xcloom_body\" \"$@\"\n"
            ))
        }
    }
}

#[cfg(any(unix, test))]
fn is_safe_interp_path(interp: &str) -> bool {
    if !interp.starts_with('/') || interp.len() < 2 || interp.len() > 128 {
        return false;
    }
    if interp.contains("//") {
        return false;
    }
    if interp.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    interp
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
}

#[cfg(any(unix, test))]
fn is_safe_env_tool(tool: &str) -> bool {
    if tool.is_empty() || tool.len() > 64 || tool.starts_with('-') {
        return false;
    }
    tool.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

#[cfg(any(unix, test))]
fn is_safe_short_flag(flag: &str) -> bool {
    if !flag.starts_with('-') || flag.len() < 2 || flag.len() > 16 {
        return false;
    }
    // Reject `-c` / `-C` flags because they interpret the script path as inline code rather
    // than executing a file.
    flag.bytes()
        .skip(1)
        .all(|b| b.is_ascii_alphabetic() && b != b'c' && b != b'C')
}

#[cfg(unix)]
const EXEC_CACHE_PREFIX: &str = "xcloom-test-exec-cache";

#[cfg(unix)]
const MODULE_CACHE_PREFIX: &str = "xcloom-test-module-cache";

#[cfg(unix)]
fn cache_dir_path(base: &Path, prefix: &str, uid: u32) -> PathBuf {
    base.join(format!("{prefix}-{uid}-v1"))
}

#[cfg(unix)]
fn valid_cache_dir(dir: &Path, uid: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    !meta.file_type().is_symlink()
        && meta.file_type().is_dir()
        && meta.uid() == uid
        && (meta.permissions().mode() & 0o077) == 0
}

#[cfg(unix)]
fn ensure_private_cache_dir(base: &Path, prefix: &str, uid: u32) -> Option<PathBuf> {
    let dir = cache_dir_path(base, prefix, uid);
    if fs::symlink_metadata(&dir).is_err() {
        let _ = fs::DirBuilder::new().mode(0o700).create(&dir);
    }
    valid_cache_dir(&dir, uid).then_some(dir)
}

#[cfg(unix)]
fn valid_cached_stub(path: &Path, uid: u32, expected: &[u8]) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink()
        && meta.file_type().is_file()
        && meta.uid() == uid
        && (meta.permissions().mode() & 0o777) == 0o755
        && fs::read(path).ok().as_deref() == Some(expected)
}

#[cfg(unix)]
fn cached_stub_filename(kind: &str, body: &str) -> String {
    let digest = sha256_hex(body.as_bytes());
    format!("stub-{kind}-{digest}.sh")
}

#[cfg(any(target_os = "linux", all(unix, test)))]
fn write_executable_via_child(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // On Linux, if thread A holds an open write FD to an executable file while
    // thread B forks/spawns a child in a parallel test, the child inherits that
    // write FD until `execve()` closes `O_CLOEXEC` descriptors, causing a concurrent
    // `execve()` of the inode to fail with `ETXTBSY` (errno 26). Delegating the
    // write to a short-lived child process that exits before we return guarantees
    // the parent process never holds a writable FD to the executable inode.
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("/bin/sh")
        .env("PATH", "/usr/bin:/bin")
        .arg("-c")
        .arg("umask 077 && exec cat > \"$1\"")
        .arg("xcloom-write-stub")
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let write_res = if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(bytes)
    } else {
        Ok(())
    };
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(std::io::Error::other(format!(
            "stub writer exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    write_res?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

#[cfg(unix)]
fn write_executable_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        write_executable_via_child(path, bytes)
    }
    #[cfg(not(target_os = "linux"))]
    {
        fs::write(path, bytes)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
    }
}

/// Ensures an immutable, user-owned, mode `0755` executable stub with exact contents `body`
/// exists inside a verified `0700` non-symlink cache directory under `base`.
///
/// The filename includes the SHA-256 digest of `body`, so different stub or trampoline
/// variants never overwrite or collide with each other.
#[cfg(unix)]
fn ensure_cached_stub_in(base: &Path, kind: &str, body: &str) -> Option<PathBuf> {
    let uid = current_euid();
    let cache_dir = ensure_private_cache_dir(base, EXEC_CACHE_PREFIX, uid)?;
    let filename = cached_stub_filename(kind, body);
    let dst = cache_dir.join(&filename);
    let expected = body.as_bytes();
    if valid_cached_stub(&dst, uid, expected) {
        return Some(dst);
    }

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let short_hash = &filename[filename.len().saturating_sub(19)..filename.len() - 3];
    let tmp = cache_dir.join(format!(
        ".stub-{kind}-{short_hash}-{}-{seq}.tmp",
        std::process::id()
    ));
    if write_executable_bytes(&tmp, expected).is_err() {
        let _ = fs::remove_file(&tmp);
        return None;
    }

    let published = match fs::hard_link(&tmp, &dst) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            valid_cached_stub(&dst, uid, expected)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if valid_cached_stub(&dst, uid, expected) {
                let _ = fs::remove_file(&tmp);
                true
            } else {
                let renamed = fs::rename(&tmp, &dst).is_ok();
                if !renamed {
                    let _ = fs::remove_file(&tmp);
                }
                renamed && valid_cached_stub(&dst, uid, expected)
            }
        }
        Err(_) => {
            let renamed = fs::rename(&tmp, &dst).is_ok();
            if !renamed {
                let _ = fs::remove_file(&tmp);
            }
            renamed && valid_cached_stub(&dst, uid, expected)
        }
    };

    published.then_some(dst)
}

#[cfg(unix)]
fn sidecar_body_path(path: &Path) -> Option<PathBuf> {
    let mut body_name = path.file_name()?.to_os_string();
    body_name.push(".xcloom_body");
    Some(path.with_file_name(body_name))
}

#[cfg(unix)]
fn write_direct_executable(path: &Path, body: &str) {
    if let Some(body_path) = sidecar_body_path(path) {
        let _ = fs::remove_file(&body_path);
    }
    write_executable_bytes(path, body.as_bytes()).unwrap();
}

#[cfg(unix)]
fn link_cached_immutable_stub_in(cache_base: &Path, path: &Path, stub_body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(path);
    if let Some(body_path) = sidecar_body_path(path) {
        let _ = fs::remove_file(&body_path);
    }
    if let Some(stub) = ensure_cached_stub_in(cache_base, "exec", stub_body)
        && fs::hard_link(&stub, path).is_ok()
    {
        return;
    }
    write_direct_executable(path, stub_body);
}

#[cfg(unix)]
fn write_cached_stub_script_in(cache_base: &Path, path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let _ = fs::remove_file(path);

    if body == NOOP_SH_SCRIPT {
        link_cached_immutable_stub_in(cache_base, path, NOOP_SH_SCRIPT);
        return;
    }

    if let (Some(trampoline), Some(body_path)) =
        (parse_shebang_trampoline(body), sidecar_body_path(path))
        && let Some(stub) = ensure_cached_stub_in(cache_base, "tramp", &trampoline)
    {
        fs::write(&body_path, body).unwrap();
        if fs::hard_link(&stub, path).is_ok() {
            return;
        }
        let _ = fs::remove_file(&body_path);
    }

    write_direct_executable(path, body);
}

/// Installs an executable test script at `path`, reusing a content-addressed, user-owned
/// trampoline inode in `std::env::temp_dir()` so macOS `syspolicyd` does not serially scan
/// a brand-new executable inode on every test invocation.
///
/// The trampoline honors `body`'s declared line-1 shebang (for example `#!/bin/sh`,
/// `#!/bin/bash`, `#!/usr/bin/env <tool>`, or `#!/bin/sh -e`) by executing
/// `${0}.xcloom_body` under that exact interpreter and forwarding `"$@"`. When `body` has
/// no shebang, an exotic/unsafe shebang, or when the cache directory cannot be verified
/// (`0700`, owned by the current UID, not a symlink), this falls back to writing `body`
/// directly to `path` with mode `0755`.
///
/// # Safety / Immutability Contract
///
/// Callers **MUST NOT** mutate the returned linked stub `path` in place (for example via
/// `O_TRUNC` / `fs::write(path, ...)` without unlinking first, or `chmod`), because
/// hard-linked tests across concurrent processes share the cached trampoline inode.
/// To replace a script at `path`, call `write_cached_stub_script` again (which unlinks
/// `path` before linking).
///
/// Because trampolined scripts execute `<path>.xcloom_body`, `$0` inside `body` resolves
/// to `<path>.xcloom_body`, and invoking `path` through a symlink in another directory
/// without a sibling `<symlink>.xcloom_body` is not supported.
#[cfg(unix)]
fn stub_cache_base() -> PathBuf {
    std::env::var_os("XCLOOM_TEST_STUB_CACHE_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

pub fn write_cached_stub_script(path: &Path, body: &str) {
    #[cfg(unix)]
    {
        write_cached_stub_script_in(&stub_cache_base(), path, body);
    }
    #[cfg(not(unix))]
    {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
    }
}

/// Hard-links a self-contained immutable executable stub with exact contents `stub_body`
/// at `path`, backed by a content-addressed (`stub-exec-<sha256>.sh`) cached inode inside
/// the verified `0700` per-UID cache directory under `XCLOOM_TEST_STUB_CACHE_DIR` (or
/// `std::env::temp_dir()` when unset).
///
/// Use this for constant, reusable stub executables that read any per-test state from
/// sibling files (such as `${0}.spec`) without needing a `.xcloom_body` trampoline. Falls
/// back to writing `stub_body` directly to `path` with mode `0755` if the cache cannot be
/// verified or hard-linked.
///
/// # Safety / Immutability Contract
///
/// Callers **MUST NOT** mutate `path` in place (`O_TRUNC` / `fs::write` without unlinking
/// first / `chmod`), because hard-linked tests across concurrent processes share the cached
/// stub inode.
pub fn link_cached_immutable_stub(path: &Path, stub_body: &str) {
    #[cfg(unix)]
    {
        link_cached_immutable_stub_in(&stub_cache_base(), path, stub_body);
    }
    #[cfg(not(unix))]
    {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, stub_body).unwrap();
    }
}

/// Returns the per-user Clang/Swift module cache that real-toolchain fixtures share across
/// tests, test binaries, and runs: `<temp_dir>/xcloom-test-module-cache-<uid>-v1`.
///
/// An empty module cache makes the first `import Foundation` / `XCTest` / `Testing` compile
/// rebuild 160+ SDK `.pcm` files and several `.swiftmodule`s from `.swiftinterface`, which
/// costs several seconds per fixture. Clang and `swift-frontend` key every cached module by
/// compiler, SDK, target, and flags, and coordinate concurrent writers with lock files and
/// atomic renames, so one shared directory is as safe as Xcode's shared `ModuleCache.noindex`.
///
/// Returns `None` when the directory cannot be verified as a `0700`, non-symlink directory
/// owned by the current UID; callers then keep their own isolated (cold) cache.
pub fn shared_module_cache_dir() -> Option<std::path::PathBuf> {
    #[cfg(unix)]
    {
        ensure_private_cache_dir(&std::env::temp_dir(), MODULE_CACHE_PREFIX, current_euid())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
