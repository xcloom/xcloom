//! OS-level confinement for compiler, linker, `Package.swift`, and macro subprocesses.
//!
//! Compiler-flag filtering cannot stop source-level host reads such as an assembler
//! `.incbin "/etc/..."` directive, so untrusted builds run every repository-influenced
//! subprocess inside an OS sandbox that can only read the toolchain, the SDK, the source
//! tree, and the build directories, and can only write the build directories.
//!
//! Backends:
//! - Linux: bubblewrap (`bwrap`): private mount namespace with read-only binds of the system
//!   runtime, toolchain, SDK, and source tree, read-write binds of the build directories, a
//!   private `/tmp`, and no network.
//! - macOS: `sandbox-exec` with an SBPL profile that denies `file-read-data` and `file-write*`
//!   outside the same roots and denies network access.
//!
//! Every repository-code subprocess (sandboxed or not) gets a scrubbed environment built
//! from an allowlist, so signing passwords, tokens, and cloud credentials never reach it.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::OnceLock;

/// Error code reported when an untrusted (or `--sandbox required`) build cannot get a sandbox.
pub const SANDBOX_UNAVAILABLE_CODE: &str = "XCLOOM-LINUX-SANDBOX-UNAVAILABLE";
/// Error code reported when `--sandbox off` is combined with an untrusted build.
pub const SANDBOX_REFUSED_CODE: &str = "XCLOOM-LINUX-SANDBOX-OFF-UNTRUSTED";

/// Sandbox policy requested by the caller (`xcloom linux-build --sandbox auto|required|off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    /// Untrusted builds require a sandbox (and fail without one); trusted builds run unsandboxed.
    #[default]
    Auto,
    /// Always sandbox; fail when no backend is available.
    Required,
    /// Never sandbox. Only allowed for trusted builds.
    Off,
}

impl SandboxMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SandboxMode::Auto => "auto",
            SandboxMode::Required => "required",
            SandboxMode::Off => "off",
        }
    }
}

impl fmt::Display for SandboxMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SandboxMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(SandboxMode::Auto),
            "required" | "require" | "on" => Ok(SandboxMode::Required),
            "off" | "none" | "disabled" => Ok(SandboxMode::Off),
            other => bail!("unknown sandbox mode '{other}' (expected auto, required, or off)"),
        }
    }
}

/// Available OS sandbox backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxBackend {
    /// Linux bubblewrap binary.
    Bubblewrap(PathBuf),
    /// macOS `sandbox-exec` binary.
    SandboxExec(PathBuf),
}

impl SandboxBackend {
    pub fn name(&self) -> &'static str {
        match self {
            SandboxBackend::Bubblewrap(_) => "bubblewrap",
            SandboxBackend::SandboxExec(_) => "sandbox-exec",
        }
    }
}

/// Result of probing the host for a working sandbox backend.
#[derive(Debug, Clone)]
pub struct SandboxProbe {
    pub backend: Option<SandboxBackend>,
    /// Why no backend is usable (empty when `backend` is `Some`).
    pub reason: String,
}

fn probe_bubblewrap(bin: &Path) -> std::result::Result<(), String> {
    // Probe with the same namespace flags the real invocation uses, so hosts that disable
    // unprivileged user namespaces fail here instead of mid-build.
    let out = Command::new(bin)
        .args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--ro-bind",
            "/",
            "/",
            "--",
            "/bin/sh",
            "-c",
            "exit 0",
        ])
        .env_clear()
        .output()
        .map_err(|e| format!("spawning {}: {e}", bin.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{} cannot create namespaces ({}): {}",
            bin.display(),
            xcloom_core::process_guard::exit_label(&out.status),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn probe_sandbox_exec(bin: &Path) -> std::result::Result<(), String> {
    let out = Command::new(bin)
        .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
        .env_clear()
        .output()
        .map_err(|e| format!("spawning {}: {e}", bin.display()))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{} failed ({}): {}",
            bin.display(),
            xcloom_core::process_guard::exit_label(&out.status),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn find_in_path(name: &str, extra: &[&str]) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.extend(extra.iter().map(PathBuf::from));
    dirs.into_iter().map(|d| d.join(name)).find(|c| c.is_file())
}

/// Probe for a sandbox backend without caching (honours `XCLOOM_BWRAP` on Linux).
pub fn probe_sandbox_backend_uncached() -> SandboxProbe {
    if cfg!(target_os = "linux") {
        let candidate = std::env::var("XCLOOM_BWRAP")
            .ok()
            .map(|s| PathBuf::from(s.trim()))
            .filter(|p| p.is_file())
            .or_else(|| find_in_path("bwrap", &["/usr/bin", "/usr/local/bin"]));
        match candidate {
            None => SandboxProbe {
                backend: None,
                reason: "bubblewrap (`bwrap`) is not installed; install it (e.g. `apt-get install bubblewrap`)".into(),
            },
            Some(bin) => match probe_bubblewrap(&bin) {
                Ok(()) => SandboxProbe {
                    backend: Some(SandboxBackend::Bubblewrap(bin)),
                    reason: String::new(),
                },
                Err(reason) => SandboxProbe {
                    backend: None,
                    reason,
                },
            },
        }
    } else if cfg!(target_os = "macos") {
        let bin = PathBuf::from("/usr/bin/sandbox-exec");
        if !bin.is_file() {
            return SandboxProbe {
                backend: None,
                reason: "/usr/bin/sandbox-exec not found".into(),
            };
        }
        match probe_sandbox_exec(&bin) {
            Ok(()) => SandboxProbe {
                backend: Some(SandboxBackend::SandboxExec(bin)),
                reason: String::new(),
            },
            Err(reason) => SandboxProbe {
                backend: None,
                reason,
            },
        }
    } else {
        SandboxProbe {
            backend: None,
            reason: format!("no sandbox backend for host OS '{}'", std::env::consts::OS),
        }
    }
}

/// Probe for a sandbox backend once per process.
pub fn probe_sandbox_backend() -> &'static SandboxProbe {
    static PROBE: OnceLock<SandboxProbe> = OnceLock::new();
    PROBE.get_or_init(probe_sandbox_backend_uncached)
}

/// Environment keys that repository code (compilers, linkers, `Package.swift`, macros) may see.
/// Anything that looks like a credential is refused even if its name is otherwise allowed.
pub fn is_safe_repo_code_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if upper == "SWIFTPM_ENABLE_PLUGINS"
        || upper.starts_with("ASC_")
        || upper.starts_with("GH_")
        || upper.starts_with("GITHUB_")
        || upper.starts_with("XCLOOM_")
        || upper.starts_with("VELOX_")
        || upper.starts_with("AWS_")
        || upper.starts_with("CLOUDFLARE_")
        || upper.starts_with("SSH_")
        || upper.contains("TOKEN")
        || upper.contains("SECRET")
        || upper.contains("PASSWORD")
        || upper.contains("PASSWD")
        || upper.contains("CREDENTIAL")
        || upper.contains("KEY")
        || upper.contains("P12")
    {
        return false;
    }
    matches!(
        upper.as_str(),
        "PATH"
            | "HOME"
            | "USER"
            | "LOGNAME"
            | "TMPDIR"
            | "LANG"
            | "LC_ALL"
            | "TERM"
            | "SDKROOT"
            | "DEVELOPER_DIR"
            | "CPATH"
            | "LIBRARY_PATH"
            | "SOURCE_DATE_EPOCH"
            | "ZERO_AR_DATE"
    ) || upper.starts_with("SWIFTPM_")
}

/// Replace `cmd`'s environment with the allowlisted subset of the current process environment.
pub fn scrub_repo_code_env(cmd: &mut Command) {
    cmd.env_clear();
    for (k, v) in std::env::vars_os() {
        if let Some(ks) = k.to_str()
            && is_safe_repo_code_env_key(ks)
        {
            cmd.env(&k, v);
        }
    }
}

/// Lexically normalise `p` (resolving `.` and `..` without touching the filesystem).
pub fn lexical_normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve `p` to the path the OS would reach: walk it component by component, following each
/// existing symlink *before* applying a later `..` (so `link/..` is the parent of the link's
/// target, not of the link). Components after the first missing one are appended lexically
/// (a path that does not exist cannot contain symlinks).
pub fn resolve_real_path(p: &Path) -> PathBuf {
    let mut cur = PathBuf::new();
    let mut missing = false;
    for comp in p.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.pop() {
                    cur.push("..");
                }
            }
            Component::Normal(name) => {
                cur.push(name);
                if !missing {
                    match fs::canonicalize(&cur) {
                        Ok(c) => cur = c,
                        Err(_) => missing = true,
                    }
                }
            }
        }
    }
    cur
}

/// Return `true` if `p` (after real-path resolution) lies inside any of `roots`.
pub fn path_within_roots(p: &Path, roots: &[PathBuf]) -> bool {
    let real = resolve_real_path(p);
    roots.iter().any(|r| real.starts_with(resolve_real_path(r)))
}

/// Toolchain installation root for an executable: the enclosing `*.app` bundle on macOS
/// (Xcode keeps dylibs in `Contents/SharedFrameworks`), otherwise the `usr` prefix above `bin/`.
pub fn toolchain_root_for_binary(bin: &Path) -> Option<PathBuf> {
    let real = fs::canonicalize(bin).ok()?;
    for anc in real.ancestors() {
        if anc
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("app"))
        {
            return Some(anc.to_path_buf());
        }
    }
    let bin_dir = real.parent()?;
    let prefix = bin_dir.parent()?;
    // `/usr/bin/clang` -> `/usr` (already a system root); `/opt/swift/usr/bin/swiftc` -> `/opt/swift`.
    if prefix.file_name().and_then(|s| s.to_str()) == Some("usr")
        && let Some(pp) = prefix.parent().filter(|pp| pp != &Path::new("/"))
    {
        return Some(pp.to_path_buf());
    }
    Some(prefix.to_path_buf())
}

/// Filesystem roots a sandboxed process may read and write.
#[derive(Debug, Clone, Default)]
pub struct SandboxRoots {
    /// Read-only roots (toolchain, SDK, source tree).
    pub read: Vec<PathBuf>,
    /// Read-write roots (work directory, object cache).
    pub write: Vec<PathBuf>,
    /// Private temporary directory (inside a write root) exported as `TMPDIR`/`HOME`.
    pub private_tmp: Option<PathBuf>,
}

/// A resolved sandbox for one build: either inactive (host execution with scrubbed env) or a
/// concrete backend plus its roots.
#[derive(Debug, Clone, Default)]
pub struct CommandSandbox {
    backend: Option<SandboxBackend>,
    roots: SandboxRoots,
}

/// Resolve the effective sandbox from the requested mode and trust level.
///
/// - untrusted + `auto`/`required`: a working backend is mandatory ([`SANDBOX_UNAVAILABLE_CODE`]).
/// - untrusted + `off`: refused ([`SANDBOX_REFUSED_CODE`]).
/// - trusted + `required`: a working backend is mandatory.
/// - trusted + `auto`/`off`: host execution (environment is still scrubbed).
pub fn resolve_command_sandbox(
    mode: SandboxMode,
    trusted: bool,
    roots: SandboxRoots,
    probe: &SandboxProbe,
) -> Result<CommandSandbox> {
    let needs_backend = match (trusted, mode) {
        (false, SandboxMode::Off) => bail!(
            "{SANDBOX_REFUSED_CODE}: `--sandbox off` is not allowed for untrusted builds; untrusted compiler, linker, and SwiftPM steps must run inside an OS sandbox"
        ),
        (false, _) => true,
        (true, SandboxMode::Required) => true,
        (true, _) => false,
    };
    if !needs_backend {
        return Ok(CommandSandbox::none());
    }
    let Some(backend) = probe.backend.clone() else {
        bail!(
            "{SANDBOX_UNAVAILABLE_CODE}: an OS sandbox is required ({}) but none is usable: {}. Install bubblewrap on Linux, or run a trusted build with `--sandbox auto`",
            if trusted { "--sandbox required" } else { "untrusted build" },
            probe.reason
        );
    };
    let mut roots = roots;
    if let Some(tmp) = &roots.private_tmp {
        fs::create_dir_all(tmp)
            .with_context(|| format!("creating sandbox temp dir {}", tmp.display()))?;
    }
    for w in &roots.write {
        fs::create_dir_all(w).with_context(|| format!("creating {}", w.display()))?;
    }
    let canon = |v: &mut Vec<PathBuf>| {
        let mut out: Vec<PathBuf> = Vec::new();
        for p in v.iter() {
            if p.exists() {
                let r = resolve_real_path(p);
                if !out.contains(&r) {
                    out.push(r);
                }
            }
        }
        *v = out;
    };
    canon(&mut roots.read);
    canon(&mut roots.write);
    roots.private_tmp = roots.private_tmp.as_deref().map(resolve_real_path);
    Ok(CommandSandbox {
        backend: Some(backend),
        roots,
    })
}

fn sbpl_quote(p: &Path) -> String {
    let s = p.display().to_string();
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

impl CommandSandbox {
    /// Inactive sandbox: commands run on the host with a scrubbed environment.
    pub fn none() -> Self {
        Self::default()
    }

    pub fn is_active(&self) -> bool {
        self.backend.is_some()
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.as_ref().map(|b| b.name()).unwrap_or("none")
    }

    pub fn roots(&self) -> &SandboxRoots {
        &self.roots
    }

    /// Render the macOS SBPL profile for this sandbox.
    pub fn sbpl_profile(&self) -> String {
        let mut read = String::new();
        for r in self.roots.read.iter().chain(self.roots.write.iter()) {
            read.push_str(&format!(" (subpath {})", sbpl_quote(r)));
        }
        let mut write = String::new();
        for w in &self.roots.write {
            write.push_str(&format!(" (subpath {})", sbpl_quote(w)));
        }
        format!(
            "(version 1)\n(allow default)\n(deny network*)\n(deny file-read-data)\n\
             (allow file-read-data (literal \"/\") (subpath \"/usr\") (subpath \"/bin\") \
             (subpath \"/sbin\") (subpath \"/System\") \
             (subpath \"/Library/Apple\") (subpath \"/private/var/db/dyld\") (subpath \"/dev\") \
             (subpath \"/private/etc\"){read})\n\
             (deny file-write*)\n\
             (allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\") (literal \"/dev/dtracehelper\"){write})\n"
        )
    }

    /// Build the bubblewrap argument vector (everything before the program path).
    pub fn bwrap_args(&self, cwd: Option<&Path>) -> Vec<String> {
        let mut a: Vec<String> = [
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for sys in [
            "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
        ] {
            a.extend(["--ro-bind-try".into(), sys.into(), sys.into()]);
        }
        for etc in [
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/alternatives",
            "/etc/passwd",
            "/etc/group",
            "/etc/nsswitch.conf",
            "/etc/localtime",
        ] {
            a.extend(["--ro-bind-try".into(), etc.into(), etc.into()]);
        }
        for r in &self.roots.read {
            let s = r.display().to_string();
            a.extend(["--ro-bind".into(), s.clone(), s]);
        }
        for w in &self.roots.write {
            let s = w.display().to_string();
            a.extend(["--bind".into(), s.clone(), s]);
        }
        let effective_cwd = cwd.or(self.roots.private_tmp.as_deref());
        if let Some(dir) = effective_cwd {
            a.extend([
                "--chdir".into(),
                resolve_real_path(dir).display().to_string(),
            ]);
        }
        a.push("--".into());
        a
    }

    /// Build a [`Command`] that runs `bin args...` under this sandbox (or on the host when
    /// inactive) with an allowlisted environment.
    pub fn command(&self, bin: &Path, args: &[String], cwd: Option<&Path>) -> Command {
        // When sandboxed and no explicit working directory was supplied, chdir into the sandbox's
        // private temp directory so tools like `clang` (which call `getcwd()` when scanning `@...`
        // tokens) never inherit an unreadable host CWD and fail with EPERM.
        let effective_cwd = if self.backend.is_some() {
            cwd.or(self.roots.private_tmp.as_deref())
        } else {
            cwd
        };
        let mut cmd = match &self.backend {
            None => {
                let mut c = Command::new(bin);
                c.args(args);
                c
            }
            Some(SandboxBackend::SandboxExec(sx)) => {
                let mut c = Command::new(sx);
                c.arg("-p").arg(self.sbpl_profile()).arg(bin).args(args);
                // macOS forbids nested `sandbox_apply` (EPERM). When `swiftc`/`swift-frontend`
                // already runs inside our outer `sandbox-exec` SBPL profile, disable Swift's
                // redundant inner plugin sandbox so Xcode 27 macros (such as SwiftUI `@State` via
                // `swift-plugin-server`) stay confined by our outer sandbox instead of crashing.
                if !args.iter().any(|a| a == "-disable-sandbox") {
                    match bin.file_name().and_then(|s| s.to_str()) {
                        Some("swift-frontend") => {
                            c.arg("-disable-sandbox");
                        }
                        Some("swiftc") => {
                            c.args(["-Xfrontend", "-disable-sandbox"]);
                        }
                        _ => {}
                    }
                }
                c
            }
            Some(SandboxBackend::Bubblewrap(bw)) => {
                let mut c = Command::new(bw);
                c.args(self.bwrap_args(effective_cwd)).arg(bin).args(args);
                c
            }
        };
        if let Some(dir) = effective_cwd {
            cmd.current_dir(dir);
        }
        scrub_repo_code_env(&mut cmd);
        if let Some(tmp) = &self.roots.private_tmp {
            cmd.env("TMPDIR", tmp);
            cmd.env("HOME", tmp);
        }
        cmd
    }
}

/// Execute `cmd` in its own process group with a wall-clock limit, killing the whole group when
/// it runs past `timeout` ([`xcloom_core::process_guard::output_within`]).
pub(crate) fn run_command_with_pgroup_timeout(
    cmd: Command,
    timeout: std::time::Duration,
    label: &str,
) -> Result<std::process::Output> {
    xcloom_core::process_guard::output_within(cmd, timeout, true, label)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_mode_parses_and_untrusted_off_is_refused() {
        assert_eq!("auto".parse::<SandboxMode>().unwrap(), SandboxMode::Auto);
        assert_eq!(
            "required".parse::<SandboxMode>().unwrap(),
            SandboxMode::Required
        );
        assert_eq!("off".parse::<SandboxMode>().unwrap(), SandboxMode::Off);
        assert!("maybe".parse::<SandboxMode>().is_err());

        let none = SandboxProbe {
            backend: None,
            reason: "test host has no backend".into(),
        };
        let err = resolve_command_sandbox(SandboxMode::Off, false, SandboxRoots::default(), &none)
            .unwrap_err();
        assert!(err.to_string().contains(SANDBOX_REFUSED_CODE), "{err}");
        for mode in [SandboxMode::Auto, SandboxMode::Required] {
            let err =
                resolve_command_sandbox(mode, false, SandboxRoots::default(), &none).unwrap_err();
            assert!(err.to_string().contains(SANDBOX_UNAVAILABLE_CODE), "{err}");
        }
        let err =
            resolve_command_sandbox(SandboxMode::Required, true, SandboxRoots::default(), &none)
                .unwrap_err();
        assert!(err.to_string().contains(SANDBOX_UNAVAILABLE_CODE), "{err}");
        // Trusted auto/off never needs a backend.
        for mode in [SandboxMode::Auto, SandboxMode::Off] {
            let sb = resolve_command_sandbox(mode, true, SandboxRoots::default(), &none).unwrap();
            assert!(!sb.is_active());
        }
    }

    #[test]
    fn repo_code_env_allowlist_never_passes_signing_or_cloud_secrets() {
        for k in [
            "XCLOOM_P12_PASSWORD",
            "MY_P12_PASS",
            "ASC_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "NPM_TOKEN",
            "SSH_AUTH_SOCK",
            "SIGNING_PASSWD",
            "DOCKER_CREDENTIAL",
            "SWIFTPM_ENABLE_PLUGINS",
        ] {
            assert!(!is_safe_repo_code_env_key(k), "{k} must be scrubbed");
        }
        for k in ["PATH", "HOME", "TMPDIR", "LANG", "SWIFTPM_CACHE_DIR"] {
            assert!(is_safe_repo_code_env_key(k), "{k} should pass");
        }
        let mut cmd = Command::new("/bin/true");
        cmd.env("XCLOOM_P12_PASSWORD", "hunter2");
        scrub_repo_code_env(&mut cmd);
        assert!(cmd
            .get_envs()
            .all(|(k, v)| k != "XCLOOM_P12_PASSWORD" || v.is_none()));
    }

    #[test]
    fn real_path_resolution_follows_symlink_chains_and_dotdot() {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().join("root");
        let outside = td.path().join("outside");
        fs::create_dir_all(root.join("a")).unwrap();
        fs::create_dir_all(&outside).unwrap();
        assert!(path_within_roots(
            &root.join("a/../a/x.h"),
            std::slice::from_ref(&root)
        ));
        assert!(!path_within_roots(
            &root.join("a/../../outside/x"),
            std::slice::from_ref(&root)
        ));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, root.join("a/l1")).unwrap();
            std::os::unix::fs::symlink(root.join("a/l1"), root.join("l2")).unwrap();
            assert!(!path_within_roots(
                &root.join("l2/secret"),
                std::slice::from_ref(&root)
            ));
        }
    }

    /// Sandbox confinement with a plain reader (`/bin/cat`): files inside the read roots are
    /// readable, host files outside are not, and writes outside the write roots fail.
    /// Runs on macOS (`sandbox-exec`) and Linux (`bwrap`); without a backend the probe must
    /// report an explicit reason and `required` must fail.
    #[cfg(all(
        any(target_os = "macos", target_os = "linux"),
        feature = "oracle-tests"
    ))]
    #[test]
    fn os_sandbox_blocks_host_reads_and_writes_outside_roots() {
        let probe = probe_sandbox_backend_uncached();
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("src");
        let work = td.path().join("work");
        let outside = td.path().join("outside");
        for d in [&src, &work, &outside] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(src.join("in.txt"), "INSIDE").unwrap();
        fs::write(outside.join("secret.txt"), "HOST-SECRET").unwrap();
        let roots = SandboxRoots {
            read: vec![src.clone()],
            write: vec![work.clone()],
            private_tmp: Some(work.join("tmp")),
        };
        let Some(_) = probe.backend.as_ref() else {
            assert!(!probe.reason.is_empty());
            let err =
                resolve_command_sandbox(SandboxMode::Required, true, roots, &probe).unwrap_err();
            assert!(err.to_string().contains(SANDBOX_UNAVAILABLE_CODE));
            return;
        };
        let sb = resolve_command_sandbox(SandboxMode::Required, false, roots, &probe).unwrap();
        assert!(sb.is_active());
        let cat = Path::new("/bin/cat");
        let ok = sb
            .command(cat, &[src.join("in.txt").display().to_string()], Some(&src))
            .output()
            .unwrap();
        assert!(
            ok.status.success(),
            "{}",
            String::from_utf8_lossy(&ok.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&ok.stdout), "INSIDE");

        let denied = sb
            .command(
                cat,
                &[outside.join("secret.txt").display().to_string()],
                Some(&src),
            )
            .output()
            .unwrap();
        assert!(!denied.status.success());
        assert!(!String::from_utf8_lossy(&denied.stdout).contains("HOST-SECRET"));

        let sh = Path::new("/bin/sh");
        let w_in = sb
            .command(
                sh,
                &[
                    "-c".into(),
                    format!("echo ok > '{}'", work.join("o.txt").display()),
                ],
                Some(&src),
            )
            .status()
            .unwrap();
        assert!(w_in.success());
        let w_out = sb
            .command(
                sh,
                &[
                    "-c".into(),
                    format!("echo pwned > '{}'", outside.join("w.txt").display()),
                ],
                Some(&src),
            )
            .status()
            .unwrap();
        assert!(!w_out.success());
        assert!(!outside.join("w.txt").exists());
    }

    #[test]
    fn sandbox_exec_disables_nested_swift_plugin_sandbox_only_when_outer_sandbox_active() {
        let sb = CommandSandbox {
            backend: Some(SandboxBackend::SandboxExec(PathBuf::from(
                "/usr/bin/sandbox-exec",
            ))),
            roots: SandboxRoots::default(),
        };
        let swiftc_cmd = sb.command(
            Path::new("/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/swiftc"),
            &["-c".into(), "A.swift".into()],
            None,
        );
        let swiftc_args: Vec<String> = swiftc_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(swiftc_args.ends_with(&["-Xfrontend".to_string(), "-disable-sandbox".to_string()]));

        let fe_cmd = sb.command(
            Path::new("/usr/bin/swift-frontend"),
            &["-frontend".into(), "-c".into()],
            None,
        );
        let fe_args: Vec<String> = fe_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(fe_args.last().map(String::as_str), Some("-disable-sandbox"));

        let clang_cmd = sb.command(Path::new("/usr/bin/clang"), &["-c".into()], None);
        let clang_args: Vec<String> = clang_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!clang_args.iter().any(|a| a == "-disable-sandbox"));

        let unsandboxed = CommandSandbox::none();
        let plain_cmd = unsandboxed.command(Path::new("/usr/bin/swiftc"), &["-c".into()], None);
        let plain_args: Vec<String> = plain_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!plain_args.iter().any(|a| a == "-disable-sandbox"));
    }
}
