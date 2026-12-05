//! User-space `cloudflared` quick tunnel handle, its per-user child registry, and
//! orphan reaping.

use super::*;

// ---------------------------------------------------------------------------
// App-Scoped `CloudflaredTunnelHandle` (User-Space HTTP/2 Quick Tunnel)
// ---------------------------------------------------------------------------

/// Extract a valid Quick Tunnel public URL (`https://<slug>.trycloudflare.com`) from `cloudflared`
/// stderr output, explicitly ignoring Cloudflare's control API (`https://api.trycloudflare.com`).
pub fn extract_trycloudflare_url(stderr_text: &str) -> Option<String> {
    const PREFIX: &str = "https://";
    const SUFFIX: &str = ".trycloudflare.com";

    let mut search_from = 0usize;
    while let Some(rel_idx) = stderr_text[search_from..].find(PREFIX) {
        let start = search_from + rel_idx;
        let after_scheme = &stderr_text[start + PREFIX.len()..];
        let token_end = after_scheme
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '|' | '"' | '\'' | '>' | '<' | '/' | ')' | ']')
            })
            .unwrap_or(after_scheme.len());
        let host_cand = after_scheme[..token_end].to_ascii_lowercase();
        if let Some(slug) = host_cand.strip_suffix(SUFFIX) {
            let valid_slug = slug.len() >= 4
                && slug.len() <= 63
                && slug != "api"
                && !slug.starts_with('-')
                && !slug.ends_with('-')
                && slug
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if valid_slug {
                return Some(format!("https://{slug}{SUFFIX}"));
            }
        }
        search_from = start + PREFIX.len();
    }
    None
}

/// Isolated user-space `cloudflared tunnel --url http://127.0.0.1:<port> --protocol http2 --no-autoupdate`
/// child handle. Modifies ZERO `utun` interfaces, DNS resolvers, or routing tables, drains stderr
/// continuously on a background thread, and `kill` + `wait`s the child process cleanly on `Drop`.
pub struct CloudflaredTunnelHandle {
    child: Option<Child>,
    pub public_url: String,
    pub local_port: u16,
    stderr_tail: Arc<Mutex<String>>,
    registry_record: Option<std::path::PathBuf>,
}

/// Per-user registry of `cloudflared` children spawned by xcloom (one record per child PID).
pub fn default_cloudflared_registry_dir() -> std::path::PathBuf {
    crate::cache_root::home_state_dir().join("cloudflared-children")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct CloudflaredChildRecord {
    pub(super) owner_pid: u32,
    pub(super) child_pid: u32,
}

#[cfg(unix)]
fn pid_is_alive(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    if raw <= 0 {
        return false;
    }
    // SAFETY: signal 0 only performs the existence / permission check.
    let rc = unsafe { libc::kill(raw, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[cfg(unix)]
fn pid_runs_cloudflared(pid: u32) -> bool {
    let Ok(out) = Command::new("/bin/ps")
        .args(["-o", "comm=", "-p", &pid.to_string()])
        .output()
    else {
        return false;
    };
    let comm = String::from_utf8_lossy(&out.stdout).trim().to_string();
    Path::new(&comm).file_name().and_then(|n| n.to_str()) == Some("cloudflared")
}

/// Reap `cloudflared` children whose xcloom owner process is gone (e.g. it was killed with
/// SIGKILL before it could run its cleanup). Only processes recorded in `registry_dir` by xcloom,
/// still alive, and still running an executable named `cloudflared` are signalled (by PID, with
/// SIGTERM); never by name. Returns the reaped PIDs.
pub fn reap_orphaned_cloudflared_children(registry_dir: &Path) -> Vec<u32> {
    let mut reaped = Vec::new();
    #[cfg(unix)]
    {
        let Ok(entries) = std::fs::read_dir(registry_dir) else {
            return reaped;
        };
        for ent in entries.flatten() {
            let path = ent.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let Some(rec) = std::fs::read(&path)
                .ok()
                .and_then(|b| serde_json::from_slice::<CloudflaredChildRecord>(&b).ok())
            else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            if pid_is_alive(rec.owner_pid) {
                continue;
            }
            if pid_is_alive(rec.child_pid)
                && pid_runs_cloudflared(rec.child_pid)
                && let Ok(raw) = i32::try_from(rec.child_pid)
            {
                // SAFETY: plain signal delivery to a PID we recorded and re-verified above.
                unsafe {
                    libc::kill(raw, libc::SIGTERM);
                }
                reaped.push(rec.child_pid);
            }
            let _ = std::fs::remove_file(&path);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = registry_dir;
    }
    reaped
}

fn write_cloudflared_child_record(
    registry_dir: &Path,
    child_pid: u32,
) -> Option<std::path::PathBuf> {
    std::fs::create_dir_all(registry_dir).ok()?;
    let path = registry_dir.join(format!("{child_pid}.json"));
    let rec = CloudflaredChildRecord {
        owner_pid: std::process::id(),
        child_pid,
    };
    std::fs::write(&path, serde_json::to_vec(&rec).ok()?).ok()?;
    Some(path)
}

fn resolve_cloudflared_bin() -> &'static Path {
    for candidate in [
        "/opt/homebrew/bin/cloudflared",
        "/usr/local/bin/cloudflared",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return p;
        }
    }
    Path::new("cloudflared")
}

impl CloudflaredTunnelHandle {
    pub fn spawn(local_port: u16, timeout: Duration) -> Result<Self> {
        Self::spawn_with_bin(resolve_cloudflared_bin(), local_port, timeout)
    }

    pub fn spawn_with_bin(bin: &Path, local_port: u16, timeout: Duration) -> Result<Self> {
        Self::spawn_with_bin_in_registry(
            bin,
            local_port,
            timeout,
            &default_cloudflared_registry_dir(),
        )
    }

    /// Spawn `cloudflared`, first reaping orphans left in `registry_dir` by dead xcloom processes,
    /// and record the new child's PID there until [`Self::shutdown`] reaps it.
    pub fn spawn_with_bin_in_registry(
        bin: &Path,
        local_port: u16,
        timeout: Duration,
        registry_dir: &Path,
    ) -> Result<Self> {
        if local_port == 0 {
            bail!("cloudflared local_port must be non-zero");
        }
        let _ = reap_orphaned_cloudflared_children(registry_dir);
        let local_url = format!("http://127.0.0.1:{local_port}");
        let mut cmd = Command::new(bin);
        cmd.args([
            "tunnel",
            "--url",
            &local_url,
            "--protocol",
            "http2",
            "--no-autoupdate",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

        let mut child = cmd.spawn().with_context(|| {
            format!(
                "failed to spawn cloudflared binary '{}': install it with `brew install cloudflared` for free local tunnels (no cloud account needed), or pass `--tunnel relay --relay-url https://...` for a self-hosted relay",
                bin.display()
            )
        })?;
        let registry_record = write_cloudflared_child_record(registry_dir, child.id());

        let stderr_tail = Arc::new(Mutex::new(String::new()));
        let (url_tx, url_rx) = mpsc::channel::<Result<String, ()>>();

        if let Some(mut se) = child.stderr.take() {
            let tail_ref = stderr_tail.clone();
            std::thread::spawn(move || {
                let mut rolling = String::new();
                let mut sent = false;
                let mut buf = [0u8; 2048];
                while let Ok(n) = se.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let chunk_str = String::from_utf8_lossy(&buf[..n]);
                    if let Ok(mut guard) = tail_ref.lock()
                        && guard.len() < 32_768
                    {
                        guard.push_str(&chunk_str);
                    }
                    if !sent {
                        rolling.push_str(&chunk_str);
                        if rolling.len() > 32_768 {
                            let keep_from = rolling.len().saturating_sub(4096);
                            rolling.drain(..keep_from);
                        }
                        if let Some(url) = extract_trycloudflare_url(&rolling) {
                            let _ = url_tx.send(Ok(url));
                            sent = true;
                        }
                    }
                }
                if !sent {
                    let _ = url_tx.send(Err(()));
                }
            });
        } else {
            let _ = url_tx.send(Err(()));
        }

        match url_rx.recv_timeout(timeout) {
            Ok(Ok(public_url)) => Ok(Self {
                child: Some(child),
                public_url,
                local_port,
                stderr_tail,
                registry_record,
            }),
            Ok(Err(())) => {
                let status = child.wait().ok();
                if let Some(rec) = registry_record {
                    let _ = std::fs::remove_file(rec);
                }
                let err = stderr_tail
                    .lock()
                    .map(|g| g.trim().to_string())
                    .unwrap_or_default();
                bail!(
                    "cloudflared exited before publishing trycloudflare.com URL (status={:?}): {}",
                    status,
                    err
                )
            }
            Err(mpsc::RecvTimeoutError::Timeout) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(rec) = registry_record {
                    let _ = std::fs::remove_file(rec);
                }
                let err = stderr_tail
                    .lock()
                    .map(|g| g.trim().to_string())
                    .unwrap_or_default();
                bail!(
                    "cloudflared tunnel readiness timed out after {:?}: {}",
                    timeout,
                    err
                )
            }
        }
    }

    pub fn is_alive(&mut self) -> bool {
        match &mut self.child {
            Some(c) => matches!(c.try_wait(), Ok(None)),
            None => false,
        }
    }

    pub fn recent_stderr(&self) -> String {
        self.stderr_tail
            .lock()
            .map(|g| g.trim().to_string())
            .unwrap_or_default()
    }

    /// `None` while the child runs; once it has exited (or was never started), a one-line reason
    /// with its exit status and the last part of its stderr, for runtime liveness checks.
    pub fn exit_report(&mut self) -> Option<String> {
        let status = match &mut self.child {
            Some(c) => match c.try_wait() {
                Ok(None) => return None,
                Ok(Some(st)) => format!("{st}"),
                Err(e) => format!("unknown status ({e})"),
            },
            None => "not running".to_string(),
        };
        let tail = self.recent_stderr();
        let tail = tail.lines().rev().take(3).collect::<Vec<_>>();
        let tail = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        Some(format!(
            "cloudflared for {} exited ({status}): {tail}",
            self.public_url
        ))
    }

    /// PID of the running `cloudflared` child, if any.
    pub fn child_pid(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    /// Kill and reap the child by PID, then drop its registry record. Called from `Drop`; the CLI
    /// also routes SIGINT / SIGTERM / SIGHUP to an orderly return so `Drop` runs.
    pub fn shutdown(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        if let Some(rec) = self.registry_record.take() {
            let _ = std::fs::remove_file(rec);
        }
    }
}

impl Drop for CloudflaredTunnelHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}
