pub use crate::edge_tunnel::{extract_trycloudflare_url, CloudflaredTunnelHandle};
use anyhow::{bail, Result};
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub fn free_local_port() -> Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

pub fn local_port_open(port: u16) -> bool {
    TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(200),
    )
    .is_ok()
}

pub struct SshTunnel {
    child: Option<Child>,
    pub local_ports: Vec<u16>,
    stderr_tail: Arc<Mutex<String>>,
}

impl SshTunnel {
    /// Open an SSH port-forwarding tunnel (`127.0.0.1:<free> -> 127.0.0.1:<remote>`) for each port in `remote_ports`.
    /// Reserves all ephemeral ports simultaneously before releasing them right at `spawn()` to avoid port collisions,
    /// and drains `stderr` continuously on a background thread so OpenSSH never blocks on a full 64 KB pipe buffer.
    pub fn establish(ssh_host: &str, remote_ports: &[u16]) -> Result<Self> {
        let mut reserved_listeners = Vec::with_capacity(remote_ports.len());
        let mut local_ports = Vec::with_capacity(remote_ports.len());
        for _ in remote_ports {
            let l = TcpListener::bind("127.0.0.1:0")?;
            local_ports.push(l.local_addr()?.port());
            reserved_listeners.push(l);
        }

        let mut cmd = Command::new("ssh");
        cmd.args([
            "-N",
            "-o",
            "BatchMode=yes",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "ServerAliveInterval=30",
            "-o",
            "ServerAliveCountMax=3",
        ]);
        for (&rp, &lp) in remote_ports.iter().zip(local_ports.iter()) {
            cmd.arg("-L").arg(format!("127.0.0.1:{lp}:127.0.0.1:{rp}"));
        }
        cmd.arg("--")
            .arg(ssh_host)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Isolate SSH in its own process group so Ctrl-C (SIGINT) delivered to the CLI
            // foreground process group does not kill the tunnel before POST /v1/builds/{id}/cancel
            // finishes; `SshTunnel::drop` reaps the child cleanly afterwards.
            cmd.process_group(0);
        }

        // Release reserved sockets immediately prior to spawning ssh
        drop(reserved_listeners);
        let mut child = cmd.spawn()?;

        let stderr_tail = Arc::new(Mutex::new(String::new()));
        if let Some(mut se) = child.stderr.take() {
            let buf_ref = stderr_tail.clone();
            std::thread::spawn(move || {
                let mut chunk = [0u8; 2048];
                while let Ok(n) = se.read(&mut chunk) {
                    if n == 0 {
                        break;
                    }
                    if let Ok(mut guard) = buf_ref.lock()
                        && guard.len() < 16_384
                    {
                        guard.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    }
                }
            });
        }

        let deadline = Instant::now() + Duration::from_secs(12);
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                std::thread::sleep(Duration::from_millis(25));
                let err = stderr_tail
                    .lock()
                    .map(|g| g.trim().to_string())
                    .unwrap_or_default();
                bail!("xcloom: ssh tunnel to {ssh_host} failed ({status}): {err}");
            }
            if local_ports.iter().all(|&p| local_port_open(p)) {
                return Ok(Self {
                    child: Some(child),
                    local_ports,
                    stderr_tail,
                });
            }
            std::thread::sleep(Duration::from_millis(60));
        }
        let _ = child.kill();
        let _ = child.wait();
        let err = stderr_tail
            .lock()
            .map(|g| g.trim().to_string())
            .unwrap_or_default();
        bail!("xcloom: ssh tunnel to {ssh_host} timed out: {err}")
    }

    /// Check whether the SSH child process is still running without opening noisy TCP probes on every poll.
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
}

impl Drop for SshTunnel {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}
