//! Unix socket accept loop, per-connection request framing, and idle or signal shutdown.

use super::*;

async fn handle_unix_connection(stream: UnixStream, state: Arc<SimDaemonState>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<DaemonRequest>(trimmed) {
            Ok(req) => {
                // A client that disconnects (its own timeout, Ctrl-C) no longer wants the
                // result; dropping the request also drops its queued gesture, so the simulator
                // does not get input nobody waits for. Clients send one request per connection,
                // so data arriving here is the next request and is left in the buffer.
                let peer_gone = async {
                    use tokio::io::AsyncBufReadExt as _;
                    match lines.get_mut().fill_buf().await {
                        Ok(buf) if !buf.is_empty() => std::future::pending::<()>().await,
                        _ => {}
                    }
                };
                tokio::select! {
                    resp = state.handle_request(req) => resp,
                    _ = peer_gone => break,
                }
            }
            Err(err) => DaemonResponse::err(format!("invalid daemon RPC JSON: {err}")),
        };
        let mut encoded = serde_json::to_vec(&resp)
            .unwrap_or_else(|_| br#"{"ok":false,"error":"json_encode_failed"}"#.to_vec());
        encoded.push(b'\n');
        if writer.write_all(&encoded).await.is_err() {
            break;
        }
        let _ = writer.flush().await;
        if state.shutdown_requested.load(Ordering::Acquire) {
            break;
        }
    }
}

/// Bind and serve the resident simulator daemon over `socket_path`, auto-exiting cleanly after
/// `idle_timeout` with zero active requests (or on explicit `Shutdown` / `SIGINT` / `SIGTERM`).
pub async fn serve_sim_daemon(
    socket_path: &Path,
    idle_timeout: Duration,
    backend_override: Option<Arc<dyn SimSessionBackend>>,
) -> Result<()> {
    // Fix the build ID before the binary on disk can change under the running daemon.
    let _ = crate::daemon::daemon_build_id();
    if let Some(parent) = socket_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating daemon socket dir {}", parent.display()))?;
    }
    if socket_path.exists() {
        // Another daemon answering here keeps its socket: two clients that started daemons at
        // once must not leave one of them serving an unlinked socket.
        let probe = socket_path.to_path_buf();
        let live = tokio::task::spawn_blocking(move || {
            crate::daemon::SimDaemonClient::new(probe, 5)
                .with_timeouts(Duration::from_secs(2), Duration::from_secs(2))
                .send_direct(&DaemonRequest::Ping)
                .is_ok_and(|r| r.ok)
        })
        .await
        .unwrap_or(false);
        if live {
            bail!(
                "a simulator daemon is already serving {}",
                socket_path.display()
            );
        }
        let _ = fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)
        .with_context(|| format!("binding simulator daemon socket {}", socket_path.display()))?;
    let bound_inode = socket_inode(socket_path);
    let _ = fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600));

    let native_hid = Arc::new(NativeHidPool::new());
    let backend: Arc<dyn SimSessionBackend> = match backend_override {
        Some(custom) => custom,
        None => Arc::new(DaemonSimSessionBackend::new(Arc::clone(&native_hid))),
    };
    let sessions = Arc::new(SimSessionManager::with_backend(backend, idle_timeout));
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let state = Arc::new(SimDaemonState::new(
        socket_path.to_path_buf(),
        idle_timeout,
        Arc::clone(&sessions),
        Arc::clone(&native_hid),
        shutdown_tx.clone(),
    ));

    let check_period = (idle_timeout / 4).clamp(Duration::from_millis(50), Duration::from_secs(2));
    let mut idle_tick = tokio::time::interval(check_period);
    idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    idle_tick.tick().await;

    let ctrl_c = tokio::signal::ctrl_c();
    tokio::pin!(ctrl_c);
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("installing SIGTERM handler for simulator daemon")?;

    loop {
        #[cfg(unix)]
        let sigterm_recv = sigterm.recv();
        #[cfg(not(unix))]
        let sigterm_recv = std::future::pending::<Option<()>>();

        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = &mut ctrl_c => {
                break;
            }
            _ = sigterm_recv => {
                break;
            }
            _ = idle_tick.tick() => {
                if state.in_flight.load(Ordering::SeqCst) == 0 && state.idle_duration() >= idle_timeout {
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state);
                        tokio::spawn(async move {
                            handle_unix_connection(stream, st).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        }
    }

    sessions.shutdown_all().await;
    native_hid.clear_all();
    {
        let owned: Vec<SimLeaseGuard> = state
            .owned_leases
            .lock()
            .await
            .drain()
            .map(|(_, g)| g)
            .collect();
        if !owned.is_empty() {
            let _ = tokio::task::spawn_blocking(move || drop(owned)).await;
        }
    }
    // Remove the socket only if it is still ours; another daemon may have bound the path since.
    if bound_inode.is_some() && socket_inode(socket_path) == bound_inode {
        let _ = fs::remove_file(socket_path);
    }
    Ok(())
}

pub(super) fn socket_inode(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).ok().map(|m| m.ino())
}
