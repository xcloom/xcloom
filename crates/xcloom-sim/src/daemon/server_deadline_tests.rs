//! A request stuck in CoreSimulator must not wedge the daemon: it is answered at its deadline,
//! `in_flight` returns to zero (so the idle exit can run), and other clients, including one that
//! connects and never finishes its request line, are served meanwhile.

use super::*;
use crate::daemon::SimDaemonClient;
use crate::session::{BootedSimInfo, SimGestureReceipt, SimSessionFrame, SimSessionGesture};
use std::io::{BufRead, BufReader as StdBufReader, Write};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::mpsc;

/// A backend whose session check blocks until released, like a CoreSimulator call that never
/// returns.
struct StuckBackend {
    release: std::sync::Mutex<mpsc::Receiver<()>>,
    entered: std::sync::Mutex<Option<mpsc::Sender<()>>>,
}

impl StuckBackend {
    fn new() -> (Arc<Self>, mpsc::Sender<()>, mpsc::Receiver<()>) {
        let (release_tx, release_rx) = mpsc::channel();
        let (entered_tx, entered_rx) = mpsc::channel();
        (
            Arc::new(Self {
                release: std::sync::Mutex::new(release_rx),
                entered: std::sync::Mutex::new(Some(entered_tx)),
            }),
            release_tx,
            entered_rx,
        )
    }
}

impl SimSessionBackend for StuckBackend {
    fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
        if let Some(tx) = self.entered.lock().unwrap().take() {
            let _ = tx.send(());
        }
        let _ = self.release.lock().unwrap().recv();
        bail!("released {udid}")
    }

    fn execute_gesture(
        &self,
        _udid: &SimUdid,
        _g: &SimSessionGesture,
    ) -> Result<SimGestureReceipt> {
        bail!("unused")
    }

    fn capture_png_frame(
        &self,
        _udid: &SimUdid,
        _seq: u64,
        _display: Option<SimDisplayTarget>,
    ) -> Result<SimSessionFrame> {
        bail!("unused")
    }
}

const UDID: &str = "550e8400-e29b-41d4-a716-4466554400aa";

fn settle() -> DaemonRequest {
    DaemonRequest::Settle {
        udid: UDID.to_string(),
        mode: SettleMode::None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stuck_request_is_answered_at_its_deadline_and_releases_in_flight() {
    let (backend, release, entered) = StuckBackend::new();
    let (tx, _rx) = watch::channel(false);
    let sessions = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));
    let state = Arc::new(SimDaemonState::new(
        PathBuf::from("/tmp/unused-deadline-test.sock"),
        Duration::from_secs(60),
        sessions,
        Arc::new(NativeHidPool::new()),
        tx,
    ));
    state.set_request_deadline_override(Some(Duration::from_millis(50)));

    let st = Arc::clone(&state);
    let stuck = tokio::spawn(async move { st.handle_request(settle()).await });
    tokio::task::spawn_blocking(move || entered.recv().unwrap())
        .await
        .unwrap();
    // While the stuck request runs, another one is answered.
    let pong = state.handle_request(DaemonRequest::Ping).await;
    assert!(pong.ok, "{:?}", pong.error);

    // Without the deadline this would wait until the release below, which never comes first.
    let resp = tokio::time::timeout(Duration::from_secs(10), stuck)
        .await
        .expect("the stuck request was not answered at its deadline")
        .unwrap();
    assert!(!resp.ok);
    assert_eq!(resp.error_code.as_deref(), Some(DAEMON_REQUEST_TIMEOUT));
    assert!(resp.error.unwrap().contains("gave up on `settle`"));
    // The request ended for the idle exit's purposes, though its blocking call is still stuck.
    assert_eq!(state.in_flight(), 0);
    let _ = release.send(());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_clients_are_served_beside_a_stuck_request_and_a_half_sent_one() {
    let td = tempfile::tempdir().unwrap();
    let sock = td.path().join("d.sock");
    let (backend, release, entered) = StuckBackend::new();
    let backend_dyn: Arc<dyn SimSessionBackend> = backend;
    let sock_srv = sock.clone();
    let server = tokio::spawn(async move {
        serve_sim_daemon(&sock_srv, Duration::from_secs(30), Some(backend_dyn))
            .await
            .unwrap();
    });

    let sock_b = sock.clone();
    tokio::task::spawn_blocking(move || {
        // Hang guard for the socket to come up; the loop ends as soon as it does.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while StdUnixStream::connect(&sock_b).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "daemon socket never came up"
            );
            std::thread::yield_now();
        }
    })
    .await
    .unwrap();

    // Client A: a request that gets stuck in the backend.
    let sock_a = sock.clone();
    let stuck =
        tokio::task::spawn_blocking(move || SimDaemonClient::new(sock_a, 5).send_direct(&settle()));
    tokio::task::spawn_blocking(move || entered.recv().unwrap())
        .await
        .unwrap();

    // Client C: connects and sends half a request line, then waits.
    let mut slow = StdUnixStream::connect(&sock).unwrap();
    slow.write_all(br#"{"op":"pi"#).unwrap();

    // Client B: answered at once.
    let sock_b = sock.clone();
    let pong = tokio::task::spawn_blocking(move || {
        let mut s = StdUnixStream::connect(&sock_b).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"{\"op\":\"ping\"}\n").unwrap();
        let mut line = String::new();
        StdBufReader::new(s).read_line(&mut line).unwrap();
        line
    })
    .await
    .unwrap();
    assert!(pong.contains("pong"), "{pong}");

    let _ = release.send(());
    let resp = stuck.await.unwrap().unwrap();
    assert!(!resp.ok);
    drop(slow);
    let sock_stop = sock.clone();
    let _ = tokio::task::spawn_blocking(move || SimDaemonClient::new(sock_stop, 5).stop()).await;
    let _ = server.await;
}

// A paused clock: the idle exit below fires as soon as the runtime has nothing else to do.
// Blocking clients run in `spawn_blocking`, which holds the clock while they talk to the daemon.
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn a_second_daemon_leaves_a_live_daemons_socket_alone() {
    let td = tempfile::tempdir().unwrap();
    let sock = td.path().join("shared.sock");
    let sock_a = sock.clone();
    let first = tokio::spawn(async move {
        // Short idle timeout: the daemon exits on its own at the end of the test.
        serve_sim_daemon(&sock_a, Duration::from_secs(2), None).await
    });
    let sock_w = sock.clone();
    tokio::task::spawn_blocking(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while SimDaemonClient::new(sock_w.clone(), 5)
            .send_direct(&DaemonRequest::Ping)
            .is_err()
        {
            assert!(
                std::time::Instant::now() < deadline,
                "first daemon never came up"
            );
            std::thread::yield_now();
        }
    })
    .await
    .unwrap();

    // A second daemon started on the same path refuses instead of unlinking the live socket.
    let err = serve_sim_daemon(&sock, Duration::from_secs(30), None)
        .await
        .unwrap_err();
    assert!(format!("{err:#}").contains("already serving"), "{err:#}");
    let sock_p = sock.clone();
    let still = tokio::task::spawn_blocking(move || {
        SimDaemonClient::new(sock_p, 5)
            .send_direct(&DaemonRequest::Ping)
            .is_ok()
    })
    .await
    .unwrap();
    assert!(still, "the first daemon must still be reachable");

    // The path is taken over by someone else; the first daemon's idle exit must not delete it.
    std::fs::remove_file(&sock).unwrap();
    let other = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    tokio::time::timeout(Duration::from_secs(20), first)
        .await
        .expect("the first daemon did not reach its idle exit")
        .unwrap()
        .unwrap();
    assert!(
        sock.exists(),
        "the first daemon deleted a socket that is not its own"
    );
    drop(other);
}

#[test]
fn socket_inode_tracks_the_file_at_the_path() {
    let td = tempfile::tempdir().unwrap();
    let p = td.path().join("x.sock");
    let old = td.path().join("x.sock.old");
    assert!(socket_inode(&p).is_none());
    let a = std::os::unix::net::UnixListener::bind(&p).unwrap();
    let ino_a = socket_inode(&p);
    // Keep the original socket inode live at a sibling path so filesystems like ext4/tmpfs
    // cannot immediately recycle the freed inode number for the new socket at `p`.
    std::fs::rename(&p, &old).unwrap();
    assert!(socket_inode(&p).is_none());
    let _b = std::os::unix::net::UnixListener::bind(&p).unwrap();
    assert!(ino_a.is_some());
    assert_ne!(socket_inode(&p), ino_a);
    drop(a);
}
