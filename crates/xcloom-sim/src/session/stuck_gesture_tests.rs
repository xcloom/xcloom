//! A gesture stuck in CoreSimulator must not let queued input reach the simulator later, when
//! nobody waits for it any more.

use super::*;
use anyhow::bail;
use std::sync::mpsc as std_mpsc;
use std::sync::Mutex as StdMutexT;

/// The first gesture blocks until released; every executed gesture's `x` is recorded.
struct StuckFirstGesture {
    executed: StdMutexT<Vec<f64>>,
    release: StdMutexT<std_mpsc::Receiver<()>>,
    entered: StdMutexT<Option<std_mpsc::Sender<()>>>,
    limit: Duration,
}

impl StuckFirstGesture {
    fn new(limit: Duration) -> (Arc<Self>, std_mpsc::Sender<()>, std_mpsc::Receiver<()>) {
        let (release_tx, release_rx) = std_mpsc::channel();
        let (entered_tx, entered_rx) = std_mpsc::channel();
        (
            Arc::new(Self {
                executed: StdMutexT::new(Vec::new()),
                release: StdMutexT::new(release_rx),
                entered: StdMutexT::new(Some(entered_tx)),
                limit,
            }),
            release_tx,
            entered_rx,
        )
    }
}

impl SimSessionBackend for StuckFirstGesture {
    fn verify_booted(&self, udid: &SimUdid) -> Result<BootedSimInfo> {
        Ok(BootedSimInfo {
            udid: udid.clone(),
            device_name: "Stuck iPhone".into(),
            device_type_id: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
            viewport_width_pt: 402,
            viewport_height_pt: 874,
            is_iphone_duo: false,
        })
    }

    fn execute_gesture(&self, udid: &SimUdid, g: &SimSessionGesture) -> Result<SimGestureReceipt> {
        if let Some(tx) = self.entered.lock().unwrap().take() {
            let _ = tx.send(());
            let _ = self.release.lock().unwrap().recv();
        }
        let SimSessionGesture::Tap { x_pt, .. } = g else {
            bail!("tap only")
        };
        self.executed.lock().unwrap().push(*x_pt);
        Ok(SimGestureReceipt {
            udid: udid.clone(),
            driver: "stuck_test".into(),
            command_summary: format!("tap {x_pt}"),
        })
    }

    fn capture_png_frame(
        &self,
        _udid: &SimUdid,
        _seq: u64,
        _display: Option<SimDisplayTarget>,
    ) -> Result<SimSessionFrame> {
        bail!("unused")
    }

    fn gesture_exec_limit(&self) -> Duration {
        self.limit
    }
}

const UDID: &str = "550e8400-e29b-41d4-a716-4466554400bb";

fn tap(x: f64) -> SimSessionGesture {
    SimSessionGesture::Tap { x_pt: x, y_pt: 1.0 }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn input_queued_behind_a_stuck_gesture_is_failed_not_replayed() {
    let (backend, release, entered) = StuckFirstGesture::new(Duration::from_millis(50));
    let mgr = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));
    let sess = mgr.get_or_connect(UDID).await.unwrap();
    let s1 = Arc::clone(&sess);
    let first = tokio::spawn(async move { s1.dispatch_gesture(tap(1.0), SettleMode::None).await });
    tokio::task::spawn_blocking(move || entered.recv().unwrap())
        .await
        .unwrap();
    let s2 = Arc::clone(&sess);
    let second = tokio::spawn(async move { s2.dispatch_gesture(tap(2.0), SettleMode::None).await });
    let s3 = Arc::clone(&sess);
    let third = tokio::spawn(async move { s3.dispatch_gesture(tap(3.0), SettleMode::None).await });

    for (n, h) in [first, second, third].into_iter().enumerate() {
        let err = tokio::time::timeout(Duration::from_secs(10), h)
            .await
            .expect("a gesture behind a stuck one must fail, not wait forever")
            .unwrap()
            .unwrap_err();
        let code = crate::error::SimError::find(&err).map(|e| e.code.clone());
        assert!(
            code.as_deref() == Some("device_busy") || format!("{err:#}").contains("closed"),
            "gesture {n}: {err:#}"
        );
    }
    // The simulator recovers: nothing queued earlier is sent.
    release.send(()).unwrap();
    assert!(!sess.gesture_worker_alive());
    let (fresh, _) = mgr.get_or_connect_checked(UDID).await.unwrap();
    assert!(
        !Arc::ptr_eq(&fresh, &sess),
        "a session with a dead worker is replaced"
    );
    fresh
        .dispatch_gesture(tap(4.0), SettleMode::None)
        .await
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while backend.executed.lock().unwrap().len() < 2 && std::time::Instant::now() < deadline {
        tokio::task::yield_now().await;
    }
    assert_eq!(*backend.executed.lock().unwrap(), vec![1.0, 4.0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gesture_whose_requester_gave_up_is_skipped() {
    let (backend, release, entered) = StuckFirstGesture::new(Duration::from_secs(30));
    let mgr = Arc::new(SimSessionManager::with_backend(
        backend.clone(),
        Duration::from_secs(60),
    ));
    let sess = mgr.get_or_connect(UDID).await.unwrap();
    let s1 = Arc::clone(&sess);
    let first = tokio::spawn(async move { s1.dispatch_gesture(tap(1.0), SettleMode::None).await });
    tokio::task::spawn_blocking(move || entered.recv().unwrap())
        .await
        .unwrap();
    // A second requester queues a tap and gives up (its deadline passed or it disconnected).
    let s2 = Arc::clone(&sess);
    let abandoned =
        tokio::spawn(async move { s2.dispatch_gesture(tap(2.0), SettleMode::None).await });
    tokio::time::timeout(Duration::from_secs(5), async {
        while sess.gesture_tx.capacity() == sess.gesture_tx.max_capacity() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the second tap was queued");
    abandoned.abort();
    let _ = abandoned.await;
    release.send(()).unwrap();
    first.await.unwrap().unwrap();
    sess.dispatch_gesture(tap(3.0), SettleMode::None)
        .await
        .unwrap();
    assert_eq!(*backend.executed.lock().unwrap(), vec![1.0, 3.0]);
}
