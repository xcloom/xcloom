//! Interactive terminal pairing output and non-blocking TTY device-approval prompter for
//! `xcloom tunnel` and `xcloom preview --live`.
//!
//! Pure approval state transitions live in [`xcloom_sim::tunnel_room::pairing`]; this module
//! owns stdout/stderr rendering and stdin TTY reading.

use anyhow::Result;
use std::io::{BufRead, IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use xcloom_core::edge_tunnel::tunnel_key_fingerprint;
#[cfg(test)]
pub(crate) use xcloom_sim::tunnel_room::execute_tunnel_devices;
pub(crate) use xcloom_sim::tunnel_room::pairing::{
    approve_room_device, is_yes_answer, public_device_env, write_pairing_handout,
    ApprovalPromptStep, PendingApprovalPrompt, SECRET_ENV_KEYS,
};
use xcloom_sim::tunnel_room::TunnelStatePaths;
use xcloom_sim::EdgeTunnelPairPayload;

/// Print the pairing link and a terminal QR code for a person at this host.
pub(crate) fn print_pairing_for_terminal(pair: &EdgeTunnelPairPayload) {
    println!("  Pairing link (contains the room secret; share it only with your device):");
    println!("    {}", pair.pair_url);
    if let Ok(fp) = tunnel_key_fingerprint(&pair.host_pubkey_x963_b64) {
        println!("  The app asks you to approve host key {fp}; approve only if it matches.");
    }
    if let Ok(qr) =
        xcloom_core::qr::encode_qr_matrix(pair.pair_url.as_bytes(), xcloom_core::qr::QrEcLevel::M)
    {
        println!("{}", xcloom_core::qr::render_qr_utf8_half_blocks(&qr));
    }
}

fn terminal_is_interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Set once a [`DeviceApprovalPrompter`] starts its stdin reader thread in this process.
static STDIN_READER_STARTED: AtomicBool = AtomicBool::new(false);

/// Interactive confirmation on this host's terminal; `None` when stdin or stderr is not a TTY,
/// or when a [`DeviceApprovalPrompter`] already reads stdin in this process (a second blocking
/// reader would wait forever for a line the first one takes).
pub(crate) fn tty_confirm_device(room_id: &str, fingerprint: &str) -> Option<bool> {
    if !terminal_is_interactive() || STDIN_READER_STARTED.load(Ordering::SeqCst) {
        return None;
    }
    let mut err = std::io::stderr();
    let _ = writeln!(
        err,
        "A device paired with room {room_id}.\n  Device key fingerprint: {fingerprint}\n  Check that it matches the fingerprint shown in the app, then confirm."
    );
    let _ = write!(err, "Send code to this device? [y/N] ");
    let _ = err.flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).ok()?;
    Some(is_yes_answer(&line))
}

/// Start the one stdin line reader of this process. The thread is detached: it never holds up
/// shutdown (the process exits while it waits in `read`), and the live loop only ever polls the
/// channel or awaits it next to the cancel signal.
fn spawn_stdin_line_reader() -> Option<tokio::sync::mpsc::UnboundedReceiver<String>> {
    if STDIN_READER_STARTED.swap(true, Ordering::SeqCst) {
        return None;
    }
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let spawned = std::thread::Builder::new()
        .name("xcloom-approval-stdin".into())
        .spawn(move || {
            let stdin = std::io::stdin();
            for line in stdin.lock().lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
    if spawned.is_err() {
        STDIN_READER_STARTED.store(false, Ordering::SeqCst);
        return None;
    }
    Some(rx)
}

/// Terminal shell around [`PendingApprovalPrompt`] for `xcloom preview --live`: when a device
/// pairs and is not approved, it prints the `xcloom tunnel approve ...` line and, on a TTY, asks
/// `[y/N]` without blocking the live loop. A `y` approves through [`approve_room_device`]
/// (the same function `--accept-device` and `xcloom tunnel approve` go through).
pub(crate) struct DeviceApprovalPrompter {
    state: PendingApprovalPrompt,
    interactive: bool,
    answers: Option<tokio::sync::mpsc::UnboundedReceiver<String>>,
}

impl DeviceApprovalPrompter {
    /// Prompter for this process's terminal: asks only when stdin and stderr are TTYs.
    pub(crate) fn for_terminal() -> Self {
        Self {
            state: PendingApprovalPrompt::default(),
            interactive: terminal_is_interactive(),
            answers: None,
        }
    }

    /// Interactive prompter reading answers from `answers` instead of stdin (tests).
    #[cfg(test)]
    pub(crate) fn with_answers(answers: tokio::sync::mpsc::UnboundedReceiver<String>) -> Self {
        Self {
            state: PendingApprovalPrompt::default(),
            interactive: true,
            answers: Some(answers),
        }
    }

    fn apply_answer(&mut self, line: &str) {
        match self.state.answer(line) {
            ApprovalPromptStep::Decline { fingerprint } => eprintln!(
                "xcloom: device {fingerprint} was not approved; nothing is sent to it. To approve it later, run the `xcloom tunnel approve` command printed above."
            ),
            ApprovalPromptStep::Approve { .. }
            | ApprovalPromptStep::Announce { .. }
            | ApprovalPromptStep::Silent => {}
        }
    }

    fn drain_ready_answers(&mut self) {
        let mut lines = Vec::new();
        if let Some(rx) = self.answers.as_mut() {
            while let Ok(line) = rx.try_recv() {
                lines.push(line);
            }
        }
        for line in lines {
            self.apply_answer(&line);
        }
    }

    /// Check the paired device without waiting for anyone. Returns its fingerprint when it is
    /// approved; otherwise announces it once (hint line, plus the question on a TTY) and returns
    /// the approval error.
    pub(crate) async fn check(
        &mut self,
        paths: &TunnelStatePaths,
        room_id: &str,
        device_pub_b64: &str,
        accept: Option<&str>,
    ) -> Result<String> {
        self.drain_ready_answers();
        let asked = std::cell::RefCell::new(None::<String>);
        let state = &self.state;
        let res = approve_room_device(paths, room_id, device_pub_b64, accept, &|_, fp| {
            *asked.borrow_mut() = Some(fp.to_string());
            state.confirm(fp)
        })
        .await;
        let asked = asked.into_inner();
        match res {
            Ok(fp) => {
                if asked.is_some() {
                    eprintln!("xcloom: approved device {fp} for room {room_id}");
                }
                self.state.device_approved();
                Ok(fp)
            }
            Err(err) => {
                if let Some(fp) = asked
                    && self.state.confirm(&fp).is_none()
                {
                    self.announce(&fp, &err);
                }
                Err(err)
            }
        }
    }

    fn announce(&mut self, fingerprint: &str, err: &anyhow::Error) {
        let ask = self.interactive && (self.answers.is_some() || self.start_reader());
        if let ApprovalPromptStep::Announce { fingerprint, ask } =
            self.state.device_unapproved(fingerprint, ask)
        {
            let mut out = std::io::stderr();
            let _ = writeln!(out, "{err:#}");
            if ask {
                let _ = write!(
                    out,
                    "A new device paired. Device key fingerprint: {fingerprint}\nCompare it with the fingerprint shown in the app. Approve this device? [y/N] "
                );
            }
            let _ = out.flush();
        }
    }

    fn start_reader(&mut self) -> bool {
        self.answers = spawn_stdin_line_reader();
        self.answers.is_some()
    }

    /// Wait for the next typed line while a question is open; `false` when none is open or the
    /// terminal closed. Await it next to the shutdown signal so Ctrl-C still stops the session.
    pub(crate) async fn wait_for_answer(&mut self) -> bool {
        if !self.state.awaiting_answer() {
            return false;
        }
        let Some(rx) = self.answers.as_mut() else {
            return false;
        };
        match rx.recv().await {
            Some(line) => {
                self.apply_answer(&line);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xcloom_core::edge_tunnel::TunnelKeyPair;
    use xcloom_sim::tunnel_room::{
        generate_recoverable_host_keypair, save_host_created_tunnel_room_at, NewTunnelRoom,
    };

    fn saved_room(dir: &std::path::Path) -> (TunnelStatePaths, String) {
        let paths = TunnelStatePaths::under(dir);
        let (scalar, _) = generate_recoverable_host_keypair();
        let room_id = "rm_prompt01".to_string();
        let pair_secret = "0f".repeat(32);
        save_host_created_tunnel_room_at(
            &paths.rooms_dir,
            &NewTunnelRoom {
                relay_url: "https://relay.example.com",
                host_relay_url: None,
                room_id: &room_id,
                room_token: "rtk_prompt01",
                host_scalar: &scalar,
                pair_secret: &pair_secret,
                local_hub: false,
                create_room_token: None,
            },
        )
        .unwrap();
        (paths, room_id)
    }

    #[tokio::test]
    async fn prompter_approves_on_y_through_the_room_approval_and_never_blocks() {
        let td = tempfile::tempdir().unwrap();
        let (paths, room_id) = saved_room(td.path());
        let device_pub = TunnelKeyPair::generate().public_key_x963_b64();
        let device_fp = tunnel_key_fingerprint(&device_pub).unwrap();

        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut prompter = DeviceApprovalPrompter::with_answers(rx);

        let err = prompter
            .check(&paths, &room_id, &device_pub, None)
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("XCLOOM-TUNNEL-DEVICE-UNCONFIRMED")
                && format!("{err:#}").contains("xcloom tunnel approve"),
            "{err:#}"
        );
        assert!(prompter.state.awaiting_answer());

        tx.send("y".into()).unwrap();
        assert!(prompter.wait_for_answer().await);
        let fp = prompter
            .check(&paths, &room_id, &device_pub, None)
            .await
            .expect("`y` approves the announced device");
        assert_eq!(fp, device_fp);

        let (_tx2, rx2) = tokio::sync::mpsc::unbounded_channel();
        let mut fresh = DeviceApprovalPrompter::with_answers(rx2);
        assert_eq!(
            fresh
                .check(&paths, &room_id, &device_pub, None)
                .await
                .unwrap(),
            device_fp
        );
    }

    #[tokio::test]
    async fn prompter_decline_leaves_the_device_unapproved() {
        let td = tempfile::tempdir().unwrap();
        let (paths, room_id) = saved_room(td.path());
        let device_pub = TunnelKeyPair::generate().public_key_x963_b64();

        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut prompter = DeviceApprovalPrompter::with_answers(rx);
        assert!(prompter
            .check(&paths, &room_id, &device_pub, None)
            .await
            .is_err());
        tx.send("n".into()).unwrap();
        assert!(prompter.wait_for_answer().await);
        let err = prompter
            .check(&paths, &room_id, &device_pub, None)
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("was not approved"), "{err:#}");
        assert!(
            !prompter.wait_for_answer().await,
            "no question stays open after a decline"
        );
    }

    #[tokio::test]
    async fn prompter_does_not_wait_when_no_question_is_open() {
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut prompter = DeviceApprovalPrompter::with_answers(rx);
        assert!(
            !prompter.wait_for_answer().await,
            "waiting without an announced device must return at once"
        );
    }
}
