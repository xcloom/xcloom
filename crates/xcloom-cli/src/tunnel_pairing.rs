//! Out-of-band pairing handout and explicit approval of the first paired device.
//!
//! The pairing link (`xcloom://edge-pair?...`) carries the room token and pair secret, so it is
//! shown only on this host's terminal (text and QR) and written to private `0600` files next to
//! the room state. JSON and MCP results name those files instead of carrying the secrets.
//!
//! A device that pairs with a room is only sent code after its public key fingerprint has been
//! approved: on a TTY prompt, with `--accept-device <fingerprint>` (`accept_device` over MCP), or
//! with `xcloom tunnel approve`. The approved key is saved with the room, and a different key
//! paired with the same room later is refused.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use xcloom_core::edge_tunnel::{
    constant_time_eq_bytes, fingerprints_match, tunnel_key_fingerprint, zeroize_bytes,
    HostTunnelIdentity, TrustedDeviceLookup, TrustedDeviceRegistry, TunnelKeyPair,
};
use xcloom_sim::EdgeTunnelPairPayload;

/// Launch environment keys that carry secrets and are never printed in JSON output.
pub(crate) const SECRET_ENV_KEYS: [&str; 2] = ["XCLOOM_ROOM_TOKEN", "XCLOOM_PAIR_SECRET"];

/// Private files holding the pairing material for one room.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub(crate) struct PairingHandout {
    /// The `xcloom://edge-pair?...` link (one line).
    pub pair_link_file: PathBuf,
    /// The same link as a QR code (SVG).
    pub pair_qr_svg_file: PathBuf,
    /// The same link as a crisp high-contrast PNG QR code.
    pub pair_qr_png_file: PathBuf,
    /// `KEY=VALUE` lines of the full launch environment, including the secrets.
    pub device_env_file: PathBuf,
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    crate::tunnel_cli::write_private_bytes_atomic(path, bytes)
}

pub(crate) fn handout_paths(rooms_dir: &Path, safe_room_stem: &str) -> PairingHandout {
    PairingHandout {
        pair_link_file: rooms_dir.join(format!("{safe_room_stem}.pair")),
        pair_qr_svg_file: rooms_dir.join(format!("{safe_room_stem}.pair.svg")),
        pair_qr_png_file: rooms_dir.join(format!("{safe_room_stem}.pair.png")),
        device_env_file: rooms_dir.join(format!("{safe_room_stem}.pair.env")),
    }
}

/// Write the pairing link, its QR codes (SVG + PNG), and the launch environment to private files.
pub(crate) fn write_pairing_handout(
    rooms_dir: &Path,
    safe_room_stem: &str,
    pair: &EdgeTunnelPairPayload,
) -> Result<PairingHandout> {
    let paths = handout_paths(rooms_dir, safe_room_stem);
    write_private_file(
        &paths.pair_link_file,
        format!("{}\n", pair.pair_url).as_bytes(),
    )?;
    let qr = crate::qr::encode_qr_matrix(pair.pair_url.as_bytes(), crate::qr::QrEcLevel::M)?;
    write_private_file(
        &paths.pair_qr_svg_file,
        crate::qr::render_qr_svg(&qr, 4).as_bytes(),
    )?;
    let qr_png = crate::qr::render_qr_png(&qr, 4, 8)?;
    write_private_file(&paths.pair_qr_png_file, &qr_png)?;
    let mut env = String::new();
    for (k, v) in pair.device_env_vars(true) {
        env.push_str(&format!("{k}={v}\n"));
    }
    write_private_file(&paths.device_env_file, env.as_bytes())?;
    Ok(paths)
}

/// Remove a room's handout files (the room is gone).
pub(crate) fn remove_pairing_handout(rooms_dir: &Path, safe_room_stem: &str) {
    let p = handout_paths(rooms_dir, safe_room_stem);
    for f in [
        p.pair_link_file,
        p.pair_qr_svg_file,
        p.pair_qr_png_file,
        p.device_env_file,
    ] {
        let _ = std::fs::remove_file(f);
    }
}

/// Launch environment without the secret values (safe for JSON output and logs).
pub(crate) fn public_device_env(pair: &EdgeTunnelPairPayload) -> BTreeMap<String, String> {
    pair.device_env_vars(true)
        .into_iter()
        .filter(|(k, _)| !SECRET_ENV_KEYS.contains(&k.as_str()))
        .collect()
}

/// Print the pairing link and a terminal QR code for a person at this host.
pub(crate) fn print_pairing_for_terminal(pair: &EdgeTunnelPairPayload) {
    println!("  Pairing link (contains the room secret; share it only with your device):");
    println!("    {}", pair.pair_url);
    if let Ok(fp) = tunnel_key_fingerprint(&pair.host_pubkey_x963_b64) {
        println!("  The app asks you to approve host key {fp}; approve only if it matches.");
    }
    if let Ok(qr) = crate::qr::encode_qr_matrix(pair.pair_url.as_bytes(), crate::qr::QrEcLevel::M) {
        println!("{}", crate::qr::render_qr_utf8_half_blocks(&qr));
    }
}

/// How a paired device was approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum DeviceApproval {
    /// The room already holds this device's key from an earlier approval.
    Saved,
    /// `--accept-device` / `accept_device` matched the device fingerprint.
    Flag,
    /// This Mac's trusted paired-device registry matched the device for this host key.
    Trusted,
    /// A person confirmed the fingerprint on this host's terminal.
    Prompt,
}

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

fn terminal_is_interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Whether a line typed at an approval prompt approves the device (`y` or `yes`, any case).
pub(crate) fn is_yes_answer(line: &str) -> bool {
    let t = line.trim();
    t.eq_ignore_ascii_case("y") || t.eq_ignore_ascii_case("yes")
}

/// What the live session does after a device approval check or a typed answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ApprovalPromptStep {
    /// Nothing to print or do.
    Silent,
    /// First sighting of an unapproved device: print the `xcloom tunnel approve` hint, and the
    /// `[y/N]` question when `ask` is true.
    Announce { fingerprint: String, ask: bool },
    /// The person typed `y` for the announced device.
    Approve { fingerprint: String },
    /// The person typed anything else for the announced device.
    Decline { fingerprint: String },
}

/// Pure state of the live-session device approval prompt. One device is asked about at a time;
/// an answer applies only to the device that was announced, so a stray line typed before any
/// device paired approves nothing, and a declined device is not asked about again.
#[derive(Debug, Default)]
pub(crate) struct PendingApprovalPrompt {
    announced: Option<String>,
    decision: Option<(String, bool)>,
    declined: std::collections::BTreeSet<String>,
}

impl PendingApprovalPrompt {
    /// The approval check needs a person's confirmation for `fingerprint`.
    pub(crate) fn device_unapproved(
        &mut self,
        fingerprint: &str,
        interactive: bool,
    ) -> ApprovalPromptStep {
        if self.declined.contains(fingerprint) || self.announced.as_deref() == Some(fingerprint) {
            return ApprovalPromptStep::Silent;
        }
        self.announced = Some(fingerprint.to_string());
        self.decision = None;
        ApprovalPromptStep::Announce {
            fingerprint: fingerprint.to_string(),
            ask: interactive,
        }
    }

    /// The device was approved (here or by `xcloom tunnel approve`); any open question is moot.
    pub(crate) fn device_approved(&mut self) {
        self.announced = None;
        self.decision = None;
    }

    /// A line typed on the terminal.
    pub(crate) fn answer(&mut self, line: &str) -> ApprovalPromptStep {
        let Some(fingerprint) = self.announced.take() else {
            return ApprovalPromptStep::Silent;
        };
        if is_yes_answer(line) {
            self.decision = Some((fingerprint.clone(), true));
            ApprovalPromptStep::Approve { fingerprint }
        } else {
            self.declined.insert(fingerprint.clone());
            self.decision = Some((fingerprint.clone(), false));
            ApprovalPromptStep::Decline { fingerprint }
        }
    }

    /// The person's decision for `fingerprint`, in the shape the approval function's `confirm`
    /// callback returns: `None` while nobody has answered for this device.
    pub(crate) fn confirm(&self, fingerprint: &str) -> Option<bool> {
        match &self.decision {
            Some((fp, approved)) if fingerprints_match(fp, fingerprint) => Some(*approved),
            _ => None,
        }
    }

    /// Whether a question is open (announced to an interactive terminal, not answered yet).
    pub(crate) fn awaiting_answer(&self) -> bool {
        self.announced.is_some()
    }
}

/// Set once a [`DeviceApprovalPrompter`] starts its stdin reader thread in this process.
static STDIN_READER_STARTED: AtomicBool = AtomicBool::new(false);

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
///
/// [`approve_room_device`]: crate::tunnel_cli::approve_room_device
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
        paths: &crate::tunnel_cli::TunnelStatePaths,
        room_id: &str,
        device_pub_b64: &str,
        accept: Option<&str>,
    ) -> Result<String> {
        self.drain_ready_answers();
        let asked = std::cell::RefCell::new(None::<String>);
        let state = &self.state;
        let res = crate::tunnel_cli::approve_room_device(
            paths,
            room_id,
            device_pub_b64,
            accept,
            &|_, fp| {
                *asked.borrow_mut() = Some(fp.to_string());
                state.confirm(fp)
            },
        )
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

/// Normalize a user-supplied device fingerprint to the canonical `AB12 CD34 EF56 7890` form.
pub(crate) fn normalize_fingerprint(raw: &str) -> Result<String> {
    let hex: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | ':' | '-'))
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() != 16 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("device fingerprint must be 16 hex digits (for example `AB12 CD34 EF56 7890`), got '{raw}'");
    }
    Ok(hex
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" "))
}

/// Decide whether code may be sent to `device_pub_b64`. Order: the fingerprint saved with the
/// room, then `accept`, then `confirm` (TTY prompt). Never approves silently.
#[allow(dead_code)]
pub(crate) fn approve_paired_device(
    room_id: &str,
    device_pub_b64: &str,
    saved_fingerprint: Option<&str>,
    accept: Option<&str>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<(DeviceApproval, String)> {
    approve_paired_device_with_trust(
        room_id,
        device_pub_b64,
        saved_fingerprint,
        accept,
        false,
        false,
        confirm,
    )
}

/// Decide whether code may be sent to `device_pub_b64`, consulting revocation tombstones FIRST,
/// then per-room saved approval, explicit `--accept-device`, this Mac's `trusted-devices.json`,
/// and TTY prompt.
pub(crate) fn approve_paired_device_with_trust(
    room_id: &str,
    device_pub_b64: &str,
    saved_fingerprint: Option<&str>,
    accept: Option<&str>,
    is_trusted: bool,
    is_revoked: bool,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<(DeviceApproval, String)> {
    let fp = tunnel_key_fingerprint(device_pub_b64)
        .context("relay returned an invalid device public key")?;
    if is_revoked {
        if let Some(given) = accept.map(str::trim).filter(|s| !s.is_empty()) {
            if fingerprints_match(&fp, given) {
                return Ok((DeviceApproval::Flag, fp));
            }
            bail!(
                "XCLOOM-TUNNEL-DEVICE-MISMATCH: the device paired with room {room_id} has fingerprint {fp}, not {given}; refusing to send code"
            );
        }
        bail!(
            "XCLOOM-TUNNEL-DEVICE-UNCONFIRMED: device {fp} was revoked on this host; refusing to send code to room {room_id}. Pass `--accept-device '{fp}'` or run `xcloom tunnel approve --room-id {room_id} --device '{fp}'` to explicitly re-approve it"
        );
    }
    if let Some(saved) = saved_fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
        if fingerprints_match(saved, &fp) {
            return Ok((DeviceApproval::Saved, fp));
        }
        bail!(
            "XCLOOM-TUNNEL-DEVICE-CHANGED: room {room_id} is now paired with device {fp}, but device {saved} was approved for it; refusing to send code. Start a new room (`xcloom tunnel start`) to pair another device"
        );
    }
    if let Some(given) = accept.map(str::trim).filter(|s| !s.is_empty()) {
        if fingerprints_match(&fp, given) {
            return Ok((DeviceApproval::Flag, fp));
        }
        bail!(
            "XCLOOM-TUNNEL-DEVICE-MISMATCH: the device paired with room {room_id} has fingerprint {fp}, not {given}; refusing to send code"
        );
    }
    if is_trusted {
        return Ok((DeviceApproval::Trusted, fp));
    }
    match confirm(room_id, &fp) {
        Some(true) => Ok((DeviceApproval::Prompt, fp)),
        Some(false) => bail!("device {fp} was not approved for room {room_id}; nothing was sent"),
        None => bail!(
            "XCLOOM-TUNNEL-DEVICE-UNCONFIRMED: device {fp} paired with room {room_id} but has not been approved. Compare it with the fingerprint shown in the app, then pass `--accept-device '{fp}'` (MCP: `accept_device`) or run `xcloom tunnel approve --room-id {room_id} --device '{fp}'`"
        ),
    }
}

/// Resolved host keypair for a tunnel room (either this Mac's persistent identity or a one-off
/// ephemeral keypair). The raw scalar is zeroized on drop.
pub(crate) struct ResolvedHostKey {
    scalar: [u8; 32],
    pub(crate) keypair: TunnelKeyPair,
    pub(crate) is_persistent: bool,
}

impl ResolvedHostKey {
    pub(crate) fn scalar_bytes(&self) -> &[u8; 32] {
        &self.scalar
    }

    pub(crate) fn persistent_scalar(&self) -> Option<[u8; 32]> {
        self.is_persistent.then_some(self.scalar)
    }
}

impl Drop for ResolvedHostKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.scalar);
    }
}

/// Load this Mac's persistent P-256 host identity (creating it with `0600` perms on first run),
/// or generate a fresh one-off keypair when `ephemeral == true`.
pub(crate) fn resolve_host_keypair(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    ephemeral: bool,
) -> Result<ResolvedHostKey> {
    if ephemeral {
        let (scalar, keypair) = crate::tunnel_cli::generate_recoverable_host_keypair();
        return Ok(ResolvedHostKey {
            scalar,
            keypair,
            is_persistent: false,
        });
    }
    let identity = HostTunnelIdentity::load_or_create_at(&paths.host_identity_file())?;
    Ok(ResolvedHostKey {
        scalar: *identity.scalar_bytes(),
        keypair: identity.keypair(),
        is_persistent: true,
    })
}

/// Return this Mac's persistent host scalar if `room_host_pubkey_b64` matches the persisted host
/// identity, so R-5 room rotation preserves the Mac's stable identity fingerprint.
pub(crate) fn persistent_scalar_for_host_pubkey(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    room_host_pubkey_b64: &str,
) -> Option<[u8; 32]> {
    let identity = HostTunnelIdentity::load_existing_at(&paths.host_identity_file())
        .ok()
        .flatten()?;
    if constant_time_eq_bytes(
        identity.pubkey_x963_b64().as_bytes(),
        room_host_pubkey_b64.trim().as_bytes(),
    ) {
        Some(*identity.scalar_bytes())
    } else {
        None
    }
}

/// Check room approval, `--accept-device`, this Mac's `trusted-devices.json`, and TTY prompt,
/// persisting newly approved devices into `trusted-devices.json` (`0600`).
pub(crate) fn approve_device_with_registry(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    room_id: &str,
    room_host_pubkey_b64: &str,
    device_pub_b64: &str,
    saved_fingerprint: Option<&str>,
    accept: Option<&str>,
    confirm: &dyn Fn(&str, &str) -> Option<bool>,
) -> Result<(DeviceApproval, String)> {
    let host_fp = tunnel_key_fingerprint(room_host_pubkey_b64).ok();
    let trusted_path = paths.trusted_devices_file();
    let registry = TrustedDeviceRegistry::load_or_default(&trusted_path)?;
    let is_revoked = registry.is_pubkey_revoked(device_pub_b64)?;
    let (is_trusted, needs_pubkey_pin) =
        match registry.lookup_device(device_pub_b64, host_fp.as_deref())? {
            TrustedDeviceLookup::Trusted {
                needs_pubkey_pin, ..
            } => (true, needs_pubkey_pin),
            TrustedDeviceLookup::NotTrusted => (false, false),
        };
    let (approval, fp) = approve_paired_device_with_trust(
        room_id,
        device_pub_b64,
        saved_fingerprint,
        accept,
        is_trusted,
        is_revoked,
        confirm,
    )?;
    match approval {
        DeviceApproval::Trusted => {
            eprintln!("xcloom: auto-approved trusted device {fp}");
            if needs_pubkey_pin {
                let _ = TrustedDeviceRegistry::record_approved_at(
                    &trusted_path,
                    &fp,
                    Some(device_pub_b64),
                    host_fp.as_deref(),
                );
            }
        }
        DeviceApproval::Flag | DeviceApproval::Prompt => {
            TrustedDeviceRegistry::record_approved_at(
                &trusted_path,
                &fp,
                Some(device_pub_b64),
                host_fp.as_deref(),
            )?;
        }
        DeviceApproval::Saved => {}
    }
    Ok((approval, fp))
}

/// Clear `approved_device_fingerprint` matching `canonical_fp` across every saved room file (in
/// sorted `room_id` order, acquiring and dropping ONE `RoomStateFileLock` at a time) and
/// `active-tunnel.json`.
fn clear_revoked_device_from_saved_rooms(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    canonical_fp: &str,
) -> Result<usize> {
    let mut room_ids = std::collections::BTreeSet::<String>::new();
    if let Ok(entries) = std::fs::read_dir(&paths.rooms_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(&p)
                && let Ok(st) =
                    serde_json::from_str::<crate::tunnel_cli::SavedTunnelRoomState>(&raw)
                && !st.room_id.trim().is_empty()
            {
                room_ids.insert(st.room_id);
            }
        }
    }
    if let Ok(raw) = std::fs::read_to_string(&paths.active_file)
        && let Ok(st) = serde_json::from_str::<crate::tunnel_cli::SavedTunnelRoomState>(&raw)
        && !st.room_id.trim().is_empty()
    {
        room_ids.insert(st.room_id);
    }

    let mut cleared = 0usize;
    for room_id in room_ids {
        let _lock =
            crate::tunnel_cli::RoomStateFileLock::for_room_blocking(&paths.rooms_dir, &room_id)?;
        let safe = crate::tunnel_cli::sanitize_room_file_stem(&room_id);
        let room_file = paths.rooms_dir.join(format!("{safe}.json"));
        let mut updated_room = false;
        if let Ok(raw) = std::fs::read_to_string(&room_file)
            && let Ok(mut st) =
                serde_json::from_str::<crate::tunnel_cli::SavedTunnelRoomState>(&raw)
            && st
                .approved_device_fingerprint
                .as_deref()
                .is_some_and(|a| fingerprints_match(a, canonical_fp))
        {
            st.approved_device_fingerprint = None;
            crate::tunnel_cli::persist_tunnel_room_state(
                &paths.rooms_dir,
                &paths.active_file,
                &st,
            )?;
            cleared += 1;
            updated_room = true;
        }
        if !updated_room
            && let Ok(raw) = std::fs::read_to_string(&paths.active_file)
            && let Ok(mut active) =
                serde_json::from_str::<crate::tunnel_cli::SavedTunnelRoomState>(&raw)
            && active.room_id == room_id
            && active
                .approved_device_fingerprint
                .as_deref()
                .is_some_and(|a| fingerprints_match(a, canonical_fp))
        {
            active.approved_device_fingerprint = None;
            crate::tunnel_cli::write_private_json_atomic_fsync(&paths.active_file, &active)?;
            cleared += 1;
        }
    }
    Ok(cleared)
}

/// Print the result of [`execute_tunnel_devices`] for `xcloom tunnel devices`.
pub(crate) fn print_tunnel_devices(val: &Value, as_json: bool) -> Result<()> {
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(val)?);
    } else if let Some(revoked_fp) = val["revoked"].as_str() {
        let removed = val["removed_count"].as_u64().unwrap_or(0);
        if removed > 0 {
            println!("xcloom tunnel devices: revoked trusted device {revoked_fp}");
        } else {
            println!("xcloom tunnel devices: {revoked_fp} was not in trusted devices");
        }
    } else {
        let devices = val["devices"].as_array().cloned().unwrap_or_default();
        if let Some(hfp) = val["host_fingerprint"].as_str() {
            println!("xcloom tunnel devices (host key {hfp}):");
        } else {
            println!("xcloom tunnel devices:");
        }
        if devices.is_empty() {
            println!("  (no trusted paired devices saved)");
        } else {
            for d in devices {
                println!(
                    "  {}  approved_at={}",
                    d["fingerprint"].as_str().unwrap_or("?"),
                    d["approved_at"].as_str().unwrap_or("?")
                );
            }
        }
    }
    Ok(())
}

/// List or revoke devices stored in this Mac's `trusted-devices.json`.
pub(crate) fn execute_tunnel_devices(
    revoke: Option<&str>,
    paths: &crate::tunnel_cli::TunnelStatePaths,
) -> Result<Value> {
    let trusted_path = paths.trusted_devices_file();
    let host_fp = HostTunnelIdentity::load_existing_at(&paths.host_identity_file())
        .ok()
        .flatten()
        .map(|id| id.fingerprint().to_string());
    if let Some(raw_fp) = revoke.map(str::trim).filter(|s| !s.is_empty()) {
        let canonical = normalize_fingerprint(raw_fp)?;
        let removed_count = TrustedDeviceRegistry::revoke_at(&trusted_path, &canonical)?;
        let cleared_rooms = clear_revoked_device_from_saved_rooms(paths, &canonical)?;
        let reg = TrustedDeviceRegistry::load_or_default(&trusted_path)?;
        return Ok(json!({
            "ok": true,
            "revoked": canonical,
            "removed_count": removed_count,
            "cleared_rooms": cleared_rooms,
            "host_fingerprint": host_fp,
            "trusted_devices_file": trusted_path,
            "devices": reg.devices,
            "revoked_fingerprints": reg.revoked_fingerprints,
        }));
    }
    let reg = TrustedDeviceRegistry::load_or_default(&trusted_path)?;
    Ok(json!({
        "ok": true,
        "host_fingerprint": host_fp,
        "trusted_devices_file": trusted_path,
        "devices": reg.devices,
        "revoked_fingerprints": reg.revoked_fingerprints,
    }))
}

#[cfg(test)]
#[path = "tunnel_pairing_prompt_tests.rs"]
mod prompt_tests;
