use super::*;
use crate::tunnel_room::rotation::tests::Device;
use crate::tunnel_room::{
    generate_recoverable_host_keypair, save_host_created_tunnel_room_as_active_at,
    save_host_created_tunnel_room_at, NewTunnelRoom,
};
use std::sync::Arc;
use std::time::Duration;
use xcloom_core::edge_tunnel::patch_chain::BaselineUuid;
use xcloom_core::edge_tunnel::TunnelKeyPair;
use xcloom_edge_relay::{build_edge_relay_router_with_hub, EdgeRelayConfig, EdgeRelayHub};

const UUID_A: &str = "1A2B3C4D-0000-1111-2222-333344445555";
const UUID_B: &str = "9F8E7D6C-0000-1111-2222-333344445555";
const HOST: &str = "BHostKeyOne";
const BUNDLE: &str = "com.example.app.dev";
const UDID: &str = "00008110-001A2B3C4D5E801E";
const DEVICE_FP: &str = "AB12 CD34 EF56 7890";
const TTL: u64 = 3_600;
const NOW: u64 = 1_800_000_000;

fn build(uuid: &str, bundle: &str, udid: Option<&str>) -> RoomBuild {
    RoomBuild::new(BaselineUuid::parse(uuid).unwrap(), bundle, udid)
}

/// A saved room that every check accepts.
fn reusable() -> SavedRoomFacts<'static> {
    SavedRoomFacts {
        host_pubkey_b64: HOST,
        host_secret_pubkey_b64: Some(HOST),
        pair_secret: Some("pair-secret"),
        pending_successor_room_id: None,
        baseline_uuid: Some(UUID_A),
        bundle_id: Some(BUNDLE),
        device_udid: Some(UDID),
        device: SavedDevice::Approved(DEVICE_FP),
        last_active_unix_secs: NOW - 10,
    }
}

/// Every row of the reuse decision, before and after the relay answered.
#[test]
fn room_reuse_decision_table() {
    use FreshRoomReason as R;
    use RelayDevice as D;
    use RelayRoomFacts::{Gone, Live};
    let fresh = RoomReuseDecision::Fresh;
    let reuse = RoomReuseDecision::Reuse;
    let ok = reusable();
    let with_udid = build(UUID_A, BUNDLE, Some(UDID));
    let any_device = build(UUID_A, BUNDLE, None);
    /// `(name, saved room, this session's build, relay answer, decision)`.
    type Row<'a> = (
        &'a str,
        Option<SavedRoomFacts<'a>>,
        &'a RoomBuild,
        Option<RelayRoomFacts<'a>>,
        RoomReuseDecision,
    );
    #[rustfmt::skip]
    let rows: Vec<Row<'_>> = vec![
        ("no saved room", None, &with_udid, None, fresh(R::NoSavedRoom)),
        ("saved state allows it; ask the relay", Some(ok), &with_udid, None, reuse),
        ("relay has the approved device paired", Some(ok), &with_udid, Some(Live(D::Paired(DEVICE_FP))), reuse),
        ("fingerprints compare in any spelling", Some(ok), &with_udid, Some(Live(D::Paired("ab12cd34ef567890"))), reuse),
        ("lower-case baseline record", Some(SavedRoomFacts { baseline_uuid: Some("1a2b3c4d-0000-1111-2222-333344445555"), ..ok }), &with_udid, None, reuse),
        // R-5 continuity owns a room with a rotation in flight, even a gone one.
        ("pending successor", Some(SavedRoomFacts { pending_successor_room_id: Some("rm_next"), ..ok }), &with_udid, None, fresh(R::PendingSuccessor)),
        ("pending successor on a gone room", Some(SavedRoomFacts { pending_successor_room_id: Some("rm_next"), ..ok }), &with_udid, Some(Gone), fresh(R::PendingSuccessor)),
        ("gone", Some(ok), &with_udid, Some(Gone), fresh(R::RoomGone)),
        ("gone wins over another build, so the room is forgotten", Some(SavedRoomFacts { baseline_uuid: Some(UUID_B), ..ok }), &with_udid, Some(Gone), fresh(R::RoomGone)),
        ("another host key", Some(SavedRoomFacts { host_pubkey_b64: "BHostKeyTwo", ..ok }), &with_udid, None, fresh(R::HostKeyChanged)),
        ("unreadable host secret", Some(SavedRoomFacts { host_secret_pubkey_b64: None, ..ok }), &with_udid, None, fresh(R::HostSecretMismatch)),
        ("host secret of another key", Some(SavedRoomFacts { host_secret_pubkey_b64: Some("BHostKeyTwo"), ..ok }), &with_udid, None, fresh(R::HostSecretMismatch)),
        ("no pair secret", Some(SavedRoomFacts { pair_secret: None, ..ok }), &with_udid, None, fresh(R::NoPairSecret)),
        ("blank pair secret", Some(SavedRoomFacts { pair_secret: Some("  "), ..ok }), &with_udid, None, fresh(R::NoPairSecret)),
        ("baseline not recorded", Some(SavedRoomFacts { baseline_uuid: None, ..ok }), &with_udid, None, fresh(R::BaselineUnknown)),
        ("another build", Some(SavedRoomFacts { baseline_uuid: Some(UUID_B), ..ok }), &with_udid, None, fresh(R::BaselineChanged)),
        ("bundle ID not recorded (older xcloom)", Some(SavedRoomFacts { bundle_id: None, ..ok }), &with_udid, None, fresh(R::BundleUnknown)),
        ("another bundle ID", Some(SavedRoomFacts { bundle_id: Some("com.example.app"), ..ok }), &with_udid, None, fresh(R::BundleChanged)),
        ("--device-udid given, none recorded", Some(SavedRoomFacts { device_udid: None, ..ok }), &with_udid, None, fresh(R::DeviceChanged)),
        ("--device-udid given, another recorded", Some(SavedRoomFacts { device_udid: Some("00008110-FFFFFFFFFFFFFFFF"), ..ok }), &with_udid, None, fresh(R::DeviceChanged)),
        ("--device-udid in another case", Some(SavedRoomFacts { device_udid: Some("00008110-001a2b3c4d5e801e"), ..ok }), &with_udid, None, reuse),
        ("no --device-udid: any recorded device", Some(SavedRoomFacts { device_udid: Some("00008110-FFFFFFFFFFFFFFFF"), ..ok }), &any_device, None, reuse),
        ("no approved device", Some(SavedRoomFacts { device: SavedDevice::NotApproved, ..ok }), &with_udid, None, fresh(R::NoApprovedDevice)),
        ("approved device revoked", Some(SavedRoomFacts { device: SavedDevice::Revoked, ..ok }), &with_udid, None, fresh(R::DeviceRevoked)),
        // Idle TTL boundary: one second short reuses, exactly the TTL does not.
        ("idle one second short of the TTL", Some(SavedRoomFacts { last_active_unix_secs: NOW - (TTL - 1), ..ok }), &with_udid, None, reuse),
        ("idle exactly the TTL", Some(SavedRoomFacts { last_active_unix_secs: NOW - TTL, ..ok }), &with_udid, None, fresh(R::IdleExpired)),
        ("saved time in the future (clock moved back)", Some(SavedRoomFacts { last_active_unix_secs: NOW + 60, ..ok }), &with_udid, None, reuse),
        ("relay has no device paired", Some(ok), &with_udid, Some(Live(D::NotPaired)), fresh(R::NotPairedOnRelay)),
        ("relay has a revoked device paired", Some(ok), &with_udid, Some(Live(D::Revoked)), fresh(R::DeviceRevoked)),
        ("relay reports an invalid device key", Some(ok), &with_udid, Some(Live(D::InvalidKey)), fresh(R::PairedDeviceMismatch)),
        ("relay has another device paired", Some(ok), &with_udid, Some(Live(D::Paired("FFFF 0000 1111 2222"))), fresh(R::PairedDeviceMismatch)),
    ];
    for (name, saved, want_build, relay, want) in rows {
        let input = RoomReuseInput {
            saved,
            want: RoomReuseWant {
                build: want_build,
                host_pubkey_b64: HOST,
                now_unix_secs: NOW,
                idle_ttl_secs: TTL,
            },
            relay,
        };
        assert_eq!(decide_room_reuse(&input), want, "{name}");
    }
}

#[test]
fn saved_room_facts_debug_redacts_pair_secret() {
    let facts = SavedRoomFacts {
        pair_secret: Some("super_secret_pair_facts"),
        ..reusable()
    };
    let dbg = format!("{facts:?}");
    assert!(
        !dbg.contains("super_secret_pair_facts"),
        "Debug leaked pair_secret: {dbg}"
    );
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
}

/// Only the room's own state file, or the active-room copy when it is this room's, dates its
/// last activity.
#[test]
fn last_activity_ignores_another_rooms_active_copy() {
    let rows = [
        (Some(100), None, 100),
        (Some(100), Some(("rm_other", 500)), 100),
        (Some(100), Some(("rm_a", 500)), 500),
        (Some(700), Some(("rm_a", 500)), 700),
        (None, Some(("rm_a", 500)), 500),
        (None, Some(("rm_other", 500)), 0),
        (None, None, 0),
    ];
    for (room_file, active, want) in rows {
        assert_eq!(
            room_last_active_unix_secs("rm_a", room_file, active),
            want,
            "{room_file:?} {active:?}"
        );
    }
}

fn set_mtime(path: &std::path::Path, unix_secs: u64) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(unix_secs))
        .unwrap();
}

fn new_room<'a>(relay_url: &'a str, room_id: &'a str, scalar: &'a [u8; 32]) -> NewTunnelRoom<'a> {
    NewTunnelRoom {
        relay_url,
        host_relay_url: Some(relay_url),
        room_id,
        room_token: "room-token",
        host_scalar: scalar,
        pair_secret: "a-pair-secret-long-enough-0123456789",
        local_hub: false,
        create_room_token: None,
    }
}

/// A fresh write to another room's active copy does not keep an idle room alive.
#[test]
fn another_rooms_active_copy_does_not_refresh_a_saved_room() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let (scalar, _) = generate_recoverable_host_keypair();
    let base = "https://relay.example";
    save_host_created_tunnel_room_at(&paths.rooms_dir, &new_room(base, "rm_a", &scalar)).unwrap();
    save_host_created_tunnel_room_as_active_at(&paths, &new_room(base, "rm_b", &scalar)).unwrap();
    let old = NOW - 2 * TTL;
    set_mtime(&paths.rooms_dir.join("rm_a.json"), old);
    set_mtime(&paths.rooms_dir.join("rm_b.json"), old);
    set_mtime(&paths.active_file, NOW);
    assert_eq!(saved_room_last_active_unix_secs(&paths, "rm_a"), old);
    assert_eq!(saved_room_last_active_unix_secs(&paths, "rm_b"), NOW);
}

/// The idle TTL is the relay's, as written in the protocol file both relays are tested against.
#[test]
fn reuse_ttl_is_the_relay_protocol_idle_ttl() {
    let protocol: serde_json::Value = serde_json::from_str(include_str!(
        "../../../xcloom-edge-relay/protocol/relay-protocol.json"
    ))
    .unwrap();
    assert_eq!(
        protocol["limits"]["default_room_idle_ttl_secs"].as_u64(),
        Some(relay_idle_ttl_secs())
    );
}

async fn local_relay() -> (String, String, tokio::task::JoinHandle<()>) {
    let token = xcloom_edge_relay::generate_edge_create_token();
    let hub = EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some(token.clone()),
        ..EdgeRelayConfig::default()
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let router = build_edge_relay_router_with_hub(Arc::new(hub));
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (base, token, task)
}

fn edit_saved(paths: &TunnelStatePaths, room_id: &str, f: impl FnOnce(&mut SavedTunnelRoomState)) {
    let mut saved =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(room_id))
            .filter(|s| s.room_id == room_id)
            .unwrap();
    f(&mut saved);
    persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved).unwrap();
}

fn active_room_id(paths: &TunnelStatePaths) -> Option<String> {
    read_saved_room_file(&paths.active_file).map(|s| s.room_id)
}

/// A host whose persistent key created a room on a local relay.
struct HostRoom {
    paths: TunnelStatePaths,
    base: String,
    create_token: String,
    scalar: [u8; 32],
    host_pub: String,
}

impl HostRoom {
    fn new(td: &tempfile::TempDir, base: &str, create_token: &str) -> Self {
        let (scalar, host_kp) = generate_recoverable_host_keypair();
        Self {
            paths: TunnelStatePaths::under(td.path()),
            base: base.to_string(),
            create_token: create_token.to_string(),
            scalar,
            host_pub: host_kp.public_key_x963_b64(),
        }
    }

    async fn reuse(
        &self,
        build: &RoomBuild,
    ) -> Result<std::result::Result<String, FreshRoomReason>> {
        let outcome = try_reuse_relay_room(&RoomReuseRequest {
            paths: &self.paths,
            device_relay_url: &self.base,
            host_api_base: &self.base,
            create_room_token: Some(&self.create_token),
            host_scalar: &self.scalar,
            host_pubkey_b64: &self.host_pub,
            build,
        })
        .await?;
        Ok(match outcome {
            RoomReuseOutcome::Reused(r) => Ok(r.room_id),
            RoomReuseOutcome::Fresh(reason) => Err(reason),
        })
    }
}

/// End to end on a local relay: a restart reattaches the saved room only for the same build,
/// bundle ID and device, with an approved, unrevoked device that the relay has paired with the
/// room, no R-5 rotation in flight, and a host secret that derives the host key; a reused room
/// becomes the active room.
#[tokio::test(flavor = "multi_thread")]
async fn a_restart_reattaches_only_a_room_paired_with_its_approved_device_for_the_same_build() {
    use FreshRoomReason as R;
    let td = tempfile::tempdir().unwrap();
    let (base, create_token, relay) = local_relay().await;
    let host = HostRoom::new(&td, &base, &create_token);
    let paths = host.paths.clone();
    let host_kp = host_keypair_from_hex(&hex::encode(host.scalar)).unwrap();
    let mut creator = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(create_token.clone()));
    let (room_id, room_token, _, created) = creator
        .create_room_with_keypair(&base, None, host_kp)
        .await
        .unwrap();
    let pair_secret = created.pair_secret.clone().unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &room_id,
            room_token: &room_token,
            host_scalar: &host.scalar,
            pair_secret: &pair_secret,
            local_hub: false,
            create_room_token: None,
        },
    )
    .unwrap();
    let a = build(UUID_A, BUNDLE, Some(UDID));

    assert_eq!(host.reuse(&a).await.unwrap(), Err(R::BaselineUnknown));
    record_room_baseline(&paths, &room_id, &a).await.unwrap();
    let saved =
        load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&room_id))
            .unwrap();
    assert_eq!(saved.baseline_uuid.as_deref(), Some(UUID_A));
    assert_eq!(saved.bundle_id.as_deref(), Some(BUNDLE));
    assert_eq!(saved.device_udid.as_deref(), Some(UDID));
    assert_eq!(host.reuse(&a).await.unwrap(), Err(R::NoApprovedDevice));

    let dev_kp = TunnelKeyPair::generate();
    let dev_fp = tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();
    edit_saved(&paths, &room_id, |s| {
        s.approved_device_fingerprint = Some(dev_fp.clone())
    });
    assert_eq!(host.reuse(&a).await.unwrap(), Err(R::NotPairedOnRelay));
    Device::pair(
        &dev_kp,
        &base,
        &room_id,
        &room_token,
        &pair_secret,
        &host.host_pub,
    )
    .await;

    // Another room on another relay is active; a reuse makes this room the active one again.
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &new_room("https://other-relay.example", "rm_other", &host.scalar),
    )
    .unwrap();
    assert_eq!(host.reuse(&a).await.unwrap(), Ok(room_id.clone()));
    assert_eq!(active_room_id(&paths).as_deref(), Some(room_id.as_str()));
    // Without --device-udid the recorded device does not matter.
    assert_eq!(
        host.reuse(&build(UUID_A, BUNDLE, None)).await.unwrap(),
        Ok(room_id.clone())
    );

    let mismatches = [
        (build(UUID_B, BUNDLE, Some(UDID)), R::BaselineChanged),
        (
            build(UUID_A, "com.example.other.dev", Some(UDID)),
            R::BundleChanged,
        ),
        (
            build(UUID_A, BUNDLE, Some("00008110-FFFFFFFFFFFFFFFF")),
            R::DeviceChanged,
        ),
    ];
    for (other, reason) in mismatches {
        assert_eq!(host.reuse(&other).await.unwrap(), Err(reason), "{other:?}");
    }

    // One field changed on disk at a time, each restored before the next. A refused reuse leaves
    // the saved room as it was (a pending successor stays for R-5 recovery).
    let other_host_secret = hex::encode(generate_recoverable_host_keypair().0);
    let other_fp =
        tunnel_key_fingerprint(&TunnelKeyPair::generate().public_key_x963_b64()).unwrap();
    type Edit = Box<dyn Fn(&mut SavedTunnelRoomState)>;
    let edits: Vec<(&str, Edit, R)> = vec![
        (
            "state from an older xcloom has no bundle ID",
            Box::new(|s: &mut SavedTunnelRoomState| s.bundle_id = None),
            R::BundleUnknown,
        ),
        (
            "an R-5 rotation is in flight",
            Box::new(|s: &mut SavedTunnelRoomState| {
                s.pending_successor_room_id = Some("rm_next".into())
            }),
            R::PendingSuccessor,
        ),
        (
            "corrupted host secret",
            Box::new(|s: &mut SavedTunnelRoomState| s.host_secret_hex = "not-hex".into()),
            R::HostSecretMismatch,
        ),
        (
            "host secret of another key",
            Box::new(move |s: &mut SavedTunnelRoomState| {
                s.host_secret_hex = other_host_secret.clone()
            }),
            R::HostSecretMismatch,
        ),
        (
            "another device was approved than the relay has paired",
            Box::new(move |s: &mut SavedTunnelRoomState| {
                s.approved_device_fingerprint = Some(other_fp.clone())
            }),
            R::PairedDeviceMismatch,
        ),
    ];
    let load = || {
        let saved =
            load_saved_tunnel_room_from_paths(&paths.rooms_dir, &paths.active_file, Some(&room_id))
                .unwrap();
        serde_json::to_value(saved).unwrap()
    };
    for (name, edit, reason) in edits {
        let before = load();
        edit_saved(&paths, &room_id, |s| edit(s));
        let edited = load();
        assert_eq!(host.reuse(&a).await.unwrap(), Err(reason), "{name}");
        assert_eq!(
            load(),
            edited,
            "{name}: the refused room was left as it was"
        );
        let before: SavedTunnelRoomState = serde_json::from_value(before).unwrap();
        persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &before).unwrap();
        assert_eq!(
            host.reuse(&a).await.unwrap(),
            Ok(room_id.clone()),
            "{name} restored"
        );
    }

    // The relay does not answer: reported as an error, and the saved room is kept.
    relay.abort();
    let _ = relay.await;
    assert!(host.reuse(&a).await.is_err());
    assert!(paths
        .rooms_dir
        .join(format!("{}.json", sanitize_room_file_stem(&room_id)))
        .is_file());

    // A revoked device is refused from the saved state alone, before the relay is asked.
    TrustedDeviceRegistry::revoke_at(&paths.trusted_devices_file(), &dev_fp).unwrap();
    assert_eq!(host.reuse(&a).await.unwrap(), Err(R::DeviceRevoked));
}

/// A saved room the relay no longer has is forgotten (its state and the active pointer) and a
/// new room is created; a later restart finds no saved room.
#[tokio::test(flavor = "multi_thread")]
async fn a_room_the_relay_no_longer_has_is_forgotten() {
    let td = tempfile::tempdir().unwrap();
    let (base, create_token, _relay) = local_relay().await;
    let host = HostRoom::new(&td, &base, &create_token);
    let paths = host.paths.clone();
    let room_id = "rm_the_relay_never_had";
    save_host_created_tunnel_room_as_active_at(&paths, &new_room(&base, room_id, &host.scalar))
        .unwrap();
    let a = build(UUID_A, BUNDLE, None);
    record_room_baseline(&paths, room_id, &a).await.unwrap();
    edit_saved(&paths, room_id, |s| {
        s.approved_device_fingerprint = Some(DEVICE_FP.into())
    });

    assert_eq!(
        host.reuse(&a).await.unwrap(),
        Err(FreshRoomReason::RoomGone)
    );
    assert!(!paths.rooms_dir.join(format!("{room_id}.json")).exists());
    assert!(!paths.active_file.exists());
    assert_eq!(
        host.reuse(&a).await.unwrap(),
        Err(FreshRoomReason::NoSavedRoom)
    );
}

/// The saved room can change while the relay is asked about it (another process saves its
/// sequence numbers): the reused room is built from the second locked read, so its client never
/// sends with a sequence number the room already used.
#[tokio::test(flavor = "multi_thread")]
async fn a_reused_room_carries_what_was_saved_while_the_relay_was_asked() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let token = xcloom_edge_relay::generate_edge_create_token();
    let hub = EdgeRelayHub::new(EdgeRelayConfig {
        create_room_token: Some(token.clone()),
        ..EdgeRelayConfig::default()
    });
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let host = HostRoom::new(&td, &base, &token);
    let host_kp = host_keypair_from_hex(&hex::encode(host.scalar)).unwrap();
    let mut creator = EdgeTunnelHostClient::new()
        .unwrap()
        .with_create_room_token(Some(token.clone()));

    // The first host-poll stands for the relay call: the room file changes while it is open.
    let room_slot: Arc<std::sync::OnceLock<String>> = Arc::default();
    let edited = Arc::new(AtomicBool::new(false));
    let (hook_paths, hook_room, hook_edited) = (paths.clone(), room_slot.clone(), edited.clone());
    let router = build_edge_relay_router_with_hub(Arc::new(hub)).layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let (paths, room, edited) =
                (hook_paths.clone(), hook_room.clone(), hook_edited.clone());
            async move {
                if req.uri().path().ends_with("/host-poll")
                    && let Some(room_id) = room.get()
                    && !edited.swap(true, Ordering::SeqCst)
                {
                    edit_saved(&paths, room_id, |s| {
                        s.session_state.next_tx_seq = 777;
                    });
                }
                next.run(req).await
            }
        },
    ));
    let relay = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let (room_id, room_token, _, created) = creator
        .create_room_with_keypair(&base, None, host_kp)
        .await
        .unwrap();
    let pair_secret = created.pair_secret.clone().unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: &base,
            host_relay_url: Some(&base),
            room_id: &room_id,
            room_token: &room_token,
            host_scalar: &host.scalar,
            pair_secret: &pair_secret,
            local_hub: false,
            create_room_token: None,
        },
    )
    .unwrap();
    let a = build(UUID_A, BUNDLE, None);
    record_room_baseline(&paths, &room_id, &a).await.unwrap();
    let dev_kp = TunnelKeyPair::generate();
    let dev_fp = tunnel_key_fingerprint(&dev_kp.public_key_x963_b64()).unwrap();
    edit_saved(&paths, &room_id, |s| {
        s.approved_device_fingerprint = Some(dev_fp.clone());
        s.session_state.next_tx_seq = 5;
    });
    Device::pair(
        &dev_kp,
        &base,
        &room_id,
        &room_token,
        &pair_secret,
        &host.host_pub,
    )
    .await;
    room_slot.set(room_id.clone()).unwrap();

    let outcome = try_reuse_relay_room(&RoomReuseRequest {
        paths: &paths,
        device_relay_url: &base,
        host_api_base: &base,
        create_room_token: Some(&token),
        host_scalar: &host.scalar,
        host_pubkey_b64: &host.host_pub,
        build: &a,
    })
    .await
    .unwrap();
    let RoomReuseOutcome::Reused(reused) = outcome else {
        panic!("the paired room is reused");
    };
    assert!(edited.load(Ordering::SeqCst), "the relay was asked once");
    assert_eq!(reused.room_id, room_id);
    assert_eq!(
        reused.client.next_tx_seq(),
        777,
        "the client sends after what the room file held when the reuse was committed"
    );
    assert_eq!(reused.pair_secret, pair_secret);
    relay.abort();
}
