use super::*;

#[test]
fn secret_bearing_tunnel_structs_redact_secrets_in_debug() {
    let start = TunnelStartOptions {
        relay_url: Some("https://relay.example".into()),
        pair_secret: Some("super_secret_pair_1".into()),
        ..Default::default()
    };
    let status = TunnelStatusOptions {
        room_id: Some("rm_dbg".into()),
        room_token: Some("rtk_super_secret_2".into()),
        ..Default::default()
    };
    let push = TunnelPushOptions {
        room_token: Some("rtk_push_secret_3".into()),
        pair_secret: Some("pair_push_secret_4".into()),
        host_secret_hex: Some("deadbeef_host_secret_5".into()),
        ..Default::default()
    };
    let saved = SavedTunnelRoomState {
        relay_url: "https://relay.example".into(),
        host_relay_url: None,
        room_id: "rm_dbg".into(),
        room_token: "rtk_saved_secret_6".into(),
        host_pubkey_x963_b64: "BPublicKey".into(),
        host_secret_hex: "00112233_saved_host_secret_7".into(),
        pair_secret: Some("saved_pair_secret_8".into()),
        approved_device_fingerprint: Some("AB12 CD34 EF56 7890".into()),
        last_generation: 3,
        local_hub: false,
        create_room_token: Some("create_tok_secret_9".into()),
        pending_successor_room_id: None,
        rotated_from_room_id: None,
        session_state: TunnelSessionStateSnapshot::default(),
        artifacts_dir: None,
        baseline_uuid: None,
        bundle_id: None,
        device_udid: None,
    };
    let all_dbg = format!("{start:?}\n{status:?}\n{push:?}\n{saved:?}");
    for secret in [
        "super_secret_pair_1",
        "rtk_super_secret_2",
        "rtk_push_secret_3",
        "pair_push_secret_4",
        "deadbeef_host_secret_5",
        "rtk_saved_secret_6",
        "00112233_saved_host_secret_7",
        "saved_pair_secret_8",
        "create_tok_secret_9",
    ] {
        assert!(
            !all_dbg.contains(secret),
            "Debug leaked {secret}: {all_dbg}"
        );
    }
    assert!(all_dbg.contains("[REDACTED]"));
    assert!(all_dbg.contains("rm_dbg"));
}

#[test]
fn read_saved_room_file_survives_concurrent_atomic_persist_updates() {
    let td = tempfile::tempdir().unwrap();
    let paths = TunnelStatePaths::under(td.path());
    let (scalar, _) = crate::tunnel_client::generate_recoverable_host_keypair();
    let mut saved = NewTunnelRoom {
        relay_url: "https://relay.example",
        host_relay_url: None,
        room_id: "rm_race",
        room_token: "rtk_race",
        host_scalar: &scalar,
        pair_secret: "pair_race",
        local_hub: false,
        create_room_token: None,
    }
    .to_saved()
    .unwrap();
    save_host_created_tunnel_room_as_active_at(
        &paths,
        &NewTunnelRoom {
            relay_url: "https://relay.example",
            host_relay_url: None,
            room_id: "rm_race",
            room_token: "rtk_race",
            host_scalar: &scalar,
            pair_secret: "pair_race",
            local_hub: false,
            create_room_token: None,
        },
    )
    .unwrap();

    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer_done = std::sync::Arc::clone(&done);
    let writer_paths = paths.clone();
    let writer = std::thread::spawn(move || {
        for gen_num in 1..=80u64 {
            saved.last_generation = gen_num;
            persist_tunnel_room_state(&writer_paths.rooms_dir, &writer_paths.active_file, &saved)
                .unwrap();
        }
        writer_done.store(true, std::sync::atomic::Ordering::Release);
    });

    let mut reads = 0usize;
    while !done.load(std::sync::atomic::Ordering::Acquire) || reads < 20 {
        let loaded = read_saved_room_file(&paths.active_file)
            .expect("atomic persist must never yield None on concurrent read");
        assert_eq!(loaded.room_id, "rm_race");
        reads += 1;
    }
    writer.join().unwrap();
}
