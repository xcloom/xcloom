use super::*;
use crate::Cli;
#[cfg(target_os = "macos")]
use anyhow::{bail, Context, Result};
use clap::Parser;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(target_os = "macos")]
use std::io::Write;
#[cfg(target_os = "macos")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(target_os = "macos")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(target_os = "macos")]
use std::sync::Mutex;
#[cfg(target_os = "macos")]
use std::time::{Duration, Instant};
use tempfile::TempDir;
#[cfg(target_os = "macos")]
use xcloom_repro::seal_capsule;
use xcloom_repro::{
    KeychainShadowManifest, NetworkExchange, ReproCapsulePayload, UiBreadcrumb, VirtualClockSpec,
};
#[cfg(target_os = "macos")]
use xcloom_sim::HydrationReport;
#[cfg(target_os = "macos")]
use xcloom_sim::MachOBuildPlatform;

#[test]
fn regression_05_6_repro_pack_refuses_raw_unsliced_sqlite_db() {
    let td = TempDir::new().unwrap();
    let in_dir = td.path().join("capture_raw_root");
    fs::create_dir_all(&in_dir).unwrap();
    fs::write(
        in_dir.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .unwrap();

    let raw_db = in_dir.join("app.sqlite");
    let conn = rusqlite::Connection::open(&raw_db).unwrap();
    conn.execute_batch(
        "CREATE TABLE session (id INTEGER PRIMARY KEY, token TEXT);
         INSERT INTO session VALUES (1, 'raw-plaintext-token');",
    )
    .unwrap();
    drop(conn);

    let key = [0x44u8; 32];
    let out_capsule = td.path().join("bad.xclr");
    let err_root = execute_pack(&in_dir, &out_capsule, &key).unwrap_err();
    assert!(
        err_root.to_string().contains("slice-sqlite"),
        "expected slice-sqlite guidance for root raw db, got: {err_root}"
    );

    // Also refused when raw unsliced DB is placed under `sqlite/`.
    let in_dir_sub = td.path().join("capture_raw_sub");
    fs::create_dir_all(in_dir_sub.join("sqlite")).unwrap();
    fs::write(
        in_dir_sub.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .unwrap();
    fs::copy(&raw_db, in_dir_sub.join("sqlite/app.sqlite")).unwrap();
    let err_sub = execute_pack(&in_dir_sub, &out_capsule, &key).unwrap_err();
    assert!(
        err_sub.to_string().contains("slice-sqlite"),
        "expected slice-sqlite guidance for sqlite/ raw db, got: {err_sub}"
    );

    // Verified slice produced by `slice-sqlite` succeeds and contains zero plaintext tokens.
    let in_dir_ok = td.path().join("capture_sliced");
    fs::create_dir_all(in_dir_ok.join("sqlite")).unwrap();
    fs::write(
        in_dir_ok.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .unwrap();
    let sliced_db = in_dir_ok.join("sqlite/app.sqlite");
    execute_slice_sqlite(&raw_db, &sliced_db, &[], &["session:1".to_string()], None).unwrap();
    execute_pack(&in_dir_ok, &out_capsule, &key).unwrap();
    assert!(out_capsule.is_file());
}

#[test]
fn regression_05_7_repro_keygen_0600_key_file_permissions_and_env_var() {
    let td = TempDir::new().unwrap();
    let key_path = td.path().join("repro.key");

    // CLI parses keygen, --key-file, and pack/unpack without --key-hex.
    assert!(Cli::try_parse_from(["xcloom", "repro", "keygen", "--out", "k.hex", "--json"]).is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "repro",
        "pack",
        "--input-dir",
        "in",
        "--out",
        "out.xclr",
        "--key-file",
        "k.hex",
    ])
    .is_ok());
    assert!(Cli::try_parse_from([
        "xcloom",
        "repro",
        "unpack",
        "--capsule",
        "out.xclr",
        "--out-dir",
        "sb",
    ])
    .is_ok());

    // Keygen creates mode-0600 file on Unix and omits raw key from JSON response.
    let kg = execute_keygen(Some(&key_path), false).unwrap();
    assert_eq!(kg["ok"], true);
    assert!(kg.get("key_hex").is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "keygen must create 0600 key file");
    }

    // Valid 0600 key file resolves cleanly.
    let key = resolve_key_32(Some(&key_path), None, REPRO_KEY_ENV).unwrap();
    assert_eq!(key.len(), 32);

    // Group/world-readable key file (0644) MUST be rejected on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let bad_key_path = td.path().join("world_readable.key");
        fs::write(&bad_key_path, format!("{}\n", hex::encode(key))).unwrap();
        fs::set_permissions(&bad_key_path, fs::Permissions::from_mode(0o644)).unwrap();
        let err = resolve_key_32(Some(&bad_key_path), None, REPRO_KEY_ENV).unwrap_err();
        assert!(
            err.to_string().contains("0600"),
            "expected 0600 permission error, got: {err}"
        );
    }

    // Environment variable lookup works when neither --key-file nor --key-hex is provided.
    let unique_env = "XCLOOM_TEST_REPRO_KEY_HEX_05_7";
    let mut env = xcloom_test_support::EnvGuard::new();
    env.set(unique_env, hex::encode(key));
    let from_env = resolve_key_32(None, None, unique_env).unwrap();
    drop(env);
    assert_eq!(from_env, key);
}

#[test]
fn regression_05_8_repro_pack_fails_when_virtual_clock_missing() {
    let td = TempDir::new().unwrap();
    let in_dir = td.path().join("no_clock");
    fs::create_dir_all(&in_dir).unwrap();
    fs::write(in_dir.join("user_defaults.json"), r#"{"theme":"dark"}"#).unwrap();

    let out_capsule = td.path().join("out.xclr");
    let err = execute_pack(&in_dir, &out_capsule, &[0x33u8; 32]).unwrap_err();
    assert!(
        err.to_string().contains("virtual_clock.json"),
        "expected explicit missing virtual_clock.json error, got: {err}"
    );
    assert!(!out_capsule.exists());
}

#[test]
fn regression_repro_keygen_refuses_overwrite_without_force_and_preserves_original_key() {
    let td = TempDir::new().unwrap();
    let key_path = td.path().join("existing_repro.key");

    // First creation succeeds.
    run_mcp_repro(&json!({"action": "keygen", "out": key_path})).unwrap();
    let original = fs::read_to_string(&key_path).unwrap();

    // Second keygen to the same path without force MUST fail and leave the original key untouched.
    let err = run_mcp_repro(&json!({"action": "keygen", "out": key_path})).unwrap_err();
    assert!(
        err.to_string().contains("force") || err.to_string().contains("exist"),
        "expected overwrite refusal mentioning --force, got: {err}"
    );
    assert_eq!(
        fs::read_to_string(&key_path).unwrap(),
        original,
        "failed keygen must not overwrite original key"
    );

    // CLI parses --force on `xcloom repro keygen` and explicit force overwrites cleanly.
    assert!(
        Cli::try_parse_from(["xcloom", "repro", "keygen", "--out", "k.hex", "--force"]).is_ok()
    );
    run_mcp_repro(&json!({"action": "keygen", "out": key_path, "force": true})).unwrap();
    let replaced = fs::read_to_string(&key_path).unwrap();
    assert_ne!(replaced, original);
}

#[test]
fn regression_repro_pack_unpack_scrubs_raw_keychain_shadow_json() {
    let td = TempDir::new().unwrap();
    let in_dir = td.path().join("raw_kc_in");
    fs::create_dir_all(&in_dir).unwrap();
    fs::write(
        in_dir.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .unwrap();
    fs::write(
        in_dir.join("keychain_shadow.json"),
        r#"{"entries":[{"service":"com.example.wallet","account":"pin","shadow_value":"MyRawPIN_4321"}]}"#,
    )
    .unwrap();

    let key = [0x88u8; 32];
    let capsule_path = td.path().join("kc.xclr");
    execute_pack(&in_dir, &capsule_path, &key).unwrap();

    let out_dir = td.path().join("kc_unpacked");
    execute_unpack(&capsule_path, &out_dir, &key, None).unwrap();

    let unpacked_json = fs::read_to_string(out_dir.join("repro/keychain_shadow.json")).unwrap();
    let unpacked_tsv = fs::read_to_string(out_dir.join("repro/keychain_shadow.tsv")).unwrap();
    assert!(
        !unpacked_json.contains("MyRawPIN_4321"),
        "raw PIN leaked into unpacked keychain_shadow.json: {unpacked_json}"
    );
    assert!(
        !unpacked_tsv.contains("MyRawPIN_4321"),
        "raw PIN leaked into unpacked keychain_shadow.tsv: {unpacked_tsv}"
    );
    assert!(unpacked_json.contains("XCLOOM_KC_SHADOW_"));
    assert!(unpacked_tsv.contains("XCLOOM_KC_SHADOW_"));
}

#[test]
fn build_shim_and_replay_sim_cli_parsing_and_fail_closed_validation() {
    // 1. CLI parses build-shim and replay-sim with defaults and overrides.
    assert!(Cli::try_parse_from([
        "xcloom",
        "repro",
        "build-shim",
        "--platform",
        "ios-simulator",
        "--out",
        "/tmp/libXCLoomReproShim.dylib",
        "--json",
    ])
    .is_ok());

    assert!(Cli::try_parse_from([
        "xcloom",
        "repro",
        "replay-sim",
        "--capsule",
        "bug.xclr",
        "--key-file",
        "repro.key",
        "--udid",
        "00000000-0000-4000-8000-0000000000B2",
        "--bundle-id",
        "com.example.FoodTruck",
        "--timeout-secs",
        "20",
        "--hydrate-container",
        "true",
        "--serve-http-mocks",
        "true",
        "--terminate-existing",
        "--json",
    ])
    .is_ok());

    // 2. replay-sim MUST NOT accept --key-hex on argv.
    assert!(Cli::try_parse_from([
        "xcloom",
        "repro",
        "replay-sim",
        "--capsule",
        "bug.xclr",
        "--key-hex",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "--udid",
        "00000000-0000-4000-8000-0000000000B2",
        "--bundle-id",
        "com.example.FoodTruck",
    ])
    .is_err());

    // 3. build-shim rejects ios-device and unknown platforms.
    assert!(validate_build_shim_platform("macos").is_ok());
    assert!(validate_build_shim_platform("ios-simulator").is_ok());
    let err_dev = validate_build_shim_platform("ios-device").unwrap_err();
    assert!(err_dev.to_string().contains("ios-device"));
    assert!(validate_build_shim_platform("tvos").is_err());

    // MCP build_shim rejects ios-device fail-closed.
    let mcp_err_dev = run_mcp_repro(&json!({
        "action": "build_shim",
        "platform": "ios-device",
        "out": "/tmp/libXCLoomReproShim.dylib",
    }))
    .unwrap_err();
    assert!(mcp_err_dev.to_string().contains("ios-device"));

    // 4. Shared-machine safety: reject "booted" and invalid UDIDs.
    assert!(validate_explicit_sim_udid("booted").is_err());
    assert!(validate_explicit_sim_udid("BOOTED").is_err());
    assert!(validate_explicit_sim_udid("").is_err());
    assert!(validate_explicit_sim_udid("not-a-uuid!").is_err());
    assert_eq!(
        validate_explicit_sim_udid("00000000-0000-4000-8000-0000000000B2").unwrap(),
        "00000000-0000-4000-8000-0000000000B2"
    );

    // 5. MCP replay_sim rejects raw key_hex explicitly.
    let rejected_key_hex = "a".repeat(64);
    let mcp_err_key = run_mcp_repro(&json!({
        "action": "replay_sim",
        "capsule": "/tmp/a.xclr",
        "key_file": "/tmp/a.key",
        "key_hex": rejected_key_hex,
        "udid": "00000000-0000-4000-8000-0000000000B2",
        "bundle_id": "com.example.FoodTruck",
    }))
    .unwrap_err();
    assert!(mcp_err_key.to_string().contains("key_hex"));

    // 6. PID parser extracts real PID from simctl launch output.
    assert_eq!(
        parse_simctl_launch_pid(
            "com.example.apple-samplecode.Food-Truck: 48291\n",
            "com.example.apple-samplecode.Food-Truck"
        )
        .unwrap(),
        48291
    );
    assert!(parse_simctl_launch_pid("no pid here", "com.example.App").is_err());
}

#[test]
fn json_to_plist_and_hydration_seed_layout_round_trip() {
    let td = TempDir::new().unwrap();
    let seed_dir = td.path().join("seed");
    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_700_000_000_000,
            timezone_iana: "UTC".to_string(),
            locale_id: "en_US".to_string(),
        },
        keychain_shadow: KeychainShadowManifest::default(),
        user_defaults_json: json!({
            "selectedTruck": "waffle-wagon",
            "orderCount": 42,
            "isReproActive": true,
            "skippedNull": null,
            "tags": ["breakfast", "glaze"]
        }),
        sqlite_slices: BTreeMap::from([(
            "state.sqlite".to_string(),
            b"SQLite format 3\0test-bytes".to_vec(),
        )]),
        network_exchanges: Vec::new(),
        ui_breadcrumbs: Vec::new(),
    };

    let prepared =
        prepare_hydration_seed_dir(&seed_dir, "com.example.FoodTruck", &payload).unwrap();
    assert_eq!(
        prepared.prefs_rel,
        PathBuf::from("Library/Preferences/com.example.FoodTruck.plist")
    );
    assert_eq!(
        prepared.sqlite_rels,
        vec![PathBuf::from("Documents/state.sqlite")]
    );

    let plist_val = plist::Value::from_file(seed_dir.join(&prepared.prefs_rel)).unwrap();
    let dict = plist_val.as_dictionary().unwrap();
    assert_eq!(
        dict.get("selectedTruck").and_then(plist::Value::as_string),
        Some("waffle-wagon")
    );
    assert_eq!(
        dict.get("orderCount")
            .and_then(plist::Value::as_signed_integer),
        Some(42)
    );
    assert_eq!(
        dict.get("isReproActive").and_then(plist::Value::as_boolean),
        Some(true)
    );
    assert!(dict.get("skippedNull").is_none());
}

#[cfg(unix)]
#[test]
fn regression_staging_into_container_tmp_refuses_symlinks_and_protects_host_canary() {
    let td = TempDir::new().unwrap();
    let host_dir = td.path().join("host_outside");
    fs::create_dir_all(&host_dir).unwrap();
    let host_canary = host_dir.join("canary.txt");
    fs::write(&host_canary, b"ORIGINAL_HOST_CANARY").unwrap();

    // Case 1: `<container>/tmp` itself is a symlink pointing outside the container.
    let container_sym_tmp = td.path().join("container_sym_tmp");
    fs::create_dir_all(container_sym_tmp.join("Documents")).unwrap();
    fs::create_dir_all(container_sym_tmp.join("Library")).unwrap();
    std::os::unix::fs::symlink(&host_dir, container_sym_tmp.join("tmp")).unwrap();

    let err_backup = ContainerSnapshotBackup::capture(&container_sym_tmp)
        .err()
        .expect("ContainerSnapshotBackup must reject symlinked container/tmp");
    assert!(
        err_backup.to_string().contains("symlink"),
        "expected symlink error from snapshot, got: {err_backup}"
    );

    let err_subdir = ensure_confined_non_symlink_subdir(&container_sym_tmp, "tmp")
        .expect_err("ensure_confined_non_symlink_subdir must reject symlinked tmp/");
    assert!(
        err_subdir.to_string().contains("symlink"),
        "expected symlink error from ensure_confined_non_symlink_subdir, got: {err_subdir}"
    );
    assert!(
        !host_dir.join("libXCLoomReproShim.dylib").exists(),
        "nothing must be written into external host dir"
    );

    // Case 2: `<container>/tmp/libXCLoomReproShim.dylib` is a symlink pointing to host canary.
    let container_sym_file = td.path().join("container_sym_file");
    fs::create_dir_all(container_sym_file.join("tmp")).unwrap();
    std::os::unix::fs::symlink(
        &host_canary,
        container_sym_file.join("tmp/libXCLoomReproShim.dylib"),
    )
    .unwrap();

    let verified_tmp = ensure_confined_non_symlink_subdir(&container_sym_file, "tmp").unwrap();
    let err_stage = stage_file_into_confined_dir_nofollow(
        &verified_tmp,
        "libXCLoomReproShim.dylib",
        b"MACH_O_PAYLOAD",
        0o755,
    )
    .expect_err("stage_file_into_confined_dir_nofollow must reject symlink target");
    assert!(
        err_stage.to_string().contains("symlink"),
        "expected symlink error from staging, got: {err_stage}"
    );
    assert_eq!(
        fs::read(&host_canary).unwrap(),
        b"ORIGINAL_HOST_CANARY",
        "host canary file must remain completely untouched"
    );
}

#[test]
fn regression_container_snapshot_rolls_back_partial_hydration_failure_byte_for_byte() {
    let td = TempDir::new().unwrap();
    let container = td.path().join("container");
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::create_dir_all(container.join("Library/Preferences")).unwrap();
    fs::create_dir_all(container.join("tmp")).unwrap();

    // Pre-existing user files in Documents/ and Library/ plus a collision directory in Library/
    // that causes mid-hydration failure after Documents/ has already been overwritten.
    fs::write(
        container.join("Documents/user_notes.txt"),
        b"ORIGINAL_USER_NOTES",
    )
    .unwrap();
    fs::write(
        container.join("Library/Preferences/existing.plist"),
        b"ORIGINAL_PREFS",
    )
    .unwrap();
    let collision_dir = container.join("Library/Preferences/com.example.App.plist");
    fs::create_dir_all(&collision_dir).unwrap();
    fs::write(collision_dir.join("keep.dat"), b"KEEP_DIR_CONTENT").unwrap();

    let mut backup = ContainerSnapshotBackup::capture(&container).unwrap();

    let seed = td.path().join("seed");
    fs::create_dir_all(seed.join("Documents")).unwrap();
    fs::create_dir_all(seed.join("Library/Preferences")).unwrap();
    fs::write(
        seed.join("Documents/user_notes.txt"),
        b"OVERWRITTEN_BY_CAPSULE",
    )
    .unwrap();
    fs::write(
        seed.join("Documents/injected_new.sqlite"),
        b"NEW_CAPSULE_DB",
    )
    .unwrap();
    fs::write(
        seed.join("Library/Preferences/com.example.App.plist"),
        b"<plist/>",
    )
    .unwrap();

    // Hydrating fails mid-way at Library/Preferences/com.example.App.plist (dir collision),
    // after Documents/ was already modified.
    let hydrate_err = xcloom_sim::hydrate_container_dir(&seed, &container)
        .expect_err("mid-hydration directory collision must fail");
    assert!(hydrate_err.to_string().contains("existing directory"));
    assert_eq!(
        fs::read(container.join("Documents/user_notes.txt")).unwrap(),
        b"OVERWRITTEN_BY_CAPSULE"
    );

    // Rollback restores Documents/ and Library/ byte-for-byte and removes injected files.
    backup.restore().unwrap();
    assert_eq!(
        fs::read(container.join("Documents/user_notes.txt")).unwrap(),
        b"ORIGINAL_USER_NOTES"
    );
    assert!(
        !container.join("Documents/injected_new.sqlite").exists(),
        "partially hydrated new file must be removed on rollback"
    );
    assert_eq!(
        fs::read(container.join("Library/Preferences/existing.plist")).unwrap(),
        b"ORIGINAL_PREFS"
    );
    assert_eq!(
        fs::read(collision_dir.join("keep.dat")).unwrap(),
        b"KEEP_DIR_CONTENT"
    );
}

#[cfg(unix)]
#[test]
fn regression_container_snapshot_restore_failure_persists_backup_and_prints_recovery_command() {
    struct CleanupDirGuard(PathBuf);
    impl Drop for CleanupDirGuard {
        fn drop(&mut self) {
            if self.0.exists() {
                let _rm = fs::remove_dir_all(&self.0);
            }
        }
    }

    let td = TempDir::new().unwrap();
    let container = td.path().join("container");
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::create_dir_all(container.join("Library/Preferences")).unwrap();
    fs::create_dir_all(container.join("tmp")).unwrap();
    fs::write(
        container.join("Documents/important.txt"),
        b"USER_DATA_MUST_SURVIVE",
    )
    .unwrap();

    let mut backup = ContainerSnapshotBackup::capture(&container).unwrap();
    let baseline_dir = backup.backup_root_path().unwrap().join("cfprefsd-baseline");
    fs::create_dir_all(&baseline_dir).unwrap();
    let baseline_plist = baseline_dir.join("dev.xcloom.app.plist");
    fs::write(&baseline_plist, b"bplist00").unwrap();
    backup.set_recovery_sim_context(RecoverySimContext {
        udid: "11111111-1111-1111-1111-111111111111".to_string(),
        bundle_id: "dev.xcloom.app".to_string(),
        baseline_dir: baseline_dir.clone(),
        captured_domains: vec!["dev.xcloom.app".to_string()],
    });

    // Plant a symlink at container/Library so restore() fails mid-way after handling Documents/.
    let external = td.path().join("external");
    fs::create_dir_all(&external).unwrap();
    fs::remove_dir_all(container.join("Library")).unwrap();
    std::os::unix::fs::symlink(&external, container.join("Library")).unwrap();

    let err = backup
        .restore()
        .expect_err("restore must fail when Library is replaced by a symlink");
    let err_msg = format!("{err:#}");
    let persisted_path = backup
        .persisted_backup_path
        .clone()
        .expect("backup path must be persisted on restore failure");
    // RAII guard ensures `$TMPDIR` never leaks a preserved backup even if an assertion panics.
    let _cleanup_persisted = CleanupDirGuard(persisted_path.clone());

    // Drop backup BEFORE checking disk to prove TempDir did NOT delete the persisted backup.
    drop(backup);

    assert!(
        err_msg.contains(&persisted_path.display().to_string()),
        "restore failure must report preserved backup path; got: {err_msg}"
    );
    assert!(
        err_msg.contains("simctl terminate "),
        "restore failure must terminate app before restoring; got: {err_msg}"
    );
    assert!(
        err_msg.contains("rm -rf "),
        "restore failure must clear modified subdirs before ditto; got: {err_msg}"
    );
    assert!(
        err_msg.contains("ditto "),
        "restore failure must include ditto recovery steps; got: {err_msg}"
    );
    assert!(
        err_msg.contains("defaults import "),
        "restore failure must restore cfprefsd baseline; got: {err_msg}"
    );
    assert!(
        persisted_path.is_dir(),
        "persisted backup dir must survive Drop at {}",
        persisted_path.display()
    );
    assert_eq!(
        fs::read(persisted_path.join("container-backup/Documents/important.txt")).unwrap(),
        b"USER_DATA_MUST_SURVIVE",
        "original user data must remain intact inside preserved container-backup subtree"
    );
    assert!(
        !persisted_path
            .join("container-backup/cfprefsd_original.plist")
            .exists(),
        "cfprefsd baseline metadata must NEVER be placed inside container-backup/"
    );
    assert!(
        persisted_path
            .join("cfprefsd-baseline/dev.xcloom.app.plist")
            .is_file(),
        "cfprefsd baseline plist must live in sibling cfprefsd-baseline/"
    );
}

#[cfg(target_os = "macos")]
mod replay_sim_callsite_tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::net::TcpStream;
    use std::sync::atomic::AtomicUsize;

    fn snapshot_tree_sha256(root: &Path) -> BTreeMap<String, String> {
        fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
            let Ok(rd) = fs::read_dir(cur) else { return };
            let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for p in entries {
                let meta = fs::symlink_metadata(&p).unwrap();
                let rel = p
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if meta.is_dir() {
                    walk(base, &p, out);
                } else if meta.is_file() {
                    let bytes = fs::read(&p).unwrap();
                    let digest = hex::encode(Sha256::digest(&bytes));
                    out.insert(rel, digest);
                }
            }
        }
        let mut out = BTreeMap::new();
        for sub in ["Documents", "Library", "tmp"] {
            let d = root.join(sub);
            if d.is_dir() {
                walk(root, &d, &mut out);
            }
        }
        out
    }

    fn build_test_capsule_and_key(td: &Path) -> (PathBuf, PathBuf, PathBuf) {
        let key_hex = "a".repeat(64);
        let key_file = td.join("repro.key");
        write_key_file_0600(&key_file, &key_hex, true).unwrap();
        let key = read_key_file_32(&key_file).unwrap();

        let payload = ReproCapsulePayload {
            virtual_clock: VirtualClockSpec {
                anchor_unix_ms: 1_700_000_000_000,
                timezone_iana: "UTC".to_string(),
                locale_id: "en_US".to_string(),
            },
            keychain_shadow: KeychainShadowManifest::default(),
            user_defaults_json: json!({
                "selectedTruck": "waffle-wagon",
                "orderCount": 7
            }),
            sqlite_slices: BTreeMap::new(),
            network_exchanges: vec![NetworkExchange {
                method: "GET".to_string(),
                path_and_query: "/v1/menu".to_string(),
                request_headers: BTreeMap::new(),
                request_body: None,
                status: 200,
                response_headers: BTreeMap::from([(
                    "Content-Type".to_string(),
                    "application/json".to_string(),
                )]),
                body: xcloom_repro::ExchangeBody::Bytes {
                    data: br#"{"truck":"waffle-wagon","ready":true}"#.to_vec(),
                },
                recorded_at_unix_ms: 1_700_000_000_000,
            }],
            ui_breadcrumbs: Vec::new(),
        };
        let sealed = seal_capsule(&payload, &key).unwrap();
        let capsule_path = td.join("bug.xclr");
        fs::write(&capsule_path, &sealed).unwrap();

        let fake_shim = td.join("libFakeSimShim.dylib");
        fs::write(&fake_shim, b"\xcf\xfa\xed\xfeFAKE_SIM_SHIM_BYTES").unwrap();
        (capsule_path, key_file, fake_shim)
    }

    struct TestReplaySimOps {
        container_path: PathBuf,
        capture_baseline_err: Option<String>,
        panic_in_launch: bool,
        http_get_during_wait: bool,
        observed_mock_url: Mutex<Option<String>>,
        http_wait_response: Mutex<Option<String>>,
        cfprefsd_restore_calls: AtomicUsize,
    }

    impl ReplaySimRuntimeOps for TestReplaySimOps {
        fn verify_user_shim(&self, _user_shim: &Path) -> Result<()> {
            Ok(())
        }

        fn resolve_booted_container(&self, _udid: &str, _bundle_id: &str) -> Result<PathBuf> {
            Ok(self.container_path.clone())
        }

        fn terminate_app_best_effort(&self, _udid: &str, _bundle_id: &str) {}

        fn prepare_shim_source(
            &self,
            user_shim: Option<&Path>,
            _scratch_dir: &Path,
        ) -> Result<PathBuf> {
            Ok(user_shim.expect("test provides shim_dylib").to_path_buf())
        }

        fn verify_staged_shim(
            &self,
            _staged_shim: &Path,
        ) -> Result<(MachOBuildPlatform, Option<u32>)> {
            Ok((MachOBuildPlatform::IosSimulator, Some(7)))
        }

        fn hydrate_container(
            &self,
            udid: &str,
            bundle_id: &str,
            container_path: &Path,
            seed_dir: &Path,
        ) -> Result<HydrationReport> {
            let counts = xcloom_sim::hydrate_container_dir(seed_dir, container_path)?;
            Ok(HydrationReport {
                udid: udid.to_string(),
                bundle_id: bundle_id.to_string(),
                container_path: container_path.to_path_buf(),
                hydrated_roots: vec!["Documents".to_string(), "Library".to_string()],
                files_hydrated: counts.files_hydrated,
                clonefile_count: counts.clonefile_count,
                copy_fallback_count: counts.copy_fallback_count,
            })
        }

        fn capture_cfprefsd_baselines(
            &self,
            _udid: &str,
            bundle_id: &str,
            container_path: &Path,
            baseline_dir: &Path,
        ) -> Result<Vec<String>> {
            if let Some(ref msg) = self.capture_baseline_err {
                bail!("{msg}");
            }
            let prefs = container_path
                .join("Library")
                .join("Preferences")
                .join(format!("{bundle_id}.plist"));
            if prefs.is_file() {
                fs::create_dir_all(baseline_dir)?;
                fs::copy(&prefs, baseline_dir.join(format!("{bundle_id}.plist")))?;
                Ok(vec![bundle_id.to_string()])
            } else {
                Ok(Vec::new())
            }
        }

        fn sync_cfprefsd_import(
            &self,
            _udid: &str,
            _bundle_id: &str,
            _container_path: &Path,
            _plist_src: &Path,
        ) -> Result<()> {
            Ok(())
        }

        fn sync_cfprefsd_restore(
            &self,
            _udid: &str,
            _bundle_id: &str,
            _container_path: &Path,
            _baseline_dir: &Path,
            _captured_domains: &[String],
        ) -> Result<()> {
            self.cfprefsd_restore_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn launch_app(
            &self,
            _udid: &str,
            _bundle_id: &str,
            simctl_env: &BTreeMap<String, String>,
            _launch_args: &[String],
            _deadline: Instant,
            _cancel: &AtomicBool,
        ) -> Result<u32> {
            if self.panic_in_launch {
                panic!("simulated panic after container hydration");
            }
            let pid = 42424u32;
            let log_path = simctl_env
                .get("SIMCTL_CHILD_XCLOOM_REPRO_LOG")
                .expect("XCLOOM_REPRO_LOG must be set");
            let mock_url = simctl_env
                .get("SIMCTL_CHILD_XCLOOM_REPRO_MOCK_URL")
                .cloned();
            *self.observed_mock_url.lock().unwrap() = mock_url;
            let line = json!({
                "event": "repro_shim_init",
                "pid": pid,
                "epoch_ms": 1_700_000_000_000i64,
                "http_replay_probe": {"ok": true, "status": 200}
            });
            fs::write(log_path, format!("{line}\n"))?;
            Ok(pid)
        }

        fn replay_breadcrumbs(
            &self,
            _udid: &str,
            _bundle_id: &str,
            breadcrumbs: &[UiBreadcrumb],
            _deadline: Instant,
            _cancel: &AtomicBool,
        ) -> Result<Value> {
            Ok(json!({
                "enabled": true,
                "total": breadcrumbs.len(),
                "replayed": breadcrumbs.len(),
                "skipped": 0,
                "failed": 0,
                "steps": [],
            }))
        }

        fn wait_for_app_exit(
            &self,
            _launched_pid: u32,
            _deadline: Instant,
            _cancel: &AtomicBool,
        ) -> Result<bool> {
            if self.http_get_during_wait {
                let url = self
                    .observed_mock_url
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("SIMCTL_CHILD_XCLOOM_REPRO_MOCK_URL must be set");
                let addr = url
                    .strip_prefix("http://")
                    .expect("mock URL must be http://127.0.0.1:<port>");
                let mut stream = TcpStream::connect(addr).with_context(|| {
                    format!(
                        "loopback HTTP replay server at {addr} was already shut down before wait_for_app_exit ran"
                    )
                })?;
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                stream.write_all(
                    b"GET /v1/menu HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                )?;
                let mut resp = String::new();
                stream.read_to_string(&mut resp)?;
                *self.http_wait_response.lock().unwrap() = Some(resp);
            }
            Ok(true)
        }
    }

    #[test]
    fn regression_replay_sim_waits_for_app_exit_before_shutting_down_http_stub() {
        let td = TempDir::new().unwrap();
        let (capsule, key_file, fake_shim) = build_test_capsule_and_key(td.path());
        let container = td.path().join("container");
        fs::create_dir_all(container.join("Documents")).unwrap();
        fs::create_dir_all(container.join("Library/Preferences")).unwrap();
        fs::create_dir_all(container.join("tmp")).unwrap();

        let ops = TestReplaySimOps {
            container_path: container,
            capture_baseline_err: None,
            panic_in_launch: false,
            http_get_during_wait: true,
            observed_mock_url: Mutex::new(None),
            http_wait_response: Mutex::new(None),
            cfprefsd_restore_calls: AtomicUsize::new(0),
        };
        let opts = ReplaySimOptions {
            capsule,
            key_file,
            udid: "11111111-1111-1111-1111-111111111111".to_string(),
            bundle_id: "dev.xcloom.callsite.http".to_string(),
            shim_dylib: Some(fake_shim),
            timeout_secs: 10,
            hydrate_container: true,
            serve_http_mocks: true,
            api_rewrite_hosts: Vec::new(),
            replay_breadcrumbs: false,
            terminate_existing: false,
            evidence_log: None,
            restore: false,
        };
        let cancel = AtomicBool::new(false);
        let report = execute_replay_sim_with_ops(&opts, &cancel, &ops).expect(
            "replay_sim must keep HTTP replay server alive until wait_for_app_exit completes",
        );
        let resp = ops
            .http_wait_response
            .lock()
            .unwrap()
            .clone()
            .expect("wait_for_app_exit must have executed HTTP GET before server shutdown");
        assert!(
            resp.contains("200 OK") && resp.contains("waffle-wagon"),
            "expected 200 OK capsule response during wait_for_app_exit, got: {resp}"
        );
        assert_eq!(
            report["http_mock_server"]["app_hits"].as_u64(),
            Some(1),
            "expected real app_hits == 1 from HTTP request served before shutdown; got: {}",
            report["http_mock_server"]
        );
    }

    #[test]
    fn regression_replay_sim_stages_shim_atomically_without_following_tmp_symlink() {
        let td = TempDir::new().unwrap();
        let (capsule, key_file, fake_shim) = build_test_capsule_and_key(td.path());
        let container = td.path().join("container");
        fs::create_dir_all(container.join("Documents")).unwrap();
        fs::create_dir_all(container.join("Library/Preferences")).unwrap();
        fs::create_dir_all(container.join("tmp")).unwrap();

        let host_canary = td.path().join("host_canary.txt");
        fs::write(&host_canary, b"HOST_CANARY_MUST_STAY_INTACT").unwrap();
        std::os::unix::fs::symlink(&host_canary, container.join("tmp/libXCLoomReproShim.dylib"))
            .unwrap();

        let ops = TestReplaySimOps {
            container_path: container,
            capture_baseline_err: None,
            panic_in_launch: false,
            http_get_during_wait: false,
            observed_mock_url: Mutex::new(None),
            http_wait_response: Mutex::new(None),
            cfprefsd_restore_calls: AtomicUsize::new(0),
        };
        let opts = ReplaySimOptions {
            capsule,
            key_file,
            udid: "11111111-1111-1111-1111-111111111111".to_string(),
            bundle_id: "dev.xcloom.callsite.symlink".to_string(),
            shim_dylib: Some(fake_shim),
            timeout_secs: 10,
            hydrate_container: false,
            serve_http_mocks: false,
            api_rewrite_hosts: Vec::new(),
            replay_breadcrumbs: false,
            terminate_existing: false,
            evidence_log: None,
            restore: false,
        };
        let cancel = AtomicBool::new(false);
        let err = execute_replay_sim_with_ops(&opts, &cancel, &ops)
            .expect_err("symlinked tmp/libXCLoomReproShim.dylib must fail closed at call site");
        assert!(
            err.to_string().contains("symlink")
                || err.to_string().contains("already exists")
                || err.to_string().contains("refusing"),
            "unexpected error for symlinked shim target: {err:#}"
        );
        assert_eq!(
            fs::read(&host_canary).unwrap(),
            b"HOST_CANARY_MUST_STAY_INTACT",
            "staging shim MUST NEVER follow tmp/ symlink and overwrite host canary"
        );
    }

    #[test]
    fn regression_replay_sim_drop_guard_restores_container_and_cfprefsd_on_panic() {
        let td = TempDir::new().unwrap();
        let (capsule, key_file, fake_shim) = build_test_capsule_and_key(td.path());
        let container = td.path().join("container");
        fs::create_dir_all(container.join("Documents")).unwrap();
        fs::create_dir_all(container.join("Library/Preferences")).unwrap();
        fs::create_dir_all(container.join("tmp")).unwrap();
        fs::write(
            container.join("Documents/original_user.txt"),
            b"ORIGINAL_BEFORE_PANIC",
        )
        .unwrap();
        let mut orig_plist = plist::Dictionary::new();
        orig_plist.insert(
            "baselineKey".to_string(),
            plist::Value::String("KEEP_ME".to_string()),
        );
        let mut plist_bytes = Vec::new();
        plist::Value::Dictionary(orig_plist)
            .to_writer_binary(&mut plist_bytes)
            .unwrap();
        fs::write(
            container.join("Library/Preferences/dev.xcloom.callsite.panic.plist"),
            &plist_bytes,
        )
        .unwrap();

        let before_manifest = snapshot_tree_sha256(&container);

        let ops = TestReplaySimOps {
            container_path: container.clone(),
            capture_baseline_err: None,
            panic_in_launch: true,
            http_get_during_wait: false,
            observed_mock_url: Mutex::new(None),
            http_wait_response: Mutex::new(None),
            cfprefsd_restore_calls: AtomicUsize::new(0),
        };
        let opts = ReplaySimOptions {
            capsule,
            key_file,
            udid: "11111111-1111-1111-1111-111111111111".to_string(),
            bundle_id: "dev.xcloom.callsite.panic".to_string(),
            shim_dylib: Some(fake_shim),
            timeout_secs: 10,
            hydrate_container: true,
            serve_http_mocks: false,
            api_rewrite_hosts: Vec::new(),
            replay_breadcrumbs: false,
            terminate_existing: false,
            evidence_log: None,
            restore: false,
        };
        let cancel = AtomicBool::new(false);
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            execute_replay_sim_with_ops(&opts, &cancel, &ops)
        }));
        assert!(
            caught.is_err(),
            "simulated panic in launch_app must unwind through ContainerRollbackGuard::Drop"
        );

        let after_manifest = snapshot_tree_sha256(&container);
        assert_eq!(
            after_manifest, before_manifest,
            "ContainerRollbackGuard::Drop MUST restore full container SHA-256 manifest on panic unwind"
        );
        assert_eq!(
            ops.cfprefsd_restore_calls.load(Ordering::SeqCst),
            1,
            "ContainerRollbackGuard::Drop MUST restore cfprefsd on panic unwind"
        );
    }

    #[test]
    fn regression_replay_sim_fails_closed_when_cfprefsd_baseline_capture_fails() {
        let td = TempDir::new().unwrap();
        let (capsule, key_file, fake_shim) = build_test_capsule_and_key(td.path());
        let container = td.path().join("container");
        fs::create_dir_all(container.join("Documents")).unwrap();
        fs::create_dir_all(container.join("Library/Preferences")).unwrap();
        fs::create_dir_all(container.join("tmp")).unwrap();
        fs::write(container.join("Documents/user.txt"), b"UNTOUCHED").unwrap();
        let before_manifest = snapshot_tree_sha256(&container);

        let ops = TestReplaySimOps {
            container_path: container.clone(),
            capture_baseline_err: Some("simulated cfprefsd export failure".to_string()),
            panic_in_launch: false,
            http_get_during_wait: false,
            observed_mock_url: Mutex::new(None),
            http_wait_response: Mutex::new(None),
            cfprefsd_restore_calls: AtomicUsize::new(0),
        };
        let opts = ReplaySimOptions {
            capsule,
            key_file,
            udid: "11111111-1111-1111-1111-111111111111".to_string(),
            bundle_id: "dev.xcloom.callsite.cfprefsd".to_string(),
            shim_dylib: Some(fake_shim),
            timeout_secs: 10,
            hydrate_container: true,
            serve_http_mocks: false,
            api_rewrite_hosts: Vec::new(),
            replay_breadcrumbs: false,
            terminate_existing: false,
            evidence_log: None,
            restore: false,
        };
        let cancel = AtomicBool::new(false);
        let err = execute_replay_sim_with_ops(&opts, &cancel, &ops).expect_err(
            "cfprefsd baseline capture failure must fail closed, never silently fall back",
        );
        assert!(
            format!("{err:#}").contains("simulated cfprefsd export failure"),
            "error must preserve root cause; got: {err:#}"
        );
        assert_eq!(
            snapshot_tree_sha256(&container),
            before_manifest,
            "container must remain completely untouched when cfprefsd baseline capture fails"
        );
    }

    #[test]
    fn regression_rollback_guard_writes_cfprefsd_baseline_outside_container_backup() {
        struct CleanupDirGuard(PathBuf);
        impl Drop for CleanupDirGuard {
            fn drop(&mut self) {
                if self.0.exists() {
                    let _rm = fs::remove_dir_all(&self.0);
                }
            }
        }

        let td = TempDir::new().unwrap();
        let container = td.path().join("container");
        fs::create_dir_all(container.join("Documents")).unwrap();
        fs::create_dir_all(container.join("Library/Preferences")).unwrap();
        fs::create_dir_all(container.join("tmp")).unwrap();
        fs::write(container.join("Documents/user.txt"), b"ORIG_USER").unwrap();
        let bundle_id = "dev.xcloom.callsite.layout";
        fs::write(
            container.join(format!("Library/Preferences/{bundle_id}.plist")),
            b"bplist00ORIG",
        )
        .unwrap();

        let ops = TestReplaySimOps {
            container_path: container.clone(),
            capture_baseline_err: None,
            panic_in_launch: false,
            http_get_during_wait: false,
            observed_mock_url: Mutex::new(None),
            http_wait_response: Mutex::new(None),
            cfprefsd_restore_calls: AtomicUsize::new(0),
        };
        let backup = ContainerSnapshotBackup::capture(&container).unwrap();
        // Exercises the ACTUAL production `ContainerRollbackGuard::new` baseline placement path.
        let mut guard = ContainerRollbackGuard::new(
            &ops,
            backup,
            "11111111-1111-1111-1111-111111111111",
            bundle_id,
            container.clone(),
        )
        .unwrap();

        let backup_root = guard
            .backup
            .as_ref()
            .unwrap()
            .backup_root_path()
            .unwrap()
            .to_path_buf();
        let container_backup = backup_root.join("container-backup");
        assert!(
            !guard.baseline_dir.starts_with(&container_backup),
            "cfprefsd baseline dir '{}' MUST NOT be nested inside container-backup '{}'",
            guard.baseline_dir.display(),
            container_backup.display()
        );
        assert!(
            guard
                .baseline_dir
                .join(format!("{bundle_id}.plist"))
                .is_file(),
            "production ContainerRollbackGuard::new must write baseline plist under sibling cfprefsd-baseline/"
        );

        // Force restore_now() failure via symlink at container/Library and verify preserved tree.
        let external = td.path().join("external");
        fs::create_dir_all(&external).unwrap();
        fs::remove_dir_all(container.join("Library")).unwrap();
        std::os::unix::fs::symlink(&external, container.join("Library")).unwrap();

        let err = guard
            .restore_now()
            .expect_err("restore_now must fail when container/Library is a symlink");
        let persisted = guard
            .backup
            .as_ref()
            .unwrap()
            .persisted_backup_path
            .clone()
            .expect("persisted backup path must be set");
        let _cleanup = CleanupDirGuard(persisted.clone());
        drop(guard);

        let err_msg = format!("{err:#}");
        let expected_baseline_arg = persisted
            .join("cfprefsd-baseline")
            .join(format!("{bundle_id}.plist"));
        assert!(
            err_msg.contains(&expected_baseline_arg.display().to_string()),
            "recovery command must import from sibling cfprefsd-baseline/; got: {err_msg}"
        );
        assert!(
            !persisted
                .join("container-backup/cfprefsd-baseline")
                .exists()
                && !persisted
                    .join("container-backup/cfprefsd_original.plist")
                    .exists(),
            "container-backup/ must stay clean of cfprefsd baseline files"
        );
    }

    struct FailClosedReplaySimOps {
        inner: TestReplaySimOps,
        wait_exit_result: bool,
        http_get_path: Option<&'static str>,
        replace_tmp_evidence_with_symlink: bool,
    }

    impl ReplaySimRuntimeOps for FailClosedReplaySimOps {
        fn verify_user_shim(&self, user_shim: &Path) -> Result<()> {
            self.inner.verify_user_shim(user_shim)
        }
        fn resolve_booted_container(&self, udid: &str, bundle_id: &str) -> Result<PathBuf> {
            self.inner.resolve_booted_container(udid, bundle_id)
        }
        fn terminate_app_best_effort(&self, udid: &str, bundle_id: &str) {
            self.inner.terminate_app_best_effort(udid, bundle_id)
        }
        fn prepare_shim_source(
            &self,
            user_shim: Option<&Path>,
            scratch_dir: &Path,
        ) -> Result<PathBuf> {
            self.inner.prepare_shim_source(user_shim, scratch_dir)
        }
        fn verify_staged_shim(
            &self,
            staged_shim: &Path,
        ) -> Result<(MachOBuildPlatform, Option<u32>)> {
            self.inner.verify_staged_shim(staged_shim)
        }
        fn hydrate_container(
            &self,
            udid: &str,
            bundle_id: &str,
            container_path: &Path,
            seed_dir: &Path,
        ) -> Result<HydrationReport> {
            self.inner
                .hydrate_container(udid, bundle_id, container_path, seed_dir)
        }
        fn capture_cfprefsd_baselines(
            &self,
            udid: &str,
            bundle_id: &str,
            container_path: &Path,
            baseline_dir: &Path,
        ) -> Result<Vec<String>> {
            self.inner
                .capture_cfprefsd_baselines(udid, bundle_id, container_path, baseline_dir)
        }
        fn sync_cfprefsd_import(
            &self,
            udid: &str,
            bundle_id: &str,
            container_path: &Path,
            plist_src: &Path,
        ) -> Result<()> {
            self.inner
                .sync_cfprefsd_import(udid, bundle_id, container_path, plist_src)
        }
        fn sync_cfprefsd_restore(
            &self,
            udid: &str,
            bundle_id: &str,
            container_path: &Path,
            baseline_dir: &Path,
            captured_domains: &[String],
        ) -> Result<()> {
            self.inner.sync_cfprefsd_restore(
                udid,
                bundle_id,
                container_path,
                baseline_dir,
                captured_domains,
            )
        }
        fn launch_app(
            &self,
            udid: &str,
            bundle_id: &str,
            simctl_env: &BTreeMap<String, String>,
            launch_args: &[String],
            deadline: Instant,
            cancel: &AtomicBool,
        ) -> Result<u32> {
            self.inner
                .launch_app(udid, bundle_id, simctl_env, launch_args, deadline, cancel)
        }
        fn replay_breadcrumbs(
            &self,
            udid: &str,
            bundle_id: &str,
            breadcrumbs: &[UiBreadcrumb],
            deadline: Instant,
            cancel: &AtomicBool,
        ) -> Result<Value> {
            self.inner
                .replay_breadcrumbs(udid, bundle_id, breadcrumbs, deadline, cancel)
        }
        fn wait_for_app_exit(
            &self,
            _launched_pid: u32,
            _deadline: Instant,
            _cancel: &AtomicBool,
        ) -> Result<bool> {
            if let Some(req_path) = self.http_get_path {
                let url = self
                    .inner
                    .observed_mock_url
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("mock URL must be set");
                let addr = url.strip_prefix("http://").expect("http:// URL");
                let mut stream = TcpStream::connect(addr)?;
                stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                let req = format!(
                    "GET {req_path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(req.as_bytes())?;
                let mut resp = String::new();
                stream.read_to_string(&mut resp)?;
            }
            if self.replace_tmp_evidence_with_symlink {
                let tmp_dir = self.inner.container_path.join("tmp");
                let decoy = self.inner.container_path.join("Documents/decoy.txt");
                fs::write(&decoy, b"decoy")?;
                let mut replaced = 0usize;
                for entry in fs::read_dir(&tmp_dir)? {
                    let p = entry?.path();
                    if p.is_file() {
                        fs::remove_file(&p)?;
                        std::os::unix::fs::symlink(&decoy, &p)?;
                        replaced += 1;
                    }
                }
                assert!(replaced > 0, "expected staged tmp artifacts to replace");
            }
            Ok(self.wait_exit_result)
        }
    }

    #[test]
    fn regression_replay_sim_window_elapsed_vs_http_miss_and_dirty_tmp_rollback() {
        let td = TempDir::new().unwrap();
        let (capsule, key_file, fake_shim) = build_test_capsule_and_key(td.path());
        let make_container = |name: &str| {
            let c = td.path().join(name);
            fs::create_dir_all(c.join("Documents")).unwrap();
            fs::create_dir_all(c.join("Library/Preferences")).unwrap();
            fs::create_dir_all(c.join("tmp")).unwrap();
            fs::write(c.join("Documents/original.txt"), b"ORIGINAL").unwrap();
            c
        };

        let opts = ReplaySimOptions {
            capsule,
            key_file,
            udid: "11111111-1111-1111-1111-111111111111".to_string(),
            bundle_id: "dev.xcloom.callsite.g14".to_string(),
            shim_dylib: Some(fake_shim),
            timeout_secs: 5,
            hydrate_container: true,
            serve_http_mocks: true,
            api_rewrite_hosts: Vec::new(),
            replay_breadcrumbs: false,
            terminate_existing: false,
            evidence_log: None,
            restore: false,
        };
        let cancel = AtomicBool::new(false);

        // Case 1: non-crash observation window elapsed (`app_exited == false`, 0 misses, clean tmp)
        // remains `ok: true` with `observation_window_elapsed: true`.
        let c_window = make_container("container_window");
        let window_ops = FailClosedReplaySimOps {
            inner: TestReplaySimOps {
                container_path: c_window,
                capture_baseline_err: None,
                panic_in_launch: false,
                http_get_during_wait: false,
                observed_mock_url: Mutex::new(None),
                http_wait_response: Mutex::new(None),
                cfprefsd_restore_calls: AtomicUsize::new(0),
            },
            wait_exit_result: false,
            http_get_path: None,
            replace_tmp_evidence_with_symlink: false,
        };
        let window_report = execute_replay_sim_with_ops(&opts, &cancel, &window_ops).unwrap();
        assert_eq!(window_report["ok"], true);
        assert_eq!(window_report["app_exited"], false);
        assert_eq!(window_report["observation_window_elapsed"], true);
        assert_eq!(window_report["container_restored"], false);
        assert!(format_replay_sim_mcp_result(&window_report).is_ok());

        // Case 2: unrecorded HTTP request (`app_misses == 1`) sets `ok: false`, auto-restores
        // container even with `--restore=false`, and causes MCP formatter to fail closed.
        let c_miss = make_container("container_miss");
        let miss_ops = FailClosedReplaySimOps {
            inner: TestReplaySimOps {
                container_path: c_miss,
                capture_baseline_err: None,
                panic_in_launch: false,
                http_get_during_wait: false,
                observed_mock_url: Mutex::new(None),
                http_wait_response: Mutex::new(None),
                cfprefsd_restore_calls: AtomicUsize::new(0),
            },
            wait_exit_result: true,
            http_get_path: Some("/v1/not-in-capsule"),
            replace_tmp_evidence_with_symlink: false,
        };
        let miss_report = execute_replay_sim_with_ops(&opts, &cancel, &miss_ops).unwrap();
        assert_eq!(miss_report["ok"], false, "HTTP miss must set ok=false");
        assert_eq!(miss_report["http_mock_server"]["app_misses"], 1);
        assert_eq!(
            miss_report["container_restored"], true,
            "ok=false failure must auto-restore container"
        );
        assert_eq!(miss_report["container_state"], "restored_from_snapshot");
        assert!(miss_report["failure_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("unmatched")));
        assert!(format_replay_sim_mcp_result(&miss_report).is_err());

        // Case 3: unremovable/symlinked tmp artifact sets `tmp_artifacts_cleaned: false`,
        // `ok: false`, and auto-restores the container.
        let c_dirty = make_container("container_dirty");
        let dirty_ops = FailClosedReplaySimOps {
            inner: TestReplaySimOps {
                container_path: c_dirty,
                capture_baseline_err: None,
                panic_in_launch: false,
                http_get_during_wait: false,
                observed_mock_url: Mutex::new(None),
                http_wait_response: Mutex::new(None),
                cfprefsd_restore_calls: AtomicUsize::new(0),
            },
            wait_exit_result: true,
            http_get_path: None,
            replace_tmp_evidence_with_symlink: true,
        };
        let dirty_report = execute_replay_sim_with_ops(&opts, &cancel, &dirty_ops).unwrap();
        assert_eq!(dirty_report["tmp_artifacts_cleaned"], false);
        assert_eq!(dirty_report["ok"], false);
        assert_eq!(dirty_report["container_restored"], true);
        assert!(dirty_report["failure_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("failed to clean")));
        assert!(format_replay_sim_mcp_result(&dirty_report).is_err());
    }

    #[test]
    fn remove_regular_file_nofollow_reports_cleanup_truthfully() {
        let td = TempDir::new().unwrap();
        let regular = td.path().join("tmp_artifact.dylib");
        fs::write(&regular, b"bytes").unwrap();
        assert!(remove_regular_file_nofollow_best_effort(&regular));
        assert!(!regular.exists());
        // Missing file is already cleaned.
        assert!(remove_regular_file_nofollow_best_effort(&regular));

        // Symlink must not be followed/removed and must return false.
        let target = td.path().join("victim.txt");
        fs::write(&target, b"keep").unwrap();
        let link = td.path().join("link.dylib");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!remove_regular_file_nofollow_best_effort(&link));
        assert!(target.exists());

        // Directory is non-regular and must return false.
        let dir = td.path().join("subdir");
        fs::create_dir_all(&dir).unwrap();
        assert!(!remove_regular_file_nofollow_best_effort(&dir));
        assert!(dir.is_dir());
    }
}

#[test]
fn repro_pack_fails_closed_on_unrecognized_http_json_without_leaking_bearer_token() {
    let td = TempDir::new().unwrap();
    let sample_tok = ["demo", "bearer", "fixture", "0001"].join("-");
    let key = [0x55u8; 32];
    let out_capsule = td.path().join("out.xclr");

    // 1. Unrecognized filename (`http.json`) alongside valid `virtual_clock.json` MUST fail closed
    //    (NEVER silently dropping it and returning `ok: true, network_exchange_count: 0`).
    let in_unrec = td.path().join("capture_unrecognized");
    fs::create_dir_all(&in_unrec).unwrap();
    fs::write(
        in_unrec.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .unwrap();
    fs::write(
        in_unrec.join("http.json"),
        format!(
            r#"[{{"url":"https://api.example.com/v1/me","headers":{{"Authorization":"Bearer {sample_tok}"}}}}]"#
        ),
    )
    .unwrap();
    let err = execute_pack(&in_unrec, &out_capsule, &key).unwrap_err();
    let err_txt = format!("{err:#}");
    assert!(
        err_txt.contains("http.json") && err_txt.contains("network_exchanges.json"),
        "error must name rejected file and expected schema: {err_txt}"
    );
    assert!(
        !err_txt.contains(&sample_tok),
        "error output must NEVER leak Bearer token: {err_txt}"
    );
    assert!(!out_capsule.exists());

    // 2. Correctly named `network_exchanges.json` with wrong schema + Bearer token MUST also fail
    //    closed with schema guidance and zero Bearer leak (even in serde type-mismatch errors).
    let in_bad_schema = td.path().join("capture_bad_schema");
    fs::create_dir_all(&in_bad_schema).unwrap();
    fs::write(
        in_bad_schema.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .unwrap();
    fs::write(
        in_bad_schema.join("network_exchanges.json"),
        format!(
            r#"[{{"method":"GET","url":"https://api.example.com/v1/me","headers":{{"Authorization":"Bearer {sample_tok}"}}}}]"#
        ),
    )
    .unwrap();
    let err2 = execute_pack(&in_bad_schema, &out_capsule, &key).unwrap_err();
    let err2_txt = format!("{err2:#}");
    assert!(
        err2_txt.contains("network_exchanges.json") && err2_txt.contains("path_and_query"),
        "schema error must explain expected NetworkExchange format: {err2_txt}"
    );
    assert!(
        !err2_txt.contains(&sample_tok),
        "schema error must NEVER leak Bearer token: {err2_txt}"
    );

    // 3. Serde type mismatch quoting a Bearer token in a required field must redact the token.
    fs::write(
        in_bad_schema.join("network_exchanges.json"),
        format!(
            r#"[{{"method":"GET","path_and_query":"/v1/me","status":"Bearer {sample_tok}","body":{{"kind":"bytes","data":""}}}}]"#
        ),
    )
    .unwrap();
    let err3 = execute_pack(&in_bad_schema, &out_capsule, &key).unwrap_err();
    let err3_txt = format!("{err3:#}");
    assert!(
        !err3_txt.contains(&sample_tok),
        "serde type error must NEVER leak Bearer token: {err3_txt}"
    );
}

#[test]
fn repro_pack_valid_network_exchanges_redacts_bearer_and_counts_exchanges() {
    let td = TempDir::new().unwrap();
    let in_dir = td.path().join("capture_valid_net");
    fs::create_dir_all(&in_dir).unwrap();
    fs::write(
        in_dir.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .unwrap();

    let sample_bearer = ["demo", "bearer", "fixture", "0002"].join("-");
    let sample_cookie = ["demo", "cookie", "fixture", "0003"].join("-");
    let sample_header = ["demo", "header", "fixture", "0004"].join("-");
    let exchanges = vec![
        NetworkExchange {
            method: "GET".to_string(),
            path_and_query: "/v1/profile?token=query_fixture_0005".to_string(),
            request_headers: BTreeMap::from([
                (
                    "Authorization".to_string(),
                    format!("Bearer {sample_bearer}"),
                ),
                ("Cookie".to_string(), format!("sid={sample_cookie}")),
                ("X-API-Key".to_string(), sample_header.clone()),
            ]),
            request_body: None,
            status: 200,
            response_headers: BTreeMap::from([(
                "Content-Type".to_string(),
                "application/json".to_string(),
            )]),
            body: xcloom_repro::ExchangeBody::Bytes {
                data: br#"{"ok":true,"access_token":"resp_fixture_0006"}"#.to_vec(),
            },
            recorded_at_unix_ms: 1_798_761_598_000,
        },
        NetworkExchange {
            method: "POST".to_string(),
            path_and_query: "/v1/events".to_string(),
            request_headers: BTreeMap::new(),
            request_body: None,
            status: 204,
            response_headers: BTreeMap::new(),
            body: xcloom_repro::ExchangeBody::Bytes { data: Vec::new() },
            recorded_at_unix_ms: 1_798_761_599_000,
        },
    ];
    fs::write(
        in_dir.join("network_exchanges.json"),
        serde_json::to_vec_pretty(&exchanges).unwrap(),
    )
    .unwrap();

    let key = [0x66u8; 32];
    let capsule_path = td.path().join("valid.xclr");
    let pack_rep = execute_pack(&in_dir, &capsule_path, &key).unwrap();
    assert_eq!(pack_rep["ok"], true);
    assert_eq!(pack_rep["network_exchange_count"], 2);

    let out_dir = td.path().join("unpacked");
    execute_unpack(&capsule_path, &out_dir, &key, None).unwrap();
    let unpacked_net = fs::read_to_string(out_dir.join("repro/network_exchanges.json")).unwrap();
    for leaked in [
        sample_bearer.as_str(),
        sample_cookie.as_str(),
        sample_header.as_str(),
        "query_fixture_0005",
        "resp_fixture_0006",
    ] {
        assert!(
            !unpacked_net.contains(leaked),
            "secret '{leaked}' leaked into unpacked network_exchanges.json: {unpacked_net}"
        );
    }
    assert!(
        unpacked_net.contains("Bearer XCLOOM_REDACTED_"),
        "Authorization header should retain Bearer scheme with redacted token: {unpacked_net}"
    );
}

#[test]
fn repro_pack_rejects_symlinks_ignores_finder_noise_and_redacts_backtick_and_key_errors() {
    let td = TempDir::new().unwrap();
    let key = [0x77u8; 32];
    let clock_json =
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#;

    // 1. Symlinked file in `input_dir` fails closed.
    let outside = td.path().join("outside.json");
    fs::write(&outside, clock_json).unwrap();
    let sym_top = td.path().join("capture_sym_top");
    fs::create_dir_all(&sym_top).unwrap();
    std::os::unix::fs::symlink(&outside, sym_top.join("virtual_clock.json")).unwrap();
    let err_top = execute_pack(&sym_top, &td.path().join("sym_top.xclr"), &key).unwrap_err();
    assert!(
        format!("{err_top:#}").contains("symlink"),
        "symlink in input_dir must be rejected: {err_top:#}"
    );

    // 2. Directory symlink loop under `sqlite/` fails closed immediately without recursing.
    let sym_loop = td.path().join("capture_sym_loop");
    fs::create_dir_all(sym_loop.join("sqlite")).unwrap();
    fs::write(sym_loop.join("virtual_clock.json"), clock_json).unwrap();
    std::os::unix::fs::symlink(sym_loop.join("sqlite"), sym_loop.join("sqlite/self_loop")).unwrap();
    let err_loop = execute_pack(&sym_loop, &td.path().join("sym_loop.xclr"), &key).unwrap_err();
    assert!(
        format!("{err_loop:#}").contains("symlink"),
        "symlink loop under sqlite/ must be rejected: {err_loop:#}"
    );

    // 3. macOS Finder noise (`.DS_Store` and `._*`) at top-level AND inside `sqlite/` is ignored.
    let finder_dir = td.path().join("capture_finder_noise");
    fs::create_dir_all(finder_dir.join("sqlite")).unwrap();
    fs::write(finder_dir.join("virtual_clock.json"), clock_json).unwrap();
    fs::write(finder_dir.join(".DS_Store"), b"finder").unwrap();
    fs::write(finder_dir.join("._virtual_clock.json"), b"appledouble").unwrap();
    fs::write(finder_dir.join("sqlite/.DS_Store"), b"finder").unwrap();
    fs::write(finder_dir.join("sqlite/._app.sqlite"), b"appledouble").unwrap();
    let ok_finder = execute_pack(&finder_dir, &td.path().join("finder.xclr"), &key).unwrap();
    assert_eq!(ok_finder["ok"], true);

    // 4. Secret inside `body.kind` (serde backticked `unknown variant`), as an unknown JSON key,
    //    and as an unquoted numeric value must NEVER leak in error output.
    let sample_variant = ["demo", "variant", "fixture", "0007"].join("-");
    let sample_key = ["demo", "authkey", "fixture", "0008"].join("-");
    let sample_num = "987654321098";
    let err_dir = td.path().join("capture_err_redact");
    fs::create_dir_all(&err_dir).unwrap();
    fs::write(err_dir.join("virtual_clock.json"), clock_json).unwrap();

    // 4a. Unknown enum variant in `body.kind`.
    fs::write(
        err_dir.join("network_exchanges.json"),
        format!(
            r#"[{{"method":"GET","path_and_query":"/v1/me","status":200,"body":{{"kind":"Bearer {sample_variant}","data":""}}}}]"#
        ),
    )
    .unwrap();
    let e_var = format!(
        "{:#}",
        execute_pack(&err_dir, &td.path().join("e1.xclr"), &key).unwrap_err()
    );
    assert!(
        !e_var.contains(&sample_variant),
        "unknown variant in body.kind must not leak secret: {e_var}"
    );

    // 4b. Secret placed as an unknown JSON key name.
    fs::write(
        err_dir.join("network_exchanges.json"),
        format!(
            r#"[{{"method":"GET","path_and_query":"/v1/me","status":200,"body":{{"kind":"bytes","data":""}},"Authorization: Bearer {sample_key}":1}}]"#
        ),
    )
    .unwrap();
    let e_key = format!(
        "{:#}",
        execute_pack(&err_dir, &td.path().join("e2.xclr"), &key).unwrap_err()
    );
    assert!(
        !e_key.contains(&sample_key),
        "unknown JSON key name must not leak secret: {e_key}"
    );

    // 4c. Unquoted numeric value on type/range mismatch (`status` expects u16).
    fs::write(
        err_dir.join("network_exchanges.json"),
        format!(
            r#"[{{"method":"GET","path_and_query":"/v1/me","status":{sample_num},"body":{{"kind":"bytes","data":""}}}}]"#
        ),
    )
    .unwrap();
    let e_num = format!(
        "{:#}",
        execute_pack(&err_dir, &td.path().join("e3.xclr"), &key).unwrap_err()
    );
    assert!(
        !e_num.contains(sample_num),
        "unquoted numeric value must not leak in serde invalid value error: {e_num}"
    );

    // 4d. Unknown field inside `ExchangeBody` and `virtual_clock.json` rejected cleanly.
    fs::write(
        err_dir.join("network_exchanges.json"),
        format!(
            r#"[{{"method":"GET","path_and_query":"/v1/me","status":200,"body":{{"kind":"bytes","data":"","extra_secret_{sample_key}":"x"}}}}]"#
        ),
    )
    .unwrap();
    let e_body_key = format!(
        "{:#}",
        execute_pack(&err_dir, &td.path().join("e4.xclr"), &key).unwrap_err()
    );
    assert!(
        !e_body_key.contains(&sample_key),
        "unknown key inside body must fail closed without leaking: {e_body_key}"
    );
}

#[test]
fn regression_r8_4_repro_pack_scrubs_card_email_and_bearer_in_breadcrumbs_json() {
    let td = TempDir::new().unwrap();
    let in_dir = td.path().join("capture_crumbs");
    fs::create_dir_all(&in_dir).unwrap();
    fs::write(
        in_dir.join("virtual_clock.json"),
        r#"{"anchor_unix_ms":1798761598000,"timezone_iana":"UTC","locale_id":"en_US"}"#,
    )
    .unwrap();
    fs::write(
        in_dir.join("breadcrumbs.json"),
        serde_json::to_string_pretty(&json!([
            {
                "timestamp_unix_ms": 1798761597000i64,
                "kind": "tap",
                "target": "label:Pay $9.99 with card 4242 4242 4242 4242",
                "metadata": {
                    "note": "email bob@payments.example.org Bearer secret_tok_abc12345"
                }
            },
            {
                "timestamp_unix_ms": 1798761597500i64,
                "kind": "tap",
                "target": "label:alice@example.com",
                "metadata": {}
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    let key = [0x5au8; 32];
    let capsule_path = td.path().join("scrubbed.xclr");
    execute_pack(&in_dir, &capsule_path, &key).unwrap();

    let unpacked_dir = td.path().join("unpacked");
    execute_unpack(&capsule_path, &unpacked_dir, &key, None).unwrap();

    let crumbs_raw = fs::read_to_string(unpacked_dir.join("repro/breadcrumbs.json")).unwrap();
    for raw_pii in [
        "4242 4242 4242 4242",
        "4242",
        "bob@payments.example.org",
        "secret_tok_abc12345",
        "alice@example.com",
    ] {
        assert!(
            !crumbs_raw.contains(raw_pii),
            "raw PII `{raw_pii}` leaked into unpacked breadcrumbs.json:\n{crumbs_raw}"
        );
    }
    let crumbs: Vec<UiBreadcrumb> = serde_json::from_str(&crumbs_raw).unwrap();
    assert_eq!(crumbs.len(), 2);
    assert!(
        crumbs[0]
            .target
            .starts_with("label:Pay $9.99 with card XCLOOM_REDACTED_"),
        "safe label prefix must be preserved, got: {}",
        crumbs[0].target
    );
    assert!(
        crumbs[1].target.starts_with("label:XCLOOM_REDACTED_"),
        "safe label prefix must be preserved for email target, got: {}",
        crumbs[1].target
    );
}

#[cfg(target_os = "macos")]
#[test]
fn replay_sim_wires_api_rewrite_hosts_locale_launch_args_and_breadcrumbs() {
    use xcloom_repro::{ExchangeBody, NetworkExchange};

    let td = TempDir::new().unwrap();
    let key = [0x61u8; 32];
    let key_hex = "61".repeat(32);
    let key_file = td.path().join("repro.key");
    write_key_file_0600(&key_file, &key_hex, true).unwrap();
    let fake_shim = td.path().join("libXCLoomReproShim.dylib");
    fs::write(&fake_shim, b"fake").unwrap();

    let mut req_headers = BTreeMap::new();
    req_headers.insert("Host".to_string(), "api.foodtruck.example.com".to_string());
    let payload = ReproCapsulePayload {
        virtual_clock: VirtualClockSpec {
            anchor_unix_ms: 1_700_000_000_000,
            timezone_iana: "Asia/Tokyo".to_string(),
            locale_id: "ja_JP.UTF-8".to_string(),
        },
        network_exchanges: vec![NetworkExchange {
            method: "GET".to_string(),
            path_and_query: "/v1/orders".to_string(),
            request_headers: req_headers,
            request_body: None,
            status: 200,
            response_headers: BTreeMap::new(),
            body: ExchangeBody::Bytes {
                data: br#"{"orders":[]}"#.to_vec(),
            },
            recorded_at_unix_ms: 1_700_000_000_000,
        }],
        ui_breadcrumbs: vec![UiBreadcrumb {
            timestamp_unix_ms: 1_700_000_000_100,
            kind: "tap".to_string(),
            target: "label:Checkout".to_string(),
            metadata: BTreeMap::new(),
        }],
        user_defaults_json: json!({ "theme": "dark" }),
        keychain_shadow: KeychainShadowManifest::default(),
        sqlite_slices: BTreeMap::new(),
    };
    let capsule_path = td.path().join("cap.xclr");
    fs::write(&capsule_path, seal_capsule(&payload, &key).unwrap()).unwrap();

    let container = td.path().join("container");
    fs::create_dir_all(container.join("Documents")).unwrap();
    fs::create_dir_all(container.join("Library/Preferences")).unwrap();
    fs::create_dir_all(container.join("tmp")).unwrap();

    struct CaptureLaunchOps {
        container_path: PathBuf,
        captured_env: Mutex<BTreeMap<String, String>>,
        captured_args: Mutex<Vec<String>>,
        captured_breadcrumbs: Mutex<usize>,
    }

    impl ReplaySimRuntimeOps for CaptureLaunchOps {
        fn verify_user_shim(&self, _user_shim: &Path) -> Result<()> {
            Ok(())
        }
        fn resolve_booted_container(&self, _udid: &str, _bundle_id: &str) -> Result<PathBuf> {
            Ok(self.container_path.clone())
        }
        fn terminate_app_best_effort(&self, _udid: &str, _bundle_id: &str) {}
        fn prepare_shim_source(
            &self,
            user_shim: Option<&Path>,
            _scratch_dir: &Path,
        ) -> Result<PathBuf> {
            Ok(user_shim.unwrap().to_path_buf())
        }
        fn verify_staged_shim(
            &self,
            _staged_shim: &Path,
        ) -> Result<(MachOBuildPlatform, Option<u32>)> {
            Ok((MachOBuildPlatform::IosSimulator, Some(7)))
        }
        fn hydrate_container(
            &self,
            udid: &str,
            bundle_id: &str,
            container_path: &Path,
            seed_dir: &Path,
        ) -> Result<HydrationReport> {
            let counts = xcloom_sim::hydrate_container_dir(seed_dir, container_path)?;
            Ok(HydrationReport {
                udid: udid.to_string(),
                bundle_id: bundle_id.to_string(),
                container_path: container_path.to_path_buf(),
                hydrated_roots: vec!["Library".to_string()],
                files_hydrated: counts.files_hydrated,
                clonefile_count: counts.clonefile_count,
                copy_fallback_count: counts.copy_fallback_count,
            })
        }
        fn capture_cfprefsd_baselines(
            &self,
            _udid: &str,
            _bundle_id: &str,
            _container_path: &Path,
            _baseline_dir: &Path,
        ) -> Result<Vec<String>> {
            Ok(Vec::new())
        }
        fn sync_cfprefsd_import(
            &self,
            _udid: &str,
            _bundle_id: &str,
            _container_path: &Path,
            _plist_src: &Path,
        ) -> Result<()> {
            Ok(())
        }
        fn sync_cfprefsd_restore(
            &self,
            _udid: &str,
            _bundle_id: &str,
            _container_path: &Path,
            _baseline_dir: &Path,
            _captured_domains: &[String],
        ) -> Result<()> {
            Ok(())
        }
        fn launch_app(
            &self,
            _udid: &str,
            _bundle_id: &str,
            simctl_env: &BTreeMap<String, String>,
            launch_args: &[String],
            _deadline: Instant,
            _cancel: &AtomicBool,
        ) -> Result<u32> {
            *self.captured_env.lock().unwrap() = simctl_env.clone();
            *self.captured_args.lock().unwrap() = launch_args.to_vec();
            let log_path = simctl_env
                .get("SIMCTL_CHILD_XCLOOM_REPRO_LOG")
                .expect("XCLOOM_REPRO_LOG must be set");
            let line = json!({
                "event": "repro_shim_init",
                "pid": 5555,
                "epoch_ms": 1_700_000_000_000i64,
                "http_replay_probe": {"ok": true, "status": 200}
            });
            fs::write(log_path, format!("{line}\n"))?;
            Ok(5555)
        }
        fn replay_breadcrumbs(
            &self,
            _udid: &str,
            _bundle_id: &str,
            breadcrumbs: &[UiBreadcrumb],
            _deadline: Instant,
            _cancel: &AtomicBool,
        ) -> Result<Value> {
            *self.captured_breadcrumbs.lock().unwrap() = breadcrumbs.len();
            Ok(json!({
                "enabled": true,
                "total": breadcrumbs.len(),
                "replayed": breadcrumbs.len(),
                "skipped": 0,
                "failed": 0,
                "steps": [],
            }))
        }
        fn wait_for_app_exit(
            &self,
            _launched_pid: u32,
            _deadline: Instant,
            _cancel: &AtomicBool,
        ) -> Result<bool> {
            Ok(true)
        }
    }

    let ops = CaptureLaunchOps {
        container_path: container,
        captured_env: Mutex::new(BTreeMap::new()),
        captured_args: Mutex::new(Vec::new()),
        captured_breadcrumbs: Mutex::new(0),
    };
    let opts = ReplaySimOptions {
        capsule: capsule_path,
        key_file,
        udid: "11111111-1111-1111-1111-111111111111".to_string(),
        bundle_id: "dev.xcloom.repro.locale".to_string(),
        shim_dylib: Some(fake_shim),
        timeout_secs: 10,
        hydrate_container: true,
        serve_http_mocks: true,
        api_rewrite_hosts: vec!["cdn.foodtruck.example.com".to_string()],
        replay_breadcrumbs: true,
        terminate_existing: false,
        evidence_log: None,
        restore: false,
    };
    let cancel = AtomicBool::new(false);
    let report = execute_replay_sim_with_ops(&opts, &cancel, &ops).unwrap();

    let env = ops.captured_env.lock().unwrap();
    assert_eq!(
        env.get("SIMCTL_CHILD_XCLOOM_API_REWRITE_HOSTS")
            .map(String::as_str),
        Some("api.foodtruck.example.com,cdn.foodtruck.example.com")
    );
    let launch_args = ops.captured_args.lock().unwrap();
    assert_eq!(
        launch_args.as_slice(),
        &["-AppleLocale", "ja_JP", "-AppleLanguages", "(ja-JP)"]
    );
    assert_eq!(*ops.captured_breadcrumbs.lock().unwrap(), 1);
    assert_eq!(report["breadcrumbs_replay"]["replayed"], 1);
    assert_eq!(
        report["api_rewrite_hosts"],
        json!(["api.foodtruck.example.com", "cdn.foodtruck.example.com"])
    );
}

#[test]
fn sqlite_vfs_trace_json_resolves_pages_and_slices_database_end_to_end() {
    let td = TempDir::new().unwrap();
    let src_db = td.path().join("app.sqlite");
    let conn = rusqlite::Connection::open(&src_db).unwrap();
    conn.execute_batch(
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, item TEXT, auth_token TEXT);
         INSERT INTO orders VALUES (10, 'waffle', 'secret-token-1');
         INSERT INTO orders VALUES (20, 'coffee', 'secret-token-2');
         CREATE TABLE untouched (id INTEGER PRIMARY KEY, val TEXT);
         INSERT INTO untouched VALUES (1, 'ignore-me');",
    )
    .unwrap();
    let orders_rootpage: u32 = conn
        .query_row(
            "SELECT rootpage FROM sqlite_master WHERE type='table' AND name='orders'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    drop(conn);

    // Emit a trace matching sqlite_vfs_trace.c's xcloom-sqlite-vfs-trace-v1 format containing only
    // the leaf page of `orders` (not `untouched`).
    let trace_path = td.path().join("vfs_trace.json");
    fs::write(
        &trace_path,
        serde_json::to_vec(&json!({
            "format": "xcloom-sqlite-vfs-trace-v1",
            "databases": [{
                "db_path": src_db.display().to_string(),
                "pages": [1, orders_rootpage]
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let out_db = td.path().join("sliced.sqlite");
    let rep = execute_slice_sqlite(&src_db, &out_db, &[], &[], Some(&trace_path)).unwrap();
    assert_eq!(rep["ok"], true);
    assert_eq!(rep["slice_report"]["total_rows_copied"], 2);
    assert_eq!(rep["slice_report"]["tables_copied"], json!(["orders"]));

    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    {
        let shims_dir = td.path().join("shims");
        let built = execute_build_shims(&shims_dir).unwrap();
        assert_eq!(built["ok"], true);
        let trace_dylib = PathBuf::from(built["sqlite_trace_dylib"].as_str().unwrap());
        assert!(
            trace_dylib.is_file(),
            "libXCLoomSqliteTrace.dylib must be compiled"
        );

        let nm_out = std::process::Command::new("/usr/bin/nm")
            .args(["-gU"])
            .arg(&trace_dylib)
            .output()
            .unwrap();
        assert!(nm_out.status.success());
        let syms = String::from_utf8_lossy(&nm_out.stdout);
        assert!(syms.contains("xcloom_sqlite_vfs_register"), "{syms}");
        assert!(syms.contains("xcloom_sqlite_vfs_flush_json"), "{syms}");
    }
}
