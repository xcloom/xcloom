mod clean_store;
mod switch_device;
mod switch_sim;

pub use clean_store::{execute_clean_store, CleanStoreRequest};
pub use switch_device::{execute_switch_device, GearChoice, SwitchDeviceRequest};
pub use switch_sim::{
    execute_build_runtime, execute_switch_sim, execute_switch_sim_cancellable, SwitchSimRequest,
};

use crate::repro_cli::{resolve_key_32, write_key_file_0600, BRANCH_KEY_ENV};
use anyhow::{bail, Context, Result};
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", test))]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use xcloom_branches::{
    ensure_disjoint_directories, evaluate_branch_switch_safety, open_branch_bundle,
    rewrite_swiftui_opaque_bodies, rewrite_swiftui_source_tags_line_preserving, seal_branch_bundle,
    stage_swift_with_dev_source_tags, stage_swift_with_opaque_body_erasure,
    BeforeAfterPreviewHashes, BranchFileDiff, BranchManifest, BranchSandboxManager, SwitchGear,
    VoicePinAnnotation, XcbrChunkStore, XcbrExpectation, XcbrKey,
};
#[cfg(test)]
use xcloom_sim::runtime_launch::{list_preferences_dir_domains, AppGroupsInspection};

#[cfg(target_os = "macos")]
static SWITCH_NONCE: AtomicU64 = AtomicU64::new(1);

#[cfg(target_os = "macos")]
const NM_BIN: &str = "/usr/bin/nm";
const PATCH_BRANCH_ID_TAG_PREFIX: &[u8] = b"XCLOOM_PATCH_BRANCH_ID=";
const CONTAINER_MANAGED_SUBDIRS: [&str; 3] = ["Documents", "Library", "tmp"];
const BRANCH_STAGE_TMP_SUBDIR: &str = "xcloom-branch";
const STORE_MARKER_FILENAME: &str = ".xcloom-branch-store.json";
const SNAPSHOT_MARKER_FILENAME: &str = ".xcloom-branch-snapshot.json";
const RUNTIME_MARKER_FILENAME: &str = ".xcloom-branch-runtime.json";
const BRANCH_MARKER_SCHEMA_VERSION: u64 = 1;

#[derive(Subcommand, Debug, Clone)]
pub enum BranchSub {
    /// Generate a random 256-bit CSPRNG workspace key for XCBR bundles (writes mode 0600 with --out)
    Keygen {
        /// Optional output file path created with mode 0600 on Unix; prints hex to stdout when omitted
        #[arg(long)]
        out: Option<PathBuf>,
        /// Overwrite an existing key file at --out (warning: replacing a key makes previously sealed bundles unreadable)
        #[arg(long)]
        force: bool,
    },
    /// Classify the switch gear between base and target: in_process_dylib (load the branch dylib into the running app) or incremental_ota (rebuild, install and relaunch)
    Classify {
        /// Base file or directory representing the running baseline
        #[arg(long)]
        base: PathBuf,
        /// Target file or directory representing the branch to switch into
        #[arg(long)]
        target: PathBuf,
    },
    /// Rewrite SwiftUI `var body: some View` properties into fixed-size `AnyView` staging thunks
    EraseOpaque {
        /// Input Swift source file (never modified in place)
        #[arg(long)]
        input: PathBuf,
        /// Optional staging output file path; omits writing to disk when unspecified
        #[arg(long)]
        out: Option<PathBuf>,
        /// Also attach `XCLoomSourceTag` (`#fileID:#line` and enclosing view type) for voice-pin & inspector hit mapping
        #[arg(long = "source-tags")]
        source_tags: bool,
    },
    /// Seal a branch directory into a 512 KiB chunked AES-256-GCM XCBR bundle and chunk store
    Pack {
        /// Directory containing `manifest.json`, required branch `.dylib` (`branch.dylib` or `dylib_path`, unless base64 `dylib_bytes` is embedded in `manifest.json`), and optional `annotations.json` / `Assets.car`
        #[arg(long = "input-dir")]
        input_dir: PathBuf,
        /// Output `.xcbr` encrypted bundle envelope path
        #[arg(long)]
        out: PathBuf,
        /// Path to a mode-0600 file containing the 64-character hex 256-bit workspace key (recommended)
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// 64-character hex-encoded 256-bit workspace master key (prefer --key-file or XCLOOM_BRANCH_KEY_HEX)
        #[arg(long = "key-hex")]
        key_hex: Option<String>,
        /// Optional content-addressed encrypted chunk store directory (defaults to `<out>.chunks`)
        #[arg(long = "chunks-dir")]
        chunks_dir: Option<PathBuf>,
        /// Bundle sequence number (>= 1); use a larger number for every new bundle of the branch so readers can reject replays
        #[arg(long)]
        sequence: u64,
    },
    /// Decrypt, verify, and unpack an XCBR branch bundle and its chunk store
    Unpack {
        /// Path to the `.xcbr` encrypted bundle envelope
        #[arg(long)]
        bundle: PathBuf,
        /// Output directory where manifest, dylib, optional Assets.car, and annotations are written
        #[arg(long = "out-dir")]
        out_dir: PathBuf,
        /// Path to a mode-0600 file containing the 64-character hex 256-bit workspace key (recommended)
        #[arg(long = "key-file")]
        key_file: Option<PathBuf>,
        /// 64-character hex-encoded 256-bit workspace master key (prefer --key-file or XCLOOM_BRANCH_KEY_HEX)
        #[arg(long = "key-hex")]
        key_hex: Option<String>,
        /// Optional chunk store directory (defaults to `<bundle>.chunks`)
        #[arg(long = "chunks-dir")]
        chunks_dir: Option<PathBuf>,
        /// Branch name the bundle must have been sealed for
        #[arg(long)]
        branch: String,
        /// Head commit the bundle must have been sealed for
        #[arg(long)]
        commit: String,
        /// Reject bundles whose sequence is not greater than this (the last sequence you accepted)
        #[arg(long = "after-sequence", default_value_t = 0)]
        after_sequence: u64,
    },
    /// Manage APFS clonefile(2) isolated per-branch runtime container sandboxes
    Sandbox {
        /// Sandbox workspace root holding `seed/` and `branches/`
        #[arg(long)]
        root: PathBuf,
        /// Sandbox operation to execute
        #[command(subcommand)]
        action: BranchSandboxSub,
    },
    /// Compile libXCLoomBranchRuntime.dylib for macOS or iOS Simulator, libXCLoomHotKernel.dylib for iOS devices, or the paired prebuilt iOS runtime bundle directory + manifest.json (`ios-bundle`)
    BuildRuntime {
        /// Destination `.dylib` file path (or output directory for `--platform ios-bundle`)
        #[arg(long)]
        out: PathBuf,
        /// Target platform (`ios-simulator`, `macos`, `ios` for the device hot kernel, or `ios-bundle` for the paired prebuilt kernel + overlay + manifest.json directory)
        #[arg(long, default_value = "ios-simulator")]
        platform: String,
    },
    /// Switch the app on a paired device to a branch over an E2EE tunnel room from `xcloom tunnel start`
    SwitchDevice {
        /// Tunnel room created on this host that the device app is paired with
        #[arg(long = "room-id")]
        room_id: String,
        /// Target branch id; `baseline` without --patch-dylib returns to the installed binary
        #[arg(long)]
        branch: String,
        /// Signed `iphoneos` branch dylib (in-process gear only)
        #[arg(long = "patch-dylib")]
        patch_dylib: Option<PathBuf>,
        /// Switch gear; omit it and pass --base/--target to classify the change instead
        #[arg(long, value_enum)]
        gear: Option<GearChoice>,
        /// Baseline file or directory to classify against --target
        #[arg(long)]
        base: Option<PathBuf>,
        /// Branch file or directory to classify against --base
        #[arg(long)]
        target: Option<PathBuf>,
        /// https base URL the branch's API requests are rewritten onto (must be reachable from the device)
        #[arg(long = "api-base-url")]
        api_base_url: Option<String>,
        /// Comma-separated or repeatable host patterns (`api.example.com`, `*.example.com`) allowed to rewrite onto `--api-base-url` via `XCLOOM_API_REWRITE_HOSTS`
        #[arg(long = "api-rewrite-hosts", value_delimiter = ',')]
        api_rewrite_hosts: Vec<String>,
        /// https itms-services manifest URL the device opens when the change needs the cold gear
        #[arg(long = "ota-manifest-url")]
        ota_manifest_url: Option<String>,
        /// LC_UUID of the binary the OTA installs (required with the incremental-ota gear)
        #[arg(long = "target-host-uuid")]
        target_host_uuid: Option<String>,
        /// Approve the paired device with this key fingerprint without a prompt (as printed on pairing)
        #[arg(long = "accept-device", value_name = "FINGERPRINT")]
        accept_device: Option<String>,
        /// Seconds to wait for the device's encrypted receipt
        #[arg(long = "ack-timeout-secs", default_value_t = 30)]
        ack_timeout_secs: u64,
    },
    /// Cold-relaunch an installed app on a booted iOS Simulator into a target branch with transactional full-container APFS CoW isolation
    SwitchSim {
        /// Explicit UUID of an already-booted iOS Simulator (`booted` alias is rejected)
        #[arg(long)]
        udid: String,
        /// Installed app bundle identifier (e.g. `com.example.apple-samplecode.Food-Truck`)
        #[arg(long = "bundle-id")]
        bundle_id: String,
        /// Target branch identifier (ASCII alphanumeric, `-`, `_`, `.`; no traversal; optional when `--recover` is set)
        #[arg(long)]
        branch: Option<String>,
        /// Per-app APFS CoW sandbox store directory (defaults to `~/.cache/xcloom/branch-sim-stores/<udid>/<bundle-id>`)
        #[arg(long)]
        store: Option<PathBuf>,
        /// Optional precompiled `iphonesimulator` `libXCLoomBranchRuntime.dylib` (auto-compiled if omitted)
        #[arg(long = "runtime-dylib")]
        runtime_dylib: Option<PathBuf>,
        /// Optional signed `iphonesimulator` (`platform 7`) branch patch `.dylib` carrying matching branch identity (loaded via `dlopen`)
        #[arg(long = "patch-dylib")]
        patch_dylib: Option<PathBuf>,
        /// Optional PR backend preview URL override passed via `SIMCTL_CHILD_XCLOOM_BRANCH_BACKEND_URL`
        #[arg(long = "backend-url")]
        backend_url: Option<String>,
        /// Comma-separated or repeatable host patterns (`api.example.com`, `*.example.com`) passed via `SIMCTL_CHILD_XCLOOM_API_REWRITE_HOSTS` for `--backend-url`
        #[arg(long = "api-rewrite-hosts", value_delimiter = ',')]
        api_rewrite_hosts: Vec<String>,
        /// Save the outgoing active branch's full simulator Data container (`Documents/`, `Library/`, `tmp/`) before switching (default: true)
        #[arg(
            long = "preserve-state",
            default_value_t = true,
            action = clap::ArgAction::Set,
            num_args = 0..=1,
            default_missing_value = "true"
        )]
        preserve_state: bool,
        /// Maximum seconds to wait for live `branch_runtime_init` and post-`main()` `branch_ready` (first active RunLoop tick) confirmation
        #[arg(long = "timeout-secs", default_value_t = 15)]
        timeout_secs: u64,
        /// Recover a store stuck in `switching` state back to its saved source snapshot (reporting any readback mismatches as warnings) and leave the app stopped (`pid: 0`)
        #[arg(long)]
        recover: bool,
    },
    /// Reclaim disk space from per-app simulator branch APFS CoW stores (supports --dry-run)
    CleanStore {
        /// Explicit sandbox store directory to clean (overrides --udid/--bundle-id default cache lookup)
        #[arg(long)]
        store: Option<PathBuf>,
        /// Optional simulator UUID to scope cleanup under `~/.cache/xcloom/branch-sim-stores/<udid>`
        #[arg(long)]
        udid: Option<String>,
        /// Optional app bundle identifier (requires --udid) to scope cleanup to one app store
        #[arg(long = "bundle-id")]
        bundle_id: Option<String>,
        /// Optional single branch snapshot to remove inside the resolved store
        #[arg(long)]
        branch: Option<String>,
        /// Preview entries and bytes that would be reclaimed without deleting anything
        #[arg(long = "dry-run")]
        dry_run: bool,
        /// Also delete the seed baseline while a branch is active in the simulator (it is then the only copy of the baseline data)
        #[arg(long = "discard-baseline")]
        discard_baseline: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum BranchSandboxSub {
    /// Initialize `<root>/seed` and `<root>/branches` from a baseline seed container directory
    Init {
        /// Source seed directory to clone/copy into `<root>/seed`
        #[arg(long)]
        seed: PathBuf,
    },
    /// Provision or reuse an isolated APFS clonefile sandbox for a branch ID
    Fork {
        /// Branch identifier (ASCII alphanumeric, `-`, `_`, `.`)
        branch_id: String,
        /// Optional explicit seed directory (defaults to `<root>/seed`)
        #[arg(long)]
        seed: Option<PathBuf>,
    },
    /// Atomically wipe a branch sandbox and re-clone a clean copy from the seed container
    Reset {
        /// Branch identifier to reset
        branch_id: String,
        /// Optional explicit seed directory (defaults to `<root>/seed`)
        #[arg(long)]
        seed: Option<PathBuf>,
    },
    /// List active branch sandboxes under `<root>/branches`
    List {
        /// Optional explicit seed directory (defaults to `<root>/seed`)
        #[arg(long)]
        seed: Option<PathBuf>,
    },
    /// Remove a branch sandbox directory under `<root>/branches`
    Remove {
        /// Branch identifier to remove
        branch_id: String,
        /// Optional explicit seed directory (defaults to `<root>/seed`)
        #[arg(long)]
        seed: Option<PathBuf>,
    },
}

fn execute_keygen(out: Option<&Path>, force: bool) -> Result<Value> {
    let key = XcbrKey::generate();
    let key_hex = hex::encode(key.as_bytes());
    if let Some(out_path) = out {
        write_key_file_0600(out_path, &key_hex, force)?;
        Ok(json!({
            "ok": true,
            "out": out_path,
            "mode": "0600",
            "key_bits": 256,
        }))
    } else {
        Ok(json!({
            "ok": true,
            "key_hex": key_hex,
            "key_bits": 256,
        }))
    }
}

pub fn run_branch_sub(sub: BranchSub, as_json: bool) -> Result<()> {
    match sub {
        BranchSub::Keygen { out, force } => {
            let report = execute_keygen(out.as_deref(), force)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if let Some(ref out_path) = out {
                println!(
                    "xcloom branch keygen: wrote 256-bit workspace key (mode 0600) -> {}",
                    out_path.display()
                );
            } else if let Some(hex_val) = report["key_hex"].as_str() {
                println!("{hex_val}");
            }
            Ok(())
        }
        BranchSub::Classify { base, target } => {
            let report = execute_classify_request(&ClassifyRequest { base, target })?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom branch classify: gear={} (compared {} file(s))",
                    report["switch_gear"]["gear"].as_str().unwrap_or("unknown"),
                    report["files_compared"]
                );
            }
            Ok(())
        }
        BranchSub::EraseOpaque {
            input,
            out,
            source_tags,
        } => {
            let report = execute_erase_opaque(&input, out.as_deref(), source_tags)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else if let Some(ref dest) = out {
                println!(
                    "xcloom branch erase-opaque: rewrote {} opaque body getter(s){} -> {}",
                    report["rewritten_count"],
                    if source_tags { " with source tags" } else { "" },
                    dest.display()
                );
            } else if let Some(src) = report["rewritten_source"].as_str() {
                print!("{src}");
            }
            Ok(())
        }
        BranchSub::Pack {
            input_dir,
            out,
            key_file,
            key_hex,
            chunks_dir,
            sequence,
        } => {
            let key = XcbrKey::from_bytes(resolve_key_32(
                key_file.as_deref(),
                key_hex.as_deref(),
                BRANCH_KEY_ENV,
            )?);
            let report = execute_pack(&input_dir, &out, &key, sequence, chunks_dir.as_deref())?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom branch pack: sealed {} ({} envelope bytes, chunks={}, reused={})",
                    out.display(),
                    report["envelope_bytes"],
                    report["dedup_stats"]["total_chunks"],
                    report["dedup_stats"]["reused_chunks"]
                );
            }
            Ok(())
        }
        BranchSub::Unpack {
            bundle,
            out_dir,
            key_file,
            key_hex,
            chunks_dir,
            branch,
            commit,
            after_sequence,
        } => {
            let key = XcbrKey::from_bytes(resolve_key_32(
                key_file.as_deref(),
                key_hex.as_deref(),
                BRANCH_KEY_ENV,
            )?);
            let expect = XcbrExpectation {
                branch_name: branch,
                head_commit: commit,
                after_sequence,
            };
            let report = execute_unpack(&bundle, &out_dir, &key, &expect, chunks_dir.as_deref())?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom branch unpack: opened branch '{}' into {} (dylib={} bytes, annotations={})",
                    report["branch_name"].as_str().unwrap_or(""),
                    out_dir.display(),
                    report["dylib_bytes"],
                    report["annotation_count"]
                );
            }
            Ok(())
        }
        BranchSub::Sandbox { root, action } => {
            let report = execute_sandbox(&root, action)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom branch sandbox {}: {}",
                    report["action"].as_str().unwrap_or(""),
                    report["summary"].as_str().unwrap_or("ok")
                );
            }
            Ok(())
        }
        BranchSub::BuildRuntime { out, platform } => {
            let report = execute_build_runtime(&out, &platform)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom branch build-runtime: built {} (platform={}, macho_platform_id={}, {} bytes)",
                    out.display(),
                    report["platform"].as_str().unwrap_or(""),
                    report["macho_platform_id"],
                    report["bytes"]
                );
            }
            Ok(())
        }
        BranchSub::SwitchDevice {
            room_id,
            branch,
            patch_dylib,
            gear,
            base,
            target,
            api_base_url,
            api_rewrite_hosts,
            ota_manifest_url,
            target_host_uuid,
            accept_device,
            ack_timeout_secs,
        } => {
            let req = SwitchDeviceRequest {
                room_id,
                branch,
                patch_dylib,
                gear,
                base,
                target,
                api_base_url,
                api_rewrite_hosts,
                ota_manifest_url,
                agent_session_id: None,
                accept_device,
                target_host_uuid,
                ack_timeout_secs,
            };
            let handle = tokio::runtime::Handle::current();
            let report =
                tokio::task::block_in_place(|| handle.block_on(execute_switch_device(&req)))?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "xcloom branch switch-device: branch='{}' outcome={} gear={} rebound_swift={} rebound_objc={}",
                    report["branch_id"].as_str().unwrap_or(""),
                    report["outcome"].as_str().unwrap_or(""),
                    report["switch_gear"]["gear"].as_str().unwrap_or(""),
                    report["device_ack"]["rebound_swift"],
                    report["device_ack"]["rebound_objc"]
                );
            }
            switch_device::switch_device_result(&report)
        }
        BranchSub::SwitchSim {
            udid,
            bundle_id,
            branch,
            store,
            runtime_dylib,
            patch_dylib,
            backend_url,
            api_rewrite_hosts,
            preserve_state,
            timeout_secs,
            recover,
        } => {
            let req = SwitchSimRequest {
                udid,
                bundle_id,
                branch: branch.unwrap_or_default(),
                store,
                runtime_dylib,
                patch_dylib,
                backend_url,
                api_rewrite_hosts,
                preserve_state,
                timeout_secs,
                recover,
            };
            let report = execute_switch_sim(&req)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                if let Some(warnings) = report["warnings"].as_array() {
                    for w in warnings {
                        if let Some(msg) = w.as_str() {
                            eprintln!("warning: {msg}");
                        }
                    }
                }
                if recover {
                    println!(
                        "xcloom branch switch-sim (--recover): recovered={} branch='{}' pid={}",
                        report["recovered"],
                        report["branch_id"].as_str().unwrap_or("<seed>"),
                        report["pid"]
                    );
                } else {
                    println!(
                        "xcloom branch switch-sim (cold-relaunch): branch='{}' pid={} total={}ms (prepare={}ms save={}ms hydrate={}ms launch_to_first_runloop={}ms verify={}ms clonefile_files={})",
                        report["branch_id"].as_str().unwrap_or(""),
                        report["pid"],
                        report["total_switch_ms"],
                        report["prepare_sim_ms"],
                        report["save_outgoing_ms"],
                        report["hydrate_incoming_ms"],
                        report["launch_to_first_runloop_ms"],
                        report["verify_ms"],
                        report["clonefile_files"]
                    );
                }
            }
            Ok(())
        }
        BranchSub::CleanStore {
            store,
            udid,
            bundle_id,
            branch,
            dry_run,
            discard_baseline,
        } => {
            let req = CleanStoreRequest {
                store,
                udid,
                bundle_id,
                branch,
                dry_run,
                discard_baseline,
            };
            let report = execute_clean_store(&req)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&report)?);
            } else {
                if let Some(warnings) = report["warnings"].as_array() {
                    for w in warnings {
                        if let Some(msg) = w.as_str() {
                            eprintln!("warning: {msg}");
                        }
                    }
                }
                if dry_run {
                    println!(
                        "xcloom branch clean-store (dry-run): target={} files_to_remove={} bytes_to_free={}",
                        report["target_path"].as_str().unwrap_or(""),
                        report["files_to_remove"],
                        report["bytes_to_free"]
                    );
                } else {
                    println!(
                        "xcloom branch clean-store: target={} removed_files={} bytes_freed={}",
                        report["target_path"].as_str().unwrap_or(""),
                        report["removed_files"],
                        report["bytes_freed"]
                    );
                }
            }
            Ok(())
        }
    }
}

fn collect_file_tree(root: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(cur)
        .with_context(|| format!("reading directory {}", cur.display()))?
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .collect();
    entries.sort();
    for p in entries {
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        // Build output directories are skipped only at the tree root: a source directory named
        // `build` or `target` deeper in the tree is app source and must be compared.
        let at_root = cur == root;
        if matches!(name, ".git" | "DerivedData" | ".build")
            || (at_root && matches!(name, "target" | "build"))
        {
            continue;
        }
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_file_tree(root, &p, out)?;
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&p).with_context(|| format!("reading {}", p.display()))?;
            out.insert(rel, bytes);
        }
    }
    Ok(())
}

/// Options for `xcloom branch classify` and MCP `xcloom_branch` `action: classify`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ClassifyRequest {
    /// Baseline file or directory.
    pub base: PathBuf,
    /// Branch file or directory (same kind as `base`).
    pub target: PathBuf,
}

#[cfg(test)]
pub(crate) fn execute_classify(base: &Path, target: &Path) -> Result<Value> {
    execute_classify_request(&ClassifyRequest {
        base: base.to_path_buf(),
        target: target.to_path_buf(),
    })
}

/// Compare `base` and `target` and report the switch gear and every reason behind it.
pub fn execute_classify_request(req: &ClassifyRequest) -> Result<Value> {
    let (base, target) = (req.base.as_path(), req.target.as_path());
    let diffs = if base.is_file() && target.is_file() {
        let base_bytes = fs::read(base).with_context(|| format!("reading {}", base.display()))?;
        let target_bytes =
            fs::read(target).with_context(|| format!("reading {}", target.display()))?;
        let name = target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("File.swift")
            .to_string();
        vec![BranchFileDiff::from_bytes(
            name,
            Some(&base_bytes),
            Some(&target_bytes),
            None,
        )]
    } else if base.is_dir() && target.is_dir() {
        let mut base_files = BTreeMap::new();
        let mut target_files = BTreeMap::new();
        collect_file_tree(base, base, &mut base_files)?;
        collect_file_tree(target, target, &mut target_files)?;
        let all_keys: BTreeSet<String> = base_files
            .keys()
            .chain(target_files.keys())
            .cloned()
            .collect();
        all_keys
            .into_iter()
            .map(|path| {
                BranchFileDiff::from_bytes(
                    path.clone(),
                    base_files.get(&path).map(Vec::as_slice),
                    target_files.get(&path).map(Vec::as_slice),
                    None,
                )
            })
            .collect()
    } else {
        bail!(
            "--base ({}) and --target ({}) must both be existing files or both be existing directories",
            base.display(),
            target.display()
        );
    };

    let changed_files = diffs
        .iter()
        .filter(|d| d.base_contents != d.branch_contents)
        .count();
    let safety = evaluate_branch_switch_safety(&diffs);
    Ok(json!({
        "ok": true,
        "base": base,
        "target": target,
        "files_compared": diffs.len(),
        "files_changed": changed_files,
        "switch_gear": safety.switch_gear,
        "in_process_safe": safety.in_process_safe,
        "needs_cold_relaunch": safety.needs_cold_relaunch,
        "needs_full_ota": safety.needs_full_ota,
        "changed_layout_types": safety.changed_layout_types,
        "ota_reasons": safety.ota_reasons,
        "fallback_reasons": safety.fallback_reasons,
    }))
}

fn execute_erase_opaque(input: &Path, out: Option<&Path>, source_tags: bool) -> Result<Value> {
    if !input.is_file() {
        bail!("input Swift file not found: {}", input.display());
    }
    if source_tags {
        let rewrite = if let Some(out_path) = out {
            stage_swift_with_dev_source_tags(input, out_path, None)?
        } else {
            let src = fs::read_to_string(input)
                .with_context(|| format!("reading {}", input.display()))?;
            let hint = input.file_name().and_then(|n| n.to_str());
            rewrite_swiftui_source_tags_line_preserving(&src, hint)?
        };
        let sites: Vec<Value> = rewrite
            .tagged_sites
            .iter()
            .map(|s| {
                json!({
                    "view_type": s.view_type,
                    "file_id": s.file_id,
                    "line": s.line,
                })
            })
            .collect();
        return Ok(json!({
            "ok": true,
            "input": input,
            "out": out,
            "source_tags": true,
            "rewritten_count": rewrite.rewritten_count,
            "tagged_sites": sites,
            "rewritten_source": rewrite.rewritten_source,
        }));
    }
    let rewrite = if let Some(out_path) = out {
        stage_swift_with_opaque_body_erasure(input, out_path)?
    } else {
        let src =
            fs::read_to_string(input).with_context(|| format!("reading {}", input.display()))?;
        rewrite_swiftui_opaque_bodies(&src)?
    };
    Ok(json!({
        "ok": true,
        "input": input,
        "out": out,
        "source_tags": false,
        "rewritten_count": rewrite.rewritten_count,
        "rewritten_source": rewrite.rewritten_source,
    }))
}

fn default_chunks_dir(bundle_path: &Path) -> PathBuf {
    let mut os = bundle_path.as_os_str().to_os_string();
    os.push(".chunks");
    PathBuf::from(os)
}

/// Resolve `rel` strictly inside canonical `canon_root`, rejecting absolute paths, `..` traversal,
/// path prefixes, non-normal components, any symlink along intermediate components or the leaf,
/// and non-regular files.
fn resolve_confined_regular_file(canon_root: &Path, rel_raw: &str, label: &str) -> Result<PathBuf> {
    let trimmed = rel_raw.trim();
    if trimmed.is_empty() {
        bail!("{label} path must not be empty");
    }
    let rel = Path::new(trimmed);
    let mut components = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => components.push(seg),
            _ => bail!(
                "{label} path '{trimmed}' must be a strictly relative path inside the branch input directory (no leading `/`, `..`, or `.`)"
            ),
        }
    }
    if components.is_empty() {
        bail!("{label} path '{trimmed}' must not be empty");
    }
    let mut cur = canon_root.to_path_buf();
    for (idx, seg) in components.iter().enumerate() {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur)
            .with_context(|| format!("inspecting {label} {}", cur.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlink in branch input directory for {label}: {}",
                cur.display()
            );
        }
        let is_last = idx + 1 == components.len();
        if is_last {
            if !meta.file_type().is_file() {
                bail!("{label} must be a regular file: {}", cur.display());
            }
        } else if !meta.file_type().is_dir() {
            bail!(
                "intermediate path component for {label} is not a directory: {}",
                cur.display()
            );
        }
    }
    let canon = fs::canonicalize(&cur)
        .with_context(|| format!("canonicalizing {label} {}", cur.display()))?;
    if !canon.starts_with(canon_root) {
        bail!(
            "{label} path '{}' escapes branch input directory {}",
            trimmed,
            canon_root.display()
        );
    }
    Ok(canon)
}

fn load_branch_manifest_from_dir(
    input_dir: &Path,
) -> Result<(BranchManifest, Vec<VoicePinAnnotation>)> {
    if !input_dir.is_dir() {
        bail!(
            "branch input directory does not exist: {}",
            input_dir.display()
        );
    }
    let canon_root = fs::canonicalize(input_dir)
        .with_context(|| format!("canonicalizing {}", input_dir.display()))?;
    let manifest_path =
        resolve_confined_regular_file(&canon_root, "manifest.json", "manifest.json").with_context(
            || format!("missing or unsafe manifest.json in {}", input_dir.display()),
        )?;
    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("reading {}", manifest_path.display()))?;
    let v: Value = serde_json::from_str(&raw)
        .with_context(|| format!("parsing {}", manifest_path.display()))?;

    // Reject non-string `dylib_path` / `assets_car_path` explicitly (never silently fall back).
    let explicit_dylib_rel: Option<&str> = match v.get("dylib_path") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => bail!("manifest.json field `dylib_path` must be a string path"),
    };
    let explicit_assets_rel: Option<&str> = match v.get("assets_car_path") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => bail!("manifest.json field `assets_car_path` must be a string path"),
    };

    let manifest: BranchManifest = if let Ok(full) =
        serde_json::from_value::<BranchManifest>(v.clone())
    {
        full
    } else {
        // Ergonomic directory form: manifest.json omits base64 blobs and references files in input_dir.
        let dylib_rel = explicit_dylib_rel.unwrap_or("branch.dylib");
        let dylib_path = resolve_confined_regular_file(&canon_root, dylib_rel, "dylib")?;
        let dylib_bytes = fs::read(&dylib_path)
            .with_context(|| format!("reading dylib {}", dylib_path.display()))?;
        let assets_car_bytes = if let Some(rel) = explicit_assets_rel {
            let p = resolve_confined_regular_file(&canon_root, rel, "Assets.car")?;
            Some(fs::read(&p).with_context(|| format!("reading {rel}"))?)
        } else if fs::symlink_metadata(canon_root.join("Assets.car")).is_ok() {
            let p = resolve_confined_regular_file(&canon_root, "Assets.car", "Assets.car")?;
            Some(fs::read(&p).with_context(|| format!("reading {}", p.display()))?)
        } else {
            None
        };
        let switch_gear: SwitchGear = match v.get("switch_gear") {
            Some(g) if !g.is_null() => {
                serde_json::from_value(g.clone()).context("parsing switch_gear")?
            }
            _ => {
                bail!(
                    "manifest.json is missing required `switch_gear`: run `xcloom branch classify --base <base> --target <target>` first (refusing to default to in_process_dylib)"
                );
            }
        };
        let preview_hashes: BeforeAfterPreviewHashes =
            serde_json::from_value(v["before_after_preview_hashes"].clone())
                .context("parsing before_after_preview_hashes")?;
        BranchManifest {
            branch_name: v["branch_name"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("manifest.json missing branch_name"))?
                .to_string(),
            base_commit: v["base_commit"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("manifest.json missing base_commit"))?
                .to_string(),
            head_commit: v["head_commit"]
                .as_str()
                .ok_or_else(|| anyhow::anyhow!("manifest.json missing head_commit"))?
                .to_string(),
            switch_gear,
            api_base_override: v["api_base_override"].as_str().map(ToString::to_string),
            agent_session_id: v["agent_session_id"].as_str().map(ToString::to_string),
            dylib_bytes,
            assets_car_bytes,
            before_after_preview_hashes: preview_hashes,
        }
    };

    let annotations: Vec<VoicePinAnnotation> =
        if fs::symlink_metadata(canon_root.join("annotations.json")).is_ok() {
            let annotations_path =
                resolve_confined_regular_file(&canon_root, "annotations.json", "annotations.json")?;
            serde_json::from_str(&fs::read_to_string(&annotations_path)?)
                .with_context(|| format!("parsing {}", annotations_path.display()))?
        } else {
            Vec::new()
        };

    Ok((manifest, annotations))
}

fn execute_pack(
    input_dir: &Path,
    out: &Path,
    key: &XcbrKey,
    sequence: u64,
    chunks_dir: Option<&Path>,
) -> Result<Value> {
    let (manifest, annotations) = load_branch_manifest_from_dir(input_dir)?;
    let store_dir = chunks_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_chunks_dir(out));
    let mut store = if store_dir.is_dir() {
        XcbrChunkStore::load_from_dir(&store_dir)?
    } else {
        XcbrChunkStore::new()
    };

    let sealed = seal_branch_bundle(&manifest, &annotations, key, sequence, &mut store)?;
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating output dir {}", parent.display()))?;
    }
    fs::write(out, &sealed.envelope_bytes)
        .with_context(|| format!("writing XCBR envelope {}", out.display()))?;
    let chunk_files_written = store.save_to_dir(&store_dir)?;

    Ok(json!({
        "ok": true,
        "branch_name": manifest.branch_name,
        "head_commit": manifest.head_commit,
        "sequence": sealed.sequence,
        "chunk_files_written": chunk_files_written,
        "out": out,
        "chunks_dir": store_dir,
        "envelope_bytes": sealed.envelope_bytes.len(),
        "annotation_count": annotations.len(),
        "dedup_stats": {
            "total_chunks": sealed.stats.total_chunks,
            "reused_chunks": sealed.stats.reused_chunks,
            "uploaded_chunks": sealed.stats.uploaded_chunks,
            "total_plaintext_bytes": sealed.stats.total_plaintext_bytes,
            "uploaded_ciphertext_bytes": sealed.stats.uploaded_ciphertext_bytes,
            "reuse_ratio": sealed.stats.reuse_ratio(),
        },
    }))
}

fn execute_unpack(
    bundle: &Path,
    out_dir: &Path,
    key: &XcbrKey,
    expect: &XcbrExpectation,
    chunks_dir: Option<&Path>,
) -> Result<Value> {
    let envelope =
        fs::read(bundle).with_context(|| format!("reading XCBR bundle {}", bundle.display()))?;
    let store_dir = chunks_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_chunks_dir(bundle));
    let store = XcbrChunkStore::load_from_dir(&store_dir)?;
    let opened = open_branch_bundle(&envelope, key, &store, expect)?;

    fs::create_dir_all(out_dir)
        .with_context(|| format!("creating unpack dir {}", out_dir.display()))?;
    let manifest_path = out_dir.join("manifest.json");
    fs::write(&manifest_path, serde_json::to_vec_pretty(&opened.manifest)?)?;
    let dylib_path = out_dir.join("branch.dylib");
    fs::write(&dylib_path, &opened.manifest.dylib_bytes)?;
    let assets_path = if let Some(ref car) = opened.manifest.assets_car_bytes {
        let p = out_dir.join("Assets.car");
        fs::write(&p, car)?;
        Some(p)
    } else {
        None
    };
    let annotations_path = out_dir.join("annotations.json");
    fs::write(
        &annotations_path,
        serde_json::to_vec_pretty(&opened.annotations)?,
    )?;

    Ok(json!({
        "ok": true,
        "bundle": bundle,
        "chunks_dir": store_dir,
        "out_dir": out_dir,
        "branch_name": opened.manifest.branch_name,
        "base_commit": opened.manifest.base_commit,
        "head_commit": opened.manifest.head_commit,
        "sequence_after": expect.after_sequence,
        "switch_gear": opened.manifest.switch_gear,
        "manifest_path": manifest_path,
        "dylib_path": dylib_path,
        "dylib_bytes": opened.manifest.dylib_bytes.len(),
        "assets_car_path": assets_path,
        "annotations_path": annotations_path,
        "annotation_count": opened.annotations.len(),
    }))
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    ensure_disjoint_directories("src", src, "dst", dst)?;
    copy_dir_recursive_inner(src, dst)
}

fn copy_dir_recursive_inner(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("creating {}", dst.display()))?;
    for entry in fs::read_dir(src).with_context(|| format!("reading {}", src.display()))? {
        let entry = entry?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp)?;
        if meta.file_type().is_symlink() {
            #[cfg(unix)]
            {
                let target = fs::read_link(&sp)?;
                std::os::unix::fs::symlink(&target, &dp)?;
            }
            #[cfg(not(unix))]
            {
                fs::copy(&sp, &dp)?;
            }
        } else if meta.is_dir() {
            copy_dir_recursive_inner(&sp, &dp)?;
        } else {
            fs::copy(&sp, &dp)?;
        }
    }
    Ok(())
}

fn execute_sandbox(root: &Path, action: BranchSandboxSub) -> Result<Value> {
    let default_seed = root.join("seed");
    let branches_root = root.join("branches");

    match action {
        BranchSandboxSub::Init { seed } => {
            if !seed.is_dir() {
                bail!("seed directory does not exist: {}", seed.display());
            }
            ensure_disjoint_directories("seed", &seed, "root", root)?;
            fs::create_dir_all(root)
                .with_context(|| format!("creating sandbox root {}", root.display()))?;
            if default_seed.exists() {
                fs::remove_dir_all(&default_seed).with_context(|| {
                    format!("replacing existing seed dir {}", default_seed.display())
                })?;
            }
            copy_dir_recursive(&seed, &default_seed)?;
            let mgr = BranchSandboxManager::new(&default_seed, &branches_root)?;
            Ok(json!({
                "ok": true,
                "action": "init",
                "root": root,
                "seed_dir": mgr.seed_dir(),
                "branches_root": mgr.branches_root(),
                "summary": format!("initialized sandbox root {}", root.display()),
            }))
        }
        BranchSandboxSub::Fork { branch_id, seed } => {
            let seed_dir = seed.unwrap_or(default_seed);
            let mgr = BranchSandboxManager::new(&seed_dir, &branches_root)?;
            let prov = mgr.ensure_branch(&branch_id)?;
            Ok(json!({
                "ok": true,
                "action": "fork",
                "branch_id": prov.branch_id,
                "path": prov.path,
                "reused_existing": prov.reused_existing,
                "used_apfs_clonefile": prov.used_apfs_clonefile,
                "elapsed_micros": prov.elapsed_micros,
                "summary": format!("{} (apfs_clonefile={}, reused={})", prov.path.display(), prov.used_apfs_clonefile, prov.reused_existing),
            }))
        }
        BranchSandboxSub::Reset { branch_id, seed } => {
            let seed_dir = seed.unwrap_or(default_seed);
            let mgr = BranchSandboxManager::new(&seed_dir, &branches_root)?;
            let prov = mgr.reset_branch(&branch_id)?;
            Ok(json!({
                "ok": true,
                "action": "reset",
                "branch_id": prov.branch_id,
                "path": prov.path,
                "used_apfs_clonefile": prov.used_apfs_clonefile,
                "elapsed_micros": prov.elapsed_micros,
                "summary": format!("reset {} (apfs_clonefile={})", prov.path.display(), prov.used_apfs_clonefile),
            }))
        }
        BranchSandboxSub::List { seed } => {
            let seed_dir = seed.unwrap_or(default_seed);
            let mgr = BranchSandboxManager::new(&seed_dir, &branches_root)?;
            let branches = mgr.list_branches()?;
            Ok(json!({
                "ok": true,
                "action": "list",
                "branches_root": mgr.branches_root(),
                "branches": branches,
                "count": branches.len(),
                "summary": format!("{} active branch sandbox(es)", branches.len()),
            }))
        }
        BranchSandboxSub::Remove { branch_id, seed } => {
            let seed_dir = seed.unwrap_or(default_seed);
            let mgr = BranchSandboxManager::new(&seed_dir, &branches_root)?;
            let removed = mgr.remove_branch(&branch_id)?;
            Ok(json!({
                "ok": true,
                "action": "remove",
                "branch_id": branch_id,
                "removed": removed,
                "summary": format!("removed={removed}"),
            }))
        }
    }
}

struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Deserialize MCP arguments (which also carry `action`) into a typed request.
fn mcp_request<T: serde::de::DeserializeOwned>(args: &Value, action: &str) -> Result<T> {
    serde_json::from_value(args.clone())
        .with_context(|| format!("invalid arguments for xcloom_branch({action})"))
}

pub async fn run_mcp_branch_async(args: &Value) -> Result<String> {
    if args["action"].as_str() == Some("switch_device") {
        let req: SwitchDeviceRequest = mcp_request(args, "switch_device")?;
        let report = execute_switch_device(&req).await?;
        let pretty = serde_json::to_string_pretty(&report)?;
        switch_device::switch_device_result(&report)
            .map_err(|e| anyhow::anyhow!("{e:#}\n{pretty}"))?;
        return Ok(pretty);
    }
    if args["action"].as_str() == Some("switch_sim") {
        let args_owned = args.clone();
        let cancel = Arc::new(AtomicBool::new(false));
        let _guard = CancelOnDrop(Arc::clone(&cancel));
        return tokio::task::spawn_blocking(move || {
            run_mcp_branch_inner(&args_owned, Some(&cancel))
        })
        .await
        .context("joining xcloom_branch(switch_sim) blocking task")?;
    }
    run_mcp_branch(args)
}

pub fn run_mcp_branch(args: &Value) -> Result<String> {
    run_mcp_branch_inner(args, None)
}

fn run_mcp_branch_inner(args: &Value, cancel: Option<&Arc<AtomicBool>>) -> Result<String> {
    let action = args["action"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("xcloom_branch requires `action`"))?;
    match action {
        "keygen" => {
            let out = req_path_arg(
                args,
                "out",
                "xcloom_branch(keygen) (raw keys are never returned into MCP transcripts)",
            )?;
            let force = args["force"].as_bool().unwrap_or(false);
            Ok(serde_json::to_string_pretty(&execute_keygen(
                Some(&out),
                force,
            )?)?)
        }
        "classify" => {
            let req: ClassifyRequest = mcp_request(args, "classify")?;
            Ok(serde_json::to_string_pretty(&execute_classify_request(
                &req,
            )?)?)
        }
        "erase_opaque" => {
            let input = req_path_arg(args, "input", "xcloom_branch(erase_opaque)")?;
            let out = opt_path_arg(args, "out");
            let source_tags = args["source_tags"].as_bool().unwrap_or(false);
            Ok(serde_json::to_string_pretty(&execute_erase_opaque(
                &input,
                out.as_deref(),
                source_tags,
            )?)?)
        }
        "pack" => {
            let input_dir = req_path_arg(args, "input_dir", "xcloom_branch(pack)")?;
            let out = req_path_arg(args, "out", "xcloom_branch(pack)")?;
            let key_file = opt_path_arg(args, "key_file");
            let key_hex = args["key_hex"].as_str().filter(|s| !s.trim().is_empty());
            let key = XcbrKey::from_bytes(resolve_key_32(
                key_file.as_deref(),
                key_hex,
                BRANCH_KEY_ENV,
            )?);
            let chunks_dir = opt_path_arg(args, "chunks_dir");
            let sequence = args["sequence"]
                .as_u64()
                .ok_or_else(|| anyhow::anyhow!("xcloom_branch(pack) requires integer `sequence` (>= 1)"))?;
            Ok(serde_json::to_string_pretty(&execute_pack(
                &input_dir,
                &out,
                &key,
                sequence,
                chunks_dir.as_deref(),
            )?)?)
        }
        "unpack" => {
            let bundle = req_path_arg(args, "bundle", "xcloom_branch(unpack)")?;
            let out_dir = req_path_arg(args, "out_dir", "xcloom_branch(unpack)")?;
            let key_file = opt_path_arg(args, "key_file");
            let key_hex = args["key_hex"].as_str().filter(|s| !s.trim().is_empty());
            let key = XcbrKey::from_bytes(resolve_key_32(
                key_file.as_deref(),
                key_hex,
                BRANCH_KEY_ENV,
            )?);
            let chunks_dir = opt_path_arg(args, "chunks_dir");
            let req_str = |k: &str| -> Result<String> {
                args[k]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(ToString::to_string)
                    .ok_or_else(|| anyhow::anyhow!("xcloom_branch(unpack) requires `{k}`"))
            };
            let expect = XcbrExpectation {
                branch_name: req_str("branch")?,
                head_commit: req_str("commit")?,
                after_sequence: args["after_sequence"].as_u64().unwrap_or(0),
            };
            Ok(serde_json::to_string_pretty(&execute_unpack(
                &bundle,
                &out_dir,
                &key,
                &expect,
                chunks_dir.as_deref(),
            )?)?)
        }
        "sandbox_init" => {
            let root = req_path_arg(args, "root", "xcloom_branch(sandbox_init)")?;
            let seed = req_path_arg(args, "seed", "xcloom_branch(sandbox_init)")?;
            Ok(serde_json::to_string_pretty(&execute_sandbox(
                &root,
                BranchSandboxSub::Init { seed },
            )?)?)
        }
        "sandbox_fork" => {
            let root = req_path_arg(args, "root", "xcloom_branch(sandbox_fork)")?;
            let branch_id = args["branch_id"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("xcloom_branch(sandbox_fork) requires `branch_id`"))?
                .to_string();
            let seed = opt_path_arg(args, "seed");
            Ok(serde_json::to_string_pretty(&execute_sandbox(
                &root,
                BranchSandboxSub::Fork { branch_id, seed },
            )?)?)
        }
        "sandbox_reset" => {
            let root = req_path_arg(args, "root", "xcloom_branch(sandbox_reset)")?;
            let branch_id = args["branch_id"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| anyhow::anyhow!("xcloom_branch(sandbox_reset) requires `branch_id`"))?
                .to_string();
            let seed = opt_path_arg(args, "seed");
            Ok(serde_json::to_string_pretty(&execute_sandbox(
                &root,
                BranchSandboxSub::Reset { branch_id, seed },
            )?)?)
        }
        "build_runtime" => {
            let out = req_path_arg(args, "out", "xcloom_branch(build_runtime)")?;
            let platform = args["platform"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("ios-simulator");
            Ok(serde_json::to_string_pretty(&execute_build_runtime(
                &out, platform,
            )?)?)
        }
        "switch_sim" => {
            let req: SwitchSimRequest = mcp_request(args, "switch_sim")?;
            Ok(serde_json::to_string_pretty(&execute_switch_sim_cancellable(
                &req.normalized(),
                cancel,
            )?)?)
        }
        "clean_store" => {
            let req: CleanStoreRequest = mcp_request(args, "clean_store")?;
            Ok(serde_json::to_string_pretty(&execute_clean_store(
                &req.normalized(),
            )?)?)
        }
        "switch_device" => bail!(
            "xcloom_branch(switch_device) runs on the async MCP path (run_mcp_branch_async)"
        ),
        other => bail!(
            "xcloom_branch unknown action '{other}'; expected one of: keygen | classify | erase_opaque | pack | unpack | sandbox_init | sandbox_fork | sandbox_reset | build_runtime | switch_sim | switch_device | clean_store"
        ),
    }
}

fn req_path_arg(args: &Value, key: &str, ctx: &str) -> Result<PathBuf> {
    let s = args[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| anyhow::anyhow!("{ctx} requires `{key}`"))?;
    Ok(PathBuf::from(s))
}

fn opt_path_arg(args: &Value, key: &str) -> Option<PathBuf> {
    args[key]
        .as_str()
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
use clean_store::*;
#[cfg(test)]
use switch_sim::*;
#[cfg(test)]
mod tests;
