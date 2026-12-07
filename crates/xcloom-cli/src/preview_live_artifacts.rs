//! Host-side receiver, validator, and persister for device-originated E2EE tunnel artifacts
//! (`voice_pin`, `voice_pin_batch`, `repro_blackbox_xclr` and `crash_report`) uploaded by the
//! in-app `.dev` Edge Handle. Crash reports are handled in [`crash`].
//!
//! Security & honesty invariants:
//! - Every envelope, decoded audio buffer, and blackbox payload is strictly size-bounded.
//! - Artifact IDs are validated against path traversal (`..`, `/`, `\`, NUL, symlinks) before
//!   writing inside mode-`0700` artifact directories with mode-`0600` files.
//! - `voice_pin` payloads are validated through `xcloom_branches::VoicePinAnnotation`, deriving
//!   audio file extensions solely from validated container magic bytes.
//! - `repro_blackbox_xclr` JSON payloads are parsed into `xcloom_repro::ReproCapsulePayload`,
//!   re-scrubbed on the host, and sealed into real binary `XCLR` capsules (`seal_capsule`).

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use xcloom_branches::{voice_pin_audio_extension, VoicePinAnnotation};
use xcloom_repro::capsule::{
    ExchangeBody, NetworkExchange, ReproCapsulePayload, SseFrame, UiBreadcrumb, VirtualClockSpec,
    XCLR_MAGIC, XCLR_MIN_LEN,
};
use xcloom_repro::{seal_capsule, KeychainShadowManifest};

pub(crate) const MAX_DEVICE_ARTIFACT_ENVELOPE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_VOICE_PIN_AUDIO_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_BLACKBOX_CAPSULE_BYTES: usize = 8 * 1024 * 1024;
/// Most comments in one `voice_pin_batch` (the device's `XCLoomDevPinQueue.maxPins`).
pub(crate) const MAX_VOICE_PIN_BATCH_ITEMS: usize = 12;
/// Most voice memo bytes in one batch, all items together (`XCLoomDevPinQueue.maxAudioBytes`).
pub(crate) const MAX_VOICE_PIN_BATCH_AUDIO_BYTES: usize = 8 * 1024 * 1024;
/// Longest note kept of a pin (single or batch item), in characters; longer notes are cut.
pub(crate) const MAX_VOICE_PIN_TRANSCRIPT_CHARS: usize = 4000;
/// Longest route kept of a pin, in bytes; longer routes (SwiftUI hosting controller type names)
/// are cut.
const MAX_VOICE_PIN_ROUTE_BYTES: usize = 512;
const MAX_ARTIFACT_ID_LEN: usize = 96;
const REPRO_KEY_ENV: &str = "XCLOOM_REPRO_KEY_HEX";

#[path = "preview_live_crash.rs"]
pub(crate) mod crash;
#[path = "preview_live_artifact_events.rs"]
pub(crate) mod events;
#[path = "preview_live_pin_context.rs"]
pub(crate) mod pin_context;
pub(crate) use crash::CrashContext;

/// Structured host event emitted when a device-originated artifact is validated and persisted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum ReceivedDeviceArtifactEvent {
    VoicePin {
        seq: u64,
        pin_id: String,
        json_path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        audio_path: Option<PathBuf>,
        audio_bytes: usize,
        transcript: String,
        branch_commit: String,
        hit_element_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_source_file: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_source_line: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matched_view_type: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_session_id: Option<String>,
        /// `voice-pins/<pin_id>.jpg`: the page with the circle drawn on it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        screenshot_path: Option<PathBuf>,
        /// What the best element under the circle says (`New Orders`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hit_label: Option<String>,
    },
    /// Several comments circled on the device and sent together, stored as one JSON file.
    VoicePinBatch {
        seq: u64,
        batch_id: String,
        json_path: PathBuf,
        count: usize,
        pin_ids: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        audio_paths: Vec<PathBuf>,
        branch_commit: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_session_id: Option<String>,
        /// `File.swift:42` of the first comment that has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_tag: Option<String>,
        /// View type of that same comment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        view_type: Option<String>,
        /// The first non-empty note.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        first_note: Option<String>,
        /// `voice-pins/<batch_id>-p<N>.jpg`, one per page the comments were circled on.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        screenshot_paths: Vec<PathBuf>,
        /// What the best element under the first comment that has one says.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hit_label: Option<String>,
    },
    ReproBlackboxXclr {
        seq: u64,
        capsule_id: String,
        capsule_path: PathBuf,
        meta_path: PathBuf,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_file: Option<PathBuf>,
        sealed_on_host: bool,
        capsule_bytes: usize,
        branch_id: String,
        breadcrumb_count: usize,
        network_exchange_count: usize,
        redacted_count: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent_session_id: Option<String>,
    },
    /// A `crash_report` the `.dev` app sent about an earlier process of it, saved as
    /// `crashes/<crash_id>.json` and `.txt`.
    Crash {
        seq: u64,
        crash_id: String,
        verdict: xcloom_pack::live_preview::crash_classify::PreviousSession,
        source: xcloom_core::edge_tunnel::crash_report::CrashSource,
        json_path: PathBuf,
        txt_path: PathBuf,
        /// The innermost frame, symbolicated; absent when nothing resolved it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        top_frame: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        top_frame_patch_gen: Option<u64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        patch_gens_in_stack: Vec<u64>,
        /// The newest patch the crashed process had loaded.
        applied_gen: u64,
        summary: String,
    },
}

/// Outcome of inspecting one decrypted `device_to_host` tunnel payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DevicePayloadDisposition {
    /// Standard command receipt (`ack_seq` present, not an artifact upload).
    IgnoredAck,
    /// Validated artifact written safely to disk (boxed: the event is much larger than the
    /// other variants).
    Persisted(Box<ReceivedDeviceArtifactEvent>),
    /// Malformed, oversized, unsafe, or unknown device artifact (surfaced explicitly).
    Rejected {
        seq: u64,
        kind: String,
        error: String,
    },
}

fn create_private_dir_0700(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting 0700 permissions on {}", dir.display()))?;
    }
    Ok(())
}

fn validate_artifact_id(raw: Option<&str>, fallback_prefix: &str, seq: u64) -> Result<String> {
    if let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) {
        if s.len() > MAX_ARTIFACT_ID_LEN {
            bail!(
                "artifact id exceeds maximum length of {MAX_ARTIFACT_ID_LEN} characters ({} chars)",
                s.len()
            );
        }
        if s == "." || s == ".." || s.contains("..") || s.contains('/') || s.contains('\\') {
            bail!("artifact id '{s}' contains disallowed path traversal sequence");
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            bail!("artifact id '{s}' must contain only ASCII alphanumeric characters, `-`, or `_`");
        }
        return Ok(s.to_string());
    }
    let mut rnd = [0u8; 4];
    OsRng.fill_bytes(&mut rnd);
    Ok(format!("{fallback_prefix}-seq{seq}-{}", hex::encode(rnd)))
}

fn confined_artifact_path(artifacts_root: &Path, subdir: &str, file_name: &str) -> Result<PathBuf> {
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains("..")
        || file_name.contains('\0')
    {
        bail!("unsafe artifact filename '{file_name}'");
    }
    create_private_dir_0700(artifacts_root)?;
    let canon_root = fs::canonicalize(artifacts_root)
        .with_context(|| format!("canonicalizing artifacts dir {}", artifacts_root.display()))?;
    let sub = canon_root.join(subdir);
    if sub.exists() {
        let meta =
            fs::symlink_metadata(&sub).with_context(|| format!("inspecting {}", sub.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            bail!(
                "refusing symlink or non-directory artifact subdir {}",
                sub.display()
            );
        }
    }
    create_private_dir_0700(&sub)?;
    let canon_sub =
        fs::canonicalize(&sub).with_context(|| format!("canonicalizing {}", sub.display()))?;
    if !canon_sub.starts_with(&canon_root) {
        bail!(
            "artifact subdir {} escapes artifacts root {}",
            canon_sub.display(),
            canon_root.display()
        );
    }
    let dst = canon_sub.join(file_name);
    if dst.exists() {
        let meta =
            fs::symlink_metadata(&dst).with_context(|| format!("inspecting {}", dst.display()))?;
        if meta.file_type().is_symlink() {
            bail!("refusing to overwrite symlink artifact {}", dst.display());
        }
    }
    Ok(dst)
}

fn resolve_or_create_session_repro_key(
    artifacts_root: &Path,
) -> Result<([u8; 32], Option<PathBuf>)> {
    if let Ok(hex_str) = std::env::var(REPRO_KEY_ENV) {
        let trimmed = hex_str.trim();
        if !trimmed.is_empty() {
            let bytes = hex::decode(trimmed)
                .with_context(|| format!("decoding {REPRO_KEY_ENV} (expected 64 hex chars)"))?;
            let key: [u8; 32] = bytes.try_into().map_err(|_| {
                anyhow!("{REPRO_KEY_ENV} must decode to exactly 32 bytes (64 hex chars)")
            })?;
            return Ok((key, None));
        }
    }

    create_private_dir_0700(artifacts_root)?;
    let canon_root = fs::canonicalize(artifacts_root)
        .with_context(|| format!("canonicalizing {}", artifacts_root.display()))?;
    let key_path = canon_root.join(".repro-session.key");
    if key_path.exists() {
        let meta = fs::symlink_metadata(&key_path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            bail!(
                "refusing non-regular or symlink key file {}",
                key_path.display()
            );
        }
        let raw = fs::read_to_string(&key_path)
            .with_context(|| format!("reading {}", key_path.display()))?;
        let bytes = hex::decode(raw.trim())
            .with_context(|| format!("decoding hex key in {}", key_path.display()))?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| {
            anyhow!(
                "{} must contain 64 hex chars (32 bytes)",
                key_path.display()
            )
        })?;
        return Ok((key, Some(key_path)));
    }

    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    let mut encoded = hex::encode(key);
    encoded.push('\n');
    crate::preview_cli::write_private_file_0600(&key_path, encoded.as_bytes())?;
    Ok((key, Some(key_path)))
}

/// Decode canonical `ReproCapsulePayload` JSON, also supporting legacy on-device blackbox dicts
/// that encoded exchanges with `response_text` / `sse_frames` instead of `body`.
pub(crate) fn decode_device_repro_capsule_payload(
    json_bytes: &[u8],
) -> Result<ReproCapsulePayload> {
    if let Ok(payload) = serde_json::from_slice::<ReproCapsulePayload>(json_bytes) {
        return Ok(payload);
    }

    let raw: Value = serde_json::from_slice(json_bytes)
        .context("parsing on-device repro blackbox capsule JSON")?;
    let obj = raw
        .as_object()
        .ok_or_else(|| anyhow!("blackbox capsule payload must be a JSON object"))?;

    let virtual_clock: VirtualClockSpec = serde_json::from_value(
        obj.get("virtual_clock")
            .cloned()
            .ok_or_else(|| anyhow!("blackbox capsule missing virtual_clock"))?,
    )
    .context("decoding blackbox virtual_clock")?;

    let keychain_shadow: KeychainShadowManifest = match obj.get("keychain_shadow") {
        Some(v) => serde_json::from_value(v.clone()).context("decoding keychain_shadow")?,
        None => KeychainShadowManifest::default(),
    };
    let user_defaults_json = obj
        .get("user_defaults_json")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let sqlite_slices: BTreeMap<String, Vec<u8>> = match obj.get("sqlite_slices") {
        Some(v) => {
            let map: BTreeMap<String, String> =
                serde_json::from_value(v.clone()).context("decoding sqlite_slices")?;
            let mut out = BTreeMap::new();
            for (k, b64) in map {
                out.insert(
                    k,
                    BASE64_STD
                        .decode(b64)
                        .context("decoding sqlite slice b64")?,
                );
            }
            out
        }
        None => BTreeMap::new(),
    };
    let ui_breadcrumbs: Vec<UiBreadcrumb> = match obj.get("ui_breadcrumbs") {
        Some(v) => serde_json::from_value(v.clone()).context("decoding ui_breadcrumbs")?,
        None => Vec::new(),
    };

    let mut network_exchanges = Vec::new();
    if let Some(arr) = obj.get("network_exchanges").and_then(Value::as_array) {
        for item in arr {
            if let Ok(ex) = serde_json::from_value::<NetworkExchange>(item.clone()) {
                network_exchanges.push(ex);
                continue;
            }
            let ex_obj = item
                .as_object()
                .ok_or_else(|| anyhow!("network_exchanges item must be a JSON object"))?;
            let method = ex_obj
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_string();
            let path_and_query = ex_obj
                .get("path_and_query")
                .and_then(Value::as_str)
                .unwrap_or("/")
                .to_string();
            let request_headers: BTreeMap<String, String> = ex_obj
                .get("request_headers")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .context("decoding legacy request_headers")?
                .unwrap_or_default();
            let response_headers: BTreeMap<String, String> = ex_obj
                .get("response_headers")
                .cloned()
                .map(serde_json::from_value)
                .transpose()
                .context("decoding legacy response_headers")?
                .unwrap_or_default();
            let status = ex_obj
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|s| u16::try_from(s).ok())
                .ok_or_else(|| anyhow!("network exchange missing valid status code"))?;
            let recorded_at_unix_ms = ex_obj
                .get("recorded_at_unix_ms")
                .and_then(Value::as_i64)
                .unwrap_or(virtual_clock.anchor_unix_ms);
            let body = if let Some(frames_val) = ex_obj.get("sse_frames").filter(|v| !v.is_null()) {
                let frames: Vec<SseFrame> = serde_json::from_value(frames_val.clone())
                    .context("decoding legacy sse_frames")?;
                ExchangeBody::Sse { frames }
            } else {
                let text = ex_obj
                    .get("response_text")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                ExchangeBody::Bytes {
                    data: text.as_bytes().to_vec(),
                }
            };
            network_exchanges.push(NetworkExchange {
                method,
                path_and_query,
                request_headers,
                request_body: None,
                status,
                response_headers,
                body,
                recorded_at_unix_ms,
            });
        }
    }

    Ok(ReproCapsulePayload {
        virtual_clock,
        keychain_shadow,
        user_defaults_json,
        sqlite_slices,
        network_exchanges,
        ui_breadcrumbs,
    })
}

fn normalize_voice_pin_wire_object(
    obj: &serde_json::Map<String, Value>,
) -> serde_json::Map<String, Value> {
    let mut normalized = obj.clone();
    const ALIAS_GROUPS: &[(&str, &[&str])] = &[
        ("branch_commit", &["branch_name"]),
        ("transcript", &["note", "transcript_hint"]),
        ("circle_norm_rect", &["normalized_rect"]),
        ("audio_opus_or_wav", &["audio_b64"]),
        ("matched_view_type", &["matched_source_type"]),
    ];
    for &(canonical, aliases) in ALIAS_GROUPS {
        let has_canonical = normalized
            .get(canonical)
            .is_some_and(|v| !v.is_null() && v.as_str().map(|s| !s.is_empty()).unwrap_or(true));
        if !has_canonical {
            for &alias in aliases {
                if let Some(val) = normalized.remove(alias)
                    && !val.is_null()
                {
                    normalized.insert(canonical.to_string(), val);
                    break;
                }
            }
        }
        for &alias in aliases {
            normalized.remove(alias);
        }
    }
    normalized
}

/// The longest prefix of `s` within `max_bytes` that ends on a character boundary.
fn clip_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The first `max_chars` characters of `s`.
fn clip_chars(s: &str, max_chars: usize) -> &str {
    s.char_indices()
        .nth(max_chars)
        .map_or(s, |(at, _)| &s[..at])
}

/// A pin's route and note as stored: control characters dropped from the route, the route cut
/// to `MAX_VOICE_PIN_ROUTE_BYTES` and the note to `MAX_VOICE_PIN_TRANSCRIPT_CHARS`. They are
/// display text, so a long one is cut rather than refused; the names of the cut fields are
/// returned so the record says so.
fn clip_voice_pin_text(
    annotation: &mut VoicePinAnnotation,
    raw_route: Option<&str>,
) -> (Option<String>, Vec<&'static str>) {
    let mut truncated = Vec::new();
    let route = raw_route.map(|raw| {
        let (kept, cut) = clean_pin_route(raw);
        if cut {
            truncated.push("route");
        }
        kept
    });
    let note = clip_chars(&annotation.transcript, MAX_VOICE_PIN_TRANSCRIPT_CHARS);
    if note.len() < annotation.transcript.len() {
        truncated.push("transcript");
        annotation.transcript = note.to_string();
    }
    (route, truncated)
}

/// A route as stored: control characters dropped, cut to `MAX_VOICE_PIN_ROUTE_BYTES`; true when
/// it was cut.
fn clean_pin_route(raw: &str) -> (String, bool) {
    let clean: String = raw.chars().filter(|c| !c.is_control()).collect();
    let kept = clip_utf8_bytes(&clean, MAX_VOICE_PIN_ROUTE_BYTES);
    (kept.to_string(), kept.len() < clean.len())
}

/// Writes a new 0600 file; refuses (`O_EXCL`) when `path` exists, so nothing is overwritten.
/// `created` gets `path` as soon as the file exists, so a rollback removes only files this call
/// made.
fn write_new_private_file_0600(
    path: &Path,
    bytes: &[u8],
    created: &mut Vec<PathBuf>,
) -> Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path).with_context(|| {
        format!(
            "creating {} (refusing to overwrite an existing artifact)",
            path.display()
        )
    })?;
    created.push(path.to_path_buf());
    f.write_all(bytes)
        .with_context(|| format!("writing {}", path.display()))
}

fn persist_voice_pin(
    artifacts_dir: &Path,
    seq: u64,
    obj: &serde_json::Map<String, Value>,
) -> Result<ReceivedDeviceArtifactEvent> {
    let pin_id = validate_artifact_id(obj.get("pin_id").and_then(Value::as_str), "pin", seq)?;
    let canonical_json =
        serde_json::to_string(&Value::Object(normalize_voice_pin_wire_object(obj)))
            .context("normalizing voice_pin wire JSON")?;
    let mut annotation = VoicePinAnnotation::from_wire_json(&canonical_json)
        .context("validating incoming voice_pin against VoicePinAnnotation schema")?;
    let (route, truncated) =
        clip_voice_pin_text(&mut annotation, obj.get("route").and_then(Value::as_str));
    if annotation.audio_opus_or_wav.len() > MAX_VOICE_PIN_AUDIO_BYTES {
        bail!(
            "voice_pin audio payload ({} bytes) exceeds limit of {} bytes",
            annotation.audio_opus_or_wav.len(),
            MAX_VOICE_PIN_AUDIO_BYTES
        );
    }

    let audio_bytes = annotation.audio_opus_or_wav.len();
    let audio_ext = if annotation.audio_opus_or_wav.is_empty() {
        None
    } else {
        Some(
            voice_pin_audio_extension(&annotation.audio_opus_or_wav)
                .ok_or_else(|| anyhow!("voice_pin audio failed magic-byte validation"))?,
        )
    };
    let screenshot = pin_context::single_screenshot(obj)?;
    let hit_elements = pin_context::clean_hit_elements(obj.get("hit_elements"));
    let json_path = confined_artifact_path(artifacts_dir, "voice-pins", &format!("{pin_id}.json"))?;
    let audio_path = audio_ext
        .map(|ext| confined_artifact_path(artifacts_dir, "voice-pins", &format!("{pin_id}.{ext}")))
        .transpose()?;
    let screenshot_path = screenshot
        .as_ref()
        .map(|_| confined_artifact_path(artifacts_dir, "voice-pins", &format!("{pin_id}.jpg")))
        .transpose()?;
    let mut record = serde_json::to_value(&annotation)?;
    if let Some(map) = record.as_object_mut() {
        map.insert("kind".to_string(), json!("voice_pin"));
        map.insert("pin_id".to_string(), json!(pin_id));
        map.insert("tunnel_seq".to_string(), json!(seq));
        if let Some(route) = route {
            map.insert("route".to_string(), json!(route));
        }
        if !truncated.is_empty() {
            map.insert("truncated_fields".to_string(), json!(truncated));
        }
        if let Some(created) = obj.get("created_at_unix_ms").and_then(Value::as_i64) {
            map.insert("created_at_unix_ms".to_string(), json!(created));
        }
        if let Some(ref ap) = audio_path {
            map.insert("audio_path".to_string(), json!(ap));
        }
        if let Some(ref sp) = screenshot_path {
            map.insert("screenshot_path".to_string(), json!(sp));
        }
        if !hit_elements.is_empty() {
            map.insert("hit_elements".to_string(), json!(hit_elements));
        }
    }
    // All files are new (`O_EXCL`), as for a batch: a pin id already stored is refused, never
    // overwritten, and a memo or screenshot written before a refused record is removed again.
    let mut created: Vec<PathBuf> = Vec::new();
    let written = (|| -> Result<()> {
        if let Some(dst) = &audio_path {
            write_new_private_file_0600(dst, &annotation.audio_opus_or_wav, &mut created)?;
        }
        if let (Some(dst), Some(jpeg)) = (&screenshot_path, &screenshot) {
            write_new_private_file_0600(dst, jpeg, &mut created)?;
        }
        write_new_private_file_0600(
            &json_path,
            &serde_json::to_vec_pretty(&record)?,
            &mut created,
        )
    })();
    if let Err(err) = written {
        for path in &created {
            let _ = fs::remove_file(path);
        }
        return Err(err);
    }

    Ok(ReceivedDeviceArtifactEvent::VoicePin {
        seq,
        pin_id,
        json_path,
        audio_path,
        audio_bytes,
        transcript: annotation.transcript,
        branch_commit: annotation.branch_commit,
        hit_element_id: annotation.hit_element_id,
        matched_source_file: annotation.matched_source_file,
        matched_source_line: annotation.matched_source_line,
        matched_view_type: annotation.matched_view_type,
        agent_session_id: annotation.agent_session_id,
        screenshot_path,
        hit_label: pin_context::best_hit_label(&hit_elements),
    })
}

/// One validated batch item, ready to write.
struct BatchPin {
    index: usize,
    pin_id: String,
    annotation: VoicePinAnnotation,
    audio_ext: Option<&'static str>,
    route: Option<String>,
    /// `route` / `transcript` when they were cut to the stored length.
    truncated: Vec<&'static str>,
    created_at_unix_ms: Option<i64>,
    hit_elements: Vec<Value>,
}

/// A validated batch: its id, its comments and its screenshots.
type ValidBatch = (String, Vec<BatchPin>, Vec<pin_context::PinScreenshot>);

/// Validates every item of a `voice_pin_batch` before anything is written: 1 to 12 items, each a
/// valid `VoicePinAnnotation` (rect inside the screen, known audio container), unique safe pin
/// ids, `index` equal to its position, audio within the per-pin and per-batch limits, and
/// screenshots as `pin_context::batch_screenshots` checks them. A long route or note is cut, as
/// for a single pin, never a reason to refuse the batch.
fn validate_voice_pin_batch(seq: u64, obj: &serde_json::Map<String, Value>) -> Result<ValidBatch> {
    let batch_id = validate_artifact_id(
        obj.get("batch_id").and_then(Value::as_str),
        "pin-batch",
        seq,
    )?;
    let items = obj
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| anyhow!("voice_pin_batch has no `items` array"))?;
    if items.is_empty() {
        bail!("voice_pin_batch `items` is empty");
    }
    if items.len() > MAX_VOICE_PIN_BATCH_ITEMS {
        bail!(
            "voice_pin_batch has {} items; at most {MAX_VOICE_PIN_BATCH_ITEMS} are accepted",
            items.len()
        );
    }
    if let Some(count) = obj.get("count")
        && count.as_u64() != Some(items.len() as u64)
    {
        bail!(
            "voice_pin_batch `count` ({count}) does not match its {} items",
            items.len()
        );
    }
    let mut pins: Vec<BatchPin> = Vec::with_capacity(items.len());
    let mut total_audio = 0usize;
    for (pos, raw) in items.iter().enumerate() {
        let index = pos + 1;
        let item = raw
            .as_object()
            .ok_or_else(|| anyhow!("voice_pin_batch item {index} is not an object"))?;
        if let Some(given) = item.get("index")
            && given.as_u64() != Some(index as u64)
        {
            bail!("voice_pin_batch item {index} carries index {given}");
        }
        let pin_id = validate_artifact_id(
            item.get("pin_id").and_then(Value::as_str),
            &format!("{batch_id}-{index}"),
            seq,
        )
        .with_context(|| format!("voice_pin_batch item {index}"))?;
        if pins.iter().any(|p| p.pin_id == pin_id) {
            bail!("voice_pin_batch item {index} repeats pin_id '{pin_id}'");
        }
        // The batch carries the branch and session once; each item is checked as a voice_pin.
        let mut wire = item.clone();
        for key in ["branch_commit", "branch_name", "agent_session_id"] {
            if !wire.contains_key(key)
                && let Some(v) = obj.get(key)
            {
                wire.insert(key.to_string(), v.clone());
            }
        }
        wire.remove("index");
        let canonical =
            serde_json::to_string(&Value::Object(normalize_voice_pin_wire_object(&wire)))
                .context("normalizing voice_pin_batch item")?;
        let mut annotation = VoicePinAnnotation::from_wire_json(&canonical)
            .with_context(|| format!("voice_pin_batch item {index}"))?;
        let (route, truncated) =
            clip_voice_pin_text(&mut annotation, item.get("route").and_then(Value::as_str));
        let audio_len = annotation.audio_opus_or_wav.len();
        if audio_len > MAX_VOICE_PIN_AUDIO_BYTES {
            bail!(
                "voice_pin_batch item {index} audio ({audio_len} bytes) exceeds limit of {MAX_VOICE_PIN_AUDIO_BYTES} bytes"
            );
        }
        total_audio += audio_len;
        if total_audio > MAX_VOICE_PIN_BATCH_AUDIO_BYTES {
            bail!(
                "voice_pin_batch audio ({total_audio} bytes through item {index}) exceeds limit of {MAX_VOICE_PIN_BATCH_AUDIO_BYTES} bytes"
            );
        }
        let audio_ext = if audio_len > 0 {
            Some(
                voice_pin_audio_extension(&annotation.audio_opus_or_wav).ok_or_else(|| {
                    anyhow!("voice_pin_batch item {index} audio failed magic-byte validation")
                })?,
            )
        } else {
            None
        };
        pins.push(BatchPin {
            index,
            pin_id,
            annotation,
            audio_ext,
            route,
            truncated,
            created_at_unix_ms: item.get("created_at_unix_ms").and_then(Value::as_i64),
            hit_elements: pin_context::clean_hit_elements(item.get("hit_elements")),
        });
    }
    let shots = pin_context::batch_screenshots(obj, pins.len())?;
    Ok((batch_id, pins, shots))
}

/// Writes a validated batch: each screenshot as a new `<batch_id>-p<N>.jpg`, each voice memo as a
/// new `<pin_id>.<ext>`, then `<batch_id>.json` (atomic) listing every comment in order with its
/// memo and screenshot. Existing files are never overwritten: a batch whose id or a file name is
/// taken is refused, and a failed write removes only the files this batch created.
fn persist_voice_pin_batch(
    artifacts_dir: &Path,
    seq: u64,
    obj: &serde_json::Map<String, Value>,
) -> Result<ReceivedDeviceArtifactEvent> {
    let (batch_id, pins, shots) = validate_voice_pin_batch(seq, obj)?;
    let json_path =
        confined_artifact_path(artifacts_dir, "voice-pins", &format!("{batch_id}.json"))?;
    if fs::symlink_metadata(&json_path).is_ok() {
        bail!(
            "voice_pin_batch '{batch_id}' is already stored at {}",
            json_path.display()
        );
    }
    let mut written: Vec<PathBuf> = Vec::new();
    let mut audio_paths: Vec<PathBuf> = Vec::new();
    let mut screenshot_paths: Vec<PathBuf> = Vec::new();
    // Screenshot path of each comment, by its index.
    let mut shot_of: BTreeMap<usize, PathBuf> = BTreeMap::new();
    let result = (|| -> Result<Vec<Value>> {
        for (n, shot) in shots.iter().enumerate() {
            let dst = confined_artifact_path(
                artifacts_dir,
                "voice-pins",
                &format!("{batch_id}-p{}.jpg", n + 1),
            )?;
            write_new_private_file_0600(&dst, &shot.jpeg, &mut written)?;
            for &i in &shot.indices {
                shot_of.insert(i, dst.clone());
            }
            screenshot_paths.push(dst);
        }
        let mut records = Vec::with_capacity(pins.len());
        for pin in &pins {
            let audio_path = match pin.audio_ext {
                Some(ext) => {
                    let dst = confined_artifact_path(
                        artifacts_dir,
                        "voice-pins",
                        &format!("{}.{ext}", pin.pin_id),
                    )?;
                    write_new_private_file_0600(
                        &dst,
                        &pin.annotation.audio_opus_or_wav,
                        &mut written,
                    )?;
                    audio_paths.push(dst.clone());
                    Some(dst)
                }
                None => None,
            };
            let mut record = serde_json::to_value(&pin.annotation)?;
            if let Some(map) = record.as_object_mut() {
                map.insert("index".to_string(), json!(pin.index));
                map.insert("pin_id".to_string(), json!(pin.pin_id));
                if let Some(route) = &pin.route {
                    map.insert("route".to_string(), json!(route));
                }
                if !pin.truncated.is_empty() {
                    map.insert("truncated_fields".to_string(), json!(pin.truncated));
                }
                if let Some(created) = pin.created_at_unix_ms {
                    map.insert("created_at_unix_ms".to_string(), json!(created));
                }
                if let Some(ap) = &audio_path {
                    map.insert("audio_path".to_string(), json!(ap));
                }
                if let Some(sp) = shot_of.get(&pin.index) {
                    map.insert("screenshot_path".to_string(), json!(sp));
                }
                if !pin.hit_elements.is_empty() {
                    map.insert("hit_elements".to_string(), json!(pin.hit_elements));
                }
            }
            records.push(record);
        }
        Ok(records)
    })();
    let records = match result {
        Ok(r) => r,
        Err(err) => {
            for path in &written {
                let _ = fs::remove_file(path);
            }
            return Err(err);
        }
    };
    let branch_commit = pins[0].annotation.branch_commit.clone();
    let agent_session_id = pins[0].annotation.agent_session_id.clone();
    let mut record = json!({
        "kind": "voice_pin_batch",
        "batch_id": batch_id,
        "tunnel_seq": seq,
        "branch_commit": branch_commit,
        "count": records.len(),
        "items": records,
    });
    if let Some(created) = obj.get("created_at_unix_ms").and_then(Value::as_i64) {
        record["created_at_unix_ms"] = json!(created);
    }
    if let Some(sess) = &agent_session_id {
        record["agent_session_id"] = json!(sess);
    }
    if !screenshot_paths.is_empty() {
        record["screenshot_paths"] = json!(screenshot_paths);
    }
    if let Err(err) = crate::tunnel_cli::write_private_bytes_atomic(
        &json_path,
        &serde_json::to_vec_pretty(&record)?,
    ) {
        for path in &written {
            let _ = fs::remove_file(path);
        }
        return Err(err);
    }
    let tagged = pins.iter().find_map(|p| {
        let a = &p.annotation;
        events::pin_source_tag(
            a.matched_source_file.as_deref(),
            a.matched_source_line,
            &a.hit_element_id,
        )
        .map(|tag| (tag, a.matched_view_type.clone()))
    });
    let first_note = pins
        .iter()
        .map(|p| p.annotation.transcript.trim())
        .find(|t| !t.is_empty())
        .map(str::to_string);
    Ok(ReceivedDeviceArtifactEvent::VoicePinBatch {
        seq,
        batch_id,
        json_path,
        count: pins.len(),
        pin_ids: pins.iter().map(|p| p.pin_id.clone()).collect(),
        audio_paths,
        branch_commit,
        agent_session_id,
        view_type: tagged.as_ref().and_then(|(_, v)| v.clone()),
        source_tag: tagged.map(|(tag, _)| tag),
        first_note,
        screenshot_paths,
        hit_label: pins
            .iter()
            .find_map(|p| pin_context::best_hit_label(&p.hit_elements)),
    })
}

fn persist_repro_blackbox(
    artifacts_dir: &Path,
    seq: u64,
    obj: &serde_json::Map<String, Value>,
) -> Result<ReceivedDeviceArtifactEvent> {
    let capsule_id = validate_artifact_id(
        obj.get("capsule_id").and_then(Value::as_str),
        "blackbox",
        seq,
    )?;
    let b64 = obj
        .get("capsule_payload_b64")
        .or_else(|| obj.get("xclr_capsule_b64"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow!(
                "repro_blackbox_xclr missing required `capsule_payload_b64` / `xclr_capsule_b64`"
            )
        })?;
    // Pre-check base64 length before allocating decoded buffer.
    let max_b64_len = (MAX_BLACKBOX_CAPSULE_BYTES / 3 + 2) * 4;
    if b64.len() > max_b64_len {
        bail!(
            "repro_blackbox_xclr encoded payload exceeds limit of {} bytes",
            MAX_BLACKBOX_CAPSULE_BYTES
        );
    }
    let decoded = BASE64_STD
        .decode(b64)
        .context("base64-decoding repro_blackbox_xclr payload")?;
    if decoded.is_empty() {
        bail!("repro_blackbox_xclr payload is empty");
    }
    if decoded.len() > MAX_BLACKBOX_CAPSULE_BYTES {
        bail!(
            "repro_blackbox_xclr decoded payload ({} bytes) exceeds limit of {} bytes",
            decoded.len(),
            MAX_BLACKBOX_CAPSULE_BYTES
        );
    }

    let branch_id = obj
        .get("branch_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("baseline")
        .to_string();
    let agent_session_id = obj
        .get("agent_session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let redacted_count = obj
        .get("redacted_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;

    let (
        xclr_bytes,
        key_file,
        sealed_on_host,
        breadcrumb_count,
        network_exchange_count,
        redacted_count,
    ) = if decoded.len() >= XCLR_MIN_LEN && decoded.starts_with(XCLR_MAGIC) {
        let bc = obj
            .get("breadcrumb_count")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        let ex = obj
            .get("network_exchange_count")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize;
        (decoded, None, false, bc, ex, redacted_count)
    } else {
        let payload = decode_device_repro_capsule_payload(&decoded)?;
        let bc = payload.ui_breadcrumbs.len();
        let ex = payload.network_exchanges.len();
        let before_markers = serde_json::to_string(&payload)
            .map(|s| s.matches("XCLOOM_REDACTED_").count())
            .unwrap_or(0);
        let scrubbed = payload.scrubbed();
        let after_markers = serde_json::to_string(&scrubbed)
            .map(|s| s.matches("XCLOOM_REDACTED_").count())
            .unwrap_or(0);
        let host_redactions = after_markers.saturating_sub(before_markers);
        let total_redacted = redacted_count.saturating_add(host_redactions);
        let (org_key, session_key_file) = resolve_or_create_session_repro_key(artifacts_dir)?;
        let sealed = seal_capsule(&scrubbed, &org_key)
            .context("sealing device repro blackbox into binary XCLR capsule")?;
        (sealed, session_key_file, true, bc, ex, total_redacted)
    };

    let capsule_path = confined_artifact_path(
        artifacts_dir,
        "repro-capsules",
        &format!("{capsule_id}.xclr"),
    )?;
    let meta_path = confined_artifact_path(
        artifacts_dir,
        "repro-capsules",
        &format!("{capsule_id}.meta.json"),
    )?;
    crate::preview_cli::write_private_file_0600(&capsule_path, &xclr_bytes)?;

    let meta = json!({
        "kind": "repro_blackbox_xclr",
        "capsule_id": capsule_id,
        "tunnel_seq": seq,
        "capsule_path": capsule_path,
        "key_file": key_file,
        "sealed_on_host": sealed_on_host,
        "capsule_bytes": xclr_bytes.len(),
        "branch_id": branch_id,
        "agent_session_id": agent_session_id,
        "snapshot_at_unix_ms": obj.get("snapshot_at_unix_ms"),
        "breadcrumb_count": breadcrumb_count,
        "network_exchange_count": network_exchange_count,
        "redacted_count": redacted_count,
    });
    crate::preview_cli::write_private_file_0600(&meta_path, &serde_json::to_vec_pretty(&meta)?)?;

    Ok(ReceivedDeviceArtifactEvent::ReproBlackboxXclr {
        seq,
        capsule_id,
        capsule_path,
        meta_path,
        key_file,
        sealed_on_host,
        capsule_bytes: xclr_bytes.len(),
        branch_id,
        breadcrumb_count,
        network_exchange_count,
        redacted_count,
        agent_session_id,
    })
}

/// Inspect, validate, and persist one decrypted `device_to_host` tunnel payload. A persisted
/// artifact is then indexed in `<artifacts_dir>/events.jsonl` for `xcloom tunnel wait`. `crash`
/// is what this caller knows for reading a `crash_report` (nothing, outside a live session).
pub(crate) fn ingest_device_payload(
    artifacts_dir: &Path,
    seq: u64,
    raw_payload: &[u8],
    crash: &CrashContext,
) -> DevicePayloadDisposition {
    let disposition = persist_device_payload(artifacts_dir, seq, raw_payload, crash);
    if let DevicePayloadDisposition::Persisted(ref ev) = disposition
        && let Err(err) = events::append_artifact_event(artifacts_dir, ev)
    {
        // The artifact itself is on disk; only `xcloom tunnel wait` cannot see it.
        eprintln!(
            "xcloom: warning: device artifact saved but not indexed in {}: {err:#}",
            artifacts_dir.join(events::ARTIFACT_EVENTS_FILE).display()
        );
    }
    disposition
}

fn persist_device_payload(
    artifacts_dir: &Path,
    seq: u64,
    raw_payload: &[u8],
    crash: &CrashContext,
) -> DevicePayloadDisposition {
    if raw_payload.len() > MAX_DEVICE_ARTIFACT_ENVELOPE_BYTES {
        return DevicePayloadDisposition::Rejected {
            seq,
            kind: "oversized".to_string(),
            error: format!(
                "device payload ({} bytes) exceeds maximum allowed envelope size of {} bytes",
                raw_payload.len(),
                MAX_DEVICE_ARTIFACT_ENVELOPE_BYTES
            ),
        };
    }
    let Ok(raw_str) = std::str::from_utf8(raw_payload) else {
        return DevicePayloadDisposition::Rejected {
            seq,
            kind: "non_utf8".to_string(),
            error: "device payload is not valid UTF-8 JSON".to_string(),
        };
    };
    let val: Value = match serde_json::from_str(raw_str) {
        Ok(v) => v,
        Err(err) => {
            return DevicePayloadDisposition::Rejected {
                seq,
                kind: "invalid_json".to_string(),
                error: format!("invalid device JSON payload: {err}"),
            };
        }
    };
    let Some(obj) = val.as_object() else {
        return DevicePayloadDisposition::Rejected {
            seq,
            kind: "non_object".to_string(),
            error: "device JSON payload must be an object".to_string(),
        };
    };
    let kind = obj.get("kind").and_then(Value::as_str).unwrap_or("");
    match kind {
        "voice_pin" => match persist_voice_pin(artifacts_dir, seq, obj) {
            Ok(ev) => DevicePayloadDisposition::Persisted(Box::new(ev)),
            Err(err) => DevicePayloadDisposition::Rejected {
                seq,
                kind: "voice_pin".to_string(),
                error: format!("{err:#}"),
            },
        },
        "voice_pin_batch" => match persist_voice_pin_batch(artifacts_dir, seq, obj) {
            Ok(ev) => DevicePayloadDisposition::Persisted(Box::new(ev)),
            Err(err) => DevicePayloadDisposition::Rejected {
                seq,
                kind: "voice_pin_batch".to_string(),
                error: format!("{err:#}"),
            },
        },
        "repro_blackbox_xclr" => match persist_repro_blackbox(artifacts_dir, seq, obj) {
            Ok(ev) => DevicePayloadDisposition::Persisted(Box::new(ev)),
            Err(err) => DevicePayloadDisposition::Rejected {
                seq,
                kind: "repro_blackbox_xclr".to_string(),
                error: format!("{err:#}"),
            },
        },
        "crash_report" => crash::persist_crash_report(artifacts_dir, seq, raw_payload, crash),
        _ => {
            if obj.get("ack_seq").is_some() {
                DevicePayloadDisposition::IgnoredAck
            } else {
                DevicePayloadDisposition::Rejected {
                    seq,
                    kind: if kind.is_empty() {
                        "unknown".to_string()
                    } else {
                        kind.to_string()
                    },
                    error: format!("unsupported device-to-host payload kind '{kind}'"),
                }
            }
        }
    }
}

pub(crate) fn render_device_artifact_status_line(event: &ReceivedDeviceArtifactEvent) -> String {
    match event {
        ReceivedDeviceArtifactEvent::VoicePin {
            pin_id,
            json_path,
            audio_path,
            transcript,
            matched_source_file,
            matched_source_line,
            matched_view_type,
            ..
        } => {
            let loc = match (matched_source_file, matched_source_line, matched_view_type) {
                (Some(f), Some(l), Some(v)) => format!(" @ {f}:{l} ({v})"),
                (Some(f), Some(l), None) => format!(" @ {f}:{l}"),
                _ => String::new(),
            };
            let audio_note = audio_path
                .as_ref()
                .map(|p| format!(" audio={}", p.display()))
                .unwrap_or_default();
            let note = if transcript.trim().is_empty() {
                String::new()
            } else {
                format!(" \"{transcript}\"")
            };
            format!(
                "[device] voice_pin {pin_id}{loc}{note} -> {}{audio_note}",
                json_path.display()
            )
        }
        ReceivedDeviceArtifactEvent::VoicePinBatch {
            batch_id,
            json_path,
            count,
            ..
        } => format!(
            "[device] voice_pin_batch {batch_id} ({count} comments) -> {}",
            json_path.display()
        ),
        ReceivedDeviceArtifactEvent::ReproBlackboxXclr {
            capsule_id,
            capsule_path,
            breadcrumb_count,
            network_exchange_count,
            redacted_count,
            ..
        } => format!(
            "[device] repro_blackbox_xclr {capsule_id} ({breadcrumb_count} breadcrumbs, {network_exchange_count} exchanges, {redacted_count} redacted) -> {}",
            capsule_path.display()
        ),
        ReceivedDeviceArtifactEvent::Crash {
            crash_id,
            summary,
            txt_path,
            ..
        } => format!(
            "[device] crash_report {crash_id}: {summary} -> {}",
            txt_path.display()
        ),
    }
}

// ---------------------------------------------------------------------------
// Shared per-room `d2h` inbox (SM4-P1-2)
// ---------------------------------------------------------------------------
// Guarded strictly by the EXISTING `RoomStateFileLock(room_id)` — never a second lockfile and
// never held across `wait_ms > 0` long-polls. Every host tool (`preview --live`, `device`,
// `branch switch-device`, `tunnel push-dylib`, `preview_live_upgrade`) drains the relay with
// `wait_ms=0` under the room lock, routes `voice_pin` / `repro_blackbox_xclr` artifacts to
// `preview-artifacts/<rid>/`, and parks unmatched `ack_seq` replies in `<safe_rid>.inbox.jsonl`
// so concurrent host processes never steal each other's ACKs or drop device artifacts.

const MAX_SHARED_INBOX_ENTRIES: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SharedD2hInboxEntry {
    entry_kind: String,
    env_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ack_seq: Option<u64>,
    payload_b64: String,
    #[serde(default)]
    received_at_unix: u64,
}

fn shared_inbox_file_path(rooms_dir: &Path, room_id: &str) -> PathBuf {
    let safe = crate::tunnel_cli::sanitize_room_file_stem(room_id);
    rooms_dir.join(format!("{safe}.inbox.jsonl"))
}

pub(crate) fn default_room_preview_artifacts_dir_at(
    rooms_dir: &Path,
    active_file: &Path,
    room_id: &str,
) -> PathBuf {
    let safe = crate::tunnel_cli::sanitize_room_file_stem(room_id);
    let room_seg = if safe.is_empty() {
        "default"
    } else {
        safe.as_str()
    };
    if active_file == crate::tunnel_cli::TunnelStatePaths::home().active_file {
        xcloom_core::cache_root::cache_root()
            .join("preview-artifacts")
            .join(room_seg)
    } else {
        active_file
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| rooms_dir.to_path_buf())
            .join("preview-artifacts")
            .join(room_seg)
    }
}

pub(crate) fn default_room_preview_artifacts_dir(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    room_id: &str,
) -> PathBuf {
    default_room_preview_artifacts_dir_at(&paths.rooms_dir, &paths.active_file, room_id)
}

fn load_shared_inbox_entries(path: &Path) -> Vec<SharedD2hInboxEntry> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<SharedD2hInboxEntry>(l).ok())
        .collect()
}

fn save_shared_inbox_entries(path: &Path, entries: &[SharedD2hInboxEntry]) -> Result<()> {
    let start = entries.len().saturating_sub(MAX_SHARED_INBOX_ENTRIES);
    let mut buf = String::new();
    for e in &entries[start..] {
        buf.push_str(&serde_json::to_string(e)?);
        buf.push('\n');
    }
    crate::tunnel_cli::write_private_bytes_atomic(path, buf.as_bytes())
}

fn classify_d2h_payload(raw: &[u8]) -> (&'static str, Option<u64>) {
    let Ok(val) = serde_json::from_slice::<Value>(raw) else {
        return ("other", None);
    };
    let Some(obj) = val.as_object() else {
        return ("other", None);
    };
    match obj.get("kind").and_then(Value::as_str).unwrap_or("") {
        "voice_pin" | "voice_pin_batch" | "repro_blackbox_xclr" | "crash_report" => {
            ("artifact", None)
        }
        _ => match obj.get("ack_seq").and_then(Value::as_u64) {
            // A state report the app sends on its own (hello, heartbeat) answers no payload:
            // it goes to the live session, not to a waiter.
            Some(0) | None if obj.get("device_state").is_some_and(Value::is_object) => {
                ("other", None)
            }
            Some(seq) => ("ack", Some(seq)),
            None => ("other", None),
        },
    }
}

fn push_inbox_dedup(
    entries: &mut Vec<SharedD2hInboxEntry>,
    entry_kind: &str,
    env_seq: u64,
    ack_seq: Option<u64>,
    raw: &[u8],
) {
    let dup = entries.iter().any(|e| {
        e.entry_kind == entry_kind
            && e.env_seq == env_seq
            && (ack_seq.is_none() || e.ack_seq == ack_seq)
    });
    if dup {
        return;
    }
    let received_at_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    entries.push(SharedD2hInboxEntry {
        entry_kind: entry_kind.to_string(),
        env_seq,
        ack_seq,
        payload_b64: BASE64_STD.encode(raw),
        received_at_unix,
    });
}

fn merge_client_state_into_saved(
    saved: &mut crate::tunnel_cli::SavedTunnelRoomState,
    client: &xcloom_sim::EdgeTunnelHostClient,
) {
    let mut exported = client.export_state();
    exported.next_tx_seq = exported.next_tx_seq.max(saved.session_state.next_tx_seq);
    exported.after_d2h_relay_seq = exported
        .after_d2h_relay_seq
        .max(saved.session_state.after_d2h_relay_seq);
    let (rx_hi, rx_bm) = xcloom_core::edge_tunnel::ReplayWindow::merge_parts_pair(
        exported.rx_highest_seq,
        exported.rx_bitmap,
        saved.session_state.rx_highest_seq,
        saved.session_state.rx_bitmap,
    );
    exported.rx_highest_seq = rx_hi;
    exported.rx_bitmap = rx_bm;
    for (cid, binding) in &saved.session_state.uploaded_chunks {
        exported
            .uploaded_chunks
            .entry(cid.clone())
            .or_insert(*binding);
    }
    saved.session_state = exported;
}

/// Flush any in-memory buffered `d2h` payloads (e.g. captured during `wait_for_pair` ->
/// `ingest_poll_pages`) into `<safe_rid>.inbox.jsonl` BEFORE advancing/persisting
/// `after_d2h_relay_seq`, returning fresh artifact payloads to ingest outside the room lock.
/// Caller MUST already hold `RoomStateFileLock(room_id)`.
pub(crate) fn flush_buffered_d2h_to_shared_inbox_locked(
    rooms_dir: &Path,
    room_id: &str,
    client: &mut xcloom_sim::EdgeTunnelHostClient,
) -> Result<Vec<(u64, Vec<u8>)>> {
    let buffered = client.take_buffered_d2h_payloads();
    if buffered.is_empty() {
        return Ok(Vec::new());
    }
    let inbox_path = shared_inbox_file_path(rooms_dir, room_id);
    let mut entries = load_shared_inbox_entries(&inbox_path);
    let mut fresh_artifacts = Vec::new();
    for (env_seq, raw) in buffered {
        let (kind, ack_seq) = classify_d2h_payload(&raw);
        if kind == "artifact" {
            push_inbox_dedup(&mut entries, "artifact", env_seq, None, &raw);
            fresh_artifacts.push((env_seq, raw));
        } else {
            push_inbox_dedup(&mut entries, kind, env_seq, ack_seq, &raw);
        }
    }
    save_shared_inbox_entries(&inbox_path, &entries)?;
    Ok(fresh_artifacts)
}

/// Record where `xcloom preview --live` saves this room's device artifacts, so
/// `xcloom tunnel wait --for pin|trace` finds `events.jsonl` from the room id alone.
pub(crate) async fn record_room_artifacts_dir(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    room_id: &str,
    artifacts_dir: &Path,
) -> Result<()> {
    let abs = std::path::absolute(artifacts_dir)
        .with_context(|| format!("resolving {}", artifacts_dir.display()))?;
    let _lock = crate::tunnel_cli::RoomStateFileLock::for_room(&paths.rooms_dir, room_id).await?;
    let mut saved = crate::tunnel_cli::load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        Some(room_id),
    )
    .filter(|s| s.room_id == room_id)
    .ok_or_else(|| anyhow!("no saved state for room '{room_id}'"))?;
    if saved.artifacts_dir.as_deref() == Some(abs.as_path()) {
        return Ok(());
    }
    saved.artifacts_dir = Some(abs);
    crate::tunnel_cli::persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)
}

/// [`record_room_artifacts_dir`] for a `preview --live` session; a failure is a warning, since
/// `xcloom tunnel wait --artifacts-dir` still works.
pub(crate) async fn record_room_artifacts_dir_or_warn(
    gate: &crate::preview_live::LiveDeviceGate,
    artifacts_dir: &Path,
) {
    if gate.room_id.is_empty() {
        return;
    }
    if let Err(err) =
        record_room_artifacts_dir(&gate.state_paths, &gate.room_id, artifacts_dir).await
    {
        eprintln!(
            "xcloom preview --live: warning: `xcloom tunnel wait` cannot find {} from the room state ({err:#}); pass it with --artifacts-dir",
            artifacts_dir.display()
        );
    }
}

fn is_crash_report_payload(raw: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(raw)
        .ok()
        .and_then(|v| {
            v.get("kind")
                .and_then(|k| k.as_str())
                .map(|s| s == "crash_report")
        })
        .unwrap_or(false)
}

/// Persist flushed artifact payloads into the room's default `preview-artifacts/<rid>/` directory.
/// Crash reports stay parked in `<safe_rid>.inbox.jsonl` so `preview --live` ingests them once
/// with its full [`CrashContext`] (patch attribution, symbolication, `DeviceCrash`, `last_crash`).
pub(crate) fn ingest_buffered_artifacts_for_room(
    rooms_dir: &Path,
    active_file: &Path,
    room_id: &str,
    artifacts: Vec<(u64, Vec<u8>)>,
) {
    if artifacts.is_empty() {
        return;
    }
    let dir = default_room_preview_artifacts_dir_at(rooms_dir, active_file, room_id);
    for (seq, bytes) in artifacts {
        if is_crash_report_payload(&bytes) {
            continue;
        }
        let _ = ingest_device_payload(&dir, seq, &bytes, &CrashContext::default());
    }
}

/// Acquire `RoomStateFileLock(room_id)`, drain queued inbox artifacts plus a non-blocking
/// (`wait_ms=0`) relay poll, park any unmatched `ack_seq` replies into `<safe_rid>.inbox.jsonl`,
/// persist `after_d2h_relay_seq` + OR-merged `rx_bitmap`, release the lock, and ingest artifacts.
pub(crate) async fn drain_room_artifact_payloads_via_shared_inbox(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    room_id: &str,
    client: &mut xcloom_sim::EdgeTunnelHostClient,
) -> Result<Vec<(u64, Vec<u8>)>> {
    let mut to_ingest: Vec<(u64, Vec<u8>)> = Vec::new();
    let _lock = crate::tunnel_cli::RoomStateFileLock::for_room(&paths.rooms_dir, room_id).await?;
    let Some(mut saved) = crate::tunnel_cli::load_saved_tunnel_room_from_paths(
        &paths.rooms_dir,
        &paths.active_file,
        Some(room_id),
    )
    .filter(|s| s.room_id == room_id) else {
        bail!("saved state for room '{room_id}' disappeared");
    };
    let _ = client.restore_state(&saved.session_state);

    let inbox_path = shared_inbox_file_path(&paths.rooms_dir, room_id);
    let mut entries = load_shared_inbox_entries(&inbox_path);
    let mut inbox_dirty = false;

    let mut kept = Vec::with_capacity(entries.len());
    for entry in entries.drain(..) {
        if entry.entry_kind == "artifact" || entry.entry_kind == "other" {
            inbox_dirty = true;
            if let Ok(bytes) = BASE64_STD.decode(&entry.payload_b64) {
                to_ingest.push((entry.env_seq, bytes));
            }
        } else {
            kept.push(entry);
        }
    }
    entries = kept;

    let mut drained = client.take_buffered_d2h_payloads();
    if let Ok(polled) = client.poll_and_open_device_payloads(0).await {
        drained.extend(polled);
    }
    let drained_any = !drained.is_empty();
    for (env_seq, raw) in drained {
        let (kind, ack_seq) = classify_d2h_payload(&raw);
        if kind == "ack" {
            push_inbox_dedup(&mut entries, "ack", env_seq, ack_seq, &raw);
            inbox_dirty = true;
        } else if !to_ingest.iter().any(|(s, _)| *s == env_seq) {
            to_ingest.push((env_seq, raw));
        }
    }

    if inbox_dirty {
        save_shared_inbox_entries(&inbox_path, &entries)?;
    }
    if drained_any || inbox_dirty {
        merge_client_state_into_saved(&mut saved, client);
        crate::tunnel_cli::persist_tunnel_room_state(&paths.rooms_dir, &paths.active_file, &saved)?;
    }
    Ok(to_ingest)
}

/// Wait for a `d2h` payload whose JSON `ack_seq == expected_ack_seq` using the shared per-room
/// inbox under `RoomStateFileLock(room_id)`. Never holds the room lock across `wait_ms > 0`
/// long-polls; routes unrelated `voice_pin`/`repro_blackbox_xclr` artifacts to
/// `preview-artifacts/<rid>/` and preserves sibling `ack_seq` replies in `<safe_rid>.inbox.jsonl`.
/// The device sent no receipt for a payload in time.
#[derive(Debug)]
pub(crate) struct AckTimeout(String);

impl std::fmt::Display for AckTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AckTimeout {}

/// Whether `err` is (or wraps) an [`AckTimeout`].
pub(crate) fn is_ack_timeout(err: &anyhow::Error) -> bool {
    err.downcast_ref::<AckTimeout>().is_some()
}

pub(crate) async fn wait_for_shared_inbox_ack_payload(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    room_id: &str,
    client: &mut xcloom_sim::EdgeTunnelHostClient,
    expected_ack_seq: u64,
    timeout: std::time::Duration,
    route_artifacts_dir: Option<&Path>,
) -> Result<((u64, Vec<u8>), Vec<ReceivedDeviceArtifactEvent>)> {
    let deadline = std::time::Instant::now() + timeout.max(std::time::Duration::from_millis(50));
    let fallback_dir = default_room_preview_artifacts_dir(paths, room_id);
    let artifacts_dir = route_artifacts_dir.unwrap_or(fallback_dir.as_path());
    let mut persisted_artifacts = Vec::new();

    loop {
        let mut matched: Option<(u64, Vec<u8>)> = None;
        let mut fresh_artifacts: Vec<(u64, Vec<u8>)> = Vec::new();
        {
            let _lock =
                crate::tunnel_cli::RoomStateFileLock::for_room(&paths.rooms_dir, room_id).await?;
            let Some(mut saved) = crate::tunnel_cli::load_saved_tunnel_room_from_paths(
                &paths.rooms_dir,
                &paths.active_file,
                Some(room_id),
            )
            .filter(|s| s.room_id == room_id) else {
                bail!("saved state for room '{room_id}' disappeared");
            };
            let _ = client.restore_state(&saved.session_state);

            let inbox_path = shared_inbox_file_path(&paths.rooms_dir, room_id);
            let mut entries = load_shared_inbox_entries(&inbox_path);
            let mut inbox_dirty = false;

            if let Some(pos) = entries
                .iter()
                .position(|e| e.ack_seq == Some(expected_ack_seq))
            {
                let taken = entries.remove(pos);
                inbox_dirty = true;
                if let Ok(bytes) = BASE64_STD.decode(&taken.payload_b64) {
                    matched = Some((taken.env_seq, bytes));
                }
            }

            // Unconditionally drain any `d2h` payloads already buffered in RAM (e.g. from
            // `wait_for_pair`) into the shared inbox BEFORE returning or persisting
            // `after_d2h_relay_seq`, even when `matched` was already found in `entries` (SM4-P1-2).
            let mut drained = client.take_buffered_d2h_payloads();
            if matched.is_none() {
                let polled = client.poll_and_open_device_payloads(0).await?;
                drained.extend(polled);
            }
            let drained_any = !drained.is_empty();
            for (env_seq, raw) in drained {
                let (kind, ack_seq) = classify_d2h_payload(&raw);
                if ack_seq == Some(expected_ack_seq) && matched.is_none() {
                    matched = Some((env_seq, raw));
                } else if kind == "artifact" {
                    push_inbox_dedup(&mut entries, "artifact", env_seq, None, &raw);
                    inbox_dirty = true;
                    fresh_artifacts.push((env_seq, raw));
                } else {
                    push_inbox_dedup(&mut entries, kind, env_seq, ack_seq, &raw);
                    inbox_dirty = true;
                }
            }

            if inbox_dirty {
                save_shared_inbox_entries(&inbox_path, &entries)?;
            }
            if drained_any || inbox_dirty {
                merge_client_state_into_saved(&mut saved, client);
                crate::tunnel_cli::persist_tunnel_room_state(
                    &paths.rooms_dir,
                    &paths.active_file,
                    &saved,
                )?;
            }
        }

        for (seq, bytes) in fresh_artifacts {
            // Crash reports stay parked in `<safe_rid>.inbox.jsonl` for the live session's
            // `drain_inbox()` so they are ingested once with full `CrashContext` (patch
            // attribution, symbolication, `dsymutil`, `devicectl`, `DeviceCrash`, `last_crash`).
            if is_crash_report_payload(&bytes) {
                continue;
            }
            if let DevicePayloadDisposition::Persisted(ev) =
                ingest_device_payload(artifacts_dir, seq, &bytes, &CrashContext::default())
            {
                persisted_artifacts.push(*ev);
            }
        }
        if let Some(found) = matched {
            return Ok((found, persisted_artifacts));
        }
        let rem = deadline.saturating_duration_since(std::time::Instant::now());
        if rem.is_zero() {
            let relay_seq = client.relay_seq_for_tx_seq(expected_ack_seq);
            let state = match client.poll_room_status_once().await {
                Ok(snap) => {
                    xcloom_sim::tunnel_client::describe_device_delivery_state(&snap, relay_seq)
                }
                Err(e) => format!("relay status unavailable: {e:#}"),
            };
            return Err(anyhow::Error::new(AckTimeout(format!(
                "no device receipt (ack_seq={expected_ack_seq}) within {:.1}s in room {room_id}: {state}",
                timeout.as_secs_f64()
            ))));
        }
        let peek_ms = u64::try_from(rem.as_millis()).unwrap_or(150).clamp(1, 150);
        let peek_t0 = std::time::Instant::now();
        let snap = client.peek_host_poll_wait(peek_ms).await?;
        // Avoid CPU spin if a relay ignores wait_ms while returning empty items.
        if snap.items.is_empty() && peek_t0.elapsed() < std::time::Duration::from_millis(5) {
            let backoff = rem.min(std::time::Duration::from_millis(10));
            tokio::time::sleep(backoff).await;
        }
    }
}

pub(crate) async fn wait_for_shared_inbox_device_ack(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    room_id: &str,
    client: &mut xcloom_sim::EdgeTunnelHostClient,
    expected_seq: u64,
    timeout: std::time::Duration,
) -> Result<xcloom_sim::TunnelDeviceAck> {
    let ((_, plain), _) =
        wait_for_shared_inbox_ack_payload(paths, room_id, client, expected_seq, timeout, None)
            .await?;
    let ack: xcloom_sim::TunnelDeviceAck =
        serde_json::from_slice(&plain).context("decoding device receipt")?;
    if !ack.ok {
        let detail = ack
            .error
            .as_deref()
            .unwrap_or("device reported hot-reload failure");
        bail!(
            "device rejected payload seq {expected_seq} (kind={}): {detail}",
            if ack.kind.is_empty() {
                "?"
            } else {
                ack.kind.as_str()
            }
        );
    }
    Ok(ack)
}

pub(crate) async fn wait_for_shared_inbox_json_reply(
    paths: &crate::tunnel_cli::TunnelStatePaths,
    room_id: &str,
    client: &mut xcloom_sim::EdgeTunnelHostClient,
    expected_seq: u64,
    expected_kind: &str,
    timeout: std::time::Duration,
) -> Result<Value> {
    let ((_, plain), _) =
        wait_for_shared_inbox_ack_payload(paths, room_id, client, expected_seq, timeout, None)
            .await?;
    let val: Value = serde_json::from_slice(&plain).context("decoding device JSON reply")?;
    if val.get("ok").and_then(Value::as_bool) != Some(true) {
        let err_code = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("device_command_failed");
        let detail = val
            .get("detail")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        match detail {
            Some(d) => {
                bail!("device rejected '{expected_kind}' (seq={expected_seq}): {err_code}: {d}")
            }
            None => bail!("device rejected '{expected_kind}' (seq={expected_seq}): {err_code}"),
        }
    }
    if let Some(kind) = val
        .get("kind")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && kind != expected_kind
    {
        bail!(
                "device replied to '{expected_kind}' (seq={expected_seq}) with unexpected kind '{kind}'"
            );
    }
    Ok(val)
}

#[cfg(test)]
#[path = "preview_live_artifacts_tests.rs"]
mod tests;
