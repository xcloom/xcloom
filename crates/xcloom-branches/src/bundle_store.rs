use crate::opaque_thunk::SwitchGear;
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use rand::rngs::SysRng;
use rand::TryRng;
use ring::aead::{Aad, LessSafeKey, Nonce as RingNonce, UnboundKey, AES_256_GCM};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Magic header of an encrypted branch bundle (`XCBR`).
///
/// `XCBR` is a host-side archive format: `xcloom branch pack` writes it and `xcloom branch
/// unpack` reads it. No device-side reader exists; the device receives branch dylibs through
/// `xcloom branch switch-device` over the E2EE tunnel instead.
pub const XCBR_MAGIC: &[u8; 4] = b"XCBR";
/// Version 2 adds the monotonic sequence to the header and binds branch name, head commit and
/// sequence into the manifest AAD. Version 1 bundles are rejected.
pub const XCBR_VERSION: u16 = 2;
/// Fixed content-addressed chunk size (`512 KiB`) for `AES-256-GCM` deduplicated storage.
pub const XCBR_CHUNK_SIZE: usize = 512 * 1024;

/// magic(4) version(2) flags(2) nonce(12) sequence(8, LE) ciphertext_len(4, LE)
const XCBR_HEADER_LEN: usize = 4 + 2 + 2 + 12 + 8 + 4;
const MAX_MANIFEST_JSON_BYTES: usize = 16 * 1024 * 1024;
const CHUNK_CODEC_RAW: u8 = 0;
const CHUNK_CODEC_ZSTD: u8 = 1;

/// 256-bit workspace master key for zero-knowledge `XCBR` sealing and opening.
#[derive(Clone)]
pub struct XcbrKey([u8; 32]);

impl XcbrKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        SysRng.try_fill_bytes(&mut bytes).expect("OS CSPRNG failed");
        Self(bytes)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for XcbrKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("XcbrKey([REDACTED])")
    }
}

/// SHA-256 hashes of baseline ("before") and branch ("after") preview renders
/// powering 1-finger press-and-hold visual diff comparisons on device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeforeAfterPreviewHashes {
    pub before_sha256: String,
    pub after_sha256: String,
    #[serde(default)]
    pub route_previews: BTreeMap<String, PreviewHashPair>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewHashPair {
    pub before_sha256: String,
    pub after_sha256: String,
}

/// Unencrypted logical branch manifest sealed inside an `XCBR` zero-knowledge bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchManifest {
    pub branch_name: String,
    pub base_commit: String,
    pub head_commit: String,
    pub switch_gear: SwitchGear,
    pub api_base_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_id: Option<String>,
    #[serde(with = "serde_base64_bytes")]
    pub dylib_bytes: Vec<u8>,
    #[serde(default, with = "serde_opt_base64_bytes")]
    pub assets_car_bytes: Option<Vec<u8>>,
    pub before_after_preview_hashes: BeforeAfterPreviewHashes,
}

impl BranchManifest {
    pub fn validate(&self) -> Result<()> {
        if self.branch_name.trim().is_empty() {
            bail!("BranchManifest.branch_name must not be empty");
        }
        if self.base_commit.trim().is_empty() || self.head_commit.trim().is_empty() {
            bail!("BranchManifest base_commit and head_commit must not be empty");
        }
        if self.dylib_bytes.is_empty() {
            bail!("BranchManifest.dylib_bytes must not be empty");
        }
        if !is_valid_sha256_hex(&self.before_after_preview_hashes.before_sha256)
            || !is_valid_sha256_hex(&self.before_after_preview_hashes.after_sha256)
        {
            bail!("before_after_preview_hashes must contain 64-char hex SHA-256 digests");
        }
        for (route, pair) in &self.before_after_preview_hashes.route_previews {
            if !is_valid_sha256_hex(&pair.before_sha256) || !is_valid_sha256_hex(&pair.after_sha256)
            {
                bail!("invalid preview SHA-256 digest for route '{route}'");
            }
        }
        Ok(())
    }
}

/// Normalized `[0.0, 1.0]` screen rectangle drawn by the reviewer around a UI region.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct NormalizedRect {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl NormalizedRect {
    pub fn validate(&self) -> Result<()> {
        if !self.x.is_finite()
            || !self.y.is_finite()
            || !self.width.is_finite()
            || !self.height.is_finite()
        {
            bail!("circle_norm_rect coordinates must be finite");
        }
        if self.x < 0.0 || self.y < 0.0 || self.x > 1.0 || self.y > 1.0 {
            bail!(
                "circle_norm_rect origin ({}, {}) outside [0.0, 1.0]",
                self.x,
                self.y
            );
        }
        if self.width <= 0.0 || self.height <= 0.0 {
            bail!(
                "circle_norm_rect dimensions ({}, {}) must be positive",
                self.width,
                self.height
            );
        }
        if self.x + self.width > 1.0001 || self.y + self.height > 1.0001 {
            bail!(
                "circle_norm_rect exceeds normalized [0.0, 1.0] viewport bounds (x+w={}, y+h={})",
                self.x + self.width,
                self.y + self.height
            );
        }
        Ok(())
    }
}

/// Live Activity progression state for a voice-pinned review annotation dispatched to an agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LiveActivityStatus {
    Queued,
    Transcribing,
    DispatchedToAgent { agent_session_id: String },
    PatchBuilding { progress_pct: u8 },
    ReadyToSwitch { new_commit: String },
    Failed { reason: String },
}

fn default_voice_pin_hit_element_id() -> String {
    "unidentified".to_string()
}

fn default_voice_pin_live_activity_status() -> LiveActivityStatus {
    LiveActivityStatus::Queued
}

/// On-device voice-pinned UI review annotation wire model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VoicePinAnnotation {
    #[serde(default, with = "serde_base64_bytes", alias = "audio_b64")]
    pub audio_opus_or_wav: Vec<u8>,
    #[serde(default, alias = "note", alias = "transcript_hint")]
    pub transcript: String,
    #[serde(alias = "normalized_rect")]
    pub circle_norm_rect: NormalizedRect,
    #[serde(default = "default_voice_pin_hit_element_id")]
    pub hit_element_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_source_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_source_line: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "matched_source_type"
    )]
    pub matched_view_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_session_id: Option<String>,
    #[serde(alias = "branch_name")]
    pub branch_commit: String,
    #[serde(default = "default_voice_pin_live_activity_status")]
    pub live_activity_status: LiveActivityStatus,
}

impl VoicePinAnnotation {
    pub fn validate(&self) -> Result<()> {
        if !self.audio_opus_or_wav.is_empty()
            && !has_valid_opus_or_wav_header(&self.audio_opus_or_wav)
        {
            bail!("VoicePinAnnotation.audio_opus_or_wav must contain a valid WAV (RIFF/WAVE), M4A/CAF (ftyp/caff), or Opus (OggS/OpusHead/WebM) payload");
        }
        self.circle_norm_rect.validate()?;
        if self.hit_element_id.trim().is_empty() {
            bail!("VoicePinAnnotation.hit_element_id must not be empty");
        }
        if self.branch_commit.trim().is_empty() {
            bail!("VoicePinAnnotation.branch_commit must not be empty");
        }
        if let LiveActivityStatus::PatchBuilding { progress_pct } = self.live_activity_status
            && progress_pct > 100
        {
            bail!("LiveActivityStatus::PatchBuilding progress_pct must be <= 100");
        }
        Ok(())
    }

    pub fn to_wire_json(&self) -> Result<String> {
        self.validate()?;
        serde_json::to_string(self).context("serializing VoicePinAnnotation to JSON")
    }

    pub fn from_wire_json(json: &str) -> Result<Self> {
        let parsed: Self =
            serde_json::from_str(json).context("deserializing VoicePinAnnotation from JSON")?;
        parsed.validate()?;
        Ok(parsed)
    }
}

/// Derive a safe file extension strictly from validated audio container magic bytes.
pub fn voice_pin_audio_extension(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 12 {
        return None;
    }
    if &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WAVE" {
        return Some("wav");
    }
    if &bytes[0..4] == b"OggS" {
        return Some("ogg");
    }
    if bytes.len() >= 8 && &bytes[0..8] == b"OpusHead" {
        return Some("opus");
    }
    if bytes[0..4] == [0x1A, 0x45, 0xDF, 0xA3] {
        return Some("webm");
    }
    if &bytes[4..8] == b"ftyp" {
        return Some("m4a");
    }
    if &bytes[0..4] == b"caff" {
        return Some("caf");
    }
    None
}

fn has_valid_opus_or_wav_header(bytes: &[u8]) -> bool {
    voice_pin_audio_extension(bytes).is_some()
}

/// Content-addressed store of encrypted chunks (local cache or a directory synced elsewhere).
#[derive(Debug, Default, Clone)]
pub struct XcbrChunkStore {
    chunks: BTreeMap<String, Vec<u8>>,
}

impl XcbrChunkStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.chunks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    pub fn contains(&self, chunk_id: &str) -> bool {
        self.chunks.contains_key(chunk_id)
    }

    pub fn get(&self, chunk_id: &str) -> Option<&[u8]> {
        self.chunks.get(chunk_id).map(Vec::as_slice)
    }

    pub fn get_mut(&mut self, chunk_id: &str) -> Option<&mut Vec<u8>> {
        self.chunks.get_mut(chunk_id)
    }

    pub fn insert(&mut self, chunk_id: String, ciphertext: Vec<u8>) {
        self.chunks.insert(chunk_id, ciphertext);
    }

    pub fn remove(&mut self, chunk_id: &str) -> Option<Vec<u8>> {
        self.chunks.remove(chunk_id)
    }

    pub fn chunk_ids(&self) -> Vec<String> {
        self.chunks.keys().cloned().collect()
    }

    /// Persist encrypted chunks into `<dir>/<chunk_id>.xcbrchunk`. Holds an exclusive lock on
    /// `<dir>/.xcbr-store.lock` for the whole save, writes only chunks whose file is missing or
    /// holds different bytes, and writes each through a temp file and `rename` so a reader or a
    /// crash never sees a partial chunk. Returns the number of chunk files written.
    pub fn save_to_dir(&self, dir: &Path) -> Result<usize> {
        fs::create_dir_all(dir)
            .with_context(|| format!("creating XCBR chunk directory {}", dir.display()))?;
        let lock_path = dir.join(XCBR_STORE_LOCK_FILENAME);
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .with_context(|| format!("opening {}", lock_path.display()))?;
        let _lock = xcloom_core::fs_safe::LockedFile::lock_exclusive(lock)
            .with_context(|| format!("locking {}", lock_path.display()))?;
        let mut written = 0usize;
        for (id, ct) in &self.chunks {
            if !is_valid_sha256_hex(id) {
                bail!("refusing to persist invalid chunk id '{id}'");
            }
            let final_path = dir.join(format!("{id}.xcbrchunk"));
            if fs::read(&final_path).is_ok_and(|on_disk| on_disk == *ct) {
                continue;
            }
            let tmp_path = dir.join(format!(".{id}.xcbrchunk.tmp.{}", std::process::id()));
            let write_tmp = || -> Result<()> {
                let mut f = fs::File::create(&tmp_path)?;
                std::io::Write::write_all(&mut f, ct)?;
                xcloom_core::fs_safe::sync_to_disk(&f)?;
                Ok(())
            };
            if let Err(err) = write_tmp().and_then(|()| Ok(fs::rename(&tmp_path, &final_path)?)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err).with_context(|| format!("writing {}", final_path.display()));
            }
            written += 1;
        }
        Ok(written)
    }

    /// Reload encrypted chunks from a store-and-forward cache directory.
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        if !dir.is_dir() {
            bail!("XCBR chunk directory does not exist: {}", dir.display());
        }
        let mut store = Self::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("xcbrchunk") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !is_valid_sha256_hex(stem) {
                bail!("invalid chunk filename in store: {}", path.display());
            }
            store.insert(stem.to_string(), fs::read(&path)?);
        }
        Ok(store)
    }
}

/// Chunk deduplication metrics reported when sealing a branch bundle into `XcbrChunkStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XcbrDedupStats {
    pub total_chunks: usize,
    pub reused_chunks: usize,
    pub uploaded_chunks: usize,
    pub total_plaintext_bytes: usize,
    pub uploaded_ciphertext_bytes: usize,
}

impl XcbrDedupStats {
    pub fn reuse_ratio(&self) -> f64 {
        if self.total_chunks == 0 {
            return 0.0;
        }
        self.reused_chunks as f64 / self.total_chunks as f64
    }
}

/// Result of sealing a `BranchManifest` into an encrypted `XCBR` envelope + chunk store.
#[derive(Debug, Clone)]
pub struct XcbrSealResult {
    pub envelope_bytes: Vec<u8>,
    pub stats: XcbrDedupStats,
    pub sequence: u64,
}

/// What the reader of an `XCBR` bundle expects. Branch name and head commit are bound into the
/// manifest AAD, so a bundle for another branch or commit fails authentication; the bundle's
/// sequence must be greater than `after_sequence`, so an older bundle cannot be replayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XcbrExpectation {
    pub branch_name: String,
    pub head_commit: String,
    pub after_sequence: u64,
}

const XCBR_STORE_LOCK_FILENAME: &str = ".xcbr-store.lock";

/// Decrypted and integrity-verified contents of an `XCBR` bundle.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenedXcbrBundle {
    pub manifest: BranchManifest,
    pub annotations: Vec<VoicePinAnnotation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChunkDescriptor {
    chunk_id: String,
    plaintext_sha256: String,
    plaintext_len: u32,
    /// SHA-256 of the framed (codec tag + possibly zstd-compressed) bytes that are encrypted.
    /// The chunk key and nonce derive from it, so different compressor output never reuses a
    /// nonce under the same key.
    framed_sha256: String,
    ciphertext_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedManifestEnvelope {
    sequence: u64,
    branch_name: String,
    base_commit: String,
    head_commit: String,
    switch_gear: SwitchGear,
    api_base_override: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_session_id: Option<String>,
    before_after_preview_hashes: BeforeAfterPreviewHashes,
    dylib_sha256: String,
    dylib_chunks: Vec<ChunkDescriptor>,
    assets_car_sha256: Option<String>,
    assets_car_chunks: Option<Vec<ChunkDescriptor>>,
    annotations: Vec<VoicePinAnnotation>,
}

fn aes256_gcm_seal(
    key: &[u8; 32],
    nonce: [u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| anyhow!("invalid AES-256-GCM key length"))?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = Vec::with_capacity(plaintext.len() + AES_256_GCM.tag_len());
    in_out.extend_from_slice(plaintext);
    key.seal_in_place_append_tag(
        RingNonce::assume_unique_for_key(nonce),
        Aad::from(aad),
        &mut in_out,
    )
    .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;
    Ok(in_out)
}

fn aes256_gcm_open(
    key: &[u8; 32],
    nonce: [u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| anyhow!("invalid AES-256-GCM key length"))?;
    let key = LessSafeKey::new(unbound);
    let mut in_out = ciphertext.to_vec();
    let plain_len = key
        .open_in_place(
            RingNonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut in_out,
        )
        .map_err(|_| anyhow!("AES-256-GCM authentication failed"))?
        .len();
    in_out.truncate(plain_len);
    Ok(in_out)
}

/// Seal a `BranchManifest` and optional `VoicePinAnnotation` list into an `AES-256-GCM` `XCBR`
/// bundle with `512 KiB` content-addressed deduplicated chunks. `sequence` must be at least 1
/// and should grow with every bundle sealed for the branch; readers reject sequences at or
/// below the last one they accepted.
pub fn seal_branch_bundle(
    manifest: &BranchManifest,
    annotations: &[VoicePinAnnotation],
    key: &XcbrKey,
    sequence: u64,
    store: &mut XcbrChunkStore,
) -> Result<XcbrSealResult> {
    manifest.validate()?;
    if sequence == 0 {
        bail!("XCBR sequence must be at least 1");
    }
    for ann in annotations {
        ann.validate()?;
    }

    let mut stats = XcbrDedupStats {
        total_chunks: 0,
        reused_chunks: 0,
        uploaded_chunks: 0,
        total_plaintext_bytes: 0,
        uploaded_ciphertext_bytes: 0,
    };

    let dylib_sha256 = sha256_hex(&manifest.dylib_bytes);
    let dylib_chunks = seal_blob_chunks(&manifest.dylib_bytes, key, store, &mut stats)?;

    let (assets_car_sha256, assets_car_chunks) = match manifest.assets_car_bytes.as_deref() {
        Some(bytes) => {
            let hash = sha256_hex(bytes);
            let chunks = seal_blob_chunks(bytes, key, store, &mut stats)?;
            (Some(hash), Some(chunks))
        }
        None => (None, None),
    };

    let inner = SealedManifestEnvelope {
        sequence,
        branch_name: manifest.branch_name.clone(),
        base_commit: manifest.base_commit.clone(),
        head_commit: manifest.head_commit.clone(),
        switch_gear: manifest.switch_gear.clone(),
        api_base_override: manifest.api_base_override.clone(),
        agent_session_id: manifest.agent_session_id.clone(),
        before_after_preview_hashes: manifest.before_after_preview_hashes.clone(),
        dylib_sha256,
        dylib_chunks,
        assets_car_sha256,
        assets_car_chunks,
        annotations: annotations.to_vec(),
    };

    let json = serde_json::to_vec(&inner).context("serializing XCBR inner manifest")?;
    let compressed = zstd::bulk::compress(&json, 3).context("compressing XCBR inner manifest")?;

    let mut nonce_bytes = [0u8; 12];
    SysRng
        .try_fill_bytes(&mut nonce_bytes)
        .expect("OS CSPRNG failed");

    let manifest_key = derive_manifest_key(key);

    // Build authenticated header with expected ciphertext length (compressed.len() + 16-byte GCM tag).
    let expected_ct_len: u32 = (compressed.len() + 16)
        .try_into()
        .map_err(|_| anyhow!("XCBR manifest envelope exceeds u32 length"))?;
    let mut header = [0u8; XCBR_HEADER_LEN];
    header[0..4].copy_from_slice(XCBR_MAGIC);
    header[4..6].copy_from_slice(&XCBR_VERSION.to_le_bytes());
    header[6..8].copy_from_slice(&0u16.to_le_bytes());
    header[8..20].copy_from_slice(&nonce_bytes);
    header[20..28].copy_from_slice(&sequence.to_le_bytes());
    header[28..32].copy_from_slice(&expected_ct_len.to_le_bytes());

    let aad = build_manifest_aad(&header, &manifest.branch_name, &manifest.head_commit);
    let ciphertext = aes256_gcm_seal(&manifest_key, nonce_bytes, &aad, &compressed)
        .map_err(|_| anyhow!("AES-256-GCM encryption failed for XCBR manifest envelope"))?;

    debug_assert_eq!(ciphertext.len(), expected_ct_len as usize);

    let mut envelope_bytes = Vec::with_capacity(XCBR_HEADER_LEN + ciphertext.len());
    envelope_bytes.extend_from_slice(&header);
    envelope_bytes.extend_from_slice(&ciphertext);

    Ok(XcbrSealResult {
        envelope_bytes,
        stats,
        sequence,
    })
}

fn build_manifest_aad(header: &[u8], branch_name: &str, head_commit: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(header.len() + 24 + branch_name.len() + head_commit.len());
    aad.extend_from_slice(header);
    aad.extend_from_slice(b"XCBR2-BIND\0");
    for field in [branch_name, head_commit] {
        aad.extend_from_slice(&(field.len() as u64).to_le_bytes());
        aad.extend_from_slice(field.as_bytes());
    }
    aad
}

/// Decrypt, reassemble, and verify an `XCBR` bundle from its envelope and chunk store.
/// Fails explicitly on any key mismatch, branch or commit other than `expect`, sequence at or
/// below `expect.after_sequence`, header tamper, missing chunk, chunk swap, or bit flip.
pub fn open_branch_bundle(
    envelope_bytes: &[u8],
    key: &XcbrKey,
    store: &XcbrChunkStore,
    expect: &XcbrExpectation,
) -> Result<OpenedXcbrBundle> {
    if envelope_bytes.len() < XCBR_HEADER_LEN + 16 {
        bail!(
            "XCBR envelope truncated ({} bytes; minimum {})",
            envelope_bytes.len(),
            XCBR_HEADER_LEN + 16
        );
    }
    if &envelope_bytes[0..4] != XCBR_MAGIC {
        bail!("invalid XCBR magic header");
    }
    let version = u16::from_le_bytes([envelope_bytes[4], envelope_bytes[5]]);
    if version != XCBR_VERSION {
        bail!("unsupported XCBR version {version} (expected {XCBR_VERSION})");
    }
    let flags = u16::from_le_bytes([envelope_bytes[6], envelope_bytes[7]]);
    if flags != 0 {
        bail!("unsupported XCBR header flags 0x{flags:04x}");
    }
    let nonce_bytes = &envelope_bytes[8..20];
    let mut seq_bytes = [0u8; 8];
    seq_bytes.copy_from_slice(&envelope_bytes[20..28]);
    let sequence = u64::from_le_bytes(seq_bytes);
    let declared_ct_len = u32::from_le_bytes([
        envelope_bytes[28],
        envelope_bytes[29],
        envelope_bytes[30],
        envelope_bytes[31],
    ]) as usize;
    let header = &envelope_bytes[0..XCBR_HEADER_LEN];
    let ciphertext = &envelope_bytes[XCBR_HEADER_LEN..];
    if ciphertext.len() != declared_ct_len {
        bail!(
            "XCBR envelope length mismatch: header declares {declared_ct_len} bytes, got {}",
            ciphertext.len()
        );
    }

    let manifest_key = derive_manifest_key(key);
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(nonce_bytes);
    let aad = build_manifest_aad(header, &expect.branch_name, &expect.head_commit);
    let compressed = aes256_gcm_open(&manifest_key, nonce_arr, &aad, ciphertext).map_err(|_| {
        anyhow!(
            "XCBR manifest authentication failed (wrong key, a bundle for another branch or commit than '{}' @ '{}', or a tampered envelope)",
            expect.branch_name,
            expect.head_commit
        )
    })?;
    if sequence <= expect.after_sequence {
        bail!(
            "XCBR bundle sequence {sequence} is not newer than the last accepted sequence {} (replayed or stale bundle)",
            expect.after_sequence
        );
    }

    let json = zstd::bulk::decompress(&compressed, MAX_MANIFEST_JSON_BYTES)
        .context("decompressing XCBR manifest JSON")?;
    let inner: SealedManifestEnvelope =
        serde_json::from_slice(&json).context("parsing XCBR manifest JSON")?;
    if inner.sequence != sequence
        || inner.branch_name != expect.branch_name
        || inner.head_commit != expect.head_commit
    {
        bail!("XCBR manifest does not match its authenticated header binding");
    }

    let dylib_bytes = open_blob_chunks(&inner.dylib_chunks, key, store)?;
    let actual_dylib_sha = sha256_hex(&dylib_bytes);
    if actual_dylib_sha != inner.dylib_sha256 {
        bail!(
            "XCBR dylib SHA-256 mismatch: expected {}, got {}",
            inner.dylib_sha256,
            actual_dylib_sha
        );
    }

    let assets_car_bytes = match (&inner.assets_car_sha256, &inner.assets_car_chunks) {
        (Some(expected_sha), Some(chunks)) => {
            let assembled = open_blob_chunks(chunks, key, store)?;
            let actual_sha = sha256_hex(&assembled);
            if &actual_sha != expected_sha {
                bail!(
                    "XCBR assets_car SHA-256 mismatch: expected {expected_sha}, got {actual_sha}"
                );
            }
            Some(assembled)
        }
        (None, None) => None,
        _ => bail!("XCBR manifest has inconsistent assets_car_sha256 / assets_car_chunks"),
    };

    let manifest = BranchManifest {
        branch_name: inner.branch_name,
        base_commit: inner.base_commit,
        head_commit: inner.head_commit,
        switch_gear: inner.switch_gear,
        api_base_override: inner.api_base_override,
        agent_session_id: inner.agent_session_id,
        dylib_bytes,
        assets_car_bytes,
        before_after_preview_hashes: inner.before_after_preview_hashes,
    };
    manifest.validate()?;
    for ann in &inner.annotations {
        ann.validate()?;
    }

    Ok(OpenedXcbrBundle {
        manifest,
        annotations: inner.annotations,
    })
}

fn seal_blob_chunks(
    blob: &[u8],
    key: &XcbrKey,
    store: &mut XcbrChunkStore,
    stats: &mut XcbrDedupStats,
) -> Result<Vec<ChunkDescriptor>> {
    let mut descriptors = Vec::new();
    if blob.is_empty() {
        return Ok(descriptors);
    }

    for plain in blob.chunks(XCBR_CHUNK_SIZE) {
        let plain_digest = sha256_bytes(plain);
        let plaintext_sha256 = hex::encode(plain_digest);
        let chunk_id = derive_chunk_id(key, &plain_digest);
        let framed = frame_chunk_payload(plain)?;
        let framed_digest = sha256_bytes(&framed);
        let (chunk_key, chunk_nonce) = derive_chunk_key_and_nonce(key, &framed_digest);

        let aad = build_chunk_aad(&chunk_id, plain.len() as u64);
        let ciphertext = aes256_gcm_seal(&chunk_key, chunk_nonce, &aad, &framed)
            .map_err(|_| anyhow!("AES-256-GCM encryption failed for chunk {chunk_id}"))?;
        let ciphertext_sha256 = sha256_hex(&ciphertext);

        stats.total_chunks += 1;
        stats.total_plaintext_bytes += plain.len();

        if let Some(existing) = store.get(&chunk_id) {
            if existing == ciphertext.as_slice() {
                stats.reused_chunks += 1;
            } else {
                // Store held stale/corrupted bytes under this ID; overwrite with freshly sealed chunk.
                stats.uploaded_chunks += 1;
                stats.uploaded_ciphertext_bytes += ciphertext.len();
                store.insert(chunk_id.clone(), ciphertext);
            }
        } else {
            stats.uploaded_chunks += 1;
            stats.uploaded_ciphertext_bytes += ciphertext.len();
            store.insert(chunk_id.clone(), ciphertext);
        }

        descriptors.push(ChunkDescriptor {
            chunk_id,
            plaintext_sha256,
            plaintext_len: plain.len() as u32,
            framed_sha256: hex::encode(framed_digest),
            ciphertext_sha256,
        });
    }

    Ok(descriptors)
}

fn open_blob_chunks(
    descriptors: &[ChunkDescriptor],
    key: &XcbrKey,
    store: &XcbrChunkStore,
) -> Result<Vec<u8>> {
    let total_len: usize = descriptors
        .iter()
        .try_fold(0usize, |acc, d| acc.checked_add(d.plaintext_len as usize))
        .ok_or_else(|| anyhow!("XCBR chunk total length overflow"))?;
    let mut assembled = Vec::with_capacity(total_len);

    for desc in descriptors {
        if desc.plaintext_len as usize > XCBR_CHUNK_SIZE {
            bail!(
                "XCBR chunk {} declares length {} > {} KiB limit",
                desc.chunk_id,
                desc.plaintext_len,
                XCBR_CHUNK_SIZE / 1024
            );
        }
        let plain_digest_vec = hex::decode(&desc.plaintext_sha256)
            .with_context(|| format!("invalid plaintext_sha256 hex in chunk {}", desc.chunk_id))?;
        let plain_digest: [u8; 32] = plain_digest_vec
            .try_into()
            .map_err(|_| anyhow!("plaintext_sha256 must be 32 bytes"))?;

        let expected_chunk_id = derive_chunk_id(key, &plain_digest);
        if expected_chunk_id != desc.chunk_id {
            bail!(
                "XCBR chunk_id binding mismatch: expected {expected_chunk_id}, got {}",
                desc.chunk_id
            );
        }

        let ciphertext = store
            .get(&desc.chunk_id)
            .ok_or_else(|| anyhow!("missing encrypted XCBR chunk {}", desc.chunk_id))?;
        let actual_ct_sha = sha256_hex(ciphertext);
        if actual_ct_sha != desc.ciphertext_sha256 {
            bail!(
                "XCBR chunk {} ciphertext SHA-256 mismatch (tampered chunk)",
                desc.chunk_id
            );
        }

        let framed_digest: [u8; 32] = hex::decode(&desc.framed_sha256)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| anyhow!("invalid framed_sha256 in chunk {}", desc.chunk_id))?;
        let (chunk_key, chunk_nonce) = derive_chunk_key_and_nonce(key, &framed_digest);
        let aad = build_chunk_aad(&desc.chunk_id, desc.plaintext_len as u64);
        let framed = aes256_gcm_open(&chunk_key, chunk_nonce, &aad, ciphertext).map_err(|_| {
            anyhow!(
                "AES-256-GCM authentication failed for XCBR chunk {}",
                desc.chunk_id
            )
        })?;
        if sha256_bytes(&framed) != framed_digest {
            bail!("XCBR chunk {} framed SHA-256 mismatch", desc.chunk_id);
        }

        let plain = unframe_chunk_payload(&framed, desc.plaintext_len as usize)?;
        if plain.len() != desc.plaintext_len as usize {
            bail!(
                "XCBR chunk {} plaintext length mismatch: expected {}, got {}",
                desc.chunk_id,
                desc.plaintext_len,
                plain.len()
            );
        }
        let actual_plain_sha = sha256_hex(&plain);
        if actual_plain_sha != desc.plaintext_sha256 {
            bail!(
                "XCBR chunk {} plaintext SHA-256 mismatch: expected {}, got {}",
                desc.chunk_id,
                desc.plaintext_sha256,
                actual_plain_sha
            );
        }
        assembled.extend_from_slice(&plain);
    }

    Ok(assembled)
}

fn frame_chunk_payload(plain: &[u8]) -> Result<Vec<u8>> {
    let compressed = zstd::bulk::compress(plain, 3).context("compressing XCBR chunk")?;
    if compressed.len() < plain.len() {
        let mut out = Vec::with_capacity(1 + compressed.len());
        out.push(CHUNK_CODEC_ZSTD);
        out.extend_from_slice(&compressed);
        Ok(out)
    } else {
        let mut out = Vec::with_capacity(1 + plain.len());
        out.push(CHUNK_CODEC_RAW);
        out.extend_from_slice(plain);
        Ok(out)
    }
}

fn unframe_chunk_payload(framed: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let Some((&codec, rest)) = framed.split_first() else {
        bail!("empty framed XCBR chunk payload");
    };
    match codec {
        CHUNK_CODEC_RAW => Ok(rest.to_vec()),
        CHUNK_CODEC_ZSTD => {
            zstd::bulk::decompress(rest, expected_len.max(1)).context("decompressing XCBR chunk")
        }
        other => bail!("unknown XCBR chunk codec tag {other}"),
    }
}

fn derive_manifest_key(master: &XcbrKey) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"xcloom-xcbr-manifest-key-v1\0");
    h.update(master.as_bytes());
    h.finalize().into()
}

fn derive_chunk_id(master: &XcbrKey, plain_sha256: &[u8; 32]) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-xcbr-chunk-id-v1\0");
    h.update(master.as_bytes());
    h.update(plain_sha256);
    hex::encode(h.finalize())
}

/// Derive the per-chunk key and nonce from the SHA-256 of the framed bytes that get encrypted.
fn derive_chunk_key_and_nonce(master: &XcbrKey, framed_sha256: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let mut kh = Sha256::new();
    kh.update(b"xcloom-xcbr-chunk-key-v2\0");
    kh.update(master.as_bytes());
    kh.update(framed_sha256);
    let key: [u8; 32] = kh.finalize().into();

    let mut nh = Sha256::new();
    nh.update(b"xcloom-xcbr-chunk-nonce-v2\0");
    nh.update(master.as_bytes());
    nh.update(framed_sha256);
    let digest = nh.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[0..12]);
    (key, nonce)
}

fn build_chunk_aad(chunk_id: &str, plaintext_len: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + chunk_id.len() + 8);
    aad.extend_from_slice(b"XCBR1-CHUNK\0");
    aad.extend_from_slice(chunk_id.as_bytes());
    aad.extend_from_slice(&plaintext_len.to_le_bytes());
    aad
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

mod serde_base64_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64_STD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(deserializer)?;
        BASE64_STD.decode(s).map_err(serde::de::Error::custom)
    }
}

mod serde_opt_base64_bytes {
    use super::*;

    pub fn serialize<S: Serializer>(
        bytes: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(b) => serializer.serialize_some(&BASE64_STD.encode(b)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let opt = Option::<String>::deserialize(deserializer)?;
        match opt {
            Some(s) => BASE64_STD
                .decode(s)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
#[path = "bundle_store/tests.rs"]
mod tests;
