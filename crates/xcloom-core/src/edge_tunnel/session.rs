//! Sealed envelope and chunk types plus `TunnelSessionCrypto`, the directional
//! E2EE session state that seals and opens payloads.

use super::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedChunkRef {
    pub chunk_id: String,
    pub plain_len: usize,
    pub ciphertext_len: usize,
    pub sealed_seq: u64,
    pub sealed_part_idx: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkedPayloadManifest {
    pub raw_len: usize,
    pub compressed_len: usize,
    pub plaintext_sha256: String,
    pub encoding: PayloadEncoding,
    pub chunks: Vec<SealedChunkRef>,
    /// Host patch generation (see [`TunnelPayloadMeta::generation`]); sealed inside the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// Chain link (see [`TunnelPayloadMeta::patch_chain`]); sealed inside the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_chain: Option<super::patch_chain::PatchChainMeta>,
}

impl ChunkedPayloadManifest {
    pub fn unique_chunk_ids(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for c in &self.chunks {
            if seen.insert(c.chunk_id.clone()) {
                out.push(c.chunk_id.clone());
            }
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelEnvelope {
    pub room_id: String,
    pub direction: TunnelDirection,
    pub frame_kind: TunnelFrameKind,
    pub seq: u64,
    pub part_idx: u16,
    /// Base64-encoded AES-256-GCM `ct || tag_16B`.
    /// - `Inline`: raw compressed/identity payload bytes (`<= 256 KiB`).
    /// - `ChunkedManifest`: UTF-8 JSON `ChunkedPayloadManifest` (carries `raw_len`,
    ///   `compressed_len`, `plaintext_sha256`, `encoding`, and chunk refs strictly inside AEAD).
    pub ciphertext_b64: String,
    /// Mandatory authenticated metadata (`InlineMeta`, `frame_kind = 0x04`) for `Inline` envelopes
    /// carrying `{raw_len, compressed_len, plaintext_sha256, encoding}` strictly inside AES-256-GCM
    /// so the untrusted relay never observes plaintext hashes, lengths, or encoding in cleartext.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_ciphertext_b64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChunkUploadItem {
    pub chunk_id: String,
    pub part_idx: u16,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct RawChunkSlice {
    pub part_idx: u16,
    pub chunk_id: String,
    pub plain_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct MultiChunkPushPlan {
    pub seq: u64,
    pub compressed: CompressedPayload,
    pub parts: Vec<RawChunkSlice>,
    /// Generation captured when the plan was prepared; sealed into the manifest.
    pub generation: Option<u64>,
    /// Chain link captured when the plan was prepared; sealed into the manifest.
    pub patch_chain: Option<super::patch_chain::PatchChainMeta>,
}

impl MultiChunkPushPlan {
    pub fn unique_chunk_ids(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut ids = Vec::new();
        for p in &self.parts {
            if seen.insert(p.chunk_id.clone()) {
                ids.push(p.chunk_id.clone());
            }
        }
        ids
    }
}

#[derive(Debug, Clone)]
pub enum PreparedTunnelPush {
    Inline {
        envelope: TunnelEnvelope,
        meta: TunnelPayloadMeta,
    },
    MultiChunk(MultiChunkPushPlan),
}

#[derive(Debug, Clone)]
pub struct SealedTunnelPayload {
    pub envelope: TunnelEnvelope,
    pub meta: TunnelPayloadMeta,
    pub uploads: Vec<ChunkUploadItem>,
    pub total_chunks: usize,
    pub deduplicated_chunks: usize,
}

#[derive(Debug, Clone)]
pub enum OpenedTunnelEnvelope {
    Inline(Vec<u8>),
    Chunked(ChunkedPayloadManifest),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedChunkBinding {
    pub sealed_seq: u64,
    pub sealed_part_idx: u16,
    pub ciphertext_len: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelSessionStateSnapshot {
    pub next_tx_seq: u64,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub uploaded_chunks: HashMap<String, PersistedChunkBinding>,
    #[serde(default)]
    pub rx_highest_seq: u64,
    #[serde(default)]
    pub rx_bitmap: u128,
    #[serde(default)]
    pub after_d2h_relay_seq: u64,
}

impl Default for TunnelSessionStateSnapshot {
    fn default() -> Self {
        Self {
            next_tx_seq: 1,
            uploaded_chunks: HashMap::new(),
            rx_highest_seq: 0,
            rx_bitmap: 0,
            after_d2h_relay_seq: 0,
        }
    }
}

type UploadedChunkBinding = PersistedChunkBinding;

/// Directional E2EE session state enforcing monotonic TX `seq`, RX direction separation,
/// 128-bit anti-replay window, inline `<= 256 KiB` sealing, and `512 KiB` content-addressed chunk deduplication.
pub struct TunnelSessionCrypto {
    role: TunnelRole,
    room_id: String,
    key_bytes: [u8; 32],
    chunk_mac_key: [u8; 32],
    cipher: Aes256Gcm,
    next_tx_seq: u64,
    rx_replay: ReplayWindow,
    uploaded_chunks: HashMap<String, UploadedChunkBinding>,
    tx_payload_generation: Option<u64>,
    rx_last_generation: Option<u64>,
    tx_patch_chain: Option<super::patch_chain::PatchChainMeta>,
    rx_last_patch_chain: Option<super::patch_chain::PatchChainMeta>,
}

impl fmt::Debug for TunnelSessionCrypto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelSessionCrypto")
            .field("role", &self.role)
            .field("room_id", &self.room_id)
            .field("next_tx_seq", &self.next_tx_seq)
            .field("rx_highest_seq", &self.rx_replay.highest_seq())
            .finish_non_exhaustive()
    }
}

impl TunnelSessionCrypto {
    pub fn from_key(role: TunnelRole, room_id: String, key_bytes: [u8; 32]) -> Result<Self> {
        if room_id.is_empty() {
            bail!("room_id must not be empty");
        }
        let cipher = <Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(&key_bytes)
            .map_err(|e| anyhow!("initializing Aes256Gcm failed: {e}"))?;
        let chunk_mac_key = derive_chunk_mac_key(&key_bytes, &room_id);
        Ok(Self {
            role,
            room_id,
            key_bytes,
            chunk_mac_key,
            cipher,
            next_tx_seq: 1,
            rx_replay: ReplayWindow::new(),
            uploaded_chunks: HashMap::new(),
            tx_payload_generation: None,
            rx_last_generation: None,
            tx_patch_chain: None,
            rx_last_patch_chain: None,
        })
    }

    /// Generation sealed into the authenticated metadata of every payload prepared after this
    /// call (`InlineMeta` frame or `ChunkedPayloadManifest`). `None` omits the field.
    pub fn set_tx_payload_generation(&mut self, generation: Option<u64>) {
        self.tx_payload_generation = generation;
    }

    pub fn tx_payload_generation(&self) -> Option<u64> {
        self.tx_payload_generation
    }

    /// Chain link sealed into the metadata of every payload prepared after this call; `None`
    /// omits it. Set it for exactly one hot-patch push and clear it afterwards.
    pub fn set_tx_patch_chain(&mut self, link: Option<super::patch_chain::PatchChainMeta>) {
        self.tx_patch_chain = link;
    }

    /// Chain link carried by the most recently opened envelope (authenticated), if any.
    pub fn last_opened_patch_chain(&self) -> Option<&super::patch_chain::PatchChainMeta> {
        self.rx_last_patch_chain.as_ref()
    }

    /// Generation carried by the most recently opened envelope (authenticated), if any.
    pub fn last_opened_generation(&self) -> Option<u64> {
        self.rx_last_generation
    }

    pub fn chunk_id_for_slice(&self, plain_slice: &[u8]) -> String {
        compute_chunk_id_hex(&self.chunk_mac_key, plain_slice)
    }

    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    pub fn role(&self) -> TunnelRole {
        self.role
    }

    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.key_bytes
    }

    pub fn peek_next_tx_seq(&self) -> u64 {
        self.next_tx_seq
    }

    pub fn next_tx_seq(&self) -> u64 {
        self.next_tx_seq
    }

    pub fn rx_highest_seq(&self) -> u64 {
        self.rx_replay.highest_seq()
    }

    /// Export monotonic TX sequence state, content-addressed sealed chunk bindings, and RX
    /// anti-replay state so multi-invocation CLI commands (`xcloom tunnel push-dylib`) never
    /// reuse AES-256-GCM nonces across runs.
    pub fn export_state(&self) -> TunnelSessionStateSnapshot {
        TunnelSessionStateSnapshot {
            next_tx_seq: self.next_tx_seq,
            uploaded_chunks: self.uploaded_chunks.clone(),
            rx_highest_seq: self.rx_replay.highest_seq(),
            rx_bitmap: self.rx_replay.bitmap(),
            after_d2h_relay_seq: 0,
        }
    }

    pub fn restore_state(&mut self, state: &TunnelSessionStateSnapshot) -> Result<()> {
        if state.next_tx_seq == 0 {
            bail!("restored tunnel next_tx_seq must be >= 1");
        }
        let target_next = self.next_tx_seq.max(state.next_tx_seq);
        for (cid, binding) in &state.uploaded_chunks {
            let norm = cid.trim().to_ascii_lowercase();
            if !is_valid_sha256_hex(&norm) {
                bail!("invalid sha256 chunk_id '{}' in restored tunnel state", cid);
            }
            if binding.sealed_seq == 0 || binding.sealed_seq >= target_next {
                bail!(
                    "restored chunk {} has sealed_seq {} outside 1..{}",
                    norm,
                    binding.sealed_seq,
                    target_next
                );
            }
            self.uploaded_chunks.insert(norm, *binding);
        }
        self.next_tx_seq = target_next;
        self.rx_replay
            .merge_parts(state.rx_highest_seq, state.rx_bitmap);
        Ok(())
    }

    pub fn with_restored_state(mut self, state: &TunnelSessionStateSnapshot) -> Result<Self> {
        self.restore_state(state)?;
        Ok(self)
    }

    fn alloc_tx_seq(&mut self) -> Result<u64> {
        let seq = self.next_tx_seq;
        if seq == 0 {
            bail!("tunnel TX sequence number exhausted");
        }
        self.next_tx_seq = self
            .next_tx_seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("tunnel TX sequence number overflow"))?;
        Ok(seq)
    }

    /// Low-level AEAD seal producing `ciphertext || tag_16B` (`plaintext.len() + 16` bytes).
    pub fn seal_frame_with_seq(
        &self,
        frame_kind: TunnelFrameKind,
        seq: u64,
        part_idx: u16,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        if seq == 0 {
            bail!("cannot seal tunnel frame with seq == 0");
        }
        let direction = self.role.tx_direction();
        let nonce = build_tunnel_nonce(direction, frame_kind, part_idx, seq);
        let aad = build_tunnel_aad(&self.room_id, direction, frame_kind, seq, part_idx);
        self.cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("AES-256-GCM encryption failed"))
    }

    /// Low-level AEAD open enforcing RX direction, `seq != 0`, and sliding anti-replay window.
    pub fn open_frame_checked(
        &mut self,
        direction: TunnelDirection,
        frame_kind: TunnelFrameKind,
        seq: u64,
        part_idx: u16,
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>> {
        let plaintext = self.decrypt_frame_no_replay_commit(
            direction,
            frame_kind,
            seq,
            part_idx,
            ciphertext_and_tag,
            true,
        )?;
        self.rx_replay.commit(seq);
        Ok(plaintext)
    }

    fn decrypt_frame_no_replay_commit(
        &self,
        direction: TunnelDirection,
        frame_kind: TunnelFrameKind,
        seq: u64,
        part_idx: u16,
        ciphertext_and_tag: &[u8],
        check_replay_window: bool,
    ) -> Result<Vec<u8>> {
        if seq == 0 {
            bail!("rejected malformed tunnel frame with seq == 0");
        }
        if direction != self.role.rx_direction() {
            bail!(
                "rejected cross-direction or reflected tunnel frame: expected {}, got {}",
                self.role.rx_direction().as_u8(),
                direction.as_u8()
            );
        }
        if ciphertext_and_tag.len() < AES_GCM_TAG_LEN {
            bail!(
                "tunnel frame ciphertext too short ({} bytes < 16B GCM tag)",
                ciphertext_and_tag.len()
            );
        }
        if check_replay_window {
            self.rx_replay.check(seq)?;
        }
        let nonce = build_tunnel_nonce(direction, frame_kind, part_idx, seq);
        let aad = build_tunnel_aad(&self.room_id, direction, frame_kind, seq, part_idx);
        self.cipher
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: ciphertext_and_tag,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow!("AES-256-GCM authentication failed"))
    }

    /// Prepare a payload for transmission: returns `PreparedTunnelPush::Inline` when compressed
    /// size `<= 256 KiB`, or `PreparedTunnelPush::MultiChunk` (`512 KiB` chunks, up to `4096` chunks)
    /// so the caller can query `/chunks/missing` before sealing/uploading missing chunks.
    pub fn prepare_push(&mut self, raw: &[u8]) -> Result<PreparedTunnelPush> {
        let compressed = compress_tunnel_payload(raw)?;
        let seq = self.alloc_tx_seq()?;
        let direction = self.role.tx_direction();

        if compressed.compressed_len <= INLINE_MAX_COMPRESSED_BYTES {
            let ct = self.seal_frame_with_seq(TunnelFrameKind::Inline, seq, 0, &compressed.data)?;
            let mut meta = compressed.meta();
            meta.generation = self.tx_payload_generation;
            meta.patch_chain = self.tx_patch_chain.clone();
            let meta_bytes = serde_json::to_vec(&meta)?;
            let meta_ct =
                self.seal_frame_with_seq(TunnelFrameKind::InlineMeta, seq, 0, &meta_bytes)?;
            return Ok(PreparedTunnelPush::Inline {
                envelope: TunnelEnvelope {
                    room_id: self.room_id.clone(),
                    direction,
                    frame_kind: TunnelFrameKind::Inline,
                    seq,
                    part_idx: 0,
                    ciphertext_b64: B64_STD.encode(ct),
                    meta_ciphertext_b64: Some(B64_STD.encode(meta_ct)),
                },
                meta,
            });
        }

        let num_chunks = compressed.data.len().div_ceil(CHUNK_PLAINTEXT_BYTES);
        if num_chunks > MAX_CHUNKS {
            bail!(
                "compressed payload requires {} chunks, exceeding MAX_CHUNKS ({})",
                num_chunks,
                MAX_CHUNKS
            );
        }

        let mut parts = Vec::with_capacity(num_chunks);
        for (idx, slice) in compressed.data.chunks(CHUNK_PLAINTEXT_BYTES).enumerate() {
            let chunk_id = self.chunk_id_for_slice(slice);
            parts.push(RawChunkSlice {
                part_idx: idx as u16,
                chunk_id,
                plain_bytes: slice.to_vec(),
            });
        }

        Ok(PreparedTunnelPush::MultiChunk(MultiChunkPushPlan {
            seq,
            compressed,
            parts,
            generation: self.tx_payload_generation,
            patch_chain: self.tx_patch_chain.clone(),
        }))
    }

    /// Record that `chunk_id` was successfully uploaded to the relay under `binding`.
    /// Callers MUST invoke this only after the relay `PUT /chunks/:id` succeeds.
    pub fn mark_chunk_uploaded(
        &mut self,
        chunk_id: impl Into<String>,
        binding: PersistedChunkBinding,
    ) {
        let norm = chunk_id.into().trim().to_ascii_lowercase();
        if is_valid_sha256_hex(&norm) {
            self.uploaded_chunks.insert(norm, binding);
        }
    }

    /// Finalize a `MultiChunkPushPlan` given the subset of `missing_chunk_ids` reported by the relay's
    /// `/chunks/missing` endpoint. Chunks already cached on the relay AND previously sealed in this
    /// session reuse their existing `(sealed_seq, sealed_part_idx)` binding with zero re-encryption
    /// and zero nonce reuse; missing or newly seen chunks are sealed once under `(plan.seq, part_idx)`.
    ///
    /// Does NOT insert newly sealed chunks into `uploaded_chunks`; the caller must call
    /// [`Self::mark_chunk_uploaded`] after each chunk `PUT` succeeds.
    pub fn finalize_multichunk_push(
        &mut self,
        plan: MultiChunkPushPlan,
        missing_on_relay: Option<&HashSet<String>>,
    ) -> Result<SealedTunnelPayload> {
        let mut uploads = Vec::new();
        let mut refs = Vec::with_capacity(plan.parts.len());
        let mut newly_sealed_in_this_push: HashMap<String, UploadedChunkBinding> = HashMap::new();
        let mut deduplicated_chunks = 0usize;

        for part in &plan.parts {
            let relay_reports_missing = missing_on_relay
                .map(|m| m.contains(&part.chunk_id))
                .unwrap_or(false);

            if let Some(&binding) = newly_sealed_in_this_push.get(&part.chunk_id) {
                deduplicated_chunks += 1;
                refs.push(SealedChunkRef {
                    chunk_id: part.chunk_id.clone(),
                    plain_len: part.plain_bytes.len(),
                    ciphertext_len: binding.ciphertext_len,
                    sealed_seq: binding.sealed_seq,
                    sealed_part_idx: binding.sealed_part_idx,
                });
                continue;
            }

            if !relay_reports_missing
                && let Some(&cached) = self.uploaded_chunks.get(&part.chunk_id)
            {
                deduplicated_chunks += 1;
                refs.push(SealedChunkRef {
                    chunk_id: part.chunk_id.clone(),
                    plain_len: part.plain_bytes.len(),
                    ciphertext_len: cached.ciphertext_len,
                    sealed_seq: cached.sealed_seq,
                    sealed_part_idx: cached.sealed_part_idx,
                });
                continue;
            }

            let ct = self.seal_frame_with_seq(
                TunnelFrameKind::ChunkData,
                plan.seq,
                part.part_idx,
                &part.plain_bytes,
            )?;
            let binding = UploadedChunkBinding {
                sealed_seq: plan.seq,
                sealed_part_idx: part.part_idx,
                ciphertext_len: ct.len(),
            };
            newly_sealed_in_this_push.insert(part.chunk_id.clone(), binding);
            uploads.push(ChunkUploadItem {
                chunk_id: part.chunk_id.clone(),
                part_idx: part.part_idx,
                ciphertext: ct,
            });
            refs.push(SealedChunkRef {
                chunk_id: part.chunk_id.clone(),
                plain_len: part.plain_bytes.len(),
                ciphertext_len: binding.ciphertext_len,
                sealed_seq: binding.sealed_seq,
                sealed_part_idx: binding.sealed_part_idx,
            });
        }

        let total_chunks = refs.len();
        let mut meta = plan.compressed.meta();
        meta.generation = plan.generation;
        meta.patch_chain = plan.patch_chain.clone();
        let manifest = ChunkedPayloadManifest {
            raw_len: plan.compressed.raw_len,
            compressed_len: plan.compressed.compressed_len,
            plaintext_sha256: plan.compressed.plaintext_sha256,
            encoding: plan.compressed.encoding,
            chunks: refs,
            generation: plan.generation,
            patch_chain: plan.patch_chain.clone(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest)?;
        let manifest_ct = self.seal_frame_with_seq(
            TunnelFrameKind::ChunkedManifest,
            plan.seq,
            0,
            &manifest_bytes,
        )?;
        let envelope = TunnelEnvelope {
            room_id: self.room_id.clone(),
            direction: self.role.tx_direction(),
            frame_kind: TunnelFrameKind::ChunkedManifest,
            seq: plan.seq,
            part_idx: 0,
            ciphertext_b64: B64_STD.encode(manifest_ct),
            meta_ciphertext_b64: None,
        };

        Ok(SealedTunnelPayload {
            envelope,
            meta,
            uploads,
            total_chunks,
            deduplicated_chunks,
        })
    }

    /// Single-step seal assuming chunks previously sealed in this session remain cached on the relay.
    pub fn seal_payload(&mut self, raw: &[u8]) -> Result<SealedTunnelPayload> {
        match self.prepare_push(raw)? {
            PreparedTunnelPush::Inline { envelope, meta } => Ok(SealedTunnelPayload {
                envelope,
                meta,
                uploads: Vec::new(),
                total_chunks: 0,
                deduplicated_chunks: 0,
            }),
            PreparedTunnelPush::MultiChunk(plan) => {
                let seq = plan.seq;
                let sealed = self.finalize_multichunk_push(plan, None)?;
                for u in &sealed.uploads {
                    self.mark_chunk_uploaded(
                        u.chunk_id.clone(),
                        PersistedChunkBinding {
                            sealed_seq: seq,
                            sealed_part_idx: u.part_idx,
                            ciphertext_len: u.ciphertext.len(),
                        },
                    );
                }
                Ok(sealed)
            }
        }
    }

    /// Authenticate and open the outer `TunnelEnvelope` (advancing the RX anti-replay window only
    /// after full AEAD authentication). Returns either the final decompressed bytes (`Inline`) or
    /// the authenticated `ChunkedPayloadManifest` whose chunks can be fetched concurrently.
    pub fn open_envelope(&mut self, envelope: &TunnelEnvelope) -> Result<OpenedTunnelEnvelope> {
        if envelope.room_id != self.room_id {
            bail!(
                "envelope room_id '{}' does not match session room_id '{}'",
                envelope.room_id,
                self.room_id
            );
        }
        if envelope.part_idx != 0 {
            bail!(
                "outer tunnel envelope must have part_idx == 0, got {}",
                envelope.part_idx
            );
        }
        let ct = decode_b64_flexible(&envelope.ciphertext_b64)?;

        match envelope.frame_kind {
            TunnelFrameKind::Inline => {
                if ct.len() > INLINE_MAX_COMPRESSED_BYTES + AES_GCM_TAG_LEN {
                    bail!(
                        "inline ciphertext length {} exceeds 256 KiB inline ceiling",
                        ct.len()
                    );
                }
                let compressed_bytes = self.decrypt_frame_no_replay_commit(
                    envelope.direction,
                    TunnelFrameKind::Inline,
                    envelope.seq,
                    0,
                    &ct,
                    true,
                )?;
                // Mandatory authenticated metadata (`InlineMeta`) on all `Inline` envelopes:
                // binds `{raw_len, compressed_len, plaintext_sha256, encoding}` before decompression
                // and before advancing `rx_replay`, blocking strip-and-downgrade attacks.
                let meta_b64 = envelope.meta_ciphertext_b64.as_deref().ok_or_else(|| {
                    anyhow::anyhow!(
                        "inline envelope missing mandatory authenticated meta_ciphertext_b64"
                    )
                })?;
                let meta_ct = decode_b64_flexible(meta_b64)?;
                let meta_plain = self.decrypt_frame_no_replay_commit(
                    envelope.direction,
                    TunnelFrameKind::InlineMeta,
                    envelope.seq,
                    0,
                    &meta_ct,
                    true,
                )?;
                let auth_meta: TunnelPayloadMeta = serde_json::from_slice(&meta_plain)
                    .context("decoding authenticated inline metadata")?;
                let raw = decompress_tunnel_payload(
                    &compressed_bytes,
                    auth_meta.raw_len,
                    auth_meta.compressed_len,
                    &auth_meta.plaintext_sha256,
                    auth_meta.encoding,
                )?;
                self.rx_replay.commit(envelope.seq);
                self.rx_last_generation = auth_meta.generation;
                self.rx_last_patch_chain = auth_meta.patch_chain;
                Ok(OpenedTunnelEnvelope::Inline(raw))
            }
            TunnelFrameKind::ChunkedManifest => {
                let manifest_plain = self.decrypt_frame_no_replay_commit(
                    envelope.direction,
                    TunnelFrameKind::ChunkedManifest,
                    envelope.seq,
                    0,
                    &ct,
                    true,
                )?;
                let manifest: ChunkedPayloadManifest = serde_json::from_slice(&manifest_plain)
                    .context("decoding encrypted ChunkedPayloadManifest")?;
                if manifest.chunks.is_empty() || manifest.chunks.len() > MAX_CHUNKS {
                    bail!(
                        "invalid chunk count {} in ChunkedPayloadManifest",
                        manifest.chunks.len()
                    );
                }
                self.rx_replay.commit(envelope.seq);
                self.rx_last_generation = manifest.generation;
                self.rx_last_patch_chain = manifest.patch_chain.clone();
                Ok(OpenedTunnelEnvelope::Chunked(manifest))
            }
            other => bail!("unexpected outer envelope frame_kind {:?}", other),
        }
    }

    /// Decrypt and verify each chunk referenced by an authenticated `ChunkedPayloadManifest`,
    /// reassembling and decompressing the original payload with full SHA-256 verification.
    pub fn open_and_reassemble_chunks(
        &self,
        manifest: &ChunkedPayloadManifest,
        ciphertexts_by_chunk_id: &HashMap<String, Vec<u8>>,
    ) -> Result<Vec<u8>> {
        if manifest.chunks.is_empty() || manifest.chunks.len() > MAX_CHUNKS {
            bail!("invalid chunk count {}", manifest.chunks.len());
        }
        if manifest.compressed_len > MAX_CHUNKS * CHUNK_PLAINTEXT_BYTES {
            bail!("manifest compressed_len exceeds maximum chunk capacity");
        }

        let rx_dir = self.role.rx_direction();
        let mut decrypted_cache: HashMap<String, Vec<u8>> = HashMap::new();
        let mut reassembled = Vec::with_capacity(manifest.compressed_len.min(8 * 1024 * 1024));

        for cref in &manifest.chunks {
            if !is_valid_sha256_hex(&cref.chunk_id) {
                bail!("invalid chunk_id '{}' in manifest", cref.chunk_id);
            }
            if cref.plain_len == 0 || cref.plain_len > CHUNK_PLAINTEXT_BYTES {
                bail!("invalid chunk plain_len {}", cref.plain_len);
            }
            // Bound memory before any chunk is copied: deduplicated refs can repeat one chunk
            // up to MAX_CHUNKS times, so the running total is checked against the declared size.
            let running_total = reassembled.len().saturating_add(cref.plain_len);
            if running_total > manifest.compressed_len {
                bail!(
                    "chunk running total {running_total} exceeds manifest compressed_len {}",
                    manifest.compressed_len
                );
            }
            if let Some(cached_plain) = decrypted_cache.get(&cref.chunk_id) {
                if cached_plain.len() != cref.plain_len {
                    bail!(
                        "inconsistent plain_len for deduplicated chunk {}",
                        cref.chunk_id
                    );
                }
                reassembled.extend_from_slice(cached_plain);
                continue;
            }

            let ct = ciphertexts_by_chunk_id
                .get(&cref.chunk_id)
                .ok_or_else(|| anyhow!("missing ciphertext for chunk_id {}", cref.chunk_id))?;
            if ct.len() != cref.ciphertext_len {
                bail!(
                    "chunk {} ciphertext length mismatch: expected {}, got {}",
                    cref.chunk_id,
                    cref.ciphertext_len,
                    ct.len()
                );
            }
            let plain = self.decrypt_frame_no_replay_commit(
                rx_dir,
                TunnelFrameKind::ChunkData,
                cref.sealed_seq,
                cref.sealed_part_idx,
                ct,
                false,
            )?;
            if plain.len() != cref.plain_len {
                bail!(
                    "chunk {} decrypted length mismatch: expected {}, got {}",
                    cref.chunk_id,
                    cref.plain_len,
                    plain.len()
                );
            }
            let actual_chunk_id = self.chunk_id_for_slice(&plain);
            let expected_chunk_id = cref.chunk_id.to_ascii_lowercase();
            if !constant_time_eq_bytes(actual_chunk_id.as_bytes(), expected_chunk_id.as_bytes()) {
                bail!(
                    "chunk_id HMAC mismatch: expected {}, got {}",
                    expected_chunk_id,
                    actual_chunk_id
                );
            }
            reassembled.extend_from_slice(&plain);
            decrypted_cache.insert(cref.chunk_id.clone(), plain);
        }

        decompress_tunnel_payload(
            &reassembled,
            manifest.raw_len,
            manifest.compressed_len,
            &manifest.plaintext_sha256,
            manifest.encoding,
        )
    }

    /// Convenience synchronous end-to-end payload open fetching any required chunks via `fetch_chunk`.
    pub fn open_payload<F>(
        &mut self,
        envelope: &TunnelEnvelope,
        mut fetch_chunk: F,
    ) -> Result<Vec<u8>>
    where
        F: FnMut(&str) -> Result<Vec<u8>>,
    {
        match self.open_envelope(envelope)? {
            OpenedTunnelEnvelope::Inline(raw) => Ok(raw),
            OpenedTunnelEnvelope::Chunked(manifest) => {
                let mut map = HashMap::new();
                for id in manifest.unique_chunk_ids() {
                    let ct = fetch_chunk(&id)?;
                    map.insert(id, ct);
                }
                self.open_and_reassemble_chunks(&manifest, &map)
            }
        }
    }
}
