//! Frame header fields (direction, role, kind), nonce and AAD layout, and the
//! 128-bit anti-replay window.

use super::*;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelDirection {
    #[serde(rename = "host_to_device")]
    HostToDevice = 0x01,
    #[serde(rename = "device_to_host")]
    DeviceToHost = 0x02,
}

impl TunnelDirection {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for TunnelDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_u8())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelRole {
    Host,
    Device,
}

impl TunnelRole {
    pub const fn tx_direction(self) -> TunnelDirection {
        match self {
            Self::Host => TunnelDirection::HostToDevice,
            Self::Device => TunnelDirection::DeviceToHost,
        }
    }

    pub const fn rx_direction(self) -> TunnelDirection {
        match self {
            Self::Host => TunnelDirection::DeviceToHost,
            Self::Device => TunnelDirection::HostToDevice,
        }
    }
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelFrameKind {
    #[serde(rename = "inline")]
    Inline = 0x01,
    #[serde(rename = "chunked_manifest")]
    ChunkedManifest = 0x02,
    #[serde(rename = "chunk_data")]
    ChunkData = 0x03,
    #[serde(rename = "inline_meta")]
    InlineMeta = 0x04,
}

impl TunnelFrameKind {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for TunnelFrameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_u8())
    }
}

/// Deterministic 12-byte AES-256-GCM nonce: `[direction_u8, frame_kind_u8, part_idx_be_u16, seq_be_u64]`.
pub fn build_tunnel_nonce(
    direction: TunnelDirection,
    frame_kind: TunnelFrameKind,
    part_idx: u16,
    seq: u64,
) -> [u8; AES_GCM_NONCE_LEN] {
    let mut nonce = [0u8; AES_GCM_NONCE_LEN];
    nonce[0] = direction.as_u8();
    nonce[1] = frame_kind.as_u8();
    nonce[2..4].copy_from_slice(&part_idx.to_be_bytes());
    nonce[4..12].copy_from_slice(&seq.to_be_bytes());
    nonce
}

/// Canonical AEAD Additional Authenticated Data: `"{room_id}:{direction}:{frame_kind}:{seq}:{part_idx}"`.
pub fn build_tunnel_aad(
    room_id: &str,
    direction: TunnelDirection,
    frame_kind: TunnelFrameKind,
    seq: u64,
    part_idx: u16,
) -> String {
    format!("{room_id}:{direction}:{frame_kind}:{seq}:{part_idx}")
}

/// 128-packet sliding bitmask anti-replay window (`seq == 0` forbidden; state committed ONLY after AEAD auth).
#[derive(Debug, Clone, Default)]
pub struct ReplayWindow {
    highest_seq: u64,
    bitmap: u128,
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn highest_seq(&self) -> u64 {
        self.highest_seq
    }

    pub fn bitmap(&self) -> u128 {
        self.bitmap
    }

    pub fn from_parts(highest_seq: u64, bitmap: u128) -> Self {
        Self {
            highest_seq,
            bitmap: if highest_seq == 0 { 0 } else { bitmap | 1u128 },
        }
    }

    /// Merge two `(highest_seq, bitmap)` anti-replay snapshots without losing out-of-order bits,
    /// including bitwise OR when both sides share the same `highest_seq`.
    pub fn merge_parts_pair(a_hi: u64, a_bm: u128, b_hi: u64, b_bm: u128) -> (u64, u128) {
        let a_norm = if a_hi == 0 { 0 } else { a_bm | 1u128 };
        let b_norm = if b_hi == 0 { 0 } else { b_bm | 1u128 };
        if a_hi == b_hi {
            (a_hi, a_norm | b_norm)
        } else if b_hi > a_hi {
            let shift = b_hi - a_hi;
            let shifted_a = if a_hi == 0 || shift >= REPLAY_WINDOW_BITS {
                0
            } else {
                a_norm << shift
            };
            (b_hi, b_norm | shifted_a)
        } else {
            let shift = a_hi - b_hi;
            let shifted_b = if b_hi == 0 || shift >= REPLAY_WINDOW_BITS {
                0
            } else {
                b_norm << shift
            };
            (a_hi, a_norm | shifted_b)
        }
    }

    pub fn merge_parts(&mut self, other_highest: u64, other_bitmap: u128) {
        let (hi, bm) =
            Self::merge_parts_pair(self.highest_seq, self.bitmap, other_highest, other_bitmap);
        self.highest_seq = hi;
        self.bitmap = bm;
    }

    pub fn check(&self, seq: u64) -> Result<()> {
        if seq == 0 {
            bail!("malformed tunnel envelope with seq == 0");
        }
        if self.highest_seq == 0 || seq > self.highest_seq {
            return Ok(());
        }
        let diff = self.highest_seq - seq;
        if diff >= REPLAY_WINDOW_BITS {
            bail!(
                "stale tunnel envelope seq {} outside {}-packet anti-replay window (highest={})",
                seq,
                REPLAY_WINDOW_BITS,
                self.highest_seq
            );
        }
        if ((self.bitmap >> diff) & 1) == 1 {
            bail!("replayed tunnel envelope seq {}", seq);
        }
        Ok(())
    }

    pub fn commit(&mut self, seq: u64) {
        debug_assert!(seq > 0);
        if self.highest_seq == 0 {
            self.highest_seq = seq;
            self.bitmap = 1u128;
        } else if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= REPLAY_WINDOW_BITS {
                self.bitmap = 1u128;
            } else {
                self.bitmap = (self.bitmap << shift) | 1u128;
            }
            self.highest_seq = seq;
        } else {
            let diff = self.highest_seq - seq;
            debug_assert!(diff < REPLAY_WINDOW_BITS);
            self.bitmap |= 1u128 << diff;
        }
    }
}
