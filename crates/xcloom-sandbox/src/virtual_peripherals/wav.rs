//! RIFF/WAVE 16-bit PCM codec and deterministic sine-wave synthesizer.

use super::MAX_WAV_BYTES;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

/// Canonical 16-bit PCM RIFF/WAVE audio buffer (mono or stereo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WavPcm16 {
    pub sample_rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}

impl WavPcm16 {
    /// Validate channel count (`1` or `2`), sample rate (`> 0`), and frame alignment.
    pub fn validate(&self) -> Result<()> {
        if self.channels != 1 && self.channels != 2 {
            bail!(
                "WAV PCM supports 1 (mono) or 2 (stereo) channels, got {}",
                self.channels
            );
        }
        if self.sample_rate == 0 {
            bail!("WAV sample_rate must be > 0");
        }
        if !self.samples.len().is_multiple_of(self.channels as usize) {
            bail!(
                "WAV sample count {} is not divisible by channel count {}",
                self.samples.len(),
                self.channels
            );
        }
        Ok(())
    }

    /// Number of multi-channel frames in this buffer.
    pub fn frame_count(&self) -> usize {
        if self.channels == 0 {
            0
        } else {
            self.samples.len() / (self.channels as usize)
        }
    }
}

/// Encode a 16-bit mono/stereo [`WavPcm16`] buffer into a canonical RIFF/WAVE byte vector.
pub fn encode_wav_pcm16(wav: &WavPcm16) -> Result<Vec<u8>> {
    wav.validate()?;

    let data_bytes_usize = wav
        .samples
        .len()
        .checked_mul(2)
        .context("WAV PCM byte length overflow")?;
    let data_bytes =
        u32::try_from(data_bytes_usize).context("WAV PCM payload exceeds 4 GiB RIFF limit")?;
    let riff_chunk_size = 36u32
        .checked_add(data_bytes)
        .context("WAV RIFF chunk size overflow")?;
    let block_align = wav
        .channels
        .checked_mul(2)
        .context("WAV block_align overflow")?;
    let byte_rate = wav
        .sample_rate
        .checked_mul(u32::from(block_align))
        .context("WAV byte_rate overflow")?;

    let mut out = Vec::with_capacity(44 + data_bytes_usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_chunk_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");

    // fmt chunk (16 bytes for PCM)
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&wav.channels.to_le_bytes());
    out.extend_from_slice(&wav.sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes()); // bits_per_sample

    // data chunk
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for &sample in &wav.samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    Ok(out)
}

/// Decode a RIFF/WAVE 16-bit mono/stereo PCM file into [`WavPcm16`].
pub fn decode_wav_pcm16(bytes: &[u8]) -> Result<WavPcm16> {
    if bytes.len() < 44 {
        bail!("WAV buffer too short ({} bytes, minimum 44)", bytes.len());
    }
    if bytes.len() > MAX_WAV_BYTES {
        bail!(
            "WAV buffer exceeds maximum allowed size ({} > {})",
            bytes.len(),
            MAX_WAV_BYTES
        );
    }
    if &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        bail!("invalid RIFF/WAVE header");
    }

    let mut pos = 12usize;
    let mut fmt_info: Option<(u32, u16)> = None;
    let mut data_slice: Option<&[u8]> = None;

    while pos.checked_add(8).is_some_and(|end| end <= bytes.len()) {
        let chunk_id = &bytes[pos..pos + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let payload_start = pos + 8;
        let Some(payload_end) = payload_start.checked_add(chunk_size) else {
            bail!("WAV chunk size overflow at offset {pos}");
        };
        if payload_end > bytes.len() {
            bail!(
                "WAV chunk extends past EOF (end={payload_end}, len={})",
                bytes.len()
            );
        }
        let payload = &bytes[payload_start..payload_end];

        if chunk_id == b"fmt " {
            if payload.len() < 16 {
                bail!("WAV fmt chunk too short ({} bytes)", payload.len());
            }
            let audio_format = u16::from_le_bytes([payload[0], payload[1]]);
            let channels = u16::from_le_bytes([payload[2], payload[3]]);
            let sample_rate = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let byte_rate = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
            let block_align = u16::from_le_bytes([payload[12], payload[13]]);
            let bits_per_sample = u16::from_le_bytes([payload[14], payload[15]]);

            if audio_format != 1 {
                bail!("unsupported WAV audio format {audio_format} (expected PCM = 1)");
            }
            if channels != 1 && channels != 2 {
                bail!("unsupported WAV channel count {channels} (expected 1 or 2)");
            }
            if sample_rate == 0 {
                bail!("WAV sample_rate must be > 0");
            }
            if bits_per_sample != 16 {
                bail!("unsupported WAV bit depth {bits_per_sample} (expected 16)");
            }
            let expected_block_align = channels * 2;
            let expected_byte_rate = sample_rate
                .checked_mul(u32::from(expected_block_align))
                .context("WAV byte_rate overflow")?;
            if block_align != expected_block_align || byte_rate != expected_byte_rate {
                bail!(
                    "inconsistent WAV fmt header (block_align={block_align}, byte_rate={byte_rate})"
                );
            }
            fmt_info = Some((sample_rate, channels));
        } else if chunk_id == b"data" {
            data_slice = Some(payload);
        }

        pos = payload_end;
        if (chunk_size & 1) == 1 && pos < bytes.len() {
            pos += 1;
        }
    }

    let (sample_rate, channels) = fmt_info.context("WAV missing fmt chunk")?;
    let data = data_slice.context("WAV missing data chunk")?;
    let frame_bytes = usize::from(channels) * 2;
    if !data.len().is_multiple_of(frame_bytes) {
        bail!(
            "WAV data length {} is not aligned to {}-byte frames",
            data.len(),
            frame_bytes
        );
    }

    let mut samples = Vec::with_capacity(data.len() / 2);
    for pair in data.as_chunks::<2>().0 {
        samples.push(i16::from_le_bytes([pair[0], pair[1]]));
    }

    let wav = WavPcm16 {
        sample_rate,
        channels,
        samples,
    };
    wav.validate()?;
    Ok(wav)
}

/// Synthesize a deterministic 16-bit PCM sine wave (replicated across channels).
pub fn generate_sine_wave_pcm16(
    freq_hz: f64,
    sample_rate: u32,
    channels: u16,
    frames: usize,
    amplitude: f64,
) -> Result<WavPcm16> {
    if !freq_hz.is_finite() || freq_hz <= 0.0 {
        bail!("sine wave frequency must be finite and > 0, got {freq_hz}");
    }
    if sample_rate == 0 {
        bail!("sample_rate must be > 0");
    }
    if channels != 1 && channels != 2 {
        bail!("channels must be 1 or 2, got {channels}");
    }
    if !amplitude.is_finite() || !(0.0..=1.0).contains(&amplitude) {
        bail!("amplitude must be within [0.0, 1.0], got {amplitude}");
    }

    let mut samples = Vec::with_capacity(frames.saturating_mul(usize::from(channels)));
    for frame in 0..frames {
        let phase = 2.0 * PI * freq_hz * (frame as f64) / (sample_rate as f64);
        let scaled = (amplitude * 32767.0 * phase.sin())
            .round()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
        for _ in 0..channels {
            samples.push(scaled);
        }
    }

    Ok(WavPcm16 {
        sample_rate,
        channels,
        samples,
    })
}
