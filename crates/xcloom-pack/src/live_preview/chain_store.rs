//! The patch chain on disk, so a resend (a device that restarted, lost a patch, or reconnected
//! after this host restarted) has the exact bytes the device expects.
//!
//! `<session>/chain/chain.json` holds the [`DesiredChain`] and the newest generation ever used
//! on this work dir; `<gen>.dylib` holds each link's signed patch and `<gen>.json` what the
//! backend must do once the device has loaded it (the new Swift files to record in
//! `hot-index.json`). A chain for another build is discarded when the session starts, but the
//! generation counter carries on, so generations never repeat.

use super::sync::DesiredChain;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::edge_tunnel::patch_chain::{BaselineUuid, PatchChainMeta};
use xcloom_core::fs_safe::atomic_write_bytes;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChainRecord {
    /// `None` while the session has no installed build to anchor a chain to.
    chain: Option<DesiredChain>,
    last_gen: u64,
}

/// The `chain/` directory of a live session.
#[derive(Debug, Clone)]
pub struct ChainStore {
    dir: PathBuf,
}

impl ChainStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn record_path(&self) -> PathBuf {
        self.dir.join("chain.json")
    }

    fn patch_path(&self, generation: u64) -> PathBuf {
        self.dir.join(format!("{generation}.dylib"))
    }

    fn sidecar_path(&self, generation: u64) -> PathBuf {
        self.dir.join(format!("{generation}.json"))
    }

    /// The chain for `baseline` and the last generation used. A stored chain for another build
    /// is dropped with its patches; a missing or unreadable record starts at generation 0.
    pub fn load(&self, baseline: &BaselineUuid) -> Result<(DesiredChain, u64)> {
        let record = self.record();
        let last_gen = record.as_ref().map_or(0, |r| r.last_gen);
        let chain = match record.and_then(|r| r.chain) {
            Some(c) if &c.baseline_uuid == baseline => c,
            _ => DesiredChain::new(baseline.clone()),
        };
        let last_gen = last_gen.max(chain.latest_gen());
        self.prune(&chain)?;
        Ok((chain, last_gen))
    }

    /// The last generation used, for a session that has no chain to load.
    pub fn last_gen(&self) -> u64 {
        self.record().map_or(0, |r| r.last_gen)
    }

    fn record(&self) -> Option<ChainRecord> {
        fs::read(self.record_path())
            .ok()
            .and_then(|raw| serde_json::from_slice::<ChainRecord>(&raw).ok())
    }

    pub fn save(&self, chain: Option<&DesiredChain>, last_gen: u64) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&ChainRecord {
            chain: chain.cloned(),
            last_gen,
        })?;
        atomic_write_bytes(&self.record_path(), &bytes)
    }

    /// Store a link's patch before it joins the chain.
    pub fn put(
        &self,
        meta: &PatchChainMeta,
        bytes: &[u8],
        sidecar: &serde_json::Value,
    ) -> Result<()> {
        if sha256_hex(bytes) != meta.patch_sha256 {
            bail!("patch {} bytes do not match its sha256", meta.generation);
        }
        atomic_write_bytes(&self.patch_path(meta.generation), bytes)?;
        atomic_write_bytes(
            &self.sidecar_path(meta.generation),
            &serde_json::to_vec(sidecar)?,
        )
    }

    /// A link's patch, checked against its sha256.
    pub fn patch(&self, meta: &PatchChainMeta) -> Result<Vec<u8>> {
        let path = self.patch_path(meta.generation);
        let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        if sha256_hex(&bytes) != meta.patch_sha256 {
            bail!(
                "{} no longer matches the chain's sha256 for patch {}",
                path.display(),
                meta.generation
            );
        }
        Ok(bytes)
    }

    pub fn sidecar(&self, generation: u64) -> Result<serde_json::Value> {
        let path = self.sidecar_path(generation);
        let raw = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_slice(&raw).with_context(|| format!("parsing {}", path.display()))
    }

    /// Remove patch files of generations not in `chain`, and the files their sidecars list under
    /// `owned_files` (the objects a patch was linked from, kept for crash symbolication).
    pub fn prune(&self, chain: &DesiredChain) -> Result<()> {
        let keep: std::collections::BTreeSet<u64> =
            chain.links.iter().map(|l| l.generation).collect();
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return Ok(());
        };
        let stale: Vec<(u64, PathBuf)> = rd
            .flatten()
            .map(|e| e.path())
            .filter_map(|p| stored_generation(&p).map(|g| (g, p)))
            .filter(|(g, _)| !keep.contains(g))
            .collect();
        // Sidecars name the owned files, so they are read before anything is removed.
        let stale_gens: std::collections::BTreeSet<u64> = stale.iter().map(|(g, _)| *g).collect();
        for g in stale_gens {
            for owned in owned_files(&self.sidecar_path(g)) {
                remove_regular_file(&owned)?;
            }
        }
        for (_, path) in stale {
            fs::remove_file(&path)
                .with_context(|| format!("removing stale patch {}", path.display()))?;
        }
        Ok(())
    }
}

/// The paths a sidecar lists under `owned_files`; none when it is missing or unreadable.
fn owned_files(sidecar: &Path) -> Vec<PathBuf> {
    let Ok(raw) = fs::read(sidecar) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    value
        .get("owned_files")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// Remove `path` when it is a regular object file (`*.o`). Anything else a sidecar might name (a
/// missing file, a directory, a symlink, a file of another kind) is left alone.
fn remove_regular_file(path: &Path) -> Result<()> {
    if path.extension().and_then(|e| e.to_str()) != Some("o") {
        return Ok(());
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => match fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(e).with_context(|| format!("removing {}", path.display()))
            }
            _ => Ok(()),
        },
        _ => Ok(()),
    }
}

fn stored_generation(path: &Path) -> Option<u64> {
    let ext = path.extension()?.to_str()?;
    if ext != "dylib" && ext != "json" {
        return None;
    }
    path.file_stem()?.to_str()?.parse().ok()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
#[path = "chain_store_tests.rs"]
mod tests;
