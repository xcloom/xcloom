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

    /// Remove patch files of generations not in `chain`.
    pub fn prune(&self, chain: &DesiredChain) -> Result<()> {
        let keep: std::collections::BTreeSet<u64> =
            chain.links.iter().map(|l| l.generation).collect();
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return Ok(());
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if let Some(g) = stored_generation(&path)
                && !keep.contains(&g)
            {
                fs::remove_file(&path)
                    .with_context(|| format!("removing stale patch {}", path.display()))?;
            }
        }
        Ok(())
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
