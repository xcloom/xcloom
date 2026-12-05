//! `XDC1` envelope framing and pack/unpack of direct-CAS entries, including
//! confined symlink checks and staged atomic publishing on unpack.

use super::*;

pub(super) fn encode_xdc1_envelope(
    kind: DirectEntryKind,
    bucket: &str,
    key: &str,
    tar_bytes: &[u8],
) -> Result<Vec<u8>> {
    let bb = bucket.as_bytes();
    let kb = key.as_bytes();
    let mut env = Vec::with_capacity(4 + 1 + 2 + bb.len() + 2 + kb.len() + tar_bytes.len());
    env.extend_from_slice(DIRECT_CAS_ENVELOPE_MAGIC);
    env.push(kind as u8);
    env.extend_from_slice(&(bb.len() as u16).to_le_bytes());
    env.extend_from_slice(bb);
    env.extend_from_slice(&(kb.len() as u16).to_le_bytes());
    env.extend_from_slice(kb);
    env.extend_from_slice(tar_bytes);
    Ok(env)
}

fn decode_xdc1_envelope(data: &[u8]) -> Result<(DirectEntryKind, &str, &str, &[u8])> {
    if data.len() < 9 || &data[0..4] != DIRECT_CAS_ENVELOPE_MAGIC {
        bail!("invalid XDC1 direct-cas envelope header");
    }
    let kind = DirectEntryKind::from_u8(data[4])?;
    let mut pos = 5usize;
    let blen = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    if pos + blen + 2 > data.len() {
        bail!("truncated XDC1 bucket header");
    }
    let bucket = std::str::from_utf8(&data[pos..pos + blen]).context("non-UTF-8 XDC1 bucket")?;
    pos += blen;
    let klen = u16::from_le_bytes(data[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    if pos + klen > data.len() {
        bail!("truncated XDC1 key header");
    }
    let key = std::str::from_utf8(&data[pos..pos + klen]).context("non-UTF-8 XDC1 key")?;
    pos += klen;
    Ok((kind, bucket, key, &data[pos..]))
}

/// Pack a single `direct-cas/<bucket>/<key>` file or directory into a deterministic
/// Zstd-compressed `XDC1`-in-`VXB1` wire blob. Returns `(wire_bytes, wire_sha256_hex)`.
/// Enforces [`MAX_DIRECT_CAS_ARCHIVE_UNPACKED_BYTES`] before buffering files into RAM.
pub fn pack_direct_cas_entry(
    bucket: &str,
    key: &str,
    entry_path: &Path,
    zstd_level: i32,
) -> Result<(Vec<u8>, String)> {
    pack_direct_cas_entry_with_limit(
        bucket,
        key,
        entry_path,
        zstd_level,
        MAX_DIRECT_CAS_ARCHIVE_UNPACKED_BYTES,
    )
}

pub(super) fn pack_direct_cas_entry_with_limit(
    bucket: &str,
    key: &str,
    entry_path: &Path,
    zstd_level: i32,
    max_unpacked_bytes: u64,
) -> Result<(Vec<u8>, String)> {
    if !is_valid_direct_cas_bucket(bucket) {
        bail!("invalid direct-cas bucket '{bucket}'");
    }
    if !is_valid_direct_cas_key(key) {
        bail!("invalid direct-cas key '{key}'");
    }
    let meta = fs::symlink_metadata(entry_path)
        .with_context(|| format!("stat direct-cas entry {}", entry_path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to pack symlink direct-cas root {}",
            entry_path.display()
        );
    }
    let mut total_unpacked_bytes = 0u64;
    let (kind, items) = if meta.is_file() {
        if meta.len() > max_unpacked_bytes {
            bail!(
                "direct-cas entry {} unpacked size ({} bytes) exceeds max limit {} bytes",
                entry_path.display(),
                meta.len(),
                max_unpacked_bytes
            );
        }
        let bytes = fs::read(entry_path)
            .with_context(|| format!("reading direct-cas file {}", entry_path.display()))?;
        if bytes.len() as u64 > max_unpacked_bytes {
            bail!(
                "direct-cas entry {} unpacked size ({} bytes) exceeds max limit {} bytes",
                entry_path.display(),
                bytes.len(),
                max_unpacked_bytes
            );
        }
        (
            DirectEntryKind::File,
            vec![TarItem {
                rel_path: "entry".to_string(),
                data: TarItemData::File {
                    executable: is_file_executable(&meta),
                    bytes,
                },
            }],
        )
    } else if meta.is_dir() {
        let mut items = Vec::new();
        collect_dir_tar_items(
            entry_path,
            entry_path,
            "",
            &mut items,
            &mut total_unpacked_bytes,
            max_unpacked_bytes,
        )?;
        (DirectEntryKind::Directory, items)
    } else {
        bail!(
            "unsupported direct-cas entry type at {}",
            entry_path.display()
        );
    };

    let tar_bytes = encode_deterministic_tar(&items)?;
    let envelope = encode_xdc1_envelope(kind, bucket, key, &tar_bytes)?;
    let inner_sha = hex::encode(Sha256::digest(&envelope));
    let wire_bytes = encode_blob_batch(&[(inner_sha, envelope)], zstd_level)?;
    let wire_sha = hex::encode(Sha256::digest(&wire_bytes));
    Ok((wire_bytes, wire_sha))
}

/// Decode a wire blob: Zstd and `VXB1` SHA-256, exactly one `XDC1` envelope bound to
/// `(bucket, key)`, and its tar items. Failures are [`DirectCasIntegrity`].
fn decode_verified_wire(
    bucket: &str,
    key: &str,
    wire: &[u8],
) -> Result<(DirectEntryKind, Vec<TarItem>)> {
    let decode = || -> Result<_> {
        let decoded = decode_blob_batch(wire).with_context(|| {
            format!(
                "XCLOOM-DIRECT-CAS-INTEGRITY: sha256/zstd verification failed for {bucket}/{key}"
            )
        })?;
        if decoded.len() != 1 {
            bail!(
                "XCLOOM-DIRECT-CAS-INTEGRITY: expected 1 XDC1 payload for {bucket}/{key}, got {}",
                decoded.len()
            );
        }
        let (kind, env_bucket, env_key, tar_bytes) = decode_xdc1_envelope(&decoded[0].1)?;
        if env_bucket != bucket || env_key != key {
            bail!("XCLOOM-DIRECT-CAS-INTEGRITY: blob envelope ({env_bucket}/{env_key}) does not match requested ({bucket}/{key})");
        }
        Ok((kind, decode_deterministic_tar(tar_bytes)?))
    };
    decode().map_err(DirectCasIntegrity::tag)
}

/// Verify a wire blob's Zstd integrity, `VXB1` inner SHA-256, `XDC1` `(bucket, key)` binding,
/// tar checksums, path confinement, and symlink confinement without writing to disk.
pub fn verify_direct_cas_blob_envelope(bucket: &str, key: &str, wire_bytes: &[u8]) -> Result<()> {
    if !is_valid_direct_cas_bucket(bucket) {
        bail!("invalid direct-cas bucket '{bucket}'");
    }
    if !is_valid_direct_cas_key(key) {
        bail!("invalid direct-cas key '{key}'");
    }
    if wire_bytes.len() > MAX_DIRECT_CAS_BLOB_WIRE_BYTES {
        bail!(
            "direct-cas blob size {} exceeds max {} bytes",
            wire_bytes.len(),
            MAX_DIRECT_CAS_BLOB_WIRE_BYTES
        );
    }
    let (kind, items) = decode_verified_wire(bucket, key, wire_bytes)?;
    if kind == DirectEntryKind::File
        && (items.len() != 1 || !matches!(items[0].data, TarItemData::File { .. }))
    {
        bail!(
            "XCLOOM-DIRECT-CAS-INTEGRITY: file-kind XDC1 blob must contain exactly 1 regular file"
        );
    }
    Ok(())
}

struct StageCleanupGuard {
    path: PathBuf,
    armed: bool,
}

impl StageCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for StageCleanupGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn ensure_no_symlink_ancestors(root: &Path, rel_path: &str) -> Result<PathBuf> {
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = rel_path.split('/').collect();
    for seg in &parts[..parts.len().saturating_sub(1)] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    bail!(
                        "XCLOOM-DIRECT-CAS-INTEGRITY: refusing write through symlink/non-dir component '{}'",
                        cur.display()
                    );
                }
            }
            Err(_) => {
                fs::create_dir(&cur)?;
            }
        }
    }
    if let Some(last) = parts.last() {
        cur.push(last);
    }
    Ok(cur)
}

pub(crate) fn verify_unpacked_symlinks_confined(
    stage_root: &Path,
    symlinks: &[(String, String)],
) -> Result<()> {
    if symlinks.is_empty() {
        return Ok(());
    }
    let canon_root = fs::canonicalize(stage_root)?;
    for (rel, target) in symlinks {
        validate_confined_symlink(rel, target)?;
        // Resolve the real symlink chain starting directly from `stage_root.join(rel)` without
        // pre-collapsing `..` lexically, catching chained-symlink escapes (both existing & dangling).
        let mut cur = canon_root.clone();
        let mut pending: std::collections::VecDeque<std::ffi::OsString> = Path::new(rel)
            .components()
            .map(|c| c.as_os_str().to_os_string())
            .collect();
        let mut hops = 0usize;
        const MAX_SYMLINK_HOPS: usize = 40;
        while let Some(comp) = pending.pop_front() {
            let s = comp.to_string_lossy();
            if s.is_empty() || s == "." {
                continue;
            }
            if s == ".." {
                if cur == canon_root || !cur.pop() || !cur.starts_with(&canon_root) {
                    bail!(
                        "XCLOOM-DIRECT-CAS-INTEGRITY: symlink '{rel}' -> '{target}' resolves outside entry root"
                    );
                }
                continue;
            }
            cur.push(&comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    hops += 1;
                    if hops > MAX_SYMLINK_HOPS {
                        bail!(
                            "XCLOOM-DIRECT-CAS-INTEGRITY: symlink loop/depth limit exceeded for '{rel}' -> '{target}'"
                        );
                    }
                    let lt = fs::read_link(&cur)?;
                    if lt.is_absolute() {
                        bail!(
                            "XCLOOM-DIRECT-CAS-INTEGRITY: symlink '{rel}' -> '{target}' traverses absolute link"
                        );
                    }
                    cur.pop();
                    for tc in lt.components().rev() {
                        pending.push_front(tc.as_os_str().to_os_string());
                    }
                }
                Ok(_) => {
                    cur = fs::canonicalize(&cur)?;
                    if !cur.starts_with(&canon_root) {
                        bail!(
                            "XCLOOM-DIRECT-CAS-INTEGRITY: symlink '{rel}' -> '{target}' resolves outside entry root"
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        if !cur.starts_with(&canon_root) {
            bail!(
                "XCLOOM-DIRECT-CAS-INTEGRITY: symlink '{rel}' -> '{target}' resolves outside entry root"
            );
        }
        if let Ok(canon_direct) = fs::canonicalize(stage_root.join(rel))
            && !canon_direct.starts_with(&canon_root)
        {
            bail!(
                    "XCLOOM-DIRECT-CAS-INTEGRITY: symlink '{rel}' -> '{target}' resolves outside entry root"
                );
        }
    }
    Ok(())
}

/// Verify and atomically unpack a remote direct-CAS wire blob into `<cas_dir>/<bucket>/<key>`.
/// On ANY integrity, checksum, path, or symlink error, removes all staging files and never
/// creates or modifies `<cas_dir>/<bucket>/<key>`.
pub fn unpack_direct_cas_entry(
    bucket: &str,
    key: &str,
    wire_bytes: &[u8],
    expected_wire_sha256: Option<&str>,
    cas_dir: &Path,
) -> Result<PathBuf> {
    if !is_valid_direct_cas_bucket(bucket) {
        bail!("invalid direct-cas bucket '{bucket}'");
    }
    if !is_valid_direct_cas_key(key) {
        bail!("invalid direct-cas key '{key}'");
    }
    if let Some(exp) = expected_wire_sha256 {
        let exp_norm = exp.trim().to_ascii_lowercase();
        let actual_wire = hex::encode(Sha256::digest(wire_bytes));
        if actual_wire != exp_norm {
            bail!(
                "XCLOOM-DIRECT-CAS-INTEGRITY: wire sha256 mismatch for {bucket}/{key}: expected {exp_norm}, got {actual_wire}"
            );
        }
    }

    let (kind, items) = decode_verified_wire(bucket, key, wire_bytes)?;

    let bucket_dir = cas_dir.join(direct_cas_bucket_rel_dir(bucket));
    let final_dest = bucket_dir.join(key);
    if cas_entry::check(&final_dest) == cas_entry::EntryState::Valid {
        return Ok(final_dest);
    }
    fs::create_dir_all(&bucket_dir)?;

    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let stage_path = bucket_dir.join(format!(".remote-tmp-{}-{seq}", std::process::id()));
    let mut guard = StageCleanupGuard::new(stage_path.clone());

    match kind {
        DirectEntryKind::File => {
            if items.len() != 1 {
                bail!("XCLOOM-DIRECT-CAS-INTEGRITY: file-kind entry {bucket}/{key} must contain 1 file");
            }
            let TarItemData::File { executable, bytes } = &items[0].data else {
                bail!("XCLOOM-DIRECT-CAS-INTEGRITY: file-kind entry {bucket}/{key} is not a regular file");
            };
            fs::write(&stage_path, bytes)?;
            set_file_mode(&stage_path, *executable)?;
        }
        DirectEntryKind::Directory => {
            fs::create_dir_all(&stage_path)?;
            let mut unpacked_symlinks: Vec<(String, String)> = Vec::new();
            for item in &items {
                let dst = ensure_no_symlink_ancestors(&stage_path, &item.rel_path)?;
                match &item.data {
                    TarItemData::Dir => {
                        if let Ok(meta) = fs::symlink_metadata(&dst) {
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                bail!(
                                    "XCLOOM-DIRECT-CAS-INTEGRITY: conflicting entry at '{}'",
                                    item.rel_path
                                );
                            }
                        } else {
                            fs::create_dir(&dst)?;
                        }
                    }
                    TarItemData::File { executable, bytes } => {
                        if fs::symlink_metadata(&dst).is_ok() {
                            bail!(
                                "XCLOOM-DIRECT-CAS-INTEGRITY: duplicate entry '{}'",
                                item.rel_path
                            );
                        }
                        fs::write(&dst, bytes)?;
                        set_file_mode(&dst, *executable)?;
                    }
                    TarItemData::Symlink { target } => {
                        validate_confined_symlink(&item.rel_path, target)?;
                        if fs::symlink_metadata(&dst).is_ok() {
                            bail!(
                                "XCLOOM-DIRECT-CAS-INTEGRITY: duplicate symlink entry '{}'",
                                item.rel_path
                            );
                        }
                        #[cfg(unix)]
                        std::os::unix::fs::symlink(target, &dst)?;
                        #[cfg(not(unix))]
                        bail!("symlinks inside direct-cas entries require unix");
                        unpacked_symlinks.push((item.rel_path.clone(), target.clone()));
                    }
                }
            }
            verify_unpacked_symlinks_confined(&stage_path, &unpacked_symlinks)?;
        }
    }

    // Sealed publish: a damaged or unsealed local entry is replaced by the verified download,
    // a valid one (another task got there first) is kept.
    // Seals are sidecars outside the XDC1 pack, so a pulled entry carries no producer cost.
    let no_cost = cas_entry::PublishMeta::default();
    let published = match kind {
        DirectEntryKind::File => cas_entry::publish_file(&stage_path, &final_dest, no_cost),
        DirectEntryKind::Directory => {
            cas_entry::publish_dir(&stage_path, &final_dest, &[], no_cost)
        }
    };
    guard.disarm();
    published.with_context(|| format!("committing direct-cas entry {}", final_dest.display()))?;
    Ok(final_dest)
}
