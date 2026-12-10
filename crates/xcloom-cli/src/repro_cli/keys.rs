//! Repro capsule key material: hex parsing, key files, environment resolution, and `keygen`.

use anyhow::{bail, Context, Result};
use rand::rngs::SysRng;
use rand::TryRng;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::Path;

pub(crate) fn parse_key_32_hex(key_hex: &str) -> Result<[u8; 32]> {
    let trimmed = key_hex.trim();
    let raw = hex::decode(trimmed).context("decoding 256-bit key as hex")?;
    if raw.len() != 32 {
        bail!(
            "256-bit key must decode to exactly 32 bytes (64 hex chars), got {} bytes",
            raw.len()
        );
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    Ok(key)
}

/// Read a 256-bit hex key from a key file, verifying restrictive owner-only permissions
/// (`0600` or `0400`) on Unix so group/world-readable key files are refused.
pub(crate) fn read_key_file_32(path: &Path) -> Result<[u8; 32]> {
    let sym_meta =
        fs::symlink_metadata(path).with_context(|| format!("stat key file {}", path.display()))?;
    if sym_meta.file_type().is_symlink() {
        bail!("refusing to read key from symlink {}", path.display());
    }
    if !sym_meta.is_file() {
        bail!("key file path is not a regular file: {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = sym_meta.permissions().mode() & 0o777;
        if mode != 0o600 && mode != 0o400 {
            bail!(
                "refusing to read key file {} with insecure permissions {:04o}; expected 0600 (run `chmod 600 {}`)",
                path.display(),
                mode,
                path.display()
            );
        }
    }
    let raw =
        fs::read_to_string(path).with_context(|| format!("reading key file {}", path.display()))?;
    parse_key_32_hex(&raw)
        .with_context(|| format!("parsing 256-bit hex key from {}", path.display()))
}

/// Resolve a 256-bit key from `--key-file`, `--key-hex`, or the specified environment variable.
pub(crate) fn resolve_key_32(
    key_file: Option<&Path>,
    key_hex: Option<&str>,
    env_var: &str,
) -> Result<[u8; 32]> {
    let key_hex = key_hex.map(str::trim).filter(|s| !s.is_empty());
    if key_file.is_some() && key_hex.is_some() {
        bail!("pass either --key-file or --key-hex, not both");
    }
    if let Some(path) = key_file {
        return read_key_file_32(path);
    }
    if let Some(hex_str) = key_hex {
        return parse_key_32_hex(hex_str);
    }
    if let Ok(env_val) = std::env::var(env_var)
        && !env_val.trim().is_empty()
    {
        return parse_key_32_hex(&env_val)
            .with_context(|| format!("parsing 256-bit hex key from env var {env_var}"));
    }
    bail!(
        "missing 256-bit encryption key: pass --key-file <path> (recommended, mode 0600), set {env_var}, or pass --key-hex"
    )
}

/// Write a 64-character hex key file with owner-only `0600` permissions on Unix and `O_NOFOLLOW`.
///
/// Uses `create_new(true)` (`O_EXCL`) by default so an existing key file is never overwritten
/// accidentally unless `force` is explicitly true.
pub(crate) fn write_key_file_0600(out: &Path, key_hex: &str, force: bool) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(out) {
        if meta.file_type().is_symlink() {
            bail!("refusing to write key through symlink {}", out.display());
        }
        if meta.is_dir() {
            bail!(
                "refusing to overwrite directory with key file {}",
                out.display()
            );
        }
    }
    if let Some(parent) = out.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }
    let mut opts = fs::OpenOptions::new();
    if force {
        opts.write(true).create(true).truncate(true);
    } else {
        opts.write(true).create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = match opts.open(out) {
        Ok(f) => f,
        Err(e) if !force && e.kind() == std::io::ErrorKind::AlreadyExists => {
            bail!(
                "refusing to overwrite existing key file {} (pass --force to replace it; overwriting makes previously sealed capsules or bundles unreadable)",
                out.display()
            );
        }
        Err(e) => return Err(e).with_context(|| format!("creating key file {}", out.display())),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("setting 0600 permissions on {}", out.display()))?;
    }
    writeln!(file, "{key_hex}")
        .with_context(|| format!("writing key material to {}", out.display()))?;
    Ok(())
}

pub(super) fn execute_keygen(out: Option<&Path>, force: bool) -> Result<Value> {
    let mut key = [0u8; 32];
    SysRng.try_fill_bytes(&mut key).expect("OS CSPRNG failed");
    let key_hex = hex::encode(key);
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
