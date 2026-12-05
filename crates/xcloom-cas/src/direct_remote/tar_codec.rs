//! Deterministic POSIX USTAR + PAX tar codec for direct-CAS directory entries,
//! plus the directory walker that collects tar items from disk.

use super::*;

// ---------------------------------------------------------------------------
// Deterministic POSIX USTAR + PAX tar codec wrapped in XDC1 + VXB1 (Zstd + SHA256)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectEntryKind {
    File = 0,
    Directory = 1,
}

impl DirectEntryKind {
    pub(super) fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::File),
            1 => Ok(Self::Directory),
            other => bail!("invalid XDC1 entry kind {other}"),
        }
    }
}

#[derive(Debug)]
pub(super) enum TarItemData {
    Dir,
    File { executable: bool, bytes: Vec<u8> },
    Symlink { target: String },
}

#[derive(Debug)]
pub(super) struct TarItem {
    pub(super) rel_path: String,
    pub(super) data: TarItemData,
}

/// Validate that a relative tar entry path contains only clean `Normal` components.
pub(crate) fn validate_tar_rel_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\0')
        || trimmed.contains('\\')
    {
        bail!("unsafe direct-cas archive path '{raw}'");
    }
    let mut parts = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow!("non-UTF-8 archive path '{raw}'"))?;
                if s.is_empty() || s == "." || s == ".." {
                    bail!("unsafe direct-cas archive path component in '{raw}'");
                }
                parts.push(s);
            }
            _ => bail!("unsafe direct-cas archive path '{raw}'"),
        }
    }
    if parts.is_empty() {
        bail!("empty direct-cas archive path '{raw}'");
    }
    Ok(parts.join("/"))
}

/// Verify that a symlink located at `link_rel_path` pointing to `target` stays strictly inside
/// the archive root (no absolute targets, no `..` escaping above root).
pub fn validate_confined_symlink(link_rel_path: &str, target: &str) -> Result<String> {
    if target.is_empty()
        || target.starts_with('/')
        || target.contains('\0')
        || target.contains('\\')
    {
        bail!("refusing unconfined symlink '{link_rel_path}' -> '{target}'");
    }
    let clean_link = validate_tar_rel_path(link_rel_path)?;
    let mut depth_stack: Vec<String> = clean_link.split('/').map(String::from).collect();
    // Resolve relative to the symlink's parent directory.
    depth_stack.pop();

    for comp in Path::new(target).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if depth_stack.pop().is_none() {
                    bail!(
                        "refusing symlink '{link_rel_path}' -> '{target}' escaping direct-cas entry root"
                    );
                }
            }
            Component::Normal(seg) => {
                let s = seg
                    .to_str()
                    .ok_or_else(|| anyhow!("non-UTF-8 symlink target '{target}'"))?;
                depth_stack.push(s.to_string());
            }
            Component::RootDir | Component::Prefix(_) => {
                bail!("refusing absolute symlink '{link_rel_path}' -> '{target}'");
            }
        }
    }
    Ok(depth_stack.join("/"))
}

fn format_pax_record(key: &str, value: &str) -> String {
    let body = format!(" {key}={value}\n");
    let mut total = body.len() + 1;
    loop {
        let len_str = total.to_string();
        let cand = len_str.len() + body.len();
        if cand == total {
            return format!("{len_str}{body}");
        }
        total = cand;
    }
}

fn write_tar_header(
    out: &mut Vec<u8>,
    name: &str,
    mode: u32,
    size: u64,
    typeflag: u8,
    linkname: &str,
) -> Result<()> {
    let mut hdr = [0u8; 512];
    let name_bytes = name.as_bytes();
    let copy_name = name_bytes.len().min(100);
    hdr[..copy_name].copy_from_slice(&name_bytes[..copy_name]);

    let mode_s = format!("{:07o}\0", mode & 0o7777);
    hdr[100..108].copy_from_slice(mode_s.as_bytes());
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");

    let size_clamped = size.min(0o77777777777);
    let size_s = format!("{size_clamped:011o}\0");
    hdr[124..136].copy_from_slice(size_s.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = typeflag;

    let link_bytes = linkname.as_bytes();
    let copy_link = link_bytes.len().min(100);
    hdr[157..157 + copy_link].copy_from_slice(&link_bytes[..copy_link]);

    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");

    let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let csum_s = format!("{csum:06o}\0 ");
    hdr[148..156].copy_from_slice(csum_s.as_bytes());
    out.extend_from_slice(&hdr);
    Ok(())
}

fn append_tar_padding(out: &mut Vec<u8>, data_len: usize) {
    let rem = data_len % 512;
    if rem != 0 {
        out.resize(out.len() + (512 - rem), 0);
    }
}

pub(super) fn encode_deterministic_tar(items: &[TarItem]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for item in items {
        let (mode, size, typeflag, linkname, payload_opt) = match &item.data {
            TarItemData::Dir => (0o755u32, 0u64, b'5', "", None),
            TarItemData::File { executable, bytes } => (
                if *executable { 0o755u32 } else { 0o644u32 },
                bytes.len() as u64,
                b'0',
                "",
                Some(bytes.as_slice()),
            ),
            TarItemData::Symlink { target } => (0o777u32, 0u64, b'2', target.as_str(), None),
        };

        let mut pax = String::new();
        if item.rel_path.len() > 100 || !item.rel_path.is_ascii() {
            pax.push_str(&format_pax_record("path", &item.rel_path));
        }
        if !linkname.is_empty() && (linkname.len() > 100 || !linkname.is_ascii()) {
            pax.push_str(&format_pax_record("linkpath", linkname));
        }
        if size > 0o77777777777 {
            pax.push_str(&format_pax_record("size", &size.to_string()));
        }
        if !pax.is_empty() {
            let pb = pax.as_bytes();
            write_tar_header(&mut out, "PaxHeader", 0o644, pb.len() as u64, b'x', "")?;
            out.extend_from_slice(pb);
            append_tar_padding(&mut out, pb.len());
        }

        let short_name: String = item
            .rel_path
            .chars()
            .filter(|c| c.is_ascii())
            .take(100)
            .collect();
        let short_link: String = linkname
            .chars()
            .filter(|c| c.is_ascii())
            .take(100)
            .collect();
        write_tar_header(&mut out, &short_name, mode, size, typeflag, &short_link)?;
        if let Some(payload) = payload_opt {
            out.extend_from_slice(payload);
            append_tar_padding(&mut out, payload.len());
        }
    }
    // Standard 2-block EOF marker.
    out.resize(out.len() + 1024, 0);
    Ok(out)
}

fn parse_octal_field(field: &[u8]) -> Result<u64> {
    let s = std::str::from_utf8(field)
        .context("non-UTF-8 tar octal field")?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).with_context(|| format!("invalid tar octal field '{s}'"))
}

fn parse_cstr_field(field: &[u8]) -> Result<String> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    Ok(std::str::from_utf8(&field[..end])
        .context("non-UTF-8 tar header string")?
        .to_string())
}

fn parse_pax_records(data: &[u8]) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp_off) = data[pos..].iter().position(|&b| b == b' ') else {
            bail!("malformed PAX header: missing length delimiter");
        };
        let len_str = std::str::from_utf8(&data[pos..pos + sp_off])
            .context("invalid UTF-8 in PAX record length")?;
        let rec_len: usize = len_str
            .parse()
            .with_context(|| format!("invalid PAX record length '{len_str}'"))?;
        if rec_len < sp_off + 2 || pos.saturating_add(rec_len) > data.len() {
            bail!("truncated or invalid PAX record length {rec_len}");
        }
        let rec = std::str::from_utf8(&data[pos + sp_off + 1..pos + rec_len])
            .context("invalid UTF-8 in PAX record")?;
        let rec = rec.strip_suffix('\n').unwrap_or(rec);
        if let Some((k, v)) = rec.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
        pos += rec_len;
    }
    Ok(map)
}

pub(super) fn decode_deterministic_tar(tar_bytes: &[u8]) -> Result<Vec<TarItem>> {
    if !tar_bytes.len().is_multiple_of(512) {
        bail!(
            "direct-cas tar length {} is not a multiple of 512",
            tar_bytes.len()
        );
    }
    let mut items = Vec::new();
    let mut pos = 0usize;
    let mut total_unpacked = 0u64;
    let mut next_pax: Option<BTreeMap<String, String>> = None;
    let mut next_gnu_name: Option<String> = None;
    let mut next_gnu_link: Option<String> = None;

    while pos + 512 <= tar_bytes.len() {
        let hdr = &tar_bytes[pos..pos + 512];
        pos += 512;
        if hdr.iter().all(|&b| b == 0) {
            break;
        }

        let stored_csum = parse_octal_field(&hdr[148..156])?;
        let mut computed = 0u64;
        for (idx, &b) in hdr.iter().enumerate() {
            if (148..156).contains(&idx) {
                computed += b' ' as u64;
            } else {
                computed += b as u64;
            }
        }
        if computed != stored_csum {
            bail!(
                "direct-cas tar header checksum mismatch (expected {stored_csum}, got {computed})"
            );
        }

        let mode = parse_octal_field(&hdr[100..108])? as u32;
        let mut size = parse_octal_field(&hdr[124..136])?;
        let typeflag = hdr[156];
        let mut name = parse_cstr_field(&hdr[0..100])?;
        let prefix = parse_cstr_field(&hdr[345..500])?;
        if !prefix.is_empty() {
            name = format!("{prefix}/{name}");
        }
        let mut linkname = parse_cstr_field(&hdr[157..257])?;

        if let Some(pax) = next_pax.take() {
            if let Some(p) = pax.get("path") {
                name = p.clone();
            }
            if let Some(l) = pax.get("linkpath") {
                linkname = l.clone();
            }
            if let Some(sz) = pax.get("size") {
                size = sz.parse().context("invalid PAX size")?;
            }
        }
        if let Some(gn) = next_gnu_name.take() {
            name = gn;
        }
        if let Some(gl) = next_gnu_link.take() {
            linkname = gl;
        }

        let size_usize = usize::try_from(size)
            .map_err(|_| anyhow!("tar entry size {size} exceeds address space"))?;
        let padded = size_usize
            .checked_add((512 - (size_usize % 512)) % 512)
            .ok_or_else(|| anyhow!("tar entry size overflow"))?;
        if pos.saturating_add(padded) > tar_bytes.len() {
            bail!("truncated direct-cas tar entry payload for '{name}'");
        }
        let payload = &tar_bytes[pos..pos + size_usize];
        pos += padded;

        match typeflag {
            b'x' => {
                next_pax = Some(parse_pax_records(payload)?);
                continue;
            }
            b'g' => {
                // Global PAX header — ignore metadata, continue.
                continue;
            }
            b'L' => {
                let s = std::str::from_utf8(payload)
                    .context("non-UTF-8 GNU LongName")?
                    .trim_end_matches('\0')
                    .to_string();
                next_gnu_name = Some(s);
                continue;
            }
            b'K' => {
                let s = std::str::from_utf8(payload)
                    .context("non-UTF-8 GNU LongLink")?
                    .trim_end_matches('\0')
                    .to_string();
                next_gnu_link = Some(s);
                continue;
            }
            b'5' => {
                if items.len() >= MAX_DIRECT_CAS_ARCHIVE_ENTRIES {
                    bail!("direct-cas archive exceeds max entry count {MAX_DIRECT_CAS_ARCHIVE_ENTRIES}");
                }
                let rel_path = validate_tar_rel_path(&name)?;
                items.push(TarItem {
                    rel_path,
                    data: TarItemData::Dir,
                });
            }
            b'0' | 0 => {
                if items.len() >= MAX_DIRECT_CAS_ARCHIVE_ENTRIES {
                    bail!("direct-cas archive exceeds max entry count {MAX_DIRECT_CAS_ARCHIVE_ENTRIES}");
                }
                total_unpacked = total_unpacked.saturating_add(size);
                if total_unpacked > MAX_DIRECT_CAS_ARCHIVE_UNPACKED_BYTES {
                    bail!(
                        "direct-cas archive unpacked size exceeds {} byte safety limit",
                        MAX_DIRECT_CAS_ARCHIVE_UNPACKED_BYTES
                    );
                }
                let rel_path = validate_tar_rel_path(&name)?;
                items.push(TarItem {
                    rel_path,
                    data: TarItemData::File {
                        executable: (mode & 0o111) != 0,
                        bytes: payload.to_vec(),
                    },
                });
            }
            b'2' => {
                if items.len() >= MAX_DIRECT_CAS_ARCHIVE_ENTRIES {
                    bail!("direct-cas archive exceeds max entry count {MAX_DIRECT_CAS_ARCHIVE_ENTRIES}");
                }
                let rel_path = validate_tar_rel_path(&name)?;
                validate_confined_symlink(&rel_path, &linkname)?;
                items.push(TarItem {
                    rel_path,
                    data: TarItemData::Symlink { target: linkname },
                });
            }
            other => {
                bail!(
                    "refusing unsupported tar entry type 0x{other:02x} for '{name}' in direct-cas archive"
                );
            }
        }
    }
    Ok(items)
}

pub(super) fn is_file_executable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

pub(super) fn set_file_mode(path: &Path, executable: bool) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if executable { 0o755 } else { 0o644 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .with_context(|| format!("setting permissions on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = (path, executable);
    }
    Ok(())
}

pub(super) fn collect_dir_tar_items(
    root: &Path,
    cur: &Path,
    rel_prefix: &str,
    out: &mut Vec<TarItem>,
    total_unpacked_bytes: &mut u64,
    max_unpacked_bytes: u64,
) -> Result<()> {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for ent in fs::read_dir(cur).with_context(|| format!("reading {}", cur.display()))? {
        let ent = ent?;
        let fname = ent
            .file_name()
            .into_string()
            .map_err(|_| anyhow!("non-UTF-8 filename inside {}", cur.display()))?;
        let rel = if rel_prefix.is_empty() {
            fname
        } else {
            format!("{rel_prefix}/{fname}")
        };
        entries.push((rel, ent.path()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (rel, path) in entries {
        if out.len() >= MAX_DIRECT_CAS_ARCHIVE_ENTRIES {
            bail!(
                "direct-cas entry {} exceeds max archive entry count {}",
                root.display(),
                MAX_DIRECT_CAS_ARCHIVE_ENTRIES
            );
        }
        let meta =
            fs::symlink_metadata(&path).with_context(|| format!("stat {}", path.display()))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            let link_target =
                fs::read_link(&path).with_context(|| format!("readlink {}", path.display()))?;
            let target_str = link_target
                .to_str()
                .ok_or_else(|| anyhow!("non-UTF-8 symlink target at {}", path.display()))?
                .to_string();
            validate_confined_symlink(&rel, &target_str)?;
            out.push(TarItem {
                rel_path: rel,
                data: TarItemData::Symlink { target: target_str },
            });
        } else if ft.is_dir() {
            out.push(TarItem {
                rel_path: rel.clone(),
                data: TarItemData::Dir,
            });
            collect_dir_tar_items(
                root,
                &path,
                &rel,
                out,
                total_unpacked_bytes,
                max_unpacked_bytes,
            )?;
        } else if ft.is_file() {
            let declared_len = meta.len();
            let projected = total_unpacked_bytes.saturating_add(declared_len);
            if projected > max_unpacked_bytes {
                bail!(
                    "direct-cas entry {} unpacked size ({projected} bytes) exceeds max limit {} bytes",
                    root.display(),
                    max_unpacked_bytes
                );
            }
            let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            *total_unpacked_bytes = total_unpacked_bytes.saturating_add(bytes.len() as u64);
            if *total_unpacked_bytes > max_unpacked_bytes {
                bail!(
                    "direct-cas entry {} unpacked size ({} bytes) exceeds max limit {} bytes",
                    root.display(),
                    *total_unpacked_bytes,
                    max_unpacked_bytes
                );
            }
            out.push(TarItem {
                rel_path: rel,
                data: TarItemData::File {
                    executable: is_file_executable(&meta),
                    bytes,
                },
            });
        } else {
            bail!(
                "refusing non-regular filesystem object at {}",
                path.display()
            );
        }
    }
    Ok(())
}
