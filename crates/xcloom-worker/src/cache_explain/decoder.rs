use super::parser::strip_pcm_hash;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// Read an object of the embedded L1 CAS: (payload, references).
pub fn read_l1_object(l1: &Path, id_hex: &str) -> Option<(Vec<u8>, Vec<String>)> {
    if id_hex.len() < 4 || !id_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let shard = &id_hex[..2];
    let data = fs::read(l1.join("raw").join(shard).join(id_hex)).ok()?;
    let refs_raw = fs::read(l1.join("refs").join(shard).join(id_hex)).ok()?;
    if refs_raw.len() < 8 {
        return None;
    }
    let n = u64::from_be_bytes(refs_raw[..8].try_into().ok()?) as usize;
    let mut pos = 8usize;
    let mut refs = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        let len = u64::from_be_bytes(refs_raw.get(pos..pos + 8)?.try_into().ok()?) as usize;
        pos += 8;
        refs.push(hex::encode(refs_raw.get(pos..pos + len)?));
        pos += len;
    }
    Some((data, refs))
}

fn looks_like_command_line(data: &[u8]) -> bool {
    data.first() == Some(&b'-')
        && data.iter().filter(|&&b| b == 0).count() >= 4
        && std::str::from_utf8(data).is_ok()
}

/// Reads cache-key objects to recover the compiler command line they hash.
#[derive(Debug, Clone)]
pub enum KeyDecoder {
    /// Embedded L1 store (`raw/` + `refs/`), keys as `llvmcas://<hex>`.
    L1(PathBuf),
    /// Xcode's on-disk CAS read through the toolchain's `llvm-cas`, optionally via the CAS plugin
    /// (`libToolchainCASPlugin.dylib`, keys as `0~<base64url>`).
    LlvmCas {
        tool: PathBuf,
        cas_dir: PathBuf,
        plugin: Option<PathBuf>,
    },
    None,
}

/// If `data` is an `llvm::cas::schema::tree::v1` directory node payload with `refs.len() == n + 1`
/// (`refs[0]` is the schema node, `refs[1..=n]` are the entries), return the ref id for the entry
/// named `target_name` (e.g. `"command-line"`).
///
/// Layout: `(n + 1)` little-endian `u32` byte offsets into `data` (`offsets[0] == 5*n + 4`,
/// `offsets[n] == data.len()`), followed by `n` entry-kind bytes, followed by the concatenated
/// entry names. Returns `None` on any layout mismatch so callers fall back to general BFS.
pub(super) fn tree_v1_named_ref<'a>(
    data: &[u8],
    refs: &'a [String],
    target_name: &str,
) -> Option<&'a str> {
    let n = refs.len().checked_sub(1)?;
    if n == 0 || n > 256 {
        return None;
    }
    let names_start = 4usize.checked_mul(n + 1)?.checked_add(n)?;
    if data.len() < names_start {
        return None;
    }
    let read_u32 = |i: usize| -> Option<usize> {
        let b = data.get(i * 4..i * 4 + 4)?;
        Some(u32::from_le_bytes(b.try_into().ok()?) as usize)
    };
    if read_u32(0)? != names_start || read_u32(n)? != data.len() {
        return None;
    }
    let mut prev = names_start;
    let mut matched = None;
    for i in 0..n {
        let end = read_u32(i + 1)?;
        if end < prev || end > data.len() {
            return None;
        }
        if &data[prev..end] == target_name.as_bytes() {
            matched = Some(refs[i + 1].as_str());
        }
        prev = end;
    }
    matched
}

impl KeyDecoder {
    /// Decoder for a local build: plugin CAS when `cas_path/plugin` exists, else builtin CAS.
    pub fn for_xcode(developer_dir: &str, cas_path: &Path) -> Self {
        let dev = Path::new(developer_dir);
        let tool = dev.join("Toolchains/XcodeDefault.xctoolchain/usr/bin/llvm-cas");
        if developer_dir.is_empty() || !tool.is_file() {
            return Self::None;
        }
        let plugin = dev.join("usr/lib/libToolchainCASPlugin.dylib");
        if cas_path.join("plugin").is_dir() && plugin.is_file() {
            return Self::LlvmCas {
                tool,
                cas_dir: cas_path.join("plugin"),
                plugin: Some(plugin),
            };
        }
        if cas_path.join("builtin").is_dir() {
            return Self::LlvmCas {
                tool,
                cas_dir: cas_path.join("builtin"),
                plugin: None,
            };
        }
        Self::None
    }

    fn run_llvm_cas(
        tool: &Path,
        cas_dir: &Path,
        plugin: Option<&Path>,
        action: &str,
        id: &str,
    ) -> Option<Vec<u8>> {
        let mut c = std::process::Command::new(tool);
        c.arg(format!("--cas={}", cas_dir.display()));
        if let Some(p) = plugin {
            c.arg(format!("--fcas-plugin-path={}", p.display()));
        }
        let o = c
            .arg(action)
            .arg(id)
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        o.status.success().then_some(o.stdout)
    }

    fn object_data(&self, id: &str) -> Option<Vec<u8>> {
        match self {
            Self::L1(l1) => {
                read_l1_object(l1, id.strip_prefix("llvmcas://").unwrap_or(id)).map(|(d, _)| d)
            }
            Self::LlvmCas {
                tool,
                cas_dir,
                plugin,
            } => Self::run_llvm_cas(tool, cas_dir, plugin.as_deref(), "--cat-node-data", id),
            Self::None => None,
        }
    }

    fn object(&self, id: &str) -> Option<(Vec<u8>, Vec<String>)> {
        match self {
            Self::L1(l1) => read_l1_object(l1, id.strip_prefix("llvmcas://").unwrap_or(id)),
            Self::LlvmCas {
                tool,
                cas_dir,
                plugin,
            } => {
                // Run `--cat-node-data` and `--ls-node-refs` concurrently so each node pays one
                // `llvm-cas` process latency (~10 ms) instead of two sequentially (~22 ms).
                let (data, refs_raw) = std::thread::scope(|s| {
                    let refs_handle = s.spawn(|| {
                        Self::run_llvm_cas(tool, cas_dir, plugin.as_deref(), "--ls-node-refs", id)
                    });
                    let data =
                        Self::run_llvm_cas(tool, cas_dir, plugin.as_deref(), "--cat-node-data", id);
                    (data, refs_handle.join().ok().flatten())
                });
                let data = data?;
                let refs = refs_raw
                    .map(|b| {
                        String::from_utf8_lossy(&b)
                            .split_whitespace()
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                Some((data, refs))
            }
            Self::None => None,
        }
    }

    /// The compiler command line recorded inside a cache key object: the longest NUL-separated
    /// argument list reachable from the key (breadth-first, depth <= 3). Swift keys hold it in a
    /// `/command-line` tree entry, Clang keys reference a `-cc1 ...` node directly.
    pub fn command_line(&self, key: &str) -> Option<Vec<String>> {
        let mut frontier = vec![key.to_string()];
        let mut best: Option<Vec<u8>> = None;
        let is_subprocess_decoder = matches!(self, Self::LlvmCas { .. });
        for _ in 0..4 {
            let mut next = Vec::new();
            for id in frontier.iter().take(16) {
                let Some((data, refs)) = self.object(id) else {
                    continue;
                };
                if looks_like_command_line(&data)
                    && best.as_ref().is_none_or(|b| data.len() > b.len())
                {
                    best = Some(data);
                    if is_subprocess_decoder {
                        break;
                    }
                    continue;
                }
                // Fast path for Swift cache keys (`llvm::cas::schema::tree::v1`): jump straight to
                // the `command-line` entry ref with a single `--cat-node-data` call, skipping the
                // schema/version sibling refs and skipping `--ls-node-refs` on the leaf blob.
                if let Some(cmd_ref) = tree_v1_named_ref(&data, &refs, "command-line")
                    && let Some(cmd_data) = self.object_data(cmd_ref)
                    && looks_like_command_line(&cmd_data)
                {
                    best = Some(cmd_data);
                    break;
                }
                next.extend(refs);
            }
            if best.is_some() || next.is_empty() {
                break;
            }
            frontier = next;
        }
        let data = best?;
        Some(
            String::from_utf8_lossy(&data)
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
        )
    }
}

/// A CAS object id as it appears in a compiler command line: `llvmcas://<hex>` (builtin CAS) or
/// `<schema>~<base64url>` (plugin CAS, e.g. `0~Pn66bw..==`).
pub fn is_cas_object_id(arg: &str) -> bool {
    if arg.starts_with("llvmcas://") {
        return true;
    }
    match arg.split_once('~') {
        Some((schema, rest)) => {
            !schema.is_empty()
                && schema.chars().all(|c| c.is_ascii_digit())
                && rest.len() >= 16
                && rest
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '=' | '+' | '/'))
        }
        None => false,
    }
}

/// `arg` with every CAS object id token replaced by `<cas-id>` and `.pcm`/`.scan` module context
/// hashes normalized; keys store some options as one element (`-clang-include-tree-filelist 0~Pn66..==`
/// or `-fmodule-file=Foundation=Foundation-DMCZ...pcm`).
pub fn mask_cas_object_ids(arg: &str) -> String {
    arg.split(' ')
        .map(|tok| match tok.split_once('=') {
            _ if is_cas_object_id(tok) => "<cas-id>".to_string(),
            Some((k, v)) if is_cas_object_id(v) => format!("{k}=<cas-id>"),
            _ => strip_pcm_hash(tok),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Arguments present in only one of two command lines (multiset difference), with CAS object ids
/// masked because they change whenever any input content changes.
pub fn command_line_delta(old: &[String], new: &[String]) -> (Vec<String>, Vec<String>) {
    let count = |v: &[String]| {
        let mut m: BTreeMap<String, i64> = BTreeMap::new();
        for a in v
            .iter()
            .map(|a| mask_cas_object_ids(a))
            .filter(|a| a != "<cas-id>")
        {
            *m.entry(a).or_default() += 1;
        }
        m
    };
    let (a, b) = (count(old), count(new));
    let keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for k in keys {
        let d = b.get(k).copied().unwrap_or(0) - a.get(k).copied().unwrap_or(0);
        if d > 0 {
            added.push(k.clone());
        } else if d < 0 {
            removed.push(k.clone());
        }
    }
    (removed, added)
}
