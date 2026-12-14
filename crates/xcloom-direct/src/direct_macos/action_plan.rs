//! Pure Action Builders, Canonical `swiftc -> swift-frontend` Lowering,
//! `SwiftSourceInput` / `SwiftSourceReader`, Explicit-Module Argv Rewriting,
//! and Structured `ActionKeyBreakdown`.
//!
//! Design invariants:
//! - Every flag, argv, cache-key, and breakdown builder is strictly pure and zero-I/O: host facts
//!   (modulemap existence, PCH presence, toolchain subdirectories, precomputed file digests,
//!   canonical root aliases, and Layer A `.xcspec` flags) are gathered once at the caller boundary
//!   and passed in as plain value structs (`ToolchainFacts`, `NormalizationRoots`,
//!   `SwiftSourceInput`, `FileExistenceFact`).
//! - Covers the 3 Layer-A-touched action families directly in live builds: **Clang compile**
//!   (`action_plan/clang.rs`), **Swift compile** (`action_plan/swift.rs`: Xcode targets, SwiftPM
//!   targets, and single-file hot-patch), and **Link** (`action_plan/link.rs`).
//! - `SwiftSourceReader` is the single canonical owner for reading `.swift` source files inside
//!   `direct_macos` (enforced by the `bare-swift-source-reads` ratchet in
//!   `scripts/lint/check-ratchets.py`, ceiling 0), delegating to
//!   `xcloom_core::fs_safe::read_bounded_regular_bytes` and paving the seam for virtual VFS views.

mod clang;
mod link;
mod swift;

pub use clang::{
    build_clang_action_breakdown, build_clang_flags_pure, build_clang_single_file_argv_pure,
    compute_clang_cache_key_pure, ClangBreakdownSpec, ClangCacheKeyInput, ClangFlagsSpec,
};
pub use link::{
    build_link_action_breakdown, build_link_clang_args_pure, build_link_flags_and_key_flags_pure,
    compute_link_cache_key_pure, DynamicSpmLinkKind, LinkBreakdownSpec, LinkCacheKeyPureInput,
    LinkClangArgsSpec, LinkDepFact, LinkFlagsSpec, SpmLinkFact,
};
#[cfg(test)]
pub(in crate::direct_macos) use swift::lower_swiftc_args_to_frontend_args;
pub use swift::{
    build_hot_frontend_common_args_pure, build_spm_swift_common_args_pure,
    build_swift_action_breakdown, build_swift_driver_invocation_pure,
    build_swift_frontend_emit_module_args_pure, build_xcode_swift_base_flags_pure,
    HotFrontendCommonArgsSpec, SpmDepSearchInput, SpmSwiftCommonFlagsSpec, SwiftBreakdownSpec,
    SwiftDriverInvocationSpec, SwiftDriverMode, SwiftEmitModuleArgSpec, XcodeSwiftBaseFlagsSpec,
};
pub(in crate::direct_macos) use swift::{
    compute_explicit_args_pcm_hash, lower_swiftc_to_frontend_common,
};

use super::explicit_modules::{
    apply_explicit_modules_to_driver_args, apply_explicit_modules_to_frontend_args,
    PreparedExplicitModules,
};
use super::toolchain::{test_framework_search_dirs, testing_swift_flags, MacosDirectToolchain};
use crate::pbxproj_build::{
    normalize_cache_key_arg_with_root_aliases, normalize_worktree_external_arg_lexically,
    replace_path_prefix_lexically,
};
use crate::spm_graph::StatHashCache;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;
use xcloom_core::config::SdkTarget;

/// Upper bound on a single Swift source file read through [`SwiftSourceReader`] (64 MiB).
pub const MAX_SWIFT_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

// ---------------------------------------------------------------------------
// 1. Canonical Swift Source Input / View / Reader (B-2 VFS seam + 0-bare-read owner)
// ---------------------------------------------------------------------------

/// Backing view for a Swift source input.
///
/// Unmodified files stay [`SwiftSourceView::Disk`]. Files modified by the zero-mirror
/// [`TransformPipeline`](super::source_transform::TransformPipeline) use
/// [`SwiftSourceView::Virtual`], carrying the real path, content-addressed shadow path, and
/// transformed SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SwiftSourceView {
    Disk,
    Virtual {
        original_path: PathBuf,
        shadow_path: PathBuf,
        content_sha256: [u8; 32],
        variant_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bytes: Vec<u8>,
    },
}

/// Encapsulated Swift source input carrying real path, logical worktree-relative path, content
/// digest, byte length, and disk/virtual content view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwiftSourceInput {
    pub real_path: PathBuf,
    pub rel_path: String,
    pub content_digest: [u8; 32],
    pub byte_len: u64,
    pub view: SwiftSourceView,
}

impl SwiftSourceInput {
    /// Construct a disk-backed Swift source input using the shared [`StatHashCache`].
    pub fn from_disk_with_stat_cache(
        real_path: PathBuf,
        rel_path: String,
        stat_cache: &StatHashCache,
    ) -> Result<Self> {
        let (byte_len, content_digest) = stat_cache.hash_file(&real_path)?;
        Ok(Self {
            real_path,
            rel_path,
            content_digest,
            byte_len,
            view: SwiftSourceView::Disk,
        })
    }

    /// Construct a disk-backed Swift source input by reading bounded bytes once.
    pub fn from_disk(real_path: PathBuf, rel_path: String) -> Result<Self> {
        let bytes = SwiftSourceReader::read_bytes(&real_path)?;
        let byte_len = bytes.len() as u64;
        let content_digest: [u8; 32] = Sha256::digest(&bytes).into();
        Ok(Self {
            real_path,
            rel_path,
            content_digest,
            byte_len,
            view: SwiftSourceView::Disk,
        })
    }

    /// Construct a virtual in-memory Swift source input (pure, zero I/O).
    pub fn from_virtual(
        real_path: PathBuf,
        rel_path: String,
        variant_id: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Self {
        let byte_len = bytes.len() as u64;
        let content_digest: [u8; 32] = Sha256::digest(&bytes).into();
        let original_path = real_path.clone();
        Self {
            real_path,
            rel_path,
            content_digest,
            byte_len,
            view: SwiftSourceView::Virtual {
                original_path,
                shadow_path: PathBuf::new(),
                content_sha256: content_digest,
                variant_id: variant_id.into(),
                bytes,
            },
        }
    }

    /// Construct a virtual Swift source input backed by a content-addressed materialized shadow
    /// file (`<cache>/transformed-src/<sha256>/<leaf>.swift`) for `-vfsoverlay`.
    pub fn from_virtual_shadow(
        original_path: PathBuf,
        rel_path: String,
        shadow_path: PathBuf,
        variant_id: impl Into<String>,
        content_sha256: [u8; 32],
        bytes: Vec<u8>,
    ) -> Self {
        let byte_len = bytes.len() as u64;
        Self {
            real_path: original_path.clone(),
            rel_path,
            content_digest: content_sha256,
            byte_len,
            view: SwiftSourceView::Virtual {
                original_path,
                shadow_path,
                content_sha256,
                variant_id: variant_id.into(),
                bytes,
            },
        }
    }

    /// Construct from precomputed digest/length without performing I/O.
    pub fn from_precomputed(
        real_path: PathBuf,
        rel_path: String,
        content_digest: [u8; 32],
        byte_len: u64,
    ) -> Self {
        Self {
            real_path,
            rel_path,
            content_digest,
            byte_len,
            view: SwiftSourceView::Disk,
        }
    }

    pub fn is_virtual(&self) -> bool {
        matches!(self.view, SwiftSourceView::Virtual { .. })
    }

    /// Shadow path when backed by a materialized virtual file (`None` for `Disk` or pure in-memory
    /// virtual views without a shadow path).
    pub fn shadow_path(&self) -> Option<&Path> {
        match &self.view {
            SwiftSourceView::Virtual { shadow_path, .. } if !shadow_path.as_os_str().is_empty() => {
                Some(shadow_path.as_path())
            }
            _ => None,
        }
    }

    /// Resolve the effective on-disk path to hash/read (Rule 2: shadow path FIRST before
    /// `StatHashCache::hash_file`, falling back to `real_path` for `Disk` views).
    pub fn effective_path(&self) -> &Path {
        self.shadow_path().unwrap_or(self.real_path.as_path())
    }

    pub fn digest_hex(&self) -> String {
        hex::encode(self.content_digest)
    }

    /// Read bytes from the virtual view or bounded disk reader.
    pub fn read_bytes(&self) -> Result<Vec<u8>> {
        match &self.view {
            SwiftSourceView::Disk => SwiftSourceReader::read_bytes(&self.real_path),
            SwiftSourceView::Virtual {
                shadow_path, bytes, ..
            } => {
                if !bytes.is_empty() || shadow_path.as_os_str().is_empty() {
                    Ok(bytes.clone())
                } else {
                    SwiftSourceReader::read_bytes(shadow_path)
                }
            }
        }
    }

    /// Read UTF-8 text from the virtual view or bounded disk reader.
    pub fn read_utf8(&self) -> Result<String> {
        match &self.view {
            SwiftSourceView::Disk => SwiftSourceReader::read_utf8(&self.real_path),
            SwiftSourceView::Virtual {
                shadow_path, bytes, ..
            } => {
                let raw = if !bytes.is_empty() || shadow_path.as_os_str().is_empty() {
                    bytes.clone()
                } else {
                    SwiftSourceReader::read_bytes(shadow_path)?
                };
                String::from_utf8(raw)
                    .with_context(|| format!("decoding virtual Swift source {}", self.rel_path))
            }
        }
    }
}

/// Single canonical reader for `.swift` source files inside `direct_macos`.
///
/// Production callers inside `direct_macos` use [`Self::read_bytes`], [`Self::read_utf8`], or
/// [`Self::read_bytes_and_sha256_hex`], which enforce regular-file type checks, non-blocking FIFO
/// refusal, and the 64 MiB byte cap while resolving symlinks to regular files. Callers with an
/// explicit root boundary can additionally call [`Self::read_bytes_confined`] to refuse escaping
/// symlinks.
pub struct SwiftSourceReader;

impl SwiftSourceReader {
    /// Bounded non-blocking regular-file read of a Swift source file from disk.
    ///
    /// Delegates to [`xcloom_core::fs_safe::read_bounded_regular_bytes`] so FIFOs, directories,
    /// and oversized files (`> max_bytes`) fail closed without blocking. When `confine_root` is
    /// `Some(_)`, canonical targets outside that root also fail closed. When the leaf is a
    /// symlink (for example a shadow `.src` link or in-tree symlink), resolves its canonical
    /// target and re-verifies regular-file (and optional `confine_root`) invariants.
    fn read_bytes_and_metadata_with_limit(
        path: &Path,
        max_bytes: u64,
        confine_root: Option<&Path>,
    ) -> Result<(Vec<u8>, std::fs::Metadata)> {
        use xcloom_core::fs_safe::{read_bounded_regular_bytes_with_metadata, BoundedReadError};
        match read_bounded_regular_bytes_with_metadata(path, max_bytes, confine_root) {
            Ok(pair) => Ok(pair),
            Err(BoundedReadError::Symlink) => {
                let canon = std::fs::canonicalize(path).with_context(|| {
                    format!("resolving Swift source symlink {}", path.display())
                })?;
                read_bounded_regular_bytes_with_metadata(&canon, max_bytes, confine_root)
                    .map_err(|e| e.into_anyhow("Swift source", path, confine_root, None))
            }
            Err(err) => Err(err.into_anyhow("Swift source", path, confine_root, None)),
        }
    }

    pub fn read_bytes_with_limit(
        path: &Path,
        max_bytes: u64,
        confine_root: Option<&Path>,
    ) -> Result<Vec<u8>> {
        Self::read_bytes_and_metadata_with_limit(path, max_bytes, confine_root)
            .map(|(bytes, _)| bytes)
    }

    /// Bounded read of a Swift source file confined strictly inside `confine_root`.
    pub fn read_bytes_confined(path: &Path, confine_root: &Path) -> Result<Vec<u8>> {
        Self::read_bytes_with_limit(path, MAX_SWIFT_SOURCE_BYTES, Some(confine_root))
    }

    /// Bounded read of a Swift source file from disk.
    pub fn read_bytes(path: &Path) -> Result<Vec<u8>> {
        Self::read_bytes_with_limit(path, MAX_SWIFT_SOURCE_BYTES, None)
    }

    /// Bounded UTF-8 read of a Swift source file from disk.
    pub fn read_utf8(path: &Path) -> Result<String> {
        let bytes = Self::read_bytes(path)?;
        String::from_utf8(bytes)
            .with_context(|| format!("decoding UTF-8 Swift source {}", path.display()))
    }

    /// Bounded UTF-8 read returning `(source, metadata)` from the same verified open file
    /// descriptor so callers can record stat-hash entries without a second disk read.
    pub fn read_utf8_with_metadata(path: &Path) -> Result<(String, std::fs::Metadata)> {
        let (bytes, meta) =
            Self::read_bytes_and_metadata_with_limit(path, MAX_SWIFT_SOURCE_BYTES, None)?;
        let text = String::from_utf8(bytes)
            .with_context(|| format!("decoding UTF-8 Swift source {}", path.display()))?;
        Ok((text, meta))
    }

    /// Bounded read returning `(bytes, sha256_hex)` computed from the exact same buffer.
    pub fn read_bytes_and_sha256_hex(path: &Path) -> Result<(Vec<u8>, String)> {
        let bytes = Self::read_bytes(path)?;
        let digest = hex::encode(Sha256::digest(&bytes));
        Ok((bytes, digest))
    }

    /// Streaming bounded SHA-256 hex digest of a Swift source file without buffering the entire
    /// file into memory.
    pub fn sha256_file_hex(path: &Path) -> Result<String> {
        use std::io::Read;
        use xcloom_core::fs_safe::{open_bounded_regular_file, BoundedReadError};
        let (mut file, _) =
            match open_bounded_regular_file(path, Some(MAX_SWIFT_SOURCE_BYTES), None) {
                Ok(pair) => pair,
                Err(BoundedReadError::Symlink) => {
                    let canon = std::fs::canonicalize(path).with_context(|| {
                        format!("resolving Swift source symlink {}", path.display())
                    })?;
                    open_bounded_regular_file(&canon, Some(MAX_SWIFT_SOURCE_BYTES), None)
                        .map_err(|e| e.into_anyhow("Swift source", path, None, None))?
                }
                Err(err) => return Err(err.into_anyhow("Swift source", path, None, None)),
            };
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32 * 1024];
        let mut total = 0u64;
        loop {
            let n = file
                .read(&mut buf)
                .with_context(|| format!("reading Swift source {}", path.display()))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_SWIFT_SOURCE_BYTES {
                return Err(BoundedReadError::TooLarge {
                    observed: Some(total),
                    limit: MAX_SWIFT_SOURCE_BYTES,
                }
                .into_anyhow("Swift source", path, None, None));
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    }
}

// ---------------------------------------------------------------------------
// 2. Tool Version Identity, Action Kinds & ActionKeyBreakdown Types
// ---------------------------------------------------------------------------

/// Single canonical toolchain version identity formatter for [`ActionKeyBreakdown::tool_ver`].
pub(in crate::direct_macos) fn format_tool_ver(
    platform: ApplePlatform,
    sdk_version: &str,
    swift_version: &str,
    clang_version: &str,
    tc_domain: &[u8; 32],
) -> String {
    format!(
        "platform={};sdk={};swift={};clang={};tc={}",
        platform.as_str(),
        sdk_version.trim(),
        swift_version.trim(),
        clang_version.trim(),
        hex::encode(&tc_domain[..8]),
    )
}

/// Format [`ActionKeyBreakdown::tool_ver`] directly from a live [`MacosDirectToolchain`].
pub(in crate::direct_macos) fn format_tool_ver_from_tc(
    tc: &MacosDirectToolchain,
    tc_domain: &[u8; 32],
) -> String {
    format_tool_ver(
        tc.platform,
        &tc.sdk_version,
        &tc.swift_version,
        &tc.clang_version,
        tc_domain,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    ClangCompile,
    SwiftCompileDriver,
    SwiftFrontendEmitModule,
    SwiftFrontendCompile,
    SwiftHotPatch,
    Link,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolKind {
    Clang,
    Swiftc,
    SwiftFrontend,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionCacheOutcome {
    Hit,
    Miss,
    Planned,
}

fn default_planned_outcome() -> ActionCacheOutcome {
    ActionCacheOutcome::Planned
}

/// Structured per-action cache key breakdown emitted by pure action builders and consumed directly
/// by `xcloom cache-why` / `--explain-cache` for field-level miss attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionKeyBreakdown {
    pub action_id: String,
    pub target_name: String,
    pub kind: ActionKind,
    pub tool_ver: String,
    pub normalized_argv: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    pub source_inputs: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub upstream_abi: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcm_hash: Option<String>,
    pub digest: String,
    #[serde(default = "default_planned_outcome")]
    pub outcome: ActionCacheOutcome,
}

impl ActionKeyBreakdown {
    pub fn with_outcome(mut self, outcome: ActionCacheOutcome) -> Self {
        self.outcome = outcome;
        self
    }

    /// Compute a canonical worktree-independent digest over every structured field of this
    /// breakdown (used when no pre-existing legacy bucket key is provided).
    pub fn compute_structured_digest(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"xcloom-action-breakdown-v1\0");
        h.update(self.action_id.as_bytes());
        h.update(b"\0");
        h.update(format!("{:?}", self.kind).as_bytes());
        h.update(b"\0");
        h.update(self.tool_ver.as_bytes());
        h.update(b"\0");
        h.update((self.normalized_argv.len() as u64).to_le_bytes());
        for a in &self.normalized_argv {
            h.update(a.as_bytes());
            h.update(b"\0");
        }
        h.update((self.env.len() as u64).to_le_bytes());
        for (k, v) in &self.env {
            h.update(k.as_bytes());
            h.update(b"=");
            h.update(v.as_bytes());
            h.update(b"\0");
        }
        h.update((self.source_inputs.len() as u64).to_le_bytes());
        for (k, v) in &self.source_inputs {
            h.update(k.as_bytes());
            h.update(b"\0");
            h.update(v.as_bytes());
            h.update(b"\0");
        }
        h.update((self.upstream_abi.len() as u64).to_le_bytes());
        for (k, v) in &self.upstream_abi {
            h.update(k.as_bytes());
            h.update(b"\0");
            h.update(v.as_bytes());
            h.update(b"\0");
        }
        if let Some(ref pcm) = self.pcm_hash {
            h.update([1u8]);
            h.update(pcm.as_bytes());
            h.update(b"\0");
        } else {
            h.update([0u8]);
        }
        hex::encode(h.finalize())
    }
}

/// Pure host/toolchain facts gathered once at the I/O boundary before calling pure action builders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainFacts {
    pub platform: ApplePlatform,
    pub sdk_target: SdkTarget,
    pub developer_dir: PathBuf,
    pub sdk_path: PathBuf,
    pub sdk_version: String,
    pub toolchain_usr_dir: PathBuf,
    pub platform_dev_dir: PathBuf,
    pub swift_version: String,
    pub clang_version: String,
    pub tc_domain: [u8; 32],
    pub swift_concurrency_min_target: Option<String>,
    pub frontend_plugin_args: Vec<String>,
    pub session_file: Option<PathBuf>,
    pub has_swift_frontend: bool,
    pub has_tc_swift_plat_lib: bool,
    pub has_plat_private_frameworks: bool,
    pub has_plat_usr_lib: bool,
    pub has_xctest_swift_support: bool,
    pub has_swift_testing_framework: bool,
    pub testing_swift_flags: Vec<String>,
    pub test_framework_search_dirs: Vec<PathBuf>,
}

impl ToolchainFacts {
    /// Gather filesystem/toolchain existence facts once at the I/O boundary.
    pub(super) fn from_toolchain(
        tc: &MacosDirectToolchain,
        tc_domain: [u8; 32],
        session_file: Option<&Path>,
    ) -> Self {
        let sdk_target = tc.sdk_target();
        let plat_subdir = sdk_target.sdk_platform_name();
        let tc_swift_plat_lib = tc.toolchain_usr_dir.join("lib/swift").join(plat_subdir);
        let plat_pfw = tc.platform_dev_dir.join("Library/PrivateFrameworks");
        let plat_usr_lib = tc.platform_dev_dir.join("usr/lib");
        Self {
            platform: tc.platform,
            sdk_target,
            developer_dir: tc.developer_dir.clone(),
            sdk_path: tc.sdk_path.clone(),
            sdk_version: tc.sdk_version.clone(),
            toolchain_usr_dir: tc.toolchain_usr_dir.clone(),
            platform_dev_dir: tc.platform_dev_dir.clone(),
            swift_version: tc.swift_version.clone(),
            clang_version: tc.clang_version.clone(),
            tc_domain,
            swift_concurrency_min_target: tc
                .sdk_manifest
                .swift_compat_not_needed_starting_in
                .values()
                .chain(tc.sdk_manifest.swift_concurrency_min_target.iter())
                .max_by_key(|v| super::parse_os_version_strict(v).unwrap_or((0, 0, 0)))
                .cloned(),
            frontend_plugin_args: tc.frontend_plugin_args.clone(),
            session_file: session_file.filter(|p| p.is_file()).map(Path::to_path_buf),
            has_swift_frontend: tc.swift_frontend_bin.is_some(),
            has_tc_swift_plat_lib: tc_swift_plat_lib.is_dir(),
            has_plat_private_frameworks: plat_pfw.is_dir(),
            has_plat_usr_lib: plat_usr_lib.is_dir(),
            has_xctest_swift_support: plat_usr_lib.join("libXCTestSwiftSupport.dylib").is_file(),
            has_swift_testing_framework: tc
                .platform_dev_dir
                .join("Library/Frameworks/Testing.framework")
                .is_dir(),
            testing_swift_flags: testing_swift_flags(tc),
            test_framework_search_dirs: test_framework_search_dirs(tc),
        }
    }

    /// Worktree-independent toolchain version identity string for [`ActionKeyBreakdown::tool_ver`].
    pub fn tool_version_string(&self) -> String {
        format_tool_ver(
            self.platform,
            &self.sdk_version,
            &self.swift_version,
            &self.clang_version,
            &self.tc_domain,
        )
    }
}

/// Pure file-existence fact gathered at the I/O boundary so pure builders never call `.is_file()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileExistenceFact {
    pub path: PathBuf,
    pub exists: bool,
}

impl FileExistenceFact {
    pub fn probe(path: PathBuf) -> Self {
        let exists = path.is_file();
        Self { path, exists }
    }

    pub fn new(path: PathBuf, exists: bool) -> Self {
        Self { path, exists }
    }
}

// ---------------------------------------------------------------------------
// 3. Strictly Lexical, Precomputed Path Normalization (Zero I/O in Planners)
// ---------------------------------------------------------------------------

/// Input paths supplied once at the I/O boundary (or lexically in pure tests) to construct
/// [`NormalizationRoots`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NormalizationRootPaths<'a> {
    pub source_root: Option<&'a Path>,
    pub repo_root: Option<&'a Path>,
    pub work_root: Option<&'a Path>,
    pub cache_dir: Option<&'a Path>,
    pub global_cache_dir: Option<&'a Path>,
    pub mat_dir: Option<&'a Path>,
    pub shared_module_cache: Option<&'a Path>,
}

/// Precomputed root-alias table for worktree-independent cache-key and breakdown normalization.
///
/// Canonical aliases (including symlinked parents such as `/var` <-> `/private/var`) are resolved
/// ONCE at the I/O boundary via [`NormalizationRoots::from_roots`], or built purely with zero I/O
/// via [`NormalizationRoots::from_lexical_roots`]. Every normalization method on this type is
/// strictly lexical, path-boundary-aware, and zero-I/O.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NormalizationRoots {
    /// Longest-first aliases for `source_root` (`/^src`).
    source_aliases: Vec<String>,
    /// Longest-first aliases for `repo_root` (`/^repo`).
    repo_aliases: Vec<String>,
    /// Longest-first `(prefix, token)` table covering `$MAT`, `$WORK`, `$MODCACHE`, `$GCACHE`,
    /// `$CACHE`, `/^src`, and `/^repo`.
    breakdown_entries: Vec<(String, &'static str)>,
}

fn push_darwin_lexical_aliases(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return;
    }
    out.push(trimmed.to_string());
    if let Some(rest) = trimmed.strip_prefix("/private/var/") {
        out.push(format!("/var/{rest}"));
    } else if let Some(rest) = trimmed.strip_prefix("/var/") {
        out.push(format!("/private/var/{rest}"));
    } else if trimmed == "/private/var" {
        out.push("/var".to_string());
    } else if trimmed == "/var" {
        out.push("/private/var".to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("/private/tmp/") {
        out.push(format!("/tmp/{rest}"));
    } else if let Some(rest) = trimmed.strip_prefix("/tmp/") {
        out.push(format!("/private/tmp/{rest}"));
    } else if trimmed == "/private/tmp" {
        out.push("/tmp".to_string());
    } else if trimmed == "/tmp" {
        out.push("/private/tmp".to_string());
    }
}

fn collect_root_aliases(path: &Path, canonicalize_io: bool) -> Vec<String> {
    let mut out = Vec::new();
    let raw = path.display().to_string();
    push_darwin_lexical_aliases(&raw, &mut out);
    if canonicalize_io && let Ok(canon) = std::fs::canonicalize(path) {
        let canon_s = canon.display().to_string();
        push_darwin_lexical_aliases(&canon_s, &mut out);
    }
    out.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    out.dedup();
    out
}

impl NormalizationRoots {
    fn build(paths: NormalizationRootPaths<'_>, canonicalize_io: bool) -> Self {
        let source_aliases = paths
            .source_root
            .map(|p| collect_root_aliases(p, canonicalize_io))
            .unwrap_or_default();
        let repo_aliases = paths
            .repo_root
            .map(|p| collect_root_aliases(p, canonicalize_io))
            .unwrap_or_default();

        // Priority rank breaks ties when two roots share an exact path (e.g. `source_root ==
        // repo_root` resolves to `/^src`).
        let mut ranked: Vec<(String, u8, &'static str)> = Vec::new();
        let mut add_aliases = |aliases: &[String], prio: u8, tok: &'static str| {
            for a in aliases {
                ranked.push((a.clone(), prio, tok));
            }
        };
        if let Some(p) = paths.mat_dir {
            add_aliases(&collect_root_aliases(p, canonicalize_io), 0, "$MAT");
        }
        if let Some(p) = paths.work_root {
            add_aliases(&collect_root_aliases(p, canonicalize_io), 1, "$WORK");
        }
        if let Some(p) = paths.shared_module_cache {
            add_aliases(&collect_root_aliases(p, canonicalize_io), 2, "$MODCACHE");
        }
        if let Some(p) = paths.global_cache_dir {
            add_aliases(&collect_root_aliases(p, canonicalize_io), 3, "$GCACHE");
        }
        if let Some(p) = paths.cache_dir {
            add_aliases(&collect_root_aliases(p, canonicalize_io), 4, "$CACHE");
        }
        add_aliases(&source_aliases, 5, "/^src");
        add_aliases(&repo_aliases, 6, "/^repo");

        ranked.sort_by(|a, b| {
            b.0.len()
                .cmp(&a.0.len())
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.0.cmp(&b.0))
        });
        let mut breakdown_entries: Vec<(String, &'static str)> = Vec::with_capacity(ranked.len());
        for (prefix, _, tok) in ranked {
            if !breakdown_entries.iter().any(|(p, _)| p == &prefix) {
                breakdown_entries.push((prefix, tok));
            }
        }
        Self {
            source_aliases,
            repo_aliases,
            breakdown_entries,
        }
    }

    /// Construct at the I/O boundary, precomputing canonicalized aliases once (so downstream
    /// normalization never touches the filesystem).
    pub fn from_roots(paths: NormalizationRootPaths<'_>) -> Self {
        Self::build(paths, true)
    }

    /// Construct purely with zero filesystem I/O (suitable for pure builders and unit tests).
    pub fn from_lexical_roots(paths: NormalizationRootPaths<'_>) -> Self {
        Self::build(paths, false)
    }

    /// Convenience I/O-boundary constructor for cache-key normalization (`source_root` + optional
    /// `repo_root`).
    pub fn for_cache_key(source_root: &Path, repo_root: Option<&Path>) -> Self {
        Self::from_roots(NormalizationRootPaths {
            source_root: Some(source_root),
            repo_root,
            ..Default::default()
        })
    }

    /// Convenience zero-I/O constructor for cache-key normalization (`source_root` + optional
    /// `repo_root`).
    pub fn for_cache_key_lexical(source_root: &Path, repo_root: Option<&Path>) -> Self {
        Self::from_lexical_roots(NormalizationRootPaths {
            source_root: Some(source_root),
            repo_root,
            ..Default::default()
        })
    }

    /// Purely register an additional alias for `source_root` (`/^src`) without touching disk.
    pub fn with_source_alias(mut self, alias: impl Into<String>) -> Self {
        let mut extra = Vec::new();
        push_darwin_lexical_aliases(&alias.into(), &mut extra);
        for a in extra {
            if !self.source_aliases.contains(&a) {
                self.source_aliases.push(a.clone());
            }
            if !self.breakdown_entries.iter().any(|(p, _)| p == &a) {
                self.breakdown_entries.push((a, "/^src"));
            }
        }
        self.source_aliases
            .sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        self.breakdown_entries
            .sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        self
    }

    /// Pure zero-I/O cache-key argument normalization matching `normalize_cache_key_arg_with_roots`
    /// without calling `fs::canonicalize`.
    pub fn normalize_cache_key_arg(&self, arg: &str) -> String {
        normalize_cache_key_arg_with_root_aliases(arg, &self.source_aliases, &self.repo_aliases)
    }

    /// Pure zero-I/O breakdown argument normalization: applies longest-prefix path-boundary-aware
    /// replacement across all configured roots, then falls back to lexical external worktree path
    /// scrubbing (`/direct-build/`, `/SourcePackages/checkouts/`, `/SourcePackages/artifacts/`).
    pub fn normalize_breakdown_arg(&self, arg: &str) -> String {
        let mut out = arg.to_string();
        let mut replaced_any = false;
        for (prefix, tok) in &self.breakdown_entries {
            if let Some(next) = replace_path_prefix_lexically(&out, prefix, tok) {
                out = next;
                replaced_any = true;
            }
        }
        if !replaced_any {
            return normalize_worktree_external_arg_lexically(&out);
        }
        out
    }
}

/// Normalize one argv token for [`ActionKeyBreakdown::normalized_argv`] so identical builds at
/// `/tmp/wt-a` and `/tmp/wt-b` emit byte-for-byte identical normalized argument vectors (zero I/O).
pub fn normalize_breakdown_arg(arg: &str, roots: &NormalizationRoots) -> String {
    roots.normalize_breakdown_arg(arg)
}

pub fn normalize_breakdown_argv(args: &[String], roots: &NormalizationRoots) -> Vec<String> {
    let vfs_norm = super::variant::normalize_xcloom_vfsoverlay_argv(args);
    vfs_norm
        .iter()
        .map(|a| roots.normalize_breakdown_arg(a))
        .collect()
}

// ---------------------------------------------------------------------------
// 4. Explicit-Module Swift Argv Rewriting
// ---------------------------------------------------------------------------

/// Live runtime helper: rewrites a single Swift invocation using [`PreparedExplicitModules`] when
/// `XCLOOM_DIRECT_EXPLICIT_MODULES=1` is enabled.
pub(in crate::direct_macos) fn plan_dynamic_swift_argv_for_prepared(
    tool: ToolKind,
    static_argv: Vec<String>,
    prep: &PreparedExplicitModules,
) -> Vec<String> {
    match tool {
        ToolKind::SwiftFrontend => apply_explicit_modules_to_frontend_args(
            &static_argv,
            &prep.frontend_args,
            prep.bridging_pch_path.as_deref(),
        ),
        ToolKind::Swiftc => apply_explicit_modules_to_driver_args(
            &static_argv,
            &prep.driver_args(),
            prep.bridging_pch_path.as_deref(),
        ),
        ToolKind::Clang => static_argv,
    }
}
