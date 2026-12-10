//! First-class 3D build variant identity (`BuildVariant` / `BuildVariantId`), work-directory
//! partitioning and deterministic discovery, and `-vfsoverlay` flag helpers.
//!
//! `BuildVariant` tracks the three independent dimensions that change build outputs without
//! altering user source files on disk:
//! 1. `source_tags`: line-preserving SwiftUI source-location tags applied via `-vfsoverlay`
//! 2. `hot_ready`: `-enable-implicit-dynamic` + `-Wl,-interposable` dynamic-replacement build
//! 3. `dev_layout`: [`DevLayout::SingleBinary`] (default for plain `build` and current single-binary
//!    `preview`) vs [`DevLayout::TwoLayer`] (reserved for two-layer `.dev` split-layout builds)
//!
//! Plain builds (`!source_tags && !hot_ready && dev_layout == SingleBinary`) keep
//! `<dd_dir>/direct-build` for full backwards compatibility. Non-plain variants isolate mutable
//! worktrees, receipts, `hot-index.json`, and `-incremental` state under
//! `<dd_dir>/direct-build/variants/<short16>` while sharing content-addressed per-file `.o` CAS
//! across variants whenever inputs and flags match.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};

/// Monotonic schema version for the ordered Swift source transform pipeline.
/// Only hashed into [`BuildVariantId`] when at least one source transform is enabled so bumping
/// this constant never invalidates plain or untagged builds.
pub const TRANSFORM_PIPELINE_VERSION: u32 = 1;

/// Cache subdirectory holding XCLoom-managed `-vfsoverlay` YAML files.
pub const XCLOOM_VFS_OVERLAYS_DIR_NAME: &str = "vfs-overlays";

/// Constant sentinel replacing XCLoom-managed `-vfsoverlay` paths during per-file `.o`
/// cache-key and action-breakdown normalization so XCLoom's overlay path never invalidates
/// unmodified sibling `.o`s while user-supplied `-vfsoverlay` flags stay verbatim.
pub const VFSOVERLAY_CACHE_KEY_SENTINEL: &str = "@vfsoverlay";

/// Ordered source transforms applied virtually via `-vfsoverlay (use-external-names: false)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceTransformKind {
    /// Line-preserving SwiftUI `var body: some View` `XCLoomSourceTag` tagging for `.dev` preview
    /// and Circle & Pin.
    SourceTags,
}

impl SourceTransformKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SourceTags => "source_tags",
        }
    }
}

/// Build artifact layout dimension of [`BuildVariant`].
///
/// Current single-binary `xcloom build`, `xcloom dev`, and `xcloom preview` all use
/// [`DevLayout::SingleBinary`] so `xcloom build` -> `xcloom preview --no-live --no-source-tags`
/// reuses the same `variant_id`, build receipt, and hybrid-delegation cache.
/// [`DevLayout::TwoLayer`] is reserved for two-layer `.dev` builds that change linked outputs.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum DevLayout {
    #[default]
    SingleBinary,
    TwoLayer,
}

impl DevLayout {
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::SingleBinary => 0,
            Self::TwoLayer => 1,
        }
    }

    pub const fn is_single_binary(self) -> bool {
        matches!(self, Self::SingleBinary)
    }
}

/// Canonical 3D build variant configuration (`source_tags`, `hot_ready`, `dev_layout`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BuildVariant {
    #[serde(default)]
    pub source_tags: bool,
    #[serde(default)]
    pub hot_ready: bool,
    #[serde(default)]
    pub dev_layout: DevLayout,
}

impl BuildVariant {
    /// Plain production/default build (all three variant dimensions at default).
    pub const fn plain() -> Self {
        Self {
            source_tags: false,
            hot_ready: false,
            dev_layout: DevLayout::SingleBinary,
        }
    }

    /// Standard hot-reload build (`hot_ready = true`, no source tags, single-binary layout).
    pub const fn hot_ready_only() -> Self {
        Self {
            source_tags: false,
            hot_ready: true,
            dev_layout: DevLayout::SingleBinary,
        }
    }

    /// Preview `.dev` build with optional live hot-reload and source-tags transforms.
    ///
    /// Uses [`DevLayout::SingleBinary`] so untagged static preview shares cache identity with
    /// plain `xcloom build`.
    pub const fn preview(hot_ready: bool, source_tags: bool) -> Self {
        Self {
            source_tags,
            hot_ready,
            dev_layout: DevLayout::SingleBinary,
        }
    }

    pub const fn is_plain(&self) -> bool {
        !self.source_tags && !self.hot_ready && self.dev_layout.is_single_binary()
    }

    /// Ordered pure source transforms enabled by this variant.
    pub fn enabled_transforms(&self) -> Vec<SourceTransformKind> {
        let mut passes = Vec::new();
        if self.source_tags {
            passes.push(SourceTransformKind::SourceTags);
        }
        passes
    }

    /// Deterministic SHA-256 identity hashing `(enabled_transforms, [TRANSFORM_PIPELINE_VERSION
    /// when transforms are enabled], hot_ready, dev_layout)`.
    pub fn id(&self) -> BuildVariantId {
        self.id_with_pipeline_version(TRANSFORM_PIPELINE_VERSION)
    }

    fn id_with_pipeline_version(&self, pipeline_version: u32) -> BuildVariantId {
        let transforms = self.enabled_transforms();
        let mut h = Sha256::new();
        h.update(b"xcloom-build-variant-v2\0");
        if !transforms.is_empty() {
            h.update(pipeline_version.to_le_bytes());
        }
        h.update((transforms.len() as u64).to_le_bytes());
        for t in &transforms {
            h.update(t.as_str().as_bytes());
            h.update(b"\0");
        }
        h.update([u8::from(self.hot_ready), self.dev_layout.as_u8()]);
        BuildVariantId(hex::encode(h.finalize()))
    }
}

/// Content-addressed 64-char hex identifier for a [`BuildVariant`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BuildVariantId(String);

impl BuildVariantId {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// 16-hex-char directory-safe prefix for `<dd_dir>/direct-build/variants/<short16>`.
    pub fn short_hex(&self) -> &str {
        let end = self.0.len().min(16);
        &self.0[..end]
    }
}

impl fmt::Display for BuildVariantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Resolve the Direct Engine work directory inside `dd_dir` for `variant`.
///
/// Plain builds continue to use `<dd_dir>/direct-build`. Non-plain variants use
/// `<dd_dir>/direct-build/variants/<short16>`, isolating `Products/`, `targets/`, `state/`,
/// `hot-index.json`, `swift-inc/`, and build receipts without creating whole-repo mirrors.
pub fn direct_build_work_dir(dd_dir: &Path, variant: &BuildVariant) -> PathBuf {
    let base = dd_dir.join("direct-build");
    if variant.is_plain() {
        base
    } else {
        base.join("variants").join(variant.id().short_hex())
    }
}

/// Canonical single-binary variants checked in deterministic priority order during work-dir
/// discovery (no mtime heuristics).
pub const CANONICAL_DISCOVERY_VARIANTS: [BuildVariant; 4] = [
    BuildVariant {
        source_tags: true,
        hot_ready: true,
        dev_layout: DevLayout::SingleBinary,
    },
    BuildVariant {
        source_tags: false,
        hot_ready: true,
        dev_layout: DevLayout::SingleBinary,
    },
    BuildVariant {
        source_tags: true,
        hot_ready: false,
        dev_layout: DevLayout::SingleBinary,
    },
    BuildVariant {
        source_tags: false,
        hot_ready: false,
        dev_layout: DevLayout::SingleBinary,
    },
];

/// Return candidate Direct Engine work directories under `dd_dir` in deterministic priority order:
/// - `prefer_hot_variants = true` (`xcloom hot`, `xcloom dev`, Canvas): checks hot-ready variants
///   first, then other variants, then plain `direct-build`.
/// - `prefer_hot_variants = false` (BSP / `sourcekit-lsp`): checks plain `direct-build` first,
///   then active variant directories.
pub fn candidate_direct_work_dirs(dd_dir: &Path, prefer_hot_variants: bool) -> Vec<PathBuf> {
    let mut out = Vec::with_capacity(6);
    if !prefer_hot_variants {
        out.push(direct_build_work_dir(dd_dir, &BuildVariant::plain()));
    }
    for v in CANONICAL_DISCOVERY_VARIANTS {
        let dir = direct_build_work_dir(dd_dir, &v);
        if !out.contains(&dir) {
            out.push(dir);
        }
    }
    let variants_root = dd_dir.join("direct-build").join("variants");
    if let Ok(rd) = std::fs::read_dir(&variants_root) {
        let mut extras: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
            .map(|e| e.path())
            .collect();
        extras.sort();
        for p in extras {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// Normalize a platform name or alias (`"iphonesimulator"`, `"sim"`, `"iphoneos"`, `"macosx"`,
/// etc.) to the canonical Direct Engine platform slug stored in `hot-index.json`.
fn normalize_hot_platform_slug(raw: &str) -> &str {
    match raw.trim() {
        s if s.eq_ignore_ascii_case("ios-simulator")
            || s.eq_ignore_ascii_case("iphonesimulator")
            || s.eq_ignore_ascii_case("simulator")
            || s.eq_ignore_ascii_case("sim") =>
        {
            "ios-simulator"
        }
        s if s.eq_ignore_ascii_case("ios")
            || s.eq_ignore_ascii_case("iphoneos")
            || s.eq_ignore_ascii_case("device") =>
        {
            "ios"
        }
        s if s.eq_ignore_ascii_case("macos")
            || s.eq_ignore_ascii_case("macosx")
            || s.eq_ignore_ascii_case("mac") =>
        {
            "macos"
        }
        s if s.eq_ignore_ascii_case("watchos") || s.eq_ignore_ascii_case("watch") => "watchos",
        s if s.eq_ignore_ascii_case("tvos") || s.eq_ignore_ascii_case("tv") => "tvos",
        s if s.eq_ignore_ascii_case("visionos") || s.eq_ignore_ascii_case("xros") => "visionos",
        other => other,
    }
}

/// Returns `true` when `index` contains at least one target matching `requested_platform` (or,
/// when `index.targets` is empty, `index.default_platform` matches `requested_platform`).
pub fn hot_index_matches_platform(index: &super::DirectHotIndex, requested_platform: &str) -> bool {
    let want = normalize_hot_platform_slug(requested_platform);
    if want.is_empty() {
        return true;
    }
    if !index.targets.is_empty() {
        return index
            .targets
            .iter()
            .any(|t| normalize_hot_platform_slug(&t.platform).eq_ignore_ascii_case(want));
    }
    normalize_hot_platform_slug(&index.default_platform).eq_ignore_ascii_case(want)
}

fn read_hot_index_bounded(work_dir: &Path) -> Option<super::DirectHotIndex> {
    let idx_path = work_dir.join("hot-index.json");
    super::hot::read_hot_index_json_confined(&idx_path, Some(work_dir)).ok()
}

/// Discover the active Direct Engine work directory holding `hot-index.json` under `dd_dir`,
/// avoiding cross-variant and cross-platform shadowing:
/// 1. When `preferred_variant` is given (e.g. from `xcloom dev`'s own initial build or an active
///    `.xcloom/hot-session.json`), prefer its work directory if it has a `hot-index.json` matching
///    `requested_platform` (when supplied).
/// 2. Otherwise search `candidate_direct_work_dirs(dd_dir, true)` for the first directory whose
///    `hot-index.json` matches `requested_platform`.
/// 3. If zero candidates match `requested_platform` (or `requested_platform` is `None`), fall back
///    to the first candidate that has any `hot-index.json` (preserving clear downstream
///    platform-mismatch diagnostics), else plain `<dd_dir>/direct-build`.
pub fn discover_direct_hot_work_dir_for_platform(
    dd_dir: &Path,
    preferred_variant: Option<&BuildVariant>,
    requested_platform: Option<&str>,
) -> PathBuf {
    let req_plat = requested_platform.map(str::trim).filter(|s| !s.is_empty());

    if let Some(variant) = preferred_variant {
        let pref_dir = direct_build_work_dir(dd_dir, variant);
        if pref_dir.join("hot-index.json").is_file() {
            match req_plat {
                None => return pref_dir,
                Some(plat) => {
                    if read_hot_index_bounded(&pref_dir)
                        .is_some_and(|idx| hot_index_matches_platform(&idx, plat))
                    {
                        return pref_dir;
                    }
                }
            }
        }
    }

    let candidates = candidate_direct_work_dirs(dd_dir, true);
    if let Some(plat) = req_plat {
        for cand in &candidates {
            if read_hot_index_bounded(cand)
                .is_some_and(|idx| hot_index_matches_platform(&idx, plat))
            {
                return cand.clone();
            }
        }
    }
    for cand in candidates {
        if cand.join("hot-index.json").is_file() {
            return cand;
        }
    }
    direct_build_work_dir(dd_dir, &BuildVariant::plain())
}

/// Discover the active Direct Engine work directory under `dd_dir` matching `has_artifacts`
/// (deterministic priority order, zero mtime comparisons), falling back to plain
/// `<dd_dir>/direct-build` when no candidate holds artifacts yet.
pub fn discover_direct_work_dir<F>(
    dd_dir: &Path,
    prefer_hot_variants: bool,
    mut has_artifacts: F,
) -> PathBuf
where
    F: FnMut(&Path) -> bool,
{
    for cand in candidate_direct_work_dirs(dd_dir, prefer_hot_variants) {
        if has_artifacts(&cand) {
            return cand;
        }
    }
    direct_build_work_dir(dd_dir, &BuildVariant::plain())
}

fn is_lower_ascii_hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns `true` when `raw_path` refers to an XCLoom-managed `-vfsoverlay` YAML stored under
/// `<cache>/vfs-overlays/<64hex | 32hex | scope16-variant16>.yaml` (or already normalized to
/// [`VFSOVERLAY_CACHE_KEY_SENTINEL`]).
///
/// User-supplied `-vfsoverlay` flags from `OTHER_SWIFT_FLAGS` (even inside a repo directory named
/// `vfs-overlays/`) return `false` so cache keys, explicit-module scans, and BSP options never
/// drop or collapse user overlays.
pub fn is_xcloom_managed_vfsoverlay_path(raw_path: &str) -> bool {
    let trimmed = raw_path.trim().trim_matches('"').trim_matches('\'');
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == VFSOVERLAY_CACHE_KEY_SENTINEL {
        return true;
    }
    let p = Path::new(trimmed);
    let has_yaml_ext = p
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("yaml"));
    let parent_is_vfs_overlays = p
        .parent()
        .and_then(|par| par.file_name())
        .and_then(|n| n.to_str())
        == Some(XCLOOM_VFS_OVERLAYS_DIR_NAME);
    if !has_yaml_ext || !parent_is_vfs_overlays {
        return false;
    }
    let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let is_digest_stem = (stem.len() == 64 || stem.len() == 32) && is_lower_ascii_hex(stem);
    let is_stable_scope_variant_stem = stem.len() == 33
        && stem.as_bytes()[16] == b'-'
        && is_lower_ascii_hex(&stem[..16])
        && is_lower_ascii_hex(&stem[17..]);
    is_digest_stem || is_stable_scope_variant_stem
}

/// Normalize ONLY XCLoom-managed `-vfsoverlay` / `-ivfsoverlay` argument pairs or attached flags
/// (pointing into `<cache>/vfs-overlays/`) to [`VFSOVERLAY_CACHE_KEY_SENTINEL`].
///
/// User-supplied `-vfsoverlay` flags remain verbatim so user overlays still participate in cache
/// keys.
pub fn normalize_xcloom_vfsoverlay_argv(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-Xfrontend"
            && args.get(i + 1).map(String::as_str) == Some("-vfsoverlay")
            && args.get(i + 2).map(String::as_str) == Some("-Xfrontend")
            && let Some(val) = args.get(i + 3)
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            out.push("-Xfrontend".to_string());
            out.push("-vfsoverlay".to_string());
            out.push("-Xfrontend".to_string());
            out.push(VFSOVERLAY_CACHE_KEY_SENTINEL.to_string());
            i += 4;
            continue;
        }
        if a == "-Xfrontend"
            && let Some(next) = args.get(i + 1)
            && let Some(val) = next.strip_prefix("-vfsoverlay=")
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            out.push("-Xfrontend".to_string());
            out.push(format!("-vfsoverlay={VFSOVERLAY_CACHE_KEY_SENTINEL}"));
            i += 2;
            continue;
        }
        if a == "-Xcc"
            && args.get(i + 1).map(String::as_str) == Some("-ivfsoverlay")
            && args.get(i + 2).map(String::as_str) == Some("-Xcc")
            && let Some(val) = args.get(i + 3)
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            out.push("-Xcc".to_string());
            out.push("-ivfsoverlay".to_string());
            out.push("-Xcc".to_string());
            out.push(VFSOVERLAY_CACHE_KEY_SENTINEL.to_string());
            i += 4;
            continue;
        }
        if a == "-Xcc"
            && let Some(next) = args.get(i + 1)
            && let Some(val) = next.strip_prefix("-ivfsoverlay=")
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            out.push("-Xcc".to_string());
            out.push(format!("-ivfsoverlay={VFSOVERLAY_CACHE_KEY_SENTINEL}"));
            i += 2;
            continue;
        }
        if a == "-Xcc"
            && let Some(next) = args.get(i + 1)
            && let Some(val) = next.strip_prefix("-ivfsoverlay")
            && !val.is_empty()
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            out.push("-Xcc".to_string());
            out.push(format!("-ivfsoverlay{VFSOVERLAY_CACHE_KEY_SENTINEL}"));
            i += 2;
            continue;
        }
        if matches!(a, "-vfsoverlay" | "-ivfsoverlay")
            && let Some(val) = args.get(i + 1)
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            out.push(args[i].clone());
            out.push(VFSOVERLAY_CACHE_KEY_SENTINEL.to_string());
            i += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix("-vfsoverlay=")
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            out.push(format!("-vfsoverlay={VFSOVERLAY_CACHE_KEY_SENTINEL}"));
            i += 1;
            continue;
        }
        if let Some(val) = a.strip_prefix("-ivfsoverlay=")
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            out.push(format!("-ivfsoverlay={VFSOVERLAY_CACHE_KEY_SENTINEL}"));
            i += 1;
            continue;
        }
        if let Some(rest) = a.strip_prefix("-ivfsoverlay")
            && !rest.is_empty()
            && is_xcloom_managed_vfsoverlay_path(rest)
        {
            out.push(format!("-ivfsoverlay{VFSOVERLAY_CACHE_KEY_SENTINEL}"));
            i += 1;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

/// Remove ONLY XCLoom-managed `-vfsoverlay` / `-ivfsoverlay` flags (pointing into
/// `<cache>/vfs-overlays/`) from `args`, preserving any user-supplied `-vfsoverlay` flags verbatim.
///
/// Used when building explicit-module scan / node keys so SDK `.swiftmodule` and Clang `.pcm`
/// caches stay shared across variants without clobbering user overlays.
pub fn strip_xcloom_vfsoverlay_argv(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-Xfrontend"
            && args.get(i + 1).map(String::as_str) == Some("-vfsoverlay")
            && args.get(i + 2).map(String::as_str) == Some("-Xfrontend")
            && let Some(val) = args.get(i + 3)
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            i += 4;
            continue;
        }
        if a == "-Xfrontend"
            && let Some(next) = args.get(i + 1)
            && let Some(val) = next.strip_prefix("-vfsoverlay=")
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            i += 2;
            continue;
        }
        if a == "-Xcc"
            && args.get(i + 1).map(String::as_str) == Some("-ivfsoverlay")
            && args.get(i + 2).map(String::as_str) == Some("-Xcc")
            && let Some(val) = args.get(i + 3)
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            i += 4;
            continue;
        }
        if a == "-Xcc"
            && let Some(next) = args.get(i + 1)
            && let Some(val) = next
                .strip_prefix("-ivfsoverlay=")
                .or_else(|| next.strip_prefix("-ivfsoverlay").filter(|s| !s.is_empty()))
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            i += 2;
            continue;
        }
        if matches!(a, "-vfsoverlay" | "-ivfsoverlay")
            && let Some(val) = args.get(i + 1)
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            i += 2;
            continue;
        }
        if let Some(val) = a
            .strip_prefix("-vfsoverlay=")
            .or_else(|| a.strip_prefix("-ivfsoverlay="))
            .or_else(|| a.strip_prefix("-ivfsoverlay").filter(|s| !s.is_empty()))
            && is_xcloom_managed_vfsoverlay_path(val)
        {
            i += 1;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

/// Remove every `-vfsoverlay` / `-ivfsoverlay` argument pair, attached form, or truncated trailing
/// `-Xfrontend -vfsoverlay [-Xfrontend]` / `-Xcc -ivfsoverlay [-Xcc]` sequence from `args`.
///
/// Used defensively when assembling `sourcekit-lsp` BSP options (`bsp/options.rs`) for both Swift
/// and Clang compilation flags so the editor always sees real repository paths.
pub fn strip_vfsoverlay_argv(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-Xfrontend" && args.get(i + 1).map(String::as_str) == Some("-vfsoverlay") {
            if args.get(i + 2).map(String::as_str) == Some("-Xfrontend") {
                i += if i + 3 < args.len() { 4 } else { 3 };
            } else {
                i += 2;
            }
            continue;
        }
        if a == "-Xfrontend"
            && args
                .get(i + 1)
                .is_some_and(|next| next.starts_with("-vfsoverlay="))
        {
            i += 2;
            continue;
        }
        if a == "-Xcc" && args.get(i + 1).map(String::as_str) == Some("-ivfsoverlay") {
            if args.get(i + 2).map(String::as_str) == Some("-Xcc") {
                i += if i + 3 < args.len() { 4 } else { 3 };
            } else {
                i += 2;
            }
            continue;
        }
        if a == "-Xcc"
            && args
                .get(i + 1)
                .is_some_and(|next| next.starts_with("-ivfsoverlay"))
        {
            i += 2;
            continue;
        }
        if matches!(a, "-vfsoverlay" | "-ivfsoverlay") {
            i += if i + 1 < args.len() { 2 } else { 1 };
            continue;
        }
        if a.starts_with("-vfsoverlay=") || a.starts_with("-ivfsoverlay") {
            i += 1;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

/// Attach `-vfsoverlay <path>` to an executor invocation (`swift-frontend` or `swiftc`).
/// Never call this on `base_flags` (which feed BSP / `sourcekit-lsp`).
pub(super) fn append_vfsoverlay_args(args: &mut Vec<String>, overlay_path: Option<&Path>) {
    if let Some(p) = overlay_path {
        args.push("-vfsoverlay".to_string());
        args.push(p.display().to_string());
    }
}

/// Returns `true` if `args` contains any `-vfsoverlay` or `-ivfsoverlay` token.
pub fn contains_vfsoverlay_arg(args: &[String]) -> bool {
    args.iter().any(|a| {
        a == "-vfsoverlay"
            || a.starts_with("-vfsoverlay=")
            || a == "-ivfsoverlay"
            || a.starts_with("-ivfsoverlay")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn build_variant_id_distinguishes_all_eight_3d_combinations_and_keeps_plain_version_invariant()
    {
        let mut ids = BTreeSet::new();
        for source_tags in [false, true] {
            for hot_ready in [false, true] {
                for dev_layout in [DevLayout::SingleBinary, DevLayout::TwoLayer] {
                    let v = BuildVariant {
                        source_tags,
                        hot_ready,
                        dev_layout,
                    };
                    let id = v.id();
                    assert_eq!(id.as_str().len(), 64);
                    assert_eq!(id.short_hex().len(), 16);
                    assert!(
                        ids.insert(id.clone()),
                        "duplicate BuildVariantId for {v:?}: {id}"
                    );
                }
            }
        }
        assert_eq!(ids.len(), 8);

        // Current single-binary preview without live/source-tags shares identity with plain build.
        assert_eq!(BuildVariant::preview(false, false), BuildVariant::plain());
        assert_eq!(
            BuildVariant::preview(true, false),
            BuildVariant::hot_ready_only()
        );

        // TRANSFORM_PIPELINE_VERSION only affects variants with enabled source transforms.
        assert_eq!(
            BuildVariant::plain().id_with_pipeline_version(1),
            BuildVariant::plain().id_with_pipeline_version(99)
        );
        assert_eq!(
            BuildVariant::hot_ready_only().id_with_pipeline_version(1),
            BuildVariant::hot_ready_only().id_with_pipeline_version(99)
        );
        assert_ne!(
            BuildVariant::preview(true, true).id_with_pipeline_version(1),
            BuildVariant::preview(true, true).id_with_pipeline_version(99)
        );
    }

    #[test]
    fn direct_build_work_dir_preserves_plain_and_discovers_variants_deterministically() {
        let td = tempfile::tempdir().unwrap();
        let dd = td.path();
        let plain = BuildVariant::plain();
        assert_eq!(direct_build_work_dir(dd, &plain), dd.join("direct-build"));

        let hot = BuildVariant::hot_ready_only();
        let hot_dir = direct_build_work_dir(dd, &hot);
        assert_eq!(
            hot_dir,
            dd.join("direct-build")
                .join("variants")
                .join(hot.id().short_hex())
        );

        let tagged = BuildVariant::preview(true, true);
        let tagged_dir = direct_build_work_dir(dd, &tagged);
        assert_ne!(hot_dir, tagged_dir);

        // When no artifacts exist yet, discovery falls back to plain direct-build.
        assert_eq!(
            discover_direct_work_dir(dd, true, |d| d.join("hot-index.json").is_file()),
            dd.join("direct-build")
        );

        // With both plain and hot_ready present, prefer_hot_variants=true selects hot_ready,
        // while prefer_hot_variants=false (BSP) selects plain.
        std::fs::create_dir_all(dd.join("direct-build")).unwrap();
        std::fs::write(dd.join("direct-build/hot-index.json"), b"{}").unwrap();
        std::fs::create_dir_all(&hot_dir).unwrap();
        std::fs::write(hot_dir.join("hot-index.json"), b"{}").unwrap();
        assert_eq!(
            discover_direct_work_dir(dd, true, |d| d.join("hot-index.json").is_file()),
            hot_dir
        );
        assert_eq!(
            discover_direct_work_dir(dd, false, |d| d.join("hot-index.json").is_file()),
            dd.join("direct-build")
        );

        // If only a variant dir exists (no plain index), BSP discovery still finds it.
        std::fs::remove_file(dd.join("direct-build/hot-index.json")).unwrap();
        assert_eq!(
            discover_direct_work_dir(dd, false, |d| d.join("hot-index.json").is_file()),
            hot_dir
        );
    }

    #[test]
    fn xcloom_vfsoverlay_normalization_preserves_user_overlays_and_strip_handles_truncated_tails() {
        let user_overlay = "/repo/config/custom-overlay.yaml";
        let user_overlay_same_dir = "/repo/vfs-overlays/custom-overlay.yaml";
        let ov_a = "/cache/vfs-overlays/0123456789abcdef-fedcba9876543210.yaml";
        let ov_b = "/cache/vfs-overlays/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.yaml";
        let ov_c =
            "/cache/vfs-overlays/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.yaml";
        let ov_d = "/cache/vfs-overlays/1111111111111111-2222222222222222.yaml";
        let ov_e = "/cache/vfs-overlays/cccccccccccccccccccccccccccccccc.yaml";

        assert!(is_xcloom_managed_vfsoverlay_path(ov_a));
        assert!(is_xcloom_managed_vfsoverlay_path(ov_b));
        assert!(is_xcloom_managed_vfsoverlay_path(ov_c));
        assert!(!is_xcloom_managed_vfsoverlay_path(user_overlay));
        assert!(!is_xcloom_managed_vfsoverlay_path(user_overlay_same_dir));

        let raw = vec![
            "-Onone".to_string(),
            "-vfsoverlay".to_string(),
            ov_a.to_string(),
            "-vfsoverlay".to_string(),
            user_overlay.to_string(),
            "-vfsoverlay".to_string(),
            user_overlay_same_dir.to_string(),
            "-Xfrontend".to_string(),
            "-vfsoverlay".to_string(),
            "-Xfrontend".to_string(),
            ov_b.to_string(),
            format!("-vfsoverlay={ov_c}"),
            format!("-vfsoverlay={user_overlay}"),
            "-ivfsoverlay".to_string(),
            ov_d.to_string(),
            "-Xcc".to_string(),
            "-ivfsoverlay".to_string(),
            "-Xcc".to_string(),
            ov_e.to_string(),
            "-D".to_string(),
            "DEBUG".to_string(),
        ];
        let raw2: Vec<String> = raw
            .iter()
            .map(|s| {
                s.replace("0123456789abcdef", "9999999999999999").replace(
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "dddddddddddddddddddddddddddddddd",
                )
            })
            .collect();

        let norm1 = normalize_xcloom_vfsoverlay_argv(&raw);
        let norm2 = normalize_xcloom_vfsoverlay_argv(&raw2);
        assert_eq!(norm1, norm2);
        assert!(!norm1.iter().any(|a| a.contains("0123456789abcdef")));
        assert!(norm1.contains(&VFSOVERLAY_CACHE_KEY_SENTINEL.to_string()));
        // User-supplied overlay flags (including one inside a `vfs-overlays/` dir) stay verbatim!
        assert!(norm1.iter().any(|a| a == user_overlay));
        assert!(norm1.iter().any(|a| a == user_overlay_same_dir));
        assert!(norm1
            .iter()
            .any(|a| a == &format!("-vfsoverlay={user_overlay}")));

        let xcloom_stripped = strip_xcloom_vfsoverlay_argv(&raw);
        assert!(!xcloom_stripped
            .iter()
            .any(|a| a.contains("0123456789abcdef")));
        assert!(xcloom_stripped.iter().any(|a| a == user_overlay));
        assert!(xcloom_stripped.iter().any(|a| a == user_overlay_same_dir));
        assert!(xcloom_stripped
            .iter()
            .any(|a| a == &format!("-vfsoverlay={user_overlay}")));

        // Full strip removes all overlays including truncated trailing -Xfrontend/-Xcc forms.
        let mut with_truncated = raw.clone();
        with_truncated.extend([
            "-Xfrontend".to_string(),
            "-vfsoverlay".to_string(),
            "-Xfrontend".to_string(),
        ]);
        let all_stripped = strip_vfsoverlay_argv(&with_truncated);
        assert_eq!(all_stripped, vec!["-Onone", "-D", "DEBUG"]);
        assert!(!contains_vfsoverlay_arg(&all_stripped));

        let trunc_xcc = vec![
            "-I/inc".to_string(),
            "-Xcc".to_string(),
            "-ivfsoverlay".to_string(),
            "-Xcc".to_string(),
        ];
        assert_eq!(strip_vfsoverlay_argv(&trunc_xcc), vec!["-I/inc"]);
    }

    #[test]
    fn discover_direct_hot_work_dir_filters_by_platform_respects_preferred_variant_and_ignores_symlinks(
    ) {
        let td = tempfile::tempdir().unwrap();
        let dd = td.path().join("dd");
        let outside = td.path().join("outside-variant");
        std::fs::create_dir_all(&outside).unwrap();

        let hot_v = BuildVariant::hot_ready_only();
        let tagged_v = BuildVariant::preview(true, true);
        let hot_dir = direct_build_work_dir(&dd, &hot_v);
        let tagged_dir = direct_build_work_dir(&dd, &tagged_v);
        std::fs::create_dir_all(&hot_dir).unwrap();
        std::fs::create_dir_all(&tagged_dir).unwrap();

        // Symlink entry under variants/ must be ignored by candidate_direct_work_dirs.
        #[cfg(unix)]
        {
            let link_path = dd.join("direct-build/variants/z-symlink");
            std::os::unix::fs::symlink(&outside, &link_path).unwrap();
            let cands = candidate_direct_work_dirs(&dd, true);
            assert!(
                !cands.contains(&link_path),
                "symlink under variants/ must be ignored: {cands:?}"
            );
        }

        let write_idx = |dir: &Path, platform: &str, variant: BuildVariant| {
            let idx = super::super::DirectHotIndex {
                version: 1,
                default_platform: platform.to_string(),
                variant,
                targets: vec![super::super::DirectHotTargetEntry {
                    target_name: "Demo".into(),
                    module_name: "Demo".into(),
                    platform: platform.to_string(),
                    hot_ready: variant.hot_ready,
                    ..super::super::DirectHotTargetEntry::default()
                }],
                ..super::super::DirectHotIndex::default()
            };
            std::fs::write(
                dir.join("hot-index.json"),
                serde_json::to_vec(&idx).unwrap(),
            )
            .unwrap();
        };

        // Case (a): tagged_hot built for physical `ios`, hot_only built for `ios-simulator`.
        write_idx(&tagged_dir, "ios", tagged_v);
        write_idx(&hot_dir, "ios-simulator", hot_v);
        assert_eq!(
            discover_direct_hot_work_dir_for_platform(&dd, None, Some("ios-simulator")),
            hot_dir,
            "ios-simulator lookup must select hot_only (ios-simulator), never tagged_hot (ios)"
        );
        assert_eq!(
            discover_direct_hot_work_dir_for_platform(&dd, None, Some("ios")),
            tagged_dir,
            "ios lookup must select tagged_hot (ios)"
        );
        // Unknown platform falls back cleanly to first existing hot-index for diagnostics.
        assert_eq!(
            discover_direct_hot_work_dir_for_platform(&dd, None, Some("macos")),
            tagged_dir
        );

        // Case (b): both variants exist for the SAME platform (`ios-simulator`), and an explicit
        // session / dev variant (`hot_ready_only`) selects `hot_dir` over stale `tagged_dir`.
        write_idx(&tagged_dir, "ios-simulator", tagged_v);
        assert_eq!(
            discover_direct_hot_work_dir_for_platform(&dd, Some(&hot_v), Some("ios-simulator")),
            hot_dir,
            "explicit hot_ready_only variant must beat stale tagged_hot on the same platform"
        );
    }
}
