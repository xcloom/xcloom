use super::action_plan::{
    build_hot_frontend_common_args_pure, build_swift_frontend_emit_module_args_pure,
    FileExistenceFact, HotFrontendCommonArgsSpec, SwiftEmitModuleArgSpec, SwiftSourceReader,
};
use super::hot_layout_binary::AcceptedPatchAbiOverlay;
use super::link::set_exec_permissions;
use super::source_transform::prepare_hot_target_vfsoverlay;
use super::swift_compile;
use super::swift_compile::ensure_symlink;
use super::toolchain::{
    discover_macos_direct_frontend_plugin_args, set_path_mtime, MacosDirectToolchain,
    NEXT_STAGE_SEQ,
};
use super::variant::{append_vfsoverlay_args, BuildVariant};
use crate::pbxproj_build::{display_rel, finish_checked_output_limited, unique_cache_tmp_path};
use crate::spm_graph::StatHashCache;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, UNIX_EPOCH};
use xcloom_core::config::ApplePlatform;
use xcloom_core::process_guard::{CancelToken, WaitLimits};
use xcloom_sign::{sign_macho_file_pure, PureSignOptions, SigningMaterial};

const MIN_HOT_INDEX_SCHEMA_VERSION: u32 = 1;
const HOT_INDEX_SCHEMA_VERSION: u32 = 4;

/// RAII cleanup guard for intermediate `.o` files and temporary `-emit-module` directory during
/// hot-patch compilation so every early return, error, or ABI rejection leaves zero stray files.
struct HotBuildCleanupGuard {
    objs: Vec<PathBuf>,
    temp_dir: Option<PathBuf>,
}

impl HotBuildCleanupGuard {
    fn new(temp_dir: Option<PathBuf>) -> Self {
        Self {
            objs: Vec::new(),
            temp_dir,
        }
    }

    fn finish_temp_dir(&mut self) {
        if let Some(dir) = self.temp_dir.take() {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    fn into_objects(mut self) -> Vec<PathBuf> {
        self.finish_temp_dir();
        std::mem::take(&mut self.objs)
    }
}

impl Drop for HotBuildCleanupGuard {
    fn drop(&mut self) {
        for p in &self.objs {
            let _ = fs::remove_file(p);
        }
        self.finish_temp_dir();
    }
}

/// RAII cleanup guard for a staged temporary file (e.g. `.patch-*.dylib.tmp`) so every early
/// return or error in linking, permissions, signing, index persistence, or atomic rename cleans
/// up the staged file automatically.
struct StagedFileGuard(Option<PathBuf>);

impl StagedFileGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0
            .as_deref()
            .expect("staged file path accessed before disarm")
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for StagedFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

fn default_true_hot() -> bool {
    true
}

/// Explicit build-product classification for a [`DirectHotTargetEntry`], used to determine
/// multi-target compile order and baseline host Mach-O attribution without path-extension
/// heuristics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HotTargetKind {
    LocalSpm,
    StaticLibrary,
    DynamicFramework,
    AppExtension,
    Application,
}

impl HotTargetKind {
    pub(super) fn compile_rank(self) -> usize {
        match self {
            Self::LocalSpm => 0,
            Self::StaticLibrary => 1,
            Self::DynamicFramework => 2,
            Self::AppExtension => 3,
            Self::Application => 4,
        }
    }
}

/// A linked Mach-O host image (app bundle, dynamic framework, or app extension) that statically
/// links a static library, static framework, or local SwiftPM target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineHostImage {
    pub app_bundle_path: PathBuf,
    pub executable_path: PathBuf,
}

/// Optional C-1 resource-hot metadata persisted per target in `hot-index.json` so host watch
/// loops (`dev`, `hot`, `preview --live`) classify resource changes against real bundle locales,
/// catalogs, and build settings without guessing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectHotResourceTargetMeta {
    pub source_bundle_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asset_catalogs: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xcstrings_files: Vec<PathBuf>,
    #[serde(default)]
    pub string_catalog_generate_symbols: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_accent_color_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub widget_background_color_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_icon_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub launch_storyboard_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub companion_strings_tables: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub baseline_locales: Vec<String>,
    #[serde(default)]
    pub development_region: String,
}

/// Persisted metadata for a Swift target compiled by `build_macos_direct`, enabling sub-second
/// multi-file content-hashed `.dylib` hot patches via `xcloom hot --local --engine direct`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectHotTargetEntry {
    pub target_name: String,
    pub module_name: String,
    pub triple: String,
    pub platform: String,
    pub min_os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sdk_version: Option<String>,
    pub is_appex: bool,
    #[serde(default)]
    pub application_extension_api_only: bool,
    #[serde(default)]
    pub is_local_spm: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<HotTargetKind>,
    #[serde(default = "default_true_hot")]
    pub enable_testability: bool,
    /// `true` only when the target was compiled with `-enable-implicit-dynamic` (and linked with
    /// `-Wl,-interposable`) so dynamic replacement `_TX` slots exist in the running binary.
    #[serde(default)]
    pub hot_ready: bool,
    pub swift_files_rel: Vec<String>,
    pub extra_generated_swift: Vec<PathBuf>,
    pub base_flags: Vec<String>,
    pub header_dirs: Vec<PathBuf>,
    pub bridging_header: Option<PathBuf>,
    pub dep_swiftmodule_dirs: Vec<PathBuf>,
    pub dep_modulemaps: Vec<PathBuf>,
    pub app_bundle_path: PathBuf,
    pub executable_path: PathBuf,
    /// Linked Mach-O host image(s) that link this target when it is a static library, static
    /// framework, or local SwiftPM library (without overwriting `app_bundle_path`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub baseline_host_images: Vec<BaselineHostImage>,
    /// Newly introduced nominal/protocol/opaque ABI entries accepted by earlier hot patches since
    /// the last full build, merged onto the baseline binary before verifying later patches.
    #[serde(default, skip_serializing_if = "AcceptedPatchAbiOverlay::is_empty")]
    pub accepted_abi_overlay: AcceptedPatchAbiOverlay,
    #[serde(default)]
    pub inc_dir: Option<PathBuf>,
    #[serde(default)]
    pub dep_search_args: Vec<String>,
    #[serde(default)]
    pub header_and_bridge_args: Vec<String>,
    #[serde(default)]
    pub target_source_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub dir_swift_snapshot_rel: Vec<String>,
    #[serde(default)]
    pub file_hashes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_meta: Option<DirectHotResourceTargetMeta>,
}

impl DirectHotTargetEntry {
    /// Explicit target kind, falling back deterministically for legacy v1/v2 indexes written
    /// before `target_kind` existed.
    pub fn effective_target_kind(&self) -> HotTargetKind {
        if let Some(kind) = self.target_kind {
            return kind;
        }
        if self.is_local_spm {
            HotTargetKind::LocalSpm
        } else if self.is_appex {
            HotTargetKind::AppExtension
        } else if self.app_bundle_path.as_os_str().is_empty()
            || !self.baseline_host_images.is_empty()
        {
            HotTargetKind::StaticLibrary
        } else if self
            .app_bundle_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("framework"))
        {
            HotTargetKind::DynamicFramework
        } else {
            HotTargetKind::Application
        }
    }
}

/// Typed pipeline stage attached to `build_direct_hot_dylib` errors via `anyhow::Context`
/// so callers classify `compile` vs `sign` vs `link` without substring matching on error messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotPatchStage {
    Compile,
    Link,
    Sign,
}

impl std::fmt::Display for HotPatchStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compile => f.write_str("hot-patch compile stage"),
            Self::Link => f.write_str("hot-patch dynamic library link stage"),
            Self::Sign => f.write_str("hot-patch code signing stage"),
        }
    }
}

impl std::error::Error for HotPatchStage {}

/// Persisted index written to `<work_dir>/hot-index.json` by `build_macos_direct`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DirectHotIndex {
    pub version: u32,
    pub source_root: PathBuf,
    pub developer_dir: PathBuf,
    pub sdk_path: PathBuf,
    #[serde(default)]
    pub sdk_version: String,
    #[serde(default)]
    pub default_platform: String,
    pub shared_module_cache: PathBuf,
    #[serde(default)]
    pub variant: BuildVariant,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<PathBuf>,
    pub targets: Vec<DirectHotTargetEntry>,
}

/// Options for compiling edited Swift file(s) into a signed content-hashed `.dylib` hot patch.
/// When `file_path` is empty (`PathBuf::new()`), all modified `.swift` files since the indexed
/// build are detected automatically.
#[derive(Clone)]
pub struct DirectHotPatchOptions {
    pub work_dir: PathBuf,
    pub file_path: PathBuf,
    pub scheme_or_target: Option<String>,
    pub platform: Option<String>,
    pub out_dylib: Option<PathBuf>,
    pub developer_dir: Option<PathBuf>,
    pub team_id: String,
    pub signing_material: SigningMaterial,
    /// Cancellation and scheduling for the compiler and linker children of this patch.
    pub run: HotRunControl,
}

/// How a hot patch runs its compiler and linker children. With a [`Self::cancel`] token every
/// child starts in its own process group, so canceling kills `swift-frontend` together with the
/// `swift-plugin-server` it started, and `clang` together with `ld`; the token is also checked
/// before every spawn and before code signing, and a canceled patch fails with
/// [`xcloom_core::process_guard::Canceled`], leaving `hot-index.json` and the published dylibs
/// as they were. Without a token the children stay in the caller's process group, so a plain
/// `xcloom hot` still stops on the terminal's Ctrl-C. Either way a child that runs past
/// [`HOT_CHILD_TIMEOUT`] is killed and the patch fails.
#[derive(Debug, Clone, Default)]
pub struct HotRunControl {
    pub cancel: Option<CancelToken>,
    /// `setpriority(2)` increment for the children (`0` keeps the caller's priority).
    pub nice: i32,
    /// Return Swift files this patch is the first to compile in
    /// [`DirectHotPatchResult::pending_index_additions`] instead of recording them in
    /// `hot-index.json`. The caller records them with [`commit_hot_index_additions`] once the
    /// patch is applied. A file recorded but never applied (a patch dropped after a newer edit,
    /// a failed push) would count as unchanged and be left out of later patches.
    pub defer_index_additions: bool,
    /// Keep the compiled `.o` files of a successful patch and list them in
    /// [`DirectHotPatchResult::object_paths`]. The patch dylib's debug map points at them, so
    /// `dsymutil` needs them to give a crash in the patch line numbers. The caller owns and
    /// deletes them. A failed patch deletes them either way.
    pub keep_objects: bool,
    /// Test hook called at each cancellation point with its stage name.
    #[cfg(test)]
    pub(crate) on_stage: Option<fn(&str, &CancelToken)>,
}

/// A Swift file and/or newly introduced binary ABI overlay a hot patch compiled before
/// `hot-index.json` recorded it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotIndexAddition {
    pub target_name: String,
    pub platform: String,
    #[serde(default)]
    pub rel: String,
    #[serde(default)]
    pub hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub abi_overlay: Option<AcceptedPatchAbiOverlay>,
}

/// Record `additions` (from [`DirectHotPatchResult::pending_index_additions`]) in
/// `<work_dir>/hot-index.json`, so later patches treat those files and newly introduced types as
/// part of the baseline.
pub fn commit_hot_index_additions(work_dir: &Path, additions: &[HotIndexAddition]) -> Result<()> {
    if additions.is_empty() {
        return Ok(());
    }
    let index_path = work_dir.join("hot-index.json");
    let mut index = hot_index::read_hot_index_json(&index_path)?;
    if apply_index_additions(&mut index, additions) {
        save_hot_index_if_changed(&index_path, &index)?;
    }
    Ok(())
}

fn apply_index_additions(index: &mut DirectHotIndex, additions: &[HotIndexAddition]) -> bool {
    let mut changed = false;
    for add in additions {
        let Some(target) = index.targets.iter_mut().find(|t| {
            t.target_name == add.target_name && t.platform.eq_ignore_ascii_case(&add.platform)
        }) else {
            continue;
        };
        if !add.rel.is_empty() {
            for list in [
                &mut target.swift_files_rel,
                &mut target.dir_swift_snapshot_rel,
            ] {
                if !list.iter().any(|r| r == &add.rel) {
                    list.push(add.rel.clone());
                    list.sort();
                    changed = true;
                }
            }
            if target.file_hashes.get(&add.rel) != Some(&add.hash) {
                target.file_hashes.insert(add.rel.clone(), add.hash.clone());
                changed = true;
            }
        }
        if let Some(ref ov) = add.abi_overlay
            && target.accepted_abi_overlay.merge_from(ov)
        {
            changed = true;
        }
    }
    changed
}

/// A child still running after this long gets a parent-death watchdog on its process group.
const HOT_CHILD_GUARD_AFTER: Duration = Duration::from_secs(2);

/// A hot-patch compiler or linker child still running after this long is killed and the patch
/// fails, so a wedged compiler cannot hold a session (or `--once`) forever.
pub const HOT_CHILD_TIMEOUT: Duration = Duration::from_secs(300);

impl HotRunControl {
    fn reach(&self, _stage: &str) {
        #[cfg(test)]
        if let (Some(hook), Some(cancel)) = (self.on_stage, &self.cancel) {
            hook(_stage, cancel);
        }
    }

    pub(super) fn limits(&self) -> WaitLimits {
        let own_group = self.cancel.is_some();
        WaitLimits {
            timeout: Some(HOT_CHILD_TIMEOUT),
            cancel: self.cancel.clone(),
            own_process_group: own_group,
            nice: self.nice,
            parent_death_guard_after: own_group.then_some(HOT_CHILD_GUARD_AFTER),
        }
    }
}

/// The compiled objects of a patch being linked: deleted when dropped, unless [`Self::keep`]
/// hands them to the caller.
struct PatchObjects(Vec<PathBuf>);

impl PatchObjects {
    fn keep(mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for PatchObjects {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

/// Structured result of `build_direct_hot_dylib`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectHotPatchResult {
    pub engine: String,
    pub module_name: String,
    pub target_name: String,
    pub source_file: PathBuf,
    #[serde(default)]
    pub compiled_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refreshed_modules: Vec<String>,
    #[serde(default)]
    pub requires_full_rebuild: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuild_reason: Option<String>,
    /// Whether every compiled target in `hot-index.json` was built with hot-reload dynamic
    /// dispatch flags (`-enable-implicit-dynamic` / `-Wl,-interposable`).
    #[serde(default)]
    pub hot_ready: bool,
    /// Dirty targets in this patch compiled without `-enable-implicit-dynamic`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub non_hot_ready_targets: Vec<String>,
    #[serde(default)]
    pub patch_sha12: String,
    /// Swift files first compiled by this patch, not yet in `hot-index.json` (only with
    /// [`HotRunControl::defer_index_additions`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_index_additions: Vec<HotIndexAddition>,
    /// The compiled `.o` files the patch was linked from (only with
    /// [`HotRunControl::keep_objects`]); the caller deletes them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub object_paths: Vec<PathBuf>,
    #[serde(default)]
    pub install_name: String,
    pub dylib_path: PathBuf,
    pub dylib_bytes: u64,
    pub platform: String,
    pub triple: String,
    pub compile_ms: u64,
    pub link_ms: u64,
    pub sign_ms: u64,
    pub total_ms: u64,
    pub total_seconds: f64,
}

pub(super) struct DirectHotTargetBuildSpec<'a> {
    pub(super) target_name: &'a str,
    pub(super) module_name: &'a str,
    pub(super) triple: &'a str,
    pub(super) tc: &'a MacosDirectToolchain,
    pub(super) min_os: &'a str,
    pub(super) is_appex: bool,
    pub(super) application_extension_api_only: bool,
    pub(super) is_local_spm: bool,
    pub(super) target_kind: HotTargetKind,
    pub(super) enable_testability: bool,
    pub(super) source_root: &'a Path,
    pub(super) target_source_dirs: Vec<PathBuf>,
    pub(super) swift_files_rel: Vec<String>,
    pub(super) extra_generated_swift: Vec<PathBuf>,
    pub(super) base_flags: Vec<String>,
    pub(super) header_dirs: Vec<PathBuf>,
    pub(super) bridging_header: Option<PathBuf>,
    pub(super) dep_swiftmodule_dirs: Vec<PathBuf>,
    pub(super) dep_modulemaps: Vec<PathBuf>,
    pub(super) app_bundle_path: PathBuf,
    pub(super) executable_path: PathBuf,
    pub(super) inc_dir: Option<PathBuf>,
    pub(super) dep_search_args: Vec<String>,
    pub(super) header_and_bridge_args: Vec<String>,
    pub(super) stat_cache: Option<&'a StatHashCache>,
}

fn collect_swift_files_in_dirs(dirs: &[PathBuf], source_root: &Path) -> Vec<String> {
    use rayon::prelude::*;
    fn walk(dir: &Path, source_root: &Path, set: &mut BTreeSet<String>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Some(fname) = p.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if fname.starts_with('.') {
                continue;
            }
            if p.is_dir() {
                if fname.ends_with(".xcassets")
                    || fname.ends_with(".bundle")
                    || fname.ends_with(".xcodeproj")
                {
                    continue;
                }
                walk(&p, source_root, set);
            } else if p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
            {
                set.insert(display_rel(&p, source_root));
            }
        }
    }
    // Prune nested subdirectories already covered by an ancestor in `dirs` so multi-level trees
    // are never walked multiple times.
    let mut sorted_dirs: Vec<&PathBuf> = dirs.iter().collect();
    sorted_dirs.sort_by_key(|d| d.components().count());
    let mut minimal_dirs: Vec<&PathBuf> = Vec::with_capacity(sorted_dirs.len());
    for d in sorted_dirs {
        if !minimal_dirs.iter().any(|anc| d.starts_with(anc)) {
            minimal_dirs.push(d);
        }
    }
    let parts: Vec<BTreeSet<String>> = minimal_dirs
        .par_iter()
        .map(|d| {
            let mut local = BTreeSet::new();
            walk(d, source_root, &mut local);
            local
        })
        .collect();
    let mut set = BTreeSet::new();
    for p in parts {
        set.extend(p);
    }
    set.into_iter().collect()
}

/// Generate a collision-free per-invocation run ID combining PID, atomic sequence counter, and
/// timestamp entropy so concurrent `xcloom hot` processes never share intermediate object paths.
pub(crate) fn hot_run_unique_id() -> String {
    let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut h = Sha256::new();
    h.update(std::process::id().to_le_bytes());
    h.update(seq.to_le_bytes());
    h.update(nanos.to_le_bytes());
    let nonce8 = hex::encode(&h.finalize()[..4]);
    format!("p{}_{}_{}", std::process::id(), seq, nonce8)
}

pub(crate) fn hot_object_file_name(
    module_name: &str,
    rel: &str,
    stem: &str,
    run_id: &str,
    d_idx: usize,
) -> String {
    let h8 = hex::encode(&Sha256::digest(rel.as_bytes())[..4]);
    format!("{module_name}_{h8}_{stem}_{run_id}_{d_idx}.o")
}

/// Canonical constructor for [`DirectHotTargetEntry`] shared across app, non-app, and local SPM
/// build paths so hot-patch metadata stays consistent with the main build.
pub(super) fn build_hot_target_entry(spec: DirectHotTargetBuildSpec<'_>) -> DirectHotTargetEntry {
    use rayon::prelude::*;
    let file_hashes: BTreeMap<String, String> = spec
        .swift_files_rel
        .par_iter()
        .filter_map(|rel| {
            let abs = spec.source_root.join(rel);
            if let Some(sc) = spec.stat_cache {
                let (_, d) = sc.hash_file(&abs).ok()?;
                Some((rel.clone(), hex::encode(d)))
            } else {
                let h = SwiftSourceReader::sha256_file_hex(&abs).ok()?;
                Some((rel.clone(), h))
            }
        })
        .collect();

    let dir_swift_snapshot_rel =
        collect_swift_files_in_dirs(&spec.target_source_dirs, spec.source_root);
    let hot_ready = spec
        .base_flags
        .iter()
        .any(|f| f == "-enable-implicit-dynamic");
    DirectHotTargetEntry {
        target_name: spec.target_name.to_string(),
        module_name: spec.module_name.to_string(),
        triple: spec.triple.to_string(),
        platform: spec.tc.platform.as_str().to_string(),
        min_os: spec.min_os.to_string(),
        sdk_path: Some(spec.tc.sdk_path.clone()),
        sdk_version: Some(spec.tc.sdk_version.clone()),
        is_appex: spec.is_appex,
        application_extension_api_only: spec.application_extension_api_only,
        is_local_spm: spec.is_local_spm,
        target_kind: Some(spec.target_kind),
        enable_testability: spec.enable_testability,
        hot_ready,
        swift_files_rel: spec.swift_files_rel,
        extra_generated_swift: spec.extra_generated_swift,
        base_flags: spec.base_flags,
        header_dirs: spec.header_dirs,
        bridging_header: spec.bridging_header,
        dep_swiftmodule_dirs: spec.dep_swiftmodule_dirs,
        dep_modulemaps: spec.dep_modulemaps,
        app_bundle_path: spec.app_bundle_path,
        executable_path: spec.executable_path,
        baseline_host_images: Vec::new(),
        accepted_abi_overlay: AcceptedPatchAbiOverlay::default(),
        inc_dir: spec.inc_dir,
        dep_search_args: spec.dep_search_args,
        header_and_bridge_args: spec.header_and_bridge_args,
        target_source_dirs: spec.target_source_dirs,
        dir_swift_snapshot_rel,
        file_hashes,
        resource_meta: None,
    }
}

pub(super) fn save_hot_index_if_changed(path: &Path, idx: &DirectHotIndex) -> Result<()> {
    let serialized = serde_json::to_string(idx)?;
    if fs::read_to_string(path).ok().as_deref() == Some(serialized.as_str()) {
        return Ok(());
    }
    write_hot_index(path, serialized)
}

/// Record the index a build produced. An unchanged index is still stamped with the current time:
/// when the same sources are built in two trees (the repo and `xcloom hot`'s AnyView mirror),
/// the newer index marks the build the app runs.
pub(super) fn save_hot_index_for_build(path: &Path, idx: &DirectHotIndex) -> Result<()> {
    let serialized = serde_json::to_string(idx)?;
    if fs::read_to_string(path).ok().as_deref() == Some(serialized.as_str()) {
        fs::OpenOptions::new()
            .write(true)
            .open(path)?
            .set_modified(std::time::SystemTime::now())?;
        return Ok(());
    }
    write_hot_index(path, serialized)
}

fn write_hot_index(path: &Path, serialized: String) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = unique_cache_tmp_path(path.parent().unwrap_or(Path::new(".")), "hot-index", "json");
    fs::write(&tmp, serialized)?;
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| {
            format!(
                "renaming temporary hot index {} -> {}",
                tmp.display(),
                path.display()
            )
        });
    }
    Ok(())
}

fn make_requires_full_rebuild_result(
    entry: &DirectHotTargetEntry,
    source_file: PathBuf,
    reason: String,
    elapsed: Duration,
) -> DirectHotPatchResult {
    DirectHotPatchResult {
        engine: "direct".to_string(),
        module_name: entry.module_name.clone(),
        target_name: entry.target_name.clone(),
        source_file,
        compiled_files: Vec::new(),
        refreshed_modules: Vec::new(),
        requires_full_rebuild: true,
        rebuild_reason: Some(reason),
        hot_ready: entry.hot_ready,
        non_hot_ready_targets: collect_non_hot_ready_targets(std::iter::once(entry)),
        patch_sha12: String::new(),
        pending_index_additions: Vec::new(),
        object_paths: Vec::new(),
        install_name: String::new(),
        dylib_path: PathBuf::new(),
        dylib_bytes: 0,
        platform: entry.platform.clone(),
        triple: entry.triple.clone(),
        compile_ms: 0,
        link_ms: 0,
        sign_ms: 0,
        total_ms: elapsed.as_millis() as u64,
        total_seconds: elapsed.as_secs_f64(),
    }
}

pub(super) fn build_hot_frontend_common_args(
    entry: &DirectHotTargetEntry,
    index: &DirectHotIndex,
    dev_dir: &Path,
    hot_plat: ApplePlatform,
    effective_sdk_version: &str,
    refreshed_smod_dir: Option<&Path>,
) -> Result<(Vec<String>, PathBuf)> {
    let hot_session_file = index.shared_module_cache.join("Session.modulevalidation");
    let hot_tc_usr = dev_dir.join("Toolchains/XcodeDefault.xctoolchain/usr");
    let extra_plugins = discover_macos_direct_frontend_plugin_args(dev_dir, &hot_tc_usr, hot_plat);

    let mut comp_cwd = index.source_root.clone();
    let can_reuse_inc_args = (!entry.dep_search_args.is_empty()
        || !entry.header_and_bridge_args.is_empty())
        && entry.inc_dir.as_ref().is_some_and(|d| d.is_dir());
    if can_reuse_inc_args {
        let inc_d = entry.inc_dir.as_ref().unwrap();
        let wt_link = inc_d.join(".wt");
        let priors_mtime = fs::metadata(inc_d.join("master.priors"))
            .ok()
            .and_then(|m| m.modified().ok());
        ensure_symlink(&index.source_root, &wt_link)?;
        if let Some(pm) = priors_mtime {
            let older = pm.checked_sub(Duration::from_secs(2)).unwrap_or(UNIX_EPOCH);
            set_path_mtime(&wt_link, older, false);
        }
        let uses_src_cwd = entry.header_and_bridge_args.iter().any(|a| {
            a == "../.wt"
                || a.starts_with("../.wt/")
                || a == "-I../.wt"
                || a.starts_with("-I../.wt/")
        });
        if uses_src_cwd {
            let src_d = inc_d.join(".src");
            fs::create_dir_all(&src_d)?;
            comp_cwd = src_d;
        } else {
            comp_cwd = inc_d.clone();
        }
    }

    let bridging_header_fact = entry
        .bridging_header
        .as_ref()
        .map(|p| FileExistenceFact::probe(p.clone()));
    let dep_modulemap_facts: Vec<FileExistenceFact> = entry
        .dep_modulemaps
        .iter()
        .map(|p| FileExistenceFact::probe(p.clone()))
        .collect();
    let fe_args = build_hot_frontend_common_args_pure(&HotFrontendCommonArgsSpec {
        base_flags: &entry.base_flags,
        platform: hot_plat,
        sdk_version: effective_sdk_version,
        session_file: hot_session_file
            .is_file()
            .then_some(hot_session_file.as_path()),
        frontend_plugin_args: &extra_plugins,
        shared_module_cache: &index.shared_module_cache,
        refreshed_smod_dir,
        reuse_inc_args: can_reuse_inc_args,
        header_and_bridge_args: &entry.header_and_bridge_args,
        dep_search_args: &entry.dep_search_args,
        bridging_header: bridging_header_fact.as_ref(),
        header_dirs: &entry.header_dirs,
        dep_swiftmodule_dirs: &entry.dep_swiftmodule_dirs,
        dep_modulemaps: &dep_modulemap_facts,
    });
    Ok((fe_args, comp_cwd))
}

/// Append `-enable-private-imports` without altering `-enable-implicit-dynamic`: the baseline's
/// `base_flags` are the single source of truth so `@objc` `Tq` vtable slots match the baseline.
pub(super) fn append_hot_patch_mode_flags(fe_args: &mut Vec<String>) {
    if !fe_args.iter().any(|f| f == "-enable-private-imports") {
        fe_args.push("-enable-private-imports".into());
    }
}

pub(super) fn collect_non_hot_ready_targets<'a>(
    entries: impl IntoIterator<Item = &'a DirectHotTargetEntry>,
) -> Vec<String> {
    entries
        .into_iter()
        .filter(|e| !e.hot_ready)
        .map(|e| e.target_name.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Locate the best matching indexed target for a newly created `.swift` file that is not yet
/// listed in `hot-index.json`, borrowing compiler flags from a sibling `.swift` file in the same
/// directory or nearest parent directory within the same target.
pub(super) fn find_sibling_target_for_new_swift_file<'a>(
    plat_targets: &[&'a DirectHotTargetEntry],
    source_root: &Path,
    new_abs: &Path,
) -> Option<&'a DirectHotTargetEntry> {
    if !new_abs
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
    {
        return None;
    }
    let canon_root = fs::canonicalize(source_root).unwrap_or_else(|_| source_root.to_path_buf());
    let canon_new = fs::canonicalize(new_abs).unwrap_or_else(|_| new_abs.to_path_buf());
    let new_dir = canon_new.parent()?;

    let mut best: Option<((usize, usize), &'a DirectHotTargetEntry)> = None;
    for &entry in plat_targets {
        let mut entry_score: Option<(usize, usize)> = None;
        let mut consider = |tier: usize, depth: usize| {
            let cand = (tier, depth);
            if entry_score.is_none_or(|cur| cand > cur) {
                entry_score = Some(cand);
            }
        };

        let mut indexed_files: Vec<PathBuf> = Vec::with_capacity(entry.swift_files_rel.len());
        let mut cand_dirs: Vec<PathBuf> = Vec::new();
        for rel in &entry.swift_files_rel {
            let joined = source_root.join(rel);
            let canon = fs::canonicalize(&joined).unwrap_or(joined);
            if let Some(p) = canon.parent() {
                cand_dirs.push(p.to_path_buf());
            }
            indexed_files.push(canon);
        }
        for d in &entry.target_source_dirs {
            let canon = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
            cand_dirs.push(canon);
        }

        for dir in &cand_dirs {
            let depth = dir.components().count();
            if new_dir == dir {
                consider(3, depth);
            } else if new_dir.starts_with(dir) {
                consider(2, depth);
            }
        }

        for anc in new_dir.ancestors() {
            if !anc.starts_with(&canon_root) {
                break;
            }
            if anc == canon_root {
                if indexed_files.iter().any(|f| f.parent() == Some(anc)) {
                    consider(1, anc.components().count());
                }
                break;
            }
            if indexed_files.iter().any(|f| f.starts_with(anc))
                || entry.target_source_dirs.iter().any(|d| {
                    let cd = fs::canonicalize(d).unwrap_or_else(|_| d.clone());
                    cd.starts_with(anc)
                })
            {
                consider(1, anc.components().count());
                break;
            }
        }

        if let Some(sc) = entry_score
            && best.is_none_or(|(b_sc, _)| sc > b_sc)
        {
            best = Some((sc, entry));
        }
    }

    best.map(|(_, entry)| entry)
}

/// Compile (and cache per SDK + target triple) the embedded `hot_rebind.c` Mach-O `LC_SYMTAB` +
/// ObjC constructor object (`xcloom_hot_rebind_<sha12>.o`) so hot `.dylib` patches automatically
/// rebind Swift `_TX` dispatch slots and ObjC method IMPs on `dlopen`.
#[allow(clippy::too_many_arguments)]
pub(super) fn compile_cached_hot_rebind_object(
    clang_bin: &Path,
    dev_dir: &Path,
    sdk_path: &Path,
    triple: &str,
    appex_api_only: bool,
    hot_dir: &Path,
    run_id: &str,
    limits: &WaitLimits,
) -> Result<PathBuf> {
    let rebind_src = xcloom_core::macho::XCLOOM_HOT_REBIND_C;
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-direct-hot-rebind-v1\0");
    hasher.update(rebind_src.as_bytes());
    hasher.update(b"\0");
    hasher.update(sdk_path.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(triple.as_bytes());
    hasher.update(b"\0");
    hasher.update([u8::from(appex_api_only)]);
    let key12 = hex::encode(&hasher.finalize()[..6]);

    let obj_path = hot_dir.join(format!("xcloom_hot_rebind_{key12}.o"));
    if obj_path.is_file() {
        return Ok(obj_path);
    }

    let c_path = hot_dir.join(format!(".xcloom_hot_rebind_{key12}_{run_id}.c"));
    let tmp_obj = hot_dir.join(format!(".xcloom_hot_rebind_{key12}_{run_id}.o.tmp"));
    fs::write(&c_path, rebind_src).with_context(|| format!("writing {}", c_path.display()))?;

    let mut cmd = Command::new(clang_bin);
    cmd.args([
        "-O2",
        "-c",
        "-target",
        triple,
        "-isysroot",
        &sdk_path.display().to_string(),
    ]);
    if appex_api_only {
        cmd.arg("-fapplication-extension");
    }
    cmd.arg(&c_path)
        .arg("-o")
        .arg(&tmp_obj)
        .env("DEVELOPER_DIR", dev_dir);

    let res = finish_checked_output_limited(cmd, clang_bin, "clang -c xcloom_hot_rebind.c", limits);
    let _ = fs::remove_file(&c_path);
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_obj);
        return Err(err);
    }
    if fs::rename(&tmp_obj, &obj_path).is_err() {
        if obj_path.is_file() {
            let _ = fs::remove_file(&tmp_obj);
        } else {
            fs::copy(&tmp_obj, &obj_path)?;
            let _ = fs::remove_file(&tmp_obj);
        }
    }
    Ok(obj_path)
}

/// Compile one or more modified Swift source files across local SwiftPM targets and the app
/// target into a content-hashed signed Mach-O `.dylib` (`patch-<sha12>.dylib` with install_name
/// `@rpath/patch-<sha12>.dylib`) using `<work_dir>/hot-index.json`.
pub fn build_direct_hot_dylib(opts: &DirectHotPatchOptions) -> Result<DirectHotPatchResult> {
    let t_total = Instant::now();
    let child_limits = opts.run.limits();
    let index_path = opts.work_dir.join("hot-index.json");
    if !index_path.is_file() {
        bail!(
            "direct hot index not found at {} (run `xcloom build --local --engine direct` first)",
            index_path.display()
        );
    }
    let mut index = hot_index::read_hot_index_json(&index_path)?;
    if !(MIN_HOT_INDEX_SCHEMA_VERSION..=HOT_INDEX_SCHEMA_VERSION).contains(&index.version) {
        let msg = format!(
            "XCLOOM-HOT-SCHEMA: unsupported hot-index.json schema version {} at {} (supported: {}..={}); a full rebuild is required",
            index.version,
            index_path.display(),
            MIN_HOT_INDEX_SCHEMA_VERSION,
            HOT_INDEX_SCHEMA_VERSION
        );
        if let Some(first_entry) = index.targets.first() {
            return Ok(make_requires_full_rebuild_result(
                first_entry,
                opts.file_path.clone(),
                msg,
                t_total.elapsed(),
            ));
        }
        bail!(msg);
    }

    let canon_source_root =
        fs::canonicalize(&index.source_root).unwrap_or_else(|_| index.source_root.clone());

    let explicit_file_opt: Option<PathBuf> = (!opts.file_path.as_os_str().is_empty()).then(|| {
        if opts.file_path.is_absolute() {
            fs::canonicalize(&opts.file_path).unwrap_or_else(|_| opts.file_path.clone())
        } else {
            let p = index.source_root.join(&opts.file_path);
            fs::canonicalize(&p).unwrap_or(p)
        }
    });

    // Resolve target platform (`--platform` > `index.default_platform` > first indexed target).
    let requested_plat_norm = opts
        .platform
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|p| p.parse::<ApplePlatform>().map(|p| p.as_str().to_string()))
        .transpose()?;

    let matches_file_in_entry = |e: &DirectHotTargetEntry, abs: &Path| -> bool {
        let rel_canon = display_rel(abs, &canon_source_root);
        let rel_raw = display_rel(abs, &index.source_root);
        e.swift_files_rel.iter().any(|r| {
            r == &rel_canon
                || r == &rel_raw
                || fs::canonicalize(index.source_root.join(r))
                    .ok()
                    .is_some_and(|c| c == abs)
        })
    };

    if let Some(ref edited_abs) = explicit_file_opt {
        let exists_in_any = index
            .targets
            .iter()
            .any(|e| matches_file_in_entry(e, edited_abs));
        if !edited_abs.is_file() {
            if exists_in_any {
                let entry = index
                    .targets
                    .iter()
                    .find(|e| matches_file_in_entry(e, edited_abs))
                    .unwrap();
                return Ok(make_requires_full_rebuild_result(
                    entry,
                    edited_abs.clone(),
                    format!("Swift source file deleted: {}", edited_abs.display()),
                    t_total.elapsed(),
                ));
            }
            bail!(
                "hot-patch Swift file does not exist: {}",
                edited_abs.display()
            );
        }
    }

    let effective_platform = if let Some(ref rp) = requested_plat_norm {
        rp.clone()
    } else if !index.default_platform.trim().is_empty() {
        index.default_platform.trim().to_string()
    } else if let Some(ref edited_abs) = explicit_file_opt {
        index
            .targets
            .iter()
            .find(|e| matches_file_in_entry(e, edited_abs))
            .map(|e| e.platform.clone())
            .unwrap_or_else(|| {
                index
                    .targets
                    .first()
                    .map(|e| e.platform.clone())
                    .unwrap_or_else(|| "ios-simulator".to_string())
            })
    } else {
        index
            .targets
            .first()
            .map(|e| e.platform.clone())
            .unwrap_or_else(|| "ios-simulator".to_string())
    };

    let plat_targets: Vec<&DirectHotTargetEntry> = index
        .targets
        .iter()
        .filter(|e| e.platform.eq_ignore_ascii_case(&effective_platform))
        .collect();
    if plat_targets.is_empty() {
        let req_label = opts
            .platform
            .as_deref()
            .unwrap_or(effective_platform.as_str());
        if let Some(ref edited_abs) = explicit_file_opt {
            bail!(
                "file '{}' was not found for platform '{}' in {} (run `xcloom build --local --platform {} --engine direct` first)",
                edited_abs.display(),
                req_label,
                index_path.display(),
                req_label
            );
        }
        bail!(
            "no indexed targets found for platform '{}' in {} (run `xcloom build --local --platform {} --engine direct` first)",
            req_label,
            index_path.display(),
            req_label
        );
    }

    let mut explicit_new_file_target: Option<(&DirectHotTargetEntry, String)> = None;
    if let Some(ref edited_abs) = explicit_file_opt {
        let found_for_plat = plat_targets
            .iter()
            .any(|e| matches_file_in_entry(e, edited_abs));
        if !found_for_plat {
            if let Some(sibling_target) = find_sibling_target_for_new_swift_file(
                &plat_targets,
                &index.source_root,
                edited_abs,
            ) {
                let rel = display_rel(edited_abs, &canon_source_root);
                explicit_new_file_target = Some((sibling_target, rel));
            } else {
                if let Some(ref req_plat) = opts.platform {
                    bail!(
                        "file '{}' was not found for platform '{}' in {} (run `xcloom build --local --platform {} --engine direct` first)",
                        edited_abs.display(),
                        req_plat,
                        index_path.display(),
                        req_plat
                    );
                }
                bail!(
                    "file '{}' was not found in any Swift target in {}",
                    edited_abs.display(),
                    index_path.display()
                );
            }
        }
    }

    // Scan all targets on `effective_platform` for:
    //   1. Deleted Swift files (`swift_files_rel` entry missing on disk)
    //   2. Newly added Swift files (borrowing sibling target compiler flags cleanly!)
    //   3. Modified Swift files (`file_hashes` mismatch or explicit `file_path`)
    // Compiler-backed Mach-O reflection metadata verification (`hot_layout_binary`) runs on
    // every compiled `.o` against each dirty target's resolved baseline code image.
    struct DirtyTargetWork<'a> {
        entry: &'a DirectHotTargetEntry,
        dirty_abs_files: Vec<(String, PathBuf, String)>,
        baseline_bins: Vec<PathBuf>,
        has_existing_indexed_file: bool,
    }
    type NewlyDiscoveredTarget = (String, String, Vec<(String, String)>);
    let mut dirty_targets: Vec<DirtyTargetWork<'_>> = Vec::new();
    let mut newly_discovered_by_target: Vec<NewlyDiscoveredTarget> = Vec::new();

    for entry in &plat_targets {
        // If `scheme_or_target` names a specific non-app SPM module and `entry` is neither that
        // target nor an upstream local SPM dependency, we still check added/deleted on matching
        // targets.
        let scheme_matches = opts.scheme_or_target.as_deref().is_none_or(|s| {
            entry.target_name.eq_ignore_ascii_case(s)
                || entry.module_name.eq_ignore_ascii_case(s)
                || entry.is_local_spm
        });
        if !scheme_matches {
            continue;
        }

        // 1. Deleted files
        for rel in &entry.swift_files_rel {
            let abs = index.source_root.join(rel);
            if !abs.is_file() {
                return Ok(make_requires_full_rebuild_result(
                    entry,
                    abs.clone(),
                    format!(
                        "Swift source file deleted from target '{}': {rel}",
                        entry.target_name
                    ),
                    t_total.elapsed(),
                ));
            }
        }

        let mut target_dirty: Vec<(String, PathBuf, String)> = Vec::new();
        let mut seen_dirty_canon: BTreeSet<PathBuf> = BTreeSet::new();

        // 2. Newly added Swift files: borrow this target's module & compiler flags instead of
        //    forcing a full rebuild. ALWAYS scan `entry.target_source_dirs` even when `--file`
        //    is passed so newly created sibling `.swift` files are compiled and persisted into
        //    `hot-index.json`.
        let mut target_newly_discovered: Vec<(String, String)> = Vec::new();
        if let Some((matched_entry, ref new_rel)) = explicit_new_file_target
            && std::ptr::eq(matched_entry, *entry)
            && let Some(ref edited_abs) = explicit_file_opt
        {
            let cur_hash = SwiftSourceReader::sha256_file_hex(edited_abs)?;
            if seen_dirty_canon.insert(edited_abs.clone()) {
                target_newly_discovered.push((new_rel.clone(), cur_hash.clone()));
                target_dirty.push((new_rel.clone(), edited_abs.clone(), cur_hash));
            }
        }
        if !entry.target_source_dirs.is_empty() {
            let known: BTreeSet<&str> = entry
                .dir_swift_snapshot_rel
                .iter()
                .map(String::as_str)
                .chain(entry.swift_files_rel.iter().map(String::as_str))
                .collect();
            let now_files =
                collect_swift_files_in_dirs(&entry.target_source_dirs, &index.source_root);
            for nf in now_files {
                if !known.contains(nf.as_str()) {
                    let added_abs = index.source_root.join(&nf);
                    let canon = fs::canonicalize(&added_abs).unwrap_or(added_abs);
                    if canon.is_file() && seen_dirty_canon.insert(canon.clone()) {
                        let cur_hash = SwiftSourceReader::sha256_file_hex(&canon)?;
                        target_newly_discovered.push((nf.clone(), cur_hash.clone()));
                        target_dirty.push((nf, canon, cur_hash));
                    }
                }
            }
        }

        // 3. Modified files
        let mut has_existing_indexed_file = false;
        for rel in &entry.swift_files_rel {
            let abs = index.source_root.join(rel);
            let canon = fs::canonicalize(&abs).unwrap_or_else(|_| abs.clone());
            let cur_hash = SwiftSourceReader::sha256_file_hex(&canon)?;
            let is_explicit = explicit_file_opt.as_deref() == Some(canon.as_path());
            let is_changed = match entry.file_hashes.get(rel) {
                Some(prev_h) => prev_h != &cur_hash,
                None => is_explicit,
            };
            if (is_changed || is_explicit) && seen_dirty_canon.insert(canon.clone()) {
                has_existing_indexed_file = true;
                target_dirty.push((rel.clone(), canon, cur_hash));
            }
        }

        if !target_newly_discovered.is_empty() {
            newly_discovered_by_target.push((
                entry.target_name.clone(),
                entry.platform.clone(),
                target_newly_discovered,
            ));
        }

        if !target_dirty.is_empty() {
            if !entry.enable_testability {
                // A patch cannot reach the target's internal symbols; a full rebuild still
                // applies the edit, so callers rebuild instead of stopping.
                let first = target_dirty[0].1.clone();
                return Ok(make_requires_full_rebuild_result(
                    entry,
                    first,
                    format!(
                        "XCLOOM-HOT-TESTABILITY: target '{}' was compiled without `-enable-testing` (`ENABLE_TESTABILITY=NO`), so a patch cannot reach its internal symbols; rebuilding instead (set `ENABLE_TESTABILITY=YES` in Debug to hot-patch)",
                        entry.target_name
                    ),
                    t_total.elapsed(),
                ));
            }
            // Fail closed before invoking swift-frontend if no baseline Mach-O code image is
            // resolvable for compiler-backed binary ABI verification.
            let baseline_bins = match resolve_entry_baseline_code_images(entry) {
                Ok(paths) => paths,
                Err(reason) => {
                    let first = target_dirty[0].1.clone();
                    return Ok(make_requires_full_rebuild_result(
                        entry,
                        first,
                        reason,
                        t_total.elapsed(),
                    ));
                }
            };
            dirty_targets.push(DirtyTargetWork {
                entry,
                dirty_abs_files: target_dirty,
                baseline_bins,
                has_existing_indexed_file,
            });
        }
    }

    if dirty_targets.is_empty() {
        bail!(
            "no modified Swift files detected since the last direct build in {} (edit a .swift file or pass `--file <path>`)",
            index.source_root.display()
        );
    }

    // Order dirty targets by explicit target kind so local SwiftPM libraries and static
    // libraries ALWAYS compile and refresh `.swiftmodule` BEFORE dynamic frameworks, app
    // extensions, and the main application target (never promoting a static library to primary).
    dirty_targets.sort_by(|a, b| {
        a.entry
            .effective_target_kind()
            .compile_rank()
            .cmp(&b.entry.effective_target_kind().compile_rank())
            .then_with(|| a.entry.target_name.cmp(&b.entry.target_name))
    });

    let primary_entry = dirty_targets.last().map(|w| w.entry).unwrap();
    let non_hot_ready_targets =
        collect_non_hot_ready_targets(dirty_targets.iter().map(|w| w.entry));
    let all_targets_hot_ready = non_hot_ready_targets.is_empty();
    let primary_module_name = primary_entry.module_name.clone();
    let primary_target_name = primary_entry.target_name.clone();
    let primary_platform = primary_entry.platform.clone();
    let primary_triple = primary_entry.triple.clone();

    let dev_dir = opts
        .developer_dir
        .clone()
        .unwrap_or_else(|| index.developer_dir.clone());
    let tc_bin = dev_dir.join("Toolchains/XcodeDefault.xctoolchain/usr/bin");
    let swift_frontend_bin = tc_bin.join("swift-frontend");
    let swiftc_bin = tc_bin.join("swiftc");
    let clang_bin = tc_bin.join("clang");
    if !clang_bin.is_file() || (!swift_frontend_bin.is_file() && !swiftc_bin.is_file()) {
        bail!(
            "Xcode direct toolchain tools not found under {}",
            tc_bin.display()
        );
    }
    let comp_bin = if swift_frontend_bin.is_file() {
        &swift_frontend_bin
    } else {
        &swiftc_bin
    };

    let raw_hot_dir = opts.work_dir.join("hot");
    fs::create_dir_all(&raw_hot_dir)?;
    let hot_dir = fs::canonicalize(&raw_hot_dir).unwrap_or(raw_hot_dir);
    let run_id = hot_run_unique_id();
    let refreshed_smod_dir = hot_dir.join(format!("refreshed-swiftmods-{run_id}"));

    let hot_plat = if primary_entry.platform.trim().is_empty() {
        ApplePlatform::IosSimulator
    } else {
        primary_entry
            .platform
            .parse::<ApplePlatform>()
            .with_context(|| {
                format!(
                    "hot index entry for target '{}' in {}",
                    primary_entry.target_name,
                    index_path.display()
                )
            })?
    };
    let effective_sdk_path = primary_entry.sdk_path.as_deref().unwrap_or(&index.sdk_path);
    let effective_sdk_version = primary_entry
        .sdk_version
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(&index.sdk_version);

    let t_compile = Instant::now();
    let mut compiled_files: Vec<PathBuf> = Vec::new();
    let mut refreshed_modules: Vec<String> = Vec::new();
    let mut new_overlays_by_target: BTreeMap<(String, String), AcceptedPatchAbiOverlay> =
        BTreeMap::new();
    let need_spm_module_refresh =
        dirty_targets.len() > 1 && dirty_targets.iter().any(|w| w.entry.is_local_spm);
    if need_spm_module_refresh {
        fs::create_dir_all(&refreshed_smod_dir)?;
    }
    let mut cleanup_guard =
        HotBuildCleanupGuard::new(need_spm_module_refresh.then(|| refreshed_smod_dir.clone()));

    for work in &dirty_targets {
        let entry = work.entry;
        let (common_fe_args, comp_cwd) = build_hot_frontend_common_args(
            entry,
            &index,
            &dev_dir,
            hot_plat,
            effective_sdk_version,
            need_spm_module_refresh.then_some(refreshed_smod_dir.as_path()),
        )?;

        // Build canonical hot-patch `-vfsoverlay` BEFORE local SPM `-emit-module` refresh so both
        // `-emit-module` and `-c` compile identical transformed virtual Swift sources.
        let hot_ov = if index.variant.source_tags {
            let vfs_cache = index
                .cache_dir
                .as_deref()
                .unwrap_or(opts.work_dir.as_path());
            let mut ov_seen: BTreeSet<PathBuf> = BTreeSet::new();
            let mut ov_abs: Vec<PathBuf> = Vec::new();
            for rel in &entry.swift_files_rel {
                let abs = index.source_root.join(rel);
                let canon = fs::canonicalize(&abs).unwrap_or(abs);
                if ov_seen.insert(canon.clone()) {
                    ov_abs.push(canon);
                }
            }
            for (_, canon, _) in &work.dirty_abs_files {
                if ov_seen.insert(canon.clone()) {
                    ov_abs.push(canon.clone());
                }
            }
            prepare_hot_target_vfsoverlay(&index.source_root, &ov_abs, &index.variant, vfs_cache)?
        } else {
            None
        };

        // Refresh upstream local SwiftPM `.swiftmodule` when downstream targets are also dirty
        // so new public/package functions in the SPM module resolve cleanly!
        if need_spm_module_refresh && entry.is_local_spm {
            let smod_out = refreshed_smod_dir.join(format!("{}.swiftmodule", entry.module_name));
            let mut em_seen: BTreeSet<PathBuf> = BTreeSet::new();
            let mut em_inputs: Vec<String> = Vec::new();
            for rel in &entry.swift_files_rel {
                let abs = index.source_root.join(rel);
                let canon = fs::canonicalize(&abs).unwrap_or(abs);
                if em_seen.insert(canon.clone()) {
                    em_inputs.push(canon.display().to_string());
                }
            }
            for (_, canon, _) in &work.dirty_abs_files {
                if em_seen.insert(canon.clone()) {
                    em_inputs.push(canon.display().to_string());
                }
            }
            for generated in &entry.extra_generated_swift {
                if generated.is_file() {
                    em_inputs.push(generated.display().to_string());
                }
            }
            let mut em_args = build_swift_frontend_emit_module_args_pure(&SwiftEmitModuleArgSpec {
                mod_dst: &smod_out,
                abi_dst: None,
                objc_header_arg: None,
                force_enable_testing: false,
                objc_header_before_skip_bodies: false,
                fe_common: &common_fe_args,
                input_args: &em_inputs,
            });
            append_vfsoverlay_args(&mut em_args, hot_ov.as_deref());
            opts.run.reach("emit-module");
            let mut em_cmd = Command::new(comp_bin);
            em_cmd
                .args(&em_args)
                .current_dir(&comp_cwd)
                .env("DEVELOPER_DIR", &dev_dir);
            if let Err(err) = finish_checked_output_limited(
                em_cmd,
                comp_bin,
                &format!("swift-frontend hot -emit-module ({})", entry.module_name),
                &child_limits,
            ) {
                return Err(err.context(HotPatchStage::Compile));
            }
            refreshed_modules.push(entry.module_name.clone());
        }

        // Compile all dirty `.swift` files of `entry` together in one multi-primary invocation
        // while preserving canonical module file order (matching `-emit-module` and the base
        // build) so SILGen assigns implicit inherited protocol conformances identically.
        struct HotSwiftInput {
            arg: String,
            dirty: Option<(usize, String, PathBuf)>,
        }
        let mut dirty_by_canon: std::collections::BTreeMap<PathBuf, (usize, &str)> =
            std::collections::BTreeMap::new();
        for (d_idx, (rel, canon, _)) in work.dirty_abs_files.iter().enumerate() {
            dirty_by_canon.insert(canon.clone(), (d_idx, rel.as_str()));
        }
        let mut all_hot_inputs: Vec<HotSwiftInput> = Vec::new();
        let mut seen_dirty: BTreeSet<PathBuf> = BTreeSet::new();
        for rel in &entry.swift_files_rel {
            let abs = index.source_root.join(rel);
            let canon = fs::canonicalize(&abs).unwrap_or(abs);
            let dirty = dirty_by_canon.get(&canon).map(|&(d_idx, dirty_rel)| {
                seen_dirty.insert(canon.clone());
                (d_idx, dirty_rel.to_string(), canon.clone())
            });
            all_hot_inputs.push(HotSwiftInput {
                arg: canon.display().to_string(),
                dirty,
            });
        }
        for generated in &entry.extra_generated_swift {
            if generated.is_file() {
                let canon = fs::canonicalize(generated).unwrap_or_else(|_| generated.clone());
                let dirty = if !seen_dirty.contains(&canon) {
                    dirty_by_canon.get(&canon).map(|&(d_idx, dirty_rel)| {
                        seen_dirty.insert(canon.clone());
                        (d_idx, dirty_rel.to_string(), canon.clone())
                    })
                } else {
                    None
                };
                all_hot_inputs.push(HotSwiftInput {
                    arg: generated.display().to_string(),
                    dirty,
                });
            }
        }
        for (d_idx, (rel, canon, _)) in work.dirty_abs_files.iter().enumerate() {
            if seen_dirty.insert(canon.clone()) {
                all_hot_inputs.push(HotSwiftInput {
                    arg: canon.display().to_string(),
                    dirty: Some((d_idx, rel.clone(), canon.clone())),
                });
            }
        }
        let primary_indices: Vec<usize> = all_hot_inputs
            .iter()
            .enumerate()
            .filter_map(|(i, inp)| inp.dirty.as_ref().map(|_| i))
            .collect();
        let mut fe_args: Vec<String> = vec!["-frontend".to_string(), "-c".to_string()];
        let ordered_primaries = swift_compile::push_canonical_primary_file_inputs(
            &mut fe_args,
            &all_hot_inputs,
            &primary_indices,
            |inp| inp.arg.as_str(),
        );
        let mut target_objs: Vec<PathBuf> = Vec::with_capacity(ordered_primaries.len());
        for &idx in &ordered_primaries {
            let Some((d_idx, rel, canon)) = &all_hot_inputs[idx].dirty else {
                continue;
            };
            let stem = canon
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("patch");
            let obj_p = hot_dir.join(hot_object_file_name(
                &entry.module_name,
                rel,
                stem,
                &run_id,
                *d_idx,
            ));
            target_objs.push(obj_p);
            compiled_files.push(canon.clone());
        }
        fe_args.extend(common_fe_args);
        append_hot_patch_mode_flags(&mut fe_args);
        append_vfsoverlay_args(&mut fe_args, hot_ov.as_deref());
        for obj_p in &target_objs {
            fe_args.push("-o".into());
            fe_args.push(obj_p.display().to_string());
        }

        opts.run.reach("compile");
        let mut comp_cmd = Command::new(comp_bin);
        comp_cmd
            .args(&fe_args)
            .current_dir(&comp_cwd)
            .env("DEVELOPER_DIR", &dev_dir);
        let obj_start = cleanup_guard.objs.len();
        cleanup_guard.objs.extend(target_objs);
        if let Err(err) = finish_checked_output_limited(
            comp_cmd,
            comp_bin,
            &format!("swift-frontend hot-patch ({})", entry.module_name),
            &child_limits,
        ) {
            return Err(err.context(HotPatchStage::Compile));
        }

        // Unconditional compiler-backed ABI verification against every resolved baseline Mach-O
        // host image, merged with this target's already-accepted patch ABI overlay.
        let (abi_changes, new_overlay) =
            super::hot_layout_binary::verify_patch_objects_against_baselines_with_overlay(
                &work.baseline_bins,
                &entry.module_name,
                work.has_existing_indexed_file,
                &entry.accepted_abi_overlay,
                &cleanup_guard.objs[obj_start..],
            );
        if !abi_changes.is_empty() {
            let first_src = work
                .dirty_abs_files
                .first()
                .map(|(_, p, _)| p.clone())
                .unwrap_or_default();
            let summary = abi_changes
                .iter()
                .take(4)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ");
            return Ok(make_requires_full_rebuild_result(
                entry,
                first_src,
                format!(
                    "XCLOOM-HOT-ABI-CHANGED: compiler ABI check detected incompatible layout/vtable/generic/opaque-result change in target '{}': {summary}; a full rebuild/OTA is required",
                    entry.target_name
                ),
                t_total.elapsed(),
            ));
        }
        if !new_overlay.is_empty() {
            new_overlays_by_target
                .entry((entry.target_name.clone(), entry.platform.clone()))
                .or_default()
                .merge_from(&new_overlay);
        }
    }
    cleanup_guard.finish_temp_dir();
    let compile_ms = t_compile.elapsed().as_millis() as u64;

    // Compute content-addressed `<sha12>` over compiled `.o` bytes + module + triple so two
    // distinct patch generations NEVER collide on filename or `@rpath/patch-<sha12>.dylib` install_name!
    let mut patch_hasher = Sha256::new();
    patch_hasher.update(b"xcloom-hot-patch-v3\0");
    patch_hasher.update(primary_entry.module_name.as_bytes());
    patch_hasher.update(b"\0");
    patch_hasher.update(primary_entry.triple.as_bytes());
    patch_hasher.update(b"\0");
    for obj_p in &cleanup_guard.objs {
        let bytes = super::hot_layout_binary::read_bounded_macho_bytes(obj_p)?;
        patch_hasher.update((bytes.len() as u64).to_le_bytes());
        patch_hasher.update(&bytes);
    }
    let patch_sha12 = hex::encode(&patch_hasher.finalize()[..6]);
    let install_name = format!("@rpath/patch-{patch_sha12}.dylib");
    let out_dylib = opts
        .out_dylib
        .clone()
        .unwrap_or_else(|| hot_dir.join(format!("patch-{patch_sha12}.dylib")));
    let out_parent = out_dylib.parent().unwrap_or(hot_dir.as_path());
    fs::create_dir_all(out_parent)?;
    let mut staged_dylib =
        StagedFileGuard::new(out_parent.join(format!(".patch-{patch_sha12}-{run_id}.dylib.tmp")));

    // Step 2: Compile/reuse `hot_rebind.c` constructor object and fast dynamic library link
    // with `-undefined dynamic_lookup -Wl,-no_deduplicate` so `_TX` slots rebind on `dlopen`.
    let t_link = Instant::now();
    let appex_api_only = primary_entry.is_appex || primary_entry.application_extension_api_only;
    let rebind_obj = compile_cached_hot_rebind_object(
        &clang_bin,
        &dev_dir,
        effective_sdk_path,
        &primary_entry.triple,
        appex_api_only,
        &hot_dir,
        &run_id,
        &child_limits,
    )?;
    let plat_subdir = hot_plat.sdk_platform_name();
    let mut link_args = vec![
        "-target".to_string(),
        primary_entry.triple.clone(),
        "-isysroot".to_string(),
        effective_sdk_path.display().to_string(),
        "-dynamiclib".to_string(),
        "-install_name".to_string(),
        install_name.clone(),
        "-Xlinker".to_string(),
        "-undefined".to_string(),
        "-Xlinker".to_string(),
        "dynamic_lookup".to_string(),
        "-Xlinker".to_string(),
        "-no_deduplicate".to_string(),
        "-L".to_string(),
        effective_sdk_path
            .join("usr/lib/swift")
            .display()
            .to_string(),
        "-F".to_string(),
        effective_sdk_path
            .join("System/Library/Frameworks")
            .display()
            .to_string(),
        "-Xlinker".to_string(),
        "-rpath".to_string(),
        "-Xlinker".to_string(),
        "/usr/lib/swift".to_string(),
    ];
    let tc_swift_lib = dev_dir
        .join("Toolchains/XcodeDefault.xctoolchain/usr/lib/swift")
        .join(plat_subdir);
    if tc_swift_lib.is_dir() {
        link_args.push("-L".into());
        link_args.push(tc_swift_lib.display().to_string());
    }
    if appex_api_only {
        link_args.push("-fapplication-extension".into());
    }
    link_args.push(rebind_obj.display().to_string());
    for obj_p in &cleanup_guard.objs {
        link_args.push(obj_p.display().to_string());
    }
    link_args.push("-lobjc".into());
    link_args.push("-o".into());
    link_args.push(staged_dylib.path().display().to_string());

    opts.run.reach("link");
    let mut link_cmd = Command::new(&clang_bin);
    link_cmd.args(&link_args).env("DEVELOPER_DIR", &dev_dir);
    let link_res = finish_checked_output_limited(
        link_cmd,
        &clang_bin,
        &format!(
            "clang -dynamiclib hot-patch ({})",
            primary_entry.module_name
        ),
        &child_limits,
    )
    .map(|_| ());
    let objects = PatchObjects(cleanup_guard.into_objects());
    // Kept objects are deleted by the guard on every error return below.
    let objects = if opts.run.keep_objects && link_res.is_ok() {
        Some(objects)
    } else {
        drop(objects);
        None
    };
    if let Err(err) = link_res {
        return Err(err.context(HotPatchStage::Link));
    }
    set_exec_permissions(staged_dylib.path())?;
    let link_ms = t_link.elapsed().as_millis() as u64;

    // Step 3: Mach-O code signing via `xcloom-sign` before atomic publish
    let t_sign = Instant::now();
    let sign_opts = PureSignOptions {
        identifier: format!("io.xcloom.hot.{}.{patch_sha12}", primary_entry.module_name),
        team_id: opts.team_id.clone(),
        entitlements: None,
        info_plist_bytes: None,
        code_resources_bytes: None,
        material: opts.signing_material.clone(),
    };
    opts.run.reach("sign");
    if let Err(err) = opts
        .run
        .cancel
        .as_ref()
        .map_or(Ok(()), |c| c.check("hot-patch code signing"))
        .and_then(|()| sign_macho_file_pure(staged_dylib.path(), &sign_opts))
    {
        return Err(err.context(HotPatchStage::Sign));
    }
    // Drop immutable borrows of `index` before persisting newly accepted ABI overlays and
    // newly discovered `.swift` files.
    //
    // `abi_overlay` is a monotonic safety constraint (persisting it immediately can only make
    // subsequent patches stricter, never unsafe), so we ALWAYS persist newly introduced ABI
    // overlays before publishing `out_dylib` even when `defer_index_additions == true`. That
    // closes the window where Patch N+1 builds before Patch N's deferred `on_applied` ack and
    // could otherwise mutate a type introduced in Patch N. Newly discovered `.swift` file paths
    // and hashes remain deferred in `pending_index_additions` until `commit_hot_index_additions`.
    drop(dirty_targets);
    drop(explicit_new_file_target);
    drop(plat_targets);
    let mut overlay_additions: Vec<HotIndexAddition> = Vec::new();
    for ((target_name, platform), overlay) in new_overlays_by_target {
        if !overlay.is_empty() {
            overlay_additions.push(HotIndexAddition {
                target_name,
                platform,
                rel: String::new(),
                hash: String::new(),
                abi_overlay: Some(overlay),
            });
        }
    }
    let mut file_additions: Vec<HotIndexAddition> = Vec::new();
    for (target_name, platform, files) in newly_discovered_by_target {
        for (rel, hash) in files {
            file_additions.push(HotIndexAddition {
                target_name: target_name.clone(),
                platform: platform.clone(),
                rel,
                hash,
                abi_overlay: None,
            });
        }
    }
    let mut index_changed = apply_index_additions(&mut index, &overlay_additions);
    let pending_index_additions = if opts.run.defer_index_additions {
        file_additions
    } else {
        index_changed |= apply_index_additions(&mut index, &file_additions);
        Vec::new()
    };
    if index_changed {
        save_hot_index_if_changed(&index_path, &index).with_context(|| {
            format!(
                "persisting hot-index.json updates at {}",
                index_path.display()
            )
        })?;
    }

    fs::rename(staged_dylib.path(), &out_dylib).with_context(|| {
        format!(
            "atomically publishing hot-patch dylib {} -> {}",
            staged_dylib.path().display(),
            out_dylib.display()
        )
    })?;
    staged_dylib.disarm();
    let sign_ms = t_sign.elapsed().as_millis() as u64;

    let dylib_bytes = fs::metadata(&out_dylib)?.len();
    let total_dur = t_total.elapsed();
    let primary_source = explicit_file_opt
        .or_else(|| compiled_files.first().cloned())
        .unwrap_or_default();

    Ok(DirectHotPatchResult {
        engine: "direct".to_string(),
        module_name: primary_module_name,
        target_name: primary_target_name,
        source_file: primary_source,
        compiled_files,
        refreshed_modules,
        requires_full_rebuild: false,
        rebuild_reason: None,
        hot_ready: all_targets_hot_ready,
        non_hot_ready_targets,
        patch_sha12,
        pending_index_additions,
        object_paths: objects.map(PatchObjects::keep).unwrap_or_default(),
        install_name,
        dylib_path: out_dylib,
        dylib_bytes,
        platform: primary_platform,
        triple: primary_triple,
        compile_ms,
        link_ms,
        sign_ms,
        total_ms: total_dur.as_millis() as u64,
        total_seconds: total_dur.as_secs_f64(),
    })
}

#[path = "hot_index.rs"]
mod hot_index;

#[cfg(test)]
use hot_index::compute_static_and_spm_host_images;
pub use hot_index::read_hot_index_json;
use hot_index::resolve_entry_baseline_code_images;
pub(super) use hot_index::{
    persist_app_hot_index, read_hot_index_json_confined, PersistAppHotIndexSpec,
};

#[cfg(test)]
#[path = "hot_tests.rs"]
mod tests;
