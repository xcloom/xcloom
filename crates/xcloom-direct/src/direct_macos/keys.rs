use super::*;
use crate::pbxproj_build::{
    display_rel, fingerprint_header_dirs_rel, hash_swiftmodule_dir, normalize_cache_key_arg,
    LinuxProjectKind,
};
use crate::sandbox::SandboxMode;
use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use xcloom_core::cas_entry;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_sign::SigningMaterial;

/// Immutable point-in-time snapshot of live Direct Engine compile progress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectProgressSnapshot {
    pub targets_done: u32,
    pub targets_total: u32,
    pub cache_hits: u32,
    pub cache_misses: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_target: Option<String>,
}

impl DirectProgressSnapshot {
    pub fn is_empty(&self) -> bool {
        self.targets_done == 0
            && self.targets_total == 0
            && self.cache_hits == 0
            && self.cache_misses == 0
            && self.active_target.is_none()
    }
}

/// Lightweight lock-free atomic counters updated by the Direct Build Engine while compiling
/// targets, read by remote worker heartbeats and by the CLI's live progress line for local
/// builds. A local `xcodebuild` run reports into the same counters through [`Self::record_task`].
#[derive(Debug, Default)]
pub struct DirectProgressCounters {
    targets_done: AtomicU32,
    targets_total: AtomicU32,
    cache_hits: AtomicU32,
    cache_misses: AtomicU32,
    /// Finished `xcodebuild` compile and link tasks; the Direct Engine counts targets instead.
    /// Kept out of [`DirectProgressSnapshot`] so the heartbeat wire format is unchanged.
    tasks_done: AtomicU32,
    active_target: Mutex<Option<String>>,
    /// Every finished target in order, with the time it finished, for the CLI's one line per
    /// target when stderr is not a terminal. Kept out of [`DirectProgressSnapshot`] too.
    finished: Mutex<Vec<(Option<String>, std::time::Instant)>>,
}

impl DirectProgressCounters {
    pub fn set_targets_total(&self, total: u32) {
        self.targets_total.store(total, Ordering::Relaxed);
    }

    pub fn add_targets_total(&self, extra: u32) {
        self.targets_total.fetch_add(extra, Ordering::Relaxed);
    }

    pub fn set_active_target(&self, name: Option<&str>) {
        if let Ok(mut g) = self.active_target.lock() {
            *g = name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.chars().take(120).collect());
        }
    }

    /// `target_name` finished. It stops being the active target (another target that started
    /// meanwhile stays active), so a progress line never shows a finished target as running.
    pub fn record_target_done(&self, target_name: Option<&str>) {
        let done = self
            .targets_done
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        let _ = self
            .targets_total
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                (done > cur).then_some(done)
            });
        let name = target_name.map(str::trim).filter(|s| !s.is_empty());
        if let (Some(name), Ok(mut active)) = (name, self.active_target.lock())
            && active
                .as_deref()
                .is_some_and(|a| a.chars().eq(name.chars().take(120)))
        {
            *active = None;
        }
        if let Ok(mut finished) = self.finished.lock() {
            finished.push((name.map(str::to_string), std::time::Instant::now()));
        }
    }

    /// Targets that finished after the first `start` ones, in the order they finished.
    pub fn finished_targets_since(
        &self,
        start: usize,
    ) -> Vec<(Option<String>, std::time::Instant)> {
        self.finished
            .lock()
            .map(|f| f.get(start..).map(<[_]>::to_vec).unwrap_or_default())
            .unwrap_or_default()
    }

    pub fn record_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }

    /// One `xcodebuild` compile or link task started in `target`.
    pub fn record_task(&self, target: Option<&str>) {
        self.tasks_done.fetch_add(1, Ordering::Relaxed);
        if target.is_some() {
            self.set_active_target(target);
        }
    }

    pub fn tasks_done(&self) -> u32 {
        self.tasks_done.load(Ordering::Relaxed)
    }

    pub fn snapshot(&self) -> DirectProgressSnapshot {
        let targets_done = self.targets_done.load(Ordering::Relaxed);
        let targets_total = self.targets_total.load(Ordering::Relaxed).max(targets_done);
        let active_target = self.active_target.lock().ok().and_then(|g| g.clone());
        DirectProgressSnapshot {
            targets_done,
            targets_total,
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            cache_misses: self.cache_misses.load(Ordering::Relaxed),
            active_target,
        }
    }
}

#[derive(Clone)]
pub struct MacosDirectBuildOptions {
    pub project_path: PathBuf,
    pub project_kind: LinuxProjectKind,
    pub platform: ApplePlatform,
    pub scheme_or_target: Option<String>,
    pub configuration: String,
    pub developer_dir: Option<PathBuf>,
    /// Persistent per-worktree build directory (kept across incremental rebuilds).
    pub work_dir: PathBuf,
    /// Shared cross-worktree content-addressed action cache directory.
    pub cache_dir: PathBuf,
    /// Optional cross-project global CAS directory for immutable third-party SwiftPM targets,
    /// manifest dumps, and shared SDK module caches (`None` by default so unit tests never touch
    /// `$HOME/.cache`).
    pub global_cache_dir: Option<PathBuf>,
    /// Pre-seeded `SourcePackages` directories (`checkouts/` + `artifacts/`).
    pub cloned_source_packages_dirs: Vec<PathBuf>,
    pub allow_untrusted_plugins: bool,
    /// Permit running `PBXShellScriptBuildPhase` post-build scripts on trusted local builds.
    pub allow_run_scripts: bool,
    pub sandbox_mode: SandboxMode,
    pub allow_unsupported: BTreeSet<String>,
    pub team_id: String,
    pub signing_material: SigningMaterial,
    pub code_sign: bool,
    pub extra_build_settings: BTreeMap<String, String>,
    /// Main application `.mobileprovision` / `.provisionprofile` to embed for physical device (`iphoneos`) builds.
    pub profile_path: Option<PathBuf>,
    /// Provisioning profiles for embedded `.appex` extensions (matched by bundle ID specificity).
    pub extension_profile_paths: Vec<PathBuf>,
    /// Optional directories to scan for matching `.mobileprovision` profiles when explicit paths are omitted.
    pub profile_search_dirs: Vec<PathBuf>,
    /// Optional XCLoom partitioned provisioning cache root (`<root>/<team_id>/manifest.json`).
    pub provisioning_cache_dir: Option<PathBuf>,
    /// Optional `.ipa` output path (`Payload/<App>.app` deterministic ZIP via `xcloom-pack`).
    pub output_ipa: Option<PathBuf>,
    /// Explicit inspection opt-in allowing ad-hoc signing on physical `iphoneos` builds.
    pub adhoc_inspect: bool,
    /// Explicitly emit `.dSYM` bundles via parallel CAS-cached `dsymutil` (in addition to
    /// `DEBUG_INFORMATION_FORMAT=dwarf-with-dsym`, which is Xcode's default for Release builds).
    pub generate_dsyms: bool,
    /// Emit the host application's `.swiftmodule` so unit-test targets can `@testable import` it.
    pub emit_app_swiftmodule: bool,
    /// Directory bounding every path the project may reference (local SwiftPM packages, sibling
    /// projects); callers resolve it with `resolve_trusted_project_confine_root` so preflight and build
    /// agree. `None` falls back to the same rule applied to the project's parent directory.
    pub workspace_confine_root: Option<PathBuf>,
    /// Additional environment variables (resolved framework env, `.xcloom.json` `build_env`,
    /// `XCLOOM_BUILD_ENV_PASS`) injected into `PBXShellScriptBuildPhase` subprocesses and hashed
    /// into script phase cache signatures.
    pub script_env: BTreeMap<String, String>,
    /// Emit hot-reload dynamic dispatch thunks (`-Xfrontend -enable-implicit-dynamic`) on host
    /// app/framework targets and local SwiftPM targets, and link with `-Wl,-interposable`.
    pub hot_ready: bool,
    /// Apply line-preserving SwiftUI source-location tags (`xcloom.src:<file>:<line>:<view>`) via
    /// `-vfsoverlay (use-external-names: false)` without mirroring the repository on disk.
    pub source_tags: bool,
    /// Build artifact layout dimension (`DevLayout::SingleBinary` by default; `DevLayout::TwoLayer`
    /// opts into two-layer `.dev` split linking) for 3D [`BuildVariantId`] isolation.
    pub dev_layout: DevLayout,
    /// True when the caller explicitly requested `--no-runtime` (disables two-layer `.dev`).
    pub no_runtime: bool,
    /// True for untrusted PR builds (strictly suppresses local `-index-store-path` writes in
    /// addition to `!allow_untrusted_plugins`).
    pub untrusted_pr: bool,
    /// Optional shared atomic progress counters observed by remote worker heartbeats.
    pub progress: Option<Arc<DirectProgressCounters>>,
    /// What the run uses the scheme `scheme_or_target` names for. The build is refused when that
    /// scheme has contents the engine ignores for this use (Build action pre- and post-actions,
    /// and for [`SchemeUse::Archive`](crate::xcscheme::SchemeUse::Archive) the Archive action's
    /// too). `None` for the host app a test build assembles: the test scheme was checked instead,
    /// and the app's own scheme is not part of that run.
    pub scheme_use: Option<crate::xcscheme::SchemeUse>,
    /// True when the caller (e.g. `engine_select` before `xcodebuild -resolvePackageDependencies`)
    /// already executed this scheme's trusted `BuildAction` `<PreActions>` for the current
    /// invocation, preventing duplicate `<PreActions>` execution inside `build_macos_direct`.
    pub scheme_pre_actions_already_ran: bool,
    /// Optional cooperative cancellation token (e.g. from CLI [`TerminationSignalGuard`]). When
    /// set, direct compiler/linker subprocesses run in isolated process groups and are canceled
    /// promptly when the token fires without affecting unrelated cleanup commands.
    pub cancel: Option<xcloom_core::process_guard::CancelToken>,
}

/// Resolve the default cross-project global direct CAS directory for immutable third-party
/// SwiftPM targets, manifest dumps, and SDK caches.
///
/// Always returns `None` under `#[cfg(test)]` (so tests never read or mutate `$HOME/.cache`)
/// or when `XCLOOM_NO_GLOBAL_CAS` is set (`1`/`true`/`yes`/`on`).
pub fn default_global_direct_cas_dir() -> Option<PathBuf> {
    if cfg!(test) {
        return None;
    }
    resolve_global_direct_cas_dir_from_env(
        env::var("XCLOOM_NO_GLOBAL_CAS").ok().as_deref(),
        env::var("XCLOOM_GLOBAL_CAS_DIR").ok().as_deref(),
        Some(&xcloom_core::cache_root::shared_cache_root()),
    )
}

pub(super) fn resolve_global_direct_cas_dir_from_env(
    no_global: Option<&str>,
    explicit_dir: Option<&str>,
    shared_cache_root: Option<&Path>,
) -> Option<PathBuf> {
    if no_global.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    }) {
        return None;
    }
    if let Some(d) = explicit_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(d));
    }
    shared_cache_root.map(|root| root.join("global-direct-cas"))
}

impl MacosDirectBuildOptions {
    pub fn new(
        project_path: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
        cache_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            project_path: project_path.into(),
            project_kind: LinuxProjectKind::Auto,
            platform: ApplePlatform::IosSimulator,
            scheme_or_target: None,
            configuration: "Debug".to_string(),
            developer_dir: None,
            work_dir: work_dir.into(),
            cache_dir: cache_dir.into(),
            global_cache_dir: None,
            cloned_source_packages_dirs: Vec::new(),
            allow_untrusted_plugins: true,
            allow_run_scripts: false,
            sandbox_mode: SandboxMode::Auto,
            allow_unsupported: BTreeSet::new(),
            team_id: String::new(),
            signing_material: SigningMaterial::AdHoc,
            code_sign: true,
            extra_build_settings: BTreeMap::new(),
            profile_path: None,
            extension_profile_paths: Vec::new(),
            profile_search_dirs: Vec::new(),
            provisioning_cache_dir: None,
            output_ipa: None,
            adhoc_inspect: false,
            generate_dsyms: false,
            emit_app_swiftmodule: false,
            workspace_confine_root: None,
            script_env: BTreeMap::new(),
            hot_ready: false,
            source_tags: false,
            dev_layout: DevLayout::SingleBinary,
            no_runtime: false,
            untrusted_pr: false,
            progress: None,
            scheme_use: Some(crate::xcscheme::SchemeUse::Build),
            scheme_pre_actions_already_ran: false,
            cancel: None,
        }
    }

    /// Canonical 3D [`BuildVariant`] (`source_tags`, `hot_ready`, `dev_layout`) for this build.
    pub fn effective_variant(&self) -> BuildVariant {
        let hot_ready = self.hot_ready
            || self
                .extra_build_settings
                .get("OTHER_SWIFT_FLAGS")
                .is_some_and(|v| v.contains("-enable-implicit-dynamic"));
        BuildVariant {
            source_tags: self.source_tags,
            hot_ready,
            dev_layout: self.dev_layout,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MacosDirectPhaseTimingsMs {
    pub plan_ms: u64,
    pub spm_ms: u64,
    #[serde(default)]
    pub scripts_ms: u64,
    pub compile_ms: u64,
    pub assets_ms: u64,
    pub link_ms: u64,
    pub bundle_sign_ms: u64,
    #[serde(default)]
    pub dsym_ms: u64,
    #[serde(default)]
    pub finalize_ms: u64,
    #[serde(default)]
    pub receipt_ms: u64,
}

impl MacosDirectPhaseTimingsMs {
    /// Sum of all non-overlapping direct-engine top-level phase timings in milliseconds.
    pub fn attributed_ms(&self) -> u64 {
        self.plan_ms
            .saturating_add(self.spm_ms)
            .saturating_add(self.scripts_ms)
            .saturating_add(self.compile_ms)
            .saturating_add(self.assets_ms)
            .saturating_add(self.link_ms)
            .saturating_add(self.bundle_sign_ms)
            .saturating_add(self.dsym_ms)
            .saturating_add(self.finalize_ms)
            .saturating_add(self.receipt_ms)
    }
}

/// Measured execution record for one always-run `PBXShellScriptBuildPhase`
/// (`alwaysOutOfDate = 1` or empty declared outputs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectAlwaysRunScriptPhase {
    pub target: String,
    pub name: String,
    pub stage: crate::pbxproj_build::PbxScriptStage,
    pub duration_ms: u64,
    #[serde(default)]
    pub memo_hit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MacosDirectBuildResult {
    pub engine: String,
    pub project_kind: LinuxProjectKind,
    pub target_name: String,
    pub bundle_id: String,
    pub short_version: String,
    pub build_number: String,
    pub minimum_os_version: String,
    pub platform: String,
    pub app_path: PathBuf,
    #[serde(default)]
    pub products_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dsym_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_swiftmodule_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipa_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipa_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_profile_bundle_ids: Vec<String>,
    pub total_seconds: f64,
    pub phase_timings_ms: MacosDirectPhaseTimingsMs,
    pub cas_hits: usize,
    pub cas_misses: usize,
    /// Cache entries this build found damaged (failed their seal) and moved aside for rebuild.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub cas_quarantined: usize,
    /// Compiled entries this build took from the cache instead of compiling them (whole Swift
    /// targets, per-file objects, SwiftPM targets, explicit modules, linked binaries, and the
    /// resources that go through the same seal check). Outputs the worktree already held are not
    /// counted.
    #[serde(default)]
    pub cas_entries_reused: u64,
    /// The reused entries whose seal recorded a producer cost, and the recompute time they saved
    /// (each one's producer wall time divided by the producer's output count). Entries pulled
    /// from a remote cache or written by older versions carry no cost, so when
    /// `cas_hits_with_cost < cas_entries_reused` the saving is a lower bound.
    #[serde(default)]
    pub cas_hits_with_cost: u64,
    #[serde(default)]
    pub cas_saved_recompute_ms: u64,
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Structured compiler diagnostics (e.g., Swift / Clang warnings) captured across compiled
    /// targets and restored from CAS hits on warm rebuilds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<xcloom_core::diagnostics::CompilerDiagnostic>,
    pub compiled_swift_targets: usize,
    pub cached_swift_targets: usize,
    pub compiled_spm_targets: usize,
    pub cached_spm_targets: usize,
    pub compiled_actool_catalogs: usize,
    pub cached_actool_catalogs: usize,
    /// C/ObjC/C++ translation units compiled fresh on CAS miss.
    #[serde(default)]
    pub compiled_clang_units: usize,
    /// Non-actool resource/metadata compilation steps (Metal, IB, CoreData, `.xcstrings`,
    /// custom build rules, AppIntents) executed on CAS miss.
    #[serde(default)]
    pub compiled_resources: usize,
    /// Layer 2 delegated dependency targets built via isolated `xcodebuild` on CAS miss.
    #[serde(default)]
    pub compiled_delegated_targets: usize,
    /// Target link / static-archive steps executed on CAS miss.
    #[serde(default)]
    pub linked_targets: usize,
    /// Bundle / extension signing steps executed on CAS miss.
    #[serde(default)]
    pub signed_bundles: usize,
    /// Concrete bounded examples of CAS misses recorded during this build (for `--explain-cache`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cas_miss_examples: Vec<String>,
    /// Downstream Swift targets that hit CAS without recompiling because an upstream recompiled
    /// Swift module preserved its canonical ABI interface digest.
    #[serde(default)]
    pub abi_pruned_targets: usize,
    /// Individual `.o` compilation units restored from per-file CAS via `clonefile(2)`.
    #[serde(default)]
    pub perfile_o_hits: usize,
    /// Individual `.o` compilation units compiled fresh on per-file CAS miss.
    #[serde(default)]
    pub perfile_o_misses: usize,
    /// Explicit module nodes (`.pcm` / `.swiftmodule`) restored from CAS via `clonefile(2)`.
    #[serde(default)]
    pub explicit_module_hits: usize,
    /// Explicit module nodes compiled fresh on CAS miss via `swift-frontend`.
    #[serde(default)]
    pub explicit_module_misses: usize,
    /// `swift-frontend -scan-dependencies` invocations skipped via on-disk scan-graph cache hit.
    #[serde(default)]
    pub explicit_scan_cache_hits: usize,
    /// True when at least one Swift target fell back from explicit modules to implicit module cache.
    #[serde(default)]
    pub explicit_module_fallback: bool,
    /// Non-app dependency target names built via Layer 2 per-target hybrid delegation (`xcodebuild`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delegated_targets: Vec<String>,
    /// `(bucket, entry_name)` pairs read from `global_cache_dir` during this build so remote-CAS
    /// sync can still upload warm-Mac global artifacts whose mtime predates the current build.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub used_global_cas_entries: Vec<(String, String)>,
    /// Per-target concurrent DAG spans recorded from real wall-clock measurements during this
    /// Direct Engine build, consumed by `xcloom trace --chrome-trace`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trace_spans: Vec<xcloom_core::trace::BuildTraceSpan>,
    /// Engine half of the build's `perf_audit` record (`pcm`, `swift`); the worker adds the rest.
    #[serde(
        default,
        skip_serializing_if = "crate::perf_audit::PerfAudit::is_empty"
    )]
    pub perf_audit: crate::perf_audit::PerfAudit,
    /// Always-run `PBXShellScriptBuildPhase` entries (`alwaysOutOfDate = 1` or empty outputs)
    /// executed or memo-replayed during this build, with per-phase wall-clock duration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub always_run_scripts: Vec<DirectAlwaysRunScriptPhase>,
    /// Canonical reason why the top-level build receipt was not saved after this build
    /// (`None` when the receipt was saved, served from an existing receipt, or for standalone
    /// `Package.swift` builds, which do not persist top-level Xcode build receipts).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_skip_reason: Option<ReceiptSkipReason>,
    /// Scrubbed project-relative path (or `<external>/<name>`) that triggered a file-based
    /// receipt skip such as `input_mtime_after_build_start`, when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_skip_path: Option<String>,
    /// Structured per-action cache key breakdowns emitted by the Direct Engine `ActionPlan`
    /// (Clang compile, Swift compile, Link) for `xcloom cache-why` / `--explain-cache`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub action_key_breakdowns: Vec<ActionKeyBreakdown>,
    /// Number of action key breakdowns omitted because the per-build 2048-action buffer cap was
    /// reached.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub action_breakdowns_truncated: usize,
    /// Content-addressed 3D [`BuildVariantId`] (`source_tags`, `hot_ready`, `dev_layout`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant_id: Option<String>,
    /// Number of `.swift` files materialized into virtual `-vfsoverlay` shadow paths during this
    /// build (`0` when no source transform modified any file).
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub transformed_swift_files: usize,
    /// Number of SwiftUI `var body: some View` sites tagged by `--source-tags`.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub source_tagged_sites: usize,
}

#[derive(Default)]
pub(super) struct CasCounters {
    pub(super) hits: AtomicUsize,
    pub(super) misses: AtomicUsize,
    pub(super) compiled_swift: AtomicUsize,
    pub(super) cached_swift: AtomicUsize,
    pub(super) compiled_spm: AtomicUsize,
    pub(super) cached_spm: AtomicUsize,
    pub(super) compiled_actool: AtomicUsize,
    pub(super) cached_actool: AtomicUsize,
    pub(super) compiled_clang: AtomicUsize,
    pub(super) compiled_resources: AtomicUsize,
    pub(super) compiled_delegated: AtomicUsize,
    pub(super) linked_targets: AtomicUsize,
    pub(super) signed_bundles: AtomicUsize,
    pub(super) miss_examples: Mutex<BTreeSet<String>>,
    pub(super) abi_pruned_targets: AtomicUsize,
    pub(super) perfile_o_hits: AtomicUsize,
    pub(super) perfile_o_misses: AtomicUsize,
    pub(super) explicit_module_hits: AtomicUsize,
    pub(super) explicit_module_misses: AtomicUsize,
    pub(super) explicit_scan_cache_hits: AtomicUsize,
    pub(super) explicit_module_fallback: AtomicBool,
    pub(super) seen_actool_keys: Mutex<BTreeSet<String>>,
    pub(super) used_global_entries: Mutex<BTreeSet<(String, String)>>,
    pub(super) bg_cas_handles: Mutex<Vec<std::thread::JoinHandle<()>>>,
    /// Swift targets whose whole-target entry went only to local-only `swift-inc-local`.
    pub(super) local_only_swift_targets: Mutex<BTreeSet<String>>,
    pub(super) pcm_audit: Mutex<Option<crate::perf_audit::PerfAuditPcm>>,
    /// Targets built a slower way than the fast path (`perf_audit.direct_fallbacks`).
    pub(super) fallbacks: Mutex<BTreeSet<crate::perf_audit::DirectFallback>>,
    /// Always-run `PBXShellScriptBuildPhase` timings recorded during this build.
    pub(super) always_run_scripts: Mutex<Vec<DirectAlwaysRunScriptPhase>>,
    /// Bounded per-action cache key breakdowns (keyed by `action_id`) for `cache-why`.
    pub(super) action_breakdowns: Mutex<BTreeMap<String, ActionKeyBreakdown>>,
    /// Number of action breakdowns dropped because `action_breakdowns` hit its 2048-entry cap.
    pub(super) action_breakdowns_truncated: AtomicUsize,
    pub(super) diagnostics:
        std::sync::Arc<Mutex<Vec<xcloom_core::diagnostics::CompilerDiagnostic>>>,
    pub(super) progress: Option<Arc<DirectProgressCounters>>,
    pub(super) variant: BuildVariant,
    pub(super) transformed_swift_files: AtomicUsize,
    pub(super) source_tagged_sites: AtomicUsize,
}

impl CasCounters {
    pub(super) fn with_progress(progress: Option<Arc<DirectProgressCounters>>) -> Self {
        let mut c = Self::default();
        c.progress = progress;
        c
    }
    pub(super) fn hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
        if let Some(ref p) = self.progress {
            p.record_cache_hit();
        }
    }
    pub(super) fn miss(&self) {
        self.misses.fetch_add(1, Ordering::Relaxed);
        if let Some(ref p) = self.progress {
            p.record_cache_miss();
        }
    }
    pub(super) fn add_targets_total(&self, extra: u32) {
        if let Some(ref p) = self.progress {
            p.add_targets_total(extra);
        }
    }
    pub(super) fn set_active_target(&self, name: Option<&str>) {
        if let Some(ref p) = self.progress {
            p.set_active_target(name);
        }
    }
    pub(super) fn record_target_completed(&self, name: Option<&str>) {
        if let Some(ref p) = self.progress {
            p.record_target_done(name);
        }
    }
    pub(super) fn record_miss_example(&self, label: impl Into<String>) {
        let label = label.into();
        if label.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.miss_examples.lock() {
            guard.insert(label);
        }
    }
    pub(super) fn record_local_only_swift_target(&self, name: &str) {
        if let Ok(mut g) = self.local_only_swift_targets.lock() {
            g.insert(name.to_string());
        }
    }
    pub(super) fn record_always_run_script(&self, entry: DirectAlwaysRunScriptPhase) {
        if let Ok(mut g) = self.always_run_scripts.lock() {
            g.push(entry);
        }
    }
    pub(super) fn take_always_run_scripts(&self) -> Vec<DirectAlwaysRunScriptPhase> {
        let mut out = self
            .always_run_scripts
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        out.sort_by(|a, b| {
            a.stage
                .cmp(&b.stage)
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.name.cmp(&b.name))
        });
        out
    }
    /// Record that `target` left the fast path `category`, and why.
    pub(super) fn record_fallback(
        &self,
        target: &str,
        category: crate::perf_audit::DirectFallbackCategory,
        reason: impl Into<String>,
    ) {
        if let Ok(mut g) = self.fallbacks.lock() {
            g.insert(crate::perf_audit::DirectFallback {
                target: target.to_string(),
                category,
                reason: reason.into(),
            });
        }
    }
    /// Engine half of `perf_audit`: fast-path fallbacks, `.pcm` seed outcome and Swift cache
    /// coverage.
    pub(super) fn perf_audit(&self) -> crate::perf_audit::PerfAudit {
        let mut audit = crate::perf_audit::PerfAudit {
            direct_fallbacks: self
                .fallbacks
                .lock()
                .map(|g| g.iter().cloned().collect())
                .unwrap_or_default(),
            pcm: self.pcm_audit.lock().ok().and_then(|g| g.clone()),
            swift: Some(crate::perf_audit::PerfAuditSwift {
                perfile_o_hits: self.perfile_o_hits.load(Ordering::Relaxed),
                perfile_o_misses: self.perfile_o_misses.load(Ordering::Relaxed),
                skipped_local_only_targets: self
                    .local_only_swift_targets
                    .lock()
                    .map(|g| g.iter().cloned().collect())
                    .unwrap_or_default(),
            }),
            ..Default::default()
        };
        audit.finalize();
        audit
    }
    pub(super) fn take_miss_examples(&self) -> Vec<String> {
        self.miss_examples
            .lock()
            .map(|mut g| std::mem::take(&mut *g).into_iter().take(16).collect())
            .unwrap_or_default()
    }
    pub(super) fn miss_clang(&self, label: impl Into<String>) {
        self.miss();
        self.compiled_clang.fetch_add(1, Ordering::Relaxed);
        self.record_miss_example(label);
    }
    pub(super) fn miss_resource(&self, label: impl Into<String>) {
        self.miss();
        self.compiled_resources.fetch_add(1, Ordering::Relaxed);
        self.record_miss_example(label);
    }
    pub(super) fn miss_delegated(&self, label: impl Into<String>) {
        self.miss();
        self.compiled_delegated.fetch_add(1, Ordering::Relaxed);
        self.record_miss_example(label);
    }
    pub(super) fn miss_link(&self, label: impl Into<String>) {
        self.miss();
        self.linked_targets.fetch_add(1, Ordering::Relaxed);
        self.record_miss_example(label);
    }
    pub(super) fn miss_sign(&self, label: impl Into<String>) {
        self.miss();
        self.signed_bundles.fetch_add(1, Ordering::Relaxed);
        self.record_miss_example(label);
    }
    pub(super) fn record_diagnostics(
        &self,
        diags: &[xcloom_core::diagnostics::CompilerDiagnostic],
    ) {
        if diags.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.diagnostics.lock() {
            guard.extend(diags.iter().cloned());
        }
    }
    pub(super) fn take_diagnostics(&self) -> Vec<xcloom_core::diagnostics::CompilerDiagnostic> {
        let mut out = self
            .diagnostics
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        dedup_compiler_diagnostics(&mut out);
        out.sort_by(|a, b| {
            a.file
                .cmp(&b.file)
                .then_with(|| a.line.cmp(&b.line))
                .then_with(|| a.column.cmp(&b.column))
                .then_with(|| a.message.cmp(&b.message))
        });
        out
    }
    /// Record an `actool` CAS lookup at most once per unique catalog key per build so a catalog
    /// compiled during Phase 2/3/4 (for Swift asset symbols or prefetch) and materialized into the
    /// bundle in Phase 5 is not double-counted as both compiled and cached.
    /// Whether this build already compiled or reused the asset catalog with this key (a second
    /// lookup of it is not another reuse).
    pub(super) fn actool_key_seen(&self, key: &str) -> bool {
        self.seen_actool_keys
            .lock()
            .map(|g| g.contains(key))
            .unwrap_or(false)
    }
    pub(super) fn record_actool(&self, key: &str, is_hit: bool) {
        let is_first = self
            .seen_actool_keys
            .lock()
            .map(|mut g| g.insert(key.to_string()))
            .unwrap_or(true);
        if !is_first {
            return;
        }
        if is_hit {
            self.hit();
            self.cached_actool.fetch_add(1, Ordering::Relaxed);
        } else {
            self.miss();
            self.compiled_actool.fetch_add(1, Ordering::Relaxed);
            self.record_miss_example("asset catalog (actool)");
        }
    }
    pub(super) fn record_global_use(&self, bucket: &str, entry_name: &str) {
        if let Ok(mut guard) = self.used_global_entries.lock() {
            guard.insert((bucket.to_string(), entry_name.to_string()));
        }
    }
    pub(super) fn take_used_global_entries(&self) -> Vec<(String, String)> {
        self.used_global_entries
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }
    pub(super) const MAX_RECORDED_BREAKDOWNS: usize = 2048;

    pub(super) fn try_record_action_breakdown_with<F: FnOnce() -> Option<ActionKeyBreakdown>>(
        &self,
        action_id: &str,
        outcome: ActionCacheOutcome,
        build: F,
    ) {
        let can_record = self
            .action_breakdowns
            .lock()
            .map(|g| {
                g.len() < Self::MAX_RECORDED_BREAKDOWNS
                    || g.contains_key(action_id)
                    || (outcome == ActionCacheOutcome::Miss
                        && g.values().any(|b| b.outcome != ActionCacheOutcome::Miss))
            })
            .unwrap_or(false);
        if !can_record {
            if outcome == ActionCacheOutcome::Miss {
                self.action_breakdowns_truncated
                    .fetch_add(1, Ordering::Relaxed);
            }
            return;
        }
        if let Some(breakdown) = build() {
            self.record_action_breakdown(breakdown);
        }
    }

    pub(super) fn record_action_breakdown_with<F: FnOnce() -> ActionKeyBreakdown>(
        &self,
        action_id: &str,
        outcome: ActionCacheOutcome,
        build: F,
    ) {
        self.try_record_action_breakdown_with(action_id, outcome, || Some(build()));
    }

    pub(super) fn record_action_breakdown(&self, breakdown: ActionKeyBreakdown) {
        if let Ok(mut g) = self.action_breakdowns.lock() {
            if g.len() < Self::MAX_RECORDED_BREAKDOWNS || g.contains_key(&breakdown.action_id) {
                g.insert(breakdown.action_id.clone(), breakdown);
                return;
            }
            if breakdown.outcome == ActionCacheOutcome::Miss {
                if let Some(evict_id) = g
                    .iter()
                    .find(|(_, b)| b.outcome != ActionCacheOutcome::Miss)
                    .map(|(k, _)| k.clone())
                {
                    g.remove(&evict_id);
                    g.insert(breakdown.action_id.clone(), breakdown);
                } else {
                    self.action_breakdowns_truncated
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    pub(super) fn take_action_breakdowns(&self) -> Vec<ActionKeyBreakdown> {
        self.action_breakdowns
            .lock()
            .map(|mut g| std::mem::take(&mut *g).into_values().collect())
            .unwrap_or_default()
    }
    pub(super) fn take_action_breakdowns_truncated(&self) -> usize {
        self.action_breakdowns_truncated.swap(0, Ordering::Relaxed)
    }
    /// Spawn a background CAS recording/commit task whose lifetime is bounded by this build.
    /// All spawned tasks are joined deterministically by [`Self::join_bg_cas`] before
    /// `build_macos_direct` returns (and in [`Drop`] on early error).
    pub(super) fn spawn_bg_cas<F: FnOnce() + Send + 'static>(&self, f: F) {
        if let Ok(h) = std::thread::Builder::new()
            .name("xcloom-bg-cas".to_string())
            .spawn(f)
        {
            if let Ok(mut guard) = self.bg_cas_handles.lock() {
                guard.push(h);
            } else {
                let _ = h.join();
            }
        }
    }
    pub(super) fn join_bg_cas(&self) {
        let handles: Vec<std::thread::JoinHandle<()>> = self
            .bg_cas_handles
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default();
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for CasCounters {
    fn drop(&mut self) {
        self.join_bg_cas();
    }
}

/// Compute a cross-worktree-stable whole-target Swift compilation cache key using repo-relative
/// paths (`display_rel`), source file bytes, normalized flags, dependency module digests, and
/// toolchain domain.
#[allow(clippy::too_many_arguments)]
pub fn compute_swift_target_cache_key(
    tag: &[u8],
    tc_domain: &[u8; 32],
    source_root: &Path,
    flags: &[String],
    objc_header_name: Option<&str>,
    macro_digests: &[String],
    bridging_header: Option<&Path>,
    dep_swiftmodules: &[(String, PathBuf)],
    dep_modulemaps: &[PathBuf],
    header_dirs: &[PathBuf],
    swift_files: &[PathBuf],
) -> Result<String> {
    let mut hasher = Sha256::new();
    hasher.update(tag);
    hasher.update(tc_domain);
    let norm_flags = normalize_xcloom_vfsoverlay_argv(flags);
    for f in &norm_flags {
        let norm = normalize_cache_key_arg(f, source_root);
        hasher.update(norm.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(objc_header_name.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    for md in macro_digests {
        hasher.update(md.as_bytes());
        hasher.update(b"\0");
    }
    if let Some(bh) = bridging_header
        && bh.is_file()
    {
        let bytes = fs::read(bh).with_context(|| format!("reading {}", bh.display()))?;
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    for (mname, smod_dir) in dep_swiftmodules {
        hash_swiftmodule_dir(&mut hasher, mname, smod_dir);
    }
    for mm in dep_modulemaps {
        if let Ok(bytes) = fs::read(mm) {
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
        }
    }
    hasher.update(fingerprint_header_dirs_rel(header_dirs, source_root));
    for sf in swift_files {
        let rel = display_rel(sf, source_root);
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        let bytes = SwiftSourceReader::read_bytes(sf)?;
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Content-fingerprint a resolved `.xcframework` slice (binary Mach-O/archive, headers,
/// modulemap, `.swiftmodule` interfaces, and framework `Modules`/`Headers` subtrees) using
/// `stat_cache` so in-place `.xcframework` mutations invalidate Swift, SPM, and Link CAS keys.
pub(super) fn fingerprint_xcframework_slice(
    xcf: &crate::xcframework::ResolvedXcFrameworkSlice,
    stat_cache: &StatHashCache,
) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-xcf-slice-v1\0");
    hasher.update(xcf.xcframework_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(xcf.info.library_identifier.as_bytes());
    hasher.update(b"\0");
    hasher.update(xcf.info.library_path.as_bytes());
    hasher.update(b"\0");
    let linkage_tag: u8 = match xcf.linkage {
        crate::xcframework::XcFrameworkLinkage::DynamicFramework => 1,
        crate::xcframework::XcFrameworkLinkage::StaticFramework => 2,
        crate::xcframework::XcFrameworkLinkage::StaticLibrary => 3,
    };
    hasher.update([linkage_tag]);

    let (bin_len, bin_dig) = stat_cache
        .hash_file(&xcf.binary_path)
        .with_context(|| format!("hashing xcframework binary {}", xcf.binary_path.display()))?;
    hasher.update(b"BIN\0");
    hasher.update(bin_len.to_le_bytes());
    hasher.update(bin_dig);

    if let Some(ref mm) = xcf.modulemap_path
        && mm.is_file()
    {
        let (len, d) = stat_cache.hash_file(mm)?;
        hasher.update(b"MM\0");
        hasher.update(len.to_le_bytes());
        hasher.update(d);
    }

    let hash_dir_all = |label: &[u8], dir: &Path, h: &mut Sha256| -> Result<()> {
        if !dir.is_dir() {
            return Ok(());
        }
        let mut files: Vec<(String, PathBuf)> = Vec::new();
        collect_dir_files_sorted(dir, "", &mut files)?;
        files.sort_by(|a, b| a.0.cmp(&b.0));
        h.update(label);
        h.update((files.len() as u64).to_le_bytes());
        for (rel, p) in files {
            let (len, d) = stat_cache.hash_file(&p)?;
            h.update(rel.as_bytes());
            h.update(b"\0");
            h.update(len.to_le_bytes());
            h.update(d);
        }
        Ok(())
    };

    if let Some(ref hdr) = xcf.headers_dir {
        hash_dir_all(b"HDR\0", hdr, &mut hasher)?;
    }

    // Hash `.swiftmodule` / `.swiftinterface` / `.swiftdoc` / `.abi.json` files inside
    // `swiftmodule_search_dir` (and framework `Modules/` if `library_path` is a `.framework`).
    let mut mod_roots: Vec<PathBuf> = Vec::new();
    if let Some(ref sm_dir) = xcf.swiftmodule_search_dir
        && sm_dir.is_dir()
    {
        mod_roots.push(sm_dir.clone());
    }
    if xcf.library_path.is_dir() {
        let fw_mods = xcf.library_path.join("Modules");
        if fw_mods.is_dir() && !mod_roots.contains(&fw_mods) {
            mod_roots.push(fw_mods);
        }
    }
    mod_roots.sort();
    for mroot in &mod_roots {
        let mut mod_files: Vec<(String, PathBuf)> = Vec::new();
        if let Ok(rd) = fs::read_dir(mroot) {
            let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for entry in entries {
                let name = entry.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if entry.is_dir() && name.ends_with(".swiftmodule") {
                    collect_dir_files_sorted(&entry, name, &mut mod_files)?;
                } else if entry.is_file()
                    && (name == "module.modulemap"
                        || name.ends_with(".swiftmodule")
                        || name.ends_with(".swiftinterface")
                        || name.ends_with(".swiftdoc")
                        || name.ends_with(".abi.json")
                        || name.ends_with(".swiftsourceinfo"))
                {
                    mod_files.push((name.to_string(), entry));
                }
            }
        }
        mod_files.sort_by(|a, b| a.0.cmp(&b.0));
        hasher.update(b"SMOD\0");
        hasher.update((mod_files.len() as u64).to_le_bytes());
        for (rel, p) in mod_files {
            let (len, d) = stat_cache.hash_file(&p)?;
            hasher.update(rel.as_bytes());
            hasher.update(b"\0");
            hasher.update(len.to_le_bytes());
            hasher.update(d);
        }
    }

    Ok(hasher.finalize().into())
}

fn parse_synthesized_c_modulemap_name(text: &str) -> Option<&str> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let first = lines.next()?;
    let mod_name = first.strip_prefix("module ")?.strip_suffix('{')?.trim();
    if mod_name.is_empty() || mod_name.contains(char::is_whitespace) {
        return None;
    }
    let second = lines.next()?;
    if !(second.starts_with("umbrella \"") && second.ends_with('"')) {
        return None;
    }
    let third = lines.next()?;
    if third != "export *" {
        return None;
    }
    let fourth = lines.next()?;
    if fourth != "}" {
        return None;
    }
    if lines.next().is_some() {
        return None;
    }
    Some(mod_name)
}

/// Compute a cross-worktree, remote-CAS-stable digest for a Clang `module.modulemap`.
///
/// Synthesized C SPM modulemaps embed a machine-local absolute `umbrella "<abs_hdr_dir>"` path
/// while the headers themselves are already hashed via `hdr_fp` / `header_dirs`; normalize them
/// to their declared module name so downstream targets never suffer cross-worktree CAS misses.
/// Hand-written modulemaps hash their exact file length and bytes via `stat_cache`.
pub(super) fn hash_modulemap_normalized(mm: &Path, stat_cache: &StatHashCache) -> Option<[u8; 32]> {
    if !mm.is_file() {
        return None;
    }
    if let Ok(meta) = fs::metadata(mm)
        && meta.len() <= 64 * 1024
        && let Ok(text) = fs::read_to_string(mm)
        && let Some(mod_name) = parse_synthesized_c_modulemap_name(&text)
    {
        let mut h = Sha256::new();
        h.update(b"xcloom-synth-mm-v1\0");
        h.update(mod_name.as_bytes());
        h.update(b"\0");
        return Some(h.finalize().into());
    }
    let (len, d) = stat_cache.hash_file(mm).ok()?;
    let mut h = Sha256::new();
    h.update(b"xcloom-raw-mm-v1\0");
    h.update(len.to_le_bytes());
    h.update(d);
    Some(h.finalize().into())
}

pub(super) struct SwiftKeyInputs<'a> {
    pub(super) tag: &'a [u8],
    pub(super) source_root: &'a Path,
    pub(super) flags: &'a [String],
    pub(super) application_extension_api_only: bool,
    pub(super) llvm_lto: LlvmLtoMode,
    pub(super) objc_header_name: Option<&'a str>,
    pub(super) macro_digests: &'a [String],
    pub(super) bridging_header: Option<&'a Path>,
    pub(super) dep_swiftmodules: &'a [(String, PathBuf, Option<[u8; 32]>)],
    pub(super) dep_modulemaps: &'a [PathBuf],
    pub(super) header_dirs: &'a [PathBuf],
    pub(super) swift_files: &'a [PathBuf],
    pub(super) underlying_module_digest: Option<[u8; 32]>,
    pub(super) dep_frameworks_digest: Option<[u8; 32]>,
    pub(super) xcframework_digests: &'a [[u8; 32]],
}

pub(super) type SwiftFileDigests = Vec<([u8; 32], u64)>;

/// Fast stat-cached variant of [`compute_swift_target_cache_key`] using [`StatHashCache`],
/// memoized header-directory digests, and precomputed dependency `.swiftmodule` digests so warm
/// key checks across large targets finish in a few milliseconds without re-reading unchanged files.
///
/// Returns `(target_cache_key, per_file_digests)` where `per_file_digests[i]` is `(sha256, len)`
/// for `inp.swift_files[i]`, allowing callers to reuse both digests and file sizes directly without
/// extra `hash_file` or `fs::metadata` passes. When `resolved_sources` is supplied, resolves
/// virtual shadow paths FIRST before calling `StatHashCache::hash_file` (Rule 2).
pub(super) fn compute_swift_target_cache_key_fast(
    inp: &SwiftKeyInputs<'_>,
    resolved_sources: Option<&[SwiftSourceInput]>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(String, SwiftFileDigests)> {
    let SwiftKeyInputs {
        tag,
        source_root,
        flags,
        application_extension_api_only,
        llvm_lto,
        objc_header_name,
        macro_digests,
        bridging_header,
        dep_swiftmodules,
        dep_modulemaps,
        header_dirs,
        swift_files,
        underlying_module_digest,
        dep_frameworks_digest,
        xcframework_digests,
    } = *inp;
    let tc_domain = ctx.tc_domain()?;
    let stat_cache = ctx.stat_cache;
    let hdr_dir_cache = ctx.hdr_dir_cache;
    let mut hasher = Sha256::new();
    // v6 (v0.10.2): before then a compile that failed after syncing `.src` left shadow copies that
    // a later build compiled under the key of the restored sources, so `swift-wmo`, `swift-2pass`,
    // and `swift-inc-local` entries keyed by v5 may hold objects built from stale sources.
    hasher.update(b"fast-v6\0");
    hasher.update(tag);
    hasher.update(tc_domain);
    hasher.update([u8::from(application_extension_api_only)]);
    if llvm_lto.is_enabled() {
        hasher.update(b"LTO\0");
        hasher.update(llvm_lto.as_str().as_bytes());
        hasher.update(b"\0");
    }
    let norm_flags = normalize_xcloom_vfsoverlay_argv(flags);
    for f in &norm_flags {
        let norm = normalize_cache_key_arg(f, source_root);
        hasher.update(norm.as_bytes());
        hasher.update(b"\0");
    }
    hasher.update(objc_header_name.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    for md in macro_digests {
        hasher.update(md.as_bytes());
        hasher.update(b"\0");
    }
    if let Some(bh) = bridging_header
        && bh.is_file()
    {
        let (len, d) = stat_cache.hash_file(bh)?;
        hasher.update(len.to_le_bytes());
        hasher.update(d);
    }
    for (mname, smod_dir, precomp) in dep_swiftmodules {
        if let Some(d) = precomp {
            hasher.update(d);
        } else {
            hash_swiftmodule_dir(&mut hasher, mname, smod_dir);
        }
    }
    for mm in dep_modulemaps {
        if let Some(d) = hash_modulemap_normalized(mm, stat_cache) {
            hasher.update(d);
            if let Some(parent) = mm.parent()
                && matches!(
                    parent.file_name().and_then(|s| s.to_str()),
                    Some("static-mod" | "objc")
                )
            {
                hasher.update(stat_cache.hash_dir_headers(parent));
            }
        }
    }
    if let Some(d) = underlying_module_digest {
        hasher.update([1u8]);
        hasher.update(d);
    } else {
        hasher.update([0u8]);
    }
    if let Some(d) = dep_frameworks_digest {
        hasher.update([1u8]);
        hasher.update(d);
    } else {
        hasher.update([0u8]);
    }
    hasher.update(b"XCF\0");
    hasher.update((xcframework_digests.len() as u64).to_le_bytes());
    for d in xcframework_digests {
        hasher.update(d);
    }
    hasher.update(fingerprint_header_dirs_memoized(
        header_dirs,
        source_root,
        hdr_dir_cache,
        stat_cache,
    ));
    let file_hashes: Vec<(String, u64, [u8; 32])> = swift_files
        .par_iter()
        .enumerate()
        .map(|(idx, sf)| -> Result<(String, u64, [u8; 32])> {
            // Generated sources materialized from CAS (under the cache roots or the per-checkout
            // `cas-mat/` dir) are keyed by file name and content, never by their absolute path.
            let rel = if sf.starts_with(ctx.cache_dir)
                || ctx.global_cache_dir.is_some_and(|g| sf.starts_with(g))
                || ctx.mat_dir.is_some_and(|m| sf.starts_with(m))
            {
                let fname = sf
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Generated.swift");
                format!("__cas_generated/{fname}")
            } else {
                display_rel(sf, source_root)
            };
            // Rule 2: resolve materialized virtual shadow path FIRST before hashing via stat_cache.
            let (len, d) = if let Some(inp) = resolved_sources.and_then(|rs| rs.get(idx)) {
                if inp.shadow_path().is_some() {
                    stat_cache.hash_file(inp.effective_path())?
                } else if inp.is_virtual() {
                    (inp.byte_len, inp.content_digest)
                } else {
                    stat_cache.hash_file(sf)?
                }
            } else {
                stat_cache.hash_file(sf)?
            };
            Ok((rel, len, d))
        })
        .collect::<Result<Vec<_>>>()?;
    let mut per_file_digests: Vec<([u8; 32], u64)> = Vec::with_capacity(file_hashes.len());
    for (rel, len, d) in file_hashes {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(len.to_le_bytes());
        hasher.update(d);
        per_file_digests.push((d, len));
    }
    if let Some(cp_digest) = ctx.cocoapods_state_digest {
        hasher.update(b"CP\0");
        hasher.update(cp_digest);
    }
    Ok((hex::encode(hasher.finalize()), per_file_digests))
}

/// Compute a cross-worktree-stable `actool` CAS key hashing all sorted relative file paths and
/// bytes inside every `.xcassets` / `.icon` catalog plus icon/accent/platform/SDK/Xcode build parameters.
#[allow(clippy::too_many_arguments)]
pub fn compute_actool_cache_key(
    catalogs: &[PathBuf],
    source_root: &Path,
    app_icon_name: Option<&str>,
    accent_color_name: Option<&str>,
    widget_bg_color_name: Option<&str>,
    platform: ApplePlatform,
    min_os: &str,
    xcode_product_build: &str,
    device_families: &[String],
    dev_lang: &str,
) -> Result<String> {
    compute_actool_cache_key_for_inputs(
        &ActoolKeyInputs {
            catalogs,
            source_root,
            app_icon_name,
            accent_color_name,
            widget_bg_color_name,
            sdk_target: xcloom_core::config::SdkTarget::from_platform(platform),
            min_os,
            xcode_product_build,
            device_families,
            dev_lang,
            generate_swift_asset_symbols: true,
            generate_swift_asset_symbol_extensions: false,
            asset_optimization: None,
            extra_flags: &[],
            backend_tag: "actool",
        },
        None,
    )
}

/// Inputs hashed into an `actool` / `xcloom-car` CAS key via
/// [`compute_actool_cache_key_for_inputs`], including explicit Layer A extra flags such as
/// `ASSETCATALOG_OTHER_FLAGS`.
pub(super) struct ActoolKeyInputs<'a> {
    pub(super) catalogs: &'a [PathBuf],
    pub(super) source_root: &'a Path,
    pub(super) app_icon_name: Option<&'a str>,
    pub(super) accent_color_name: Option<&'a str>,
    pub(super) widget_bg_color_name: Option<&'a str>,
    pub(super) sdk_target: xcloom_core::config::SdkTarget,
    pub(super) min_os: &'a str,
    pub(super) xcode_product_build: &'a str,
    pub(super) device_families: &'a [String],
    pub(super) dev_lang: &'a str,
    pub(super) generate_swift_asset_symbols: bool,
    pub(super) generate_swift_asset_symbol_extensions: bool,
    pub(super) asset_optimization: Option<&'a str>,
    pub(super) extra_flags: &'a [String],
    pub(super) backend_tag: &'a str,
}

#[cfg(test)]
pub(super) use actool_key_test_helpers::{
    compute_actool_cache_key_with_backend_and_stat_cache, compute_actool_cache_key_with_symbols,
};

#[cfg(test)]
mod actool_key_test_helpers {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    pub(in crate::direct_macos) fn compute_actool_cache_key_with_symbols(
        catalogs: &[PathBuf],
        source_root: &Path,
        app_icon_name: Option<&str>,
        accent_color_name: Option<&str>,
        widget_bg_color_name: Option<&str>,
        platform: ApplePlatform,
        min_os: &str,
        xcode_product_build: &str,
        device_families: &[String],
        dev_lang: &str,
        generate_swift_asset_symbols: bool,
        generate_swift_asset_symbol_extensions: bool,
        asset_optimization: Option<&str>,
    ) -> Result<String> {
        compute_actool_cache_key_with_backend_and_stat_cache(
            catalogs,
            source_root,
            app_icon_name,
            accent_color_name,
            widget_bg_color_name,
            platform,
            min_os,
            xcode_product_build,
            device_families,
            dev_lang,
            generate_swift_asset_symbols,
            generate_swift_asset_symbol_extensions,
            asset_optimization,
            "actool",
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::direct_macos) fn compute_actool_cache_key_with_backend_and_stat_cache(
        catalogs: &[PathBuf],
        source_root: &Path,
        app_icon_name: Option<&str>,
        accent_color_name: Option<&str>,
        widget_bg_color_name: Option<&str>,
        platform: ApplePlatform,
        min_os: &str,
        xcode_product_build: &str,
        device_families: &[String],
        dev_lang: &str,
        generate_swift_asset_symbols: bool,
        generate_swift_asset_symbol_extensions: bool,
        asset_optimization: Option<&str>,
        backend_tag: &str,
        stat_cache: Option<&StatHashCache>,
    ) -> Result<String> {
        compute_actool_cache_key_for_inputs(
            &ActoolKeyInputs {
                catalogs,
                source_root,
                app_icon_name,
                accent_color_name,
                widget_bg_color_name,
                sdk_target: xcloom_core::config::SdkTarget::from_platform(platform),
                min_os,
                xcode_product_build,
                device_families,
                dev_lang,
                generate_swift_asset_symbols,
                generate_swift_asset_symbol_extensions,
                asset_optimization,
                extra_flags: &[],
                backend_tag,
            },
            stat_cache,
        )
    }
}

pub(super) fn compute_actool_cache_key_for_inputs(
    inp: &ActoolKeyInputs<'_>,
    stat_cache: Option<&StatHashCache>,
) -> Result<String> {
    let ActoolKeyInputs {
        catalogs,
        source_root,
        app_icon_name,
        accent_color_name,
        widget_bg_color_name,
        sdk_target,
        min_os,
        xcode_product_build,
        device_families,
        dev_lang,
        generate_swift_asset_symbols,
        generate_swift_asset_symbol_extensions,
        asset_optimization,
        extra_flags,
        backend_tag,
    } = *inp;
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-direct-actool-v11\0");
    hasher.update(backend_tag.as_bytes());
    hasher.update(b"\0");
    hasher.update([
        u8::from(generate_swift_asset_symbols),
        u8::from(generate_swift_asset_symbols && generate_swift_asset_symbol_extensions),
    ]);
    hasher.update(asset_optimization.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(sdk_target.sdk_platform_name().as_bytes());
    hasher.update(b"\0");
    hasher.update(min_os.as_bytes());
    hasher.update(b"\0");
    hasher.update(xcode_product_build.as_bytes());
    hasher.update(b"\0");
    hasher.update(app_icon_name.map(str::trim).unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(accent_color_name.map(str::trim).unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(widget_bg_color_name.map(str::trim).unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(dev_lang.as_bytes());
    hasher.update(b"\0");
    for fam in device_families {
        hasher.update(fam.as_bytes());
        hasher.update(b",");
    }
    hasher.update(b"\0");
    hasher.update((extra_flags.len() as u64).to_le_bytes());
    for flag in extra_flags {
        let norm = normalize_cache_key_arg(flag, source_root);
        hasher.update(norm.as_bytes());
        hasher.update(b"\0");
    }

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for cat in catalogs {
        let cat_rel = display_rel(cat, source_root);
        if let Some(sc) = stat_cache {
            for (rel, abs) in sc.get_or_collect_dir_files(cat)? {
                let label = if cat_rel.is_empty() {
                    rel
                } else {
                    format!("{cat_rel}/{rel}")
                };
                entries.push((label, abs));
            }
        } else {
            collect_dir_files_sorted(cat, &cat_rel, &mut entries)?;
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let file_hashes: Vec<(String, u64, [u8; 32])> = entries
        .par_iter()
        .map(|(rel, abs)| -> Result<(String, u64, [u8; 32])> {
            if let Some(sc) = stat_cache {
                let (len, digest) = sc
                    .hash_file(abs)
                    .with_context(|| format!("reading {}", abs.display()))?;
                Ok((rel.clone(), len, digest))
            } else {
                let bytes = fs::read(abs).with_context(|| format!("reading {}", abs.display()))?;
                let digest: [u8; 32] = Sha256::digest(&bytes).into();
                Ok((rel.clone(), bytes.len() as u64, digest))
            }
        })
        .collect::<Result<Vec<_>>>()?;
    for (rel, len, digest) in file_hashes {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(len.to_le_bytes());
        hasher.update(digest);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[derive(Debug, Clone)]
pub(super) enum LinkKeyInput {
    File(PathBuf),
    Precomputed([u8; 32]),
}

pub(super) struct LinkKeyInputs<'a> {
    pub(super) tc_domain: &'a [u8; 32],
    pub(super) triple: &'a str,
    pub(super) is_dylib: bool,
    pub(super) is_appex: bool,
    pub(super) is_debug: bool,
    pub(super) install_name: Option<&'a str>,
    pub(super) source_root: &'a Path,
    pub(super) normalized_link_flags: &'a [String],
    pub(super) ordered_inputs: &'a [LinkKeyInput],
    pub(super) cocoapods_state_digest: Option<[u8; 32]>,
}

/// Compute a cross-worktree-stable Mach-O link CAS key over command-line-ordered object/archive
/// content digests, link flags, triple, and toolchain domain.
#[allow(clippy::too_many_arguments)]
pub fn compute_link_cache_key(
    tc_domain: &[u8; 32],
    triple: &str,
    is_dylib: bool,
    is_appex: bool,
    is_debug: bool,
    install_name: Option<&str>,
    source_root: &Path,
    normalized_link_flags: &[String],
    input_binaries: &[PathBuf],
) -> Result<String> {
    let ordered_inputs: Vec<LinkKeyInput> = input_binaries
        .iter()
        .cloned()
        .map(LinkKeyInput::File)
        .collect();
    compute_link_cache_key_with_precomputed(&LinkKeyInputs {
        tc_domain,
        triple,
        is_dylib,
        is_appex,
        is_debug,
        install_name,
        source_root,
        normalized_link_flags,
        ordered_inputs: &ordered_inputs,
        cocoapods_state_digest: None,
    })
}

pub(super) fn compute_link_cache_key_with_precomputed(inp: &LinkKeyInputs<'_>) -> Result<String> {
    compute_link_cache_key_with_stat_cache(inp, None)
}

pub(super) fn compute_link_cache_key_with_stat_cache(
    inp: &LinkKeyInputs<'_>,
    stat_cache: Option<&StatHashCache>,
) -> Result<String> {
    let LinkKeyInputs {
        tc_domain,
        triple,
        is_dylib,
        is_appex,
        is_debug,
        install_name,
        source_root,
        normalized_link_flags,
        ordered_inputs,
        cocoapods_state_digest,
    } = *inp;
    // Preserve exact command-line link order (rayon `.par_iter().collect()` preserves slice order;
    // do NOT sort digests because ld64 symbol/archive resolution and layout depend on input order).
    let input_digests: Vec<[u8; 32]> = ordered_inputs
        .par_iter()
        .map(|item| -> Result<[u8; 32]> {
            match item {
                LinkKeyInput::File(p) => {
                    if let Some(sc) = stat_cache {
                        let (len, d) = sc
                            .hash_file(p)
                            .with_context(|| format!("hashing link input {}", p.display()))?;
                        let mut h = Sha256::new();
                        h.update(b"stat-len-dig-v1\0");
                        h.update(len.to_le_bytes());
                        h.update(d);
                        Ok(h.finalize().into())
                    } else {
                        hash_file_len_prefixed(p)
                    }
                }
                LinkKeyInput::Precomputed(d) => Ok(*d),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    let norm_roots = NormalizationRoots::for_cache_key(source_root, None);
    Ok(compute_link_cache_key_pure(&LinkCacheKeyPureInput {
        tc_domain,
        triple,
        is_dylib,
        is_appex,
        is_debug,
        install_name,
        norm_roots: &norm_roots,
        key_flags: normalized_link_flags,
        ordered_input_digests: &input_digests,
        cocoapods_state_digest,
    }))
}

/// Stat-cached digest of a `.swiftmodule` directory for `ActionKeyBreakdown.upstream_abi`,
/// avoiding uncached disk reads on whole-target CAS hits.
pub(super) fn hash_swiftmodule_dir_stat_cached(
    module_name: &str,
    smod_dir: &Path,
    stat_cache: &StatHashCache,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(module_name.as_bytes());
    h.update(b"\0");
    let sm_file = smod_dir.join(format!("{module_name}.swiftmodule"));
    if let Ok((len, dig)) = stat_cache.hash_file(&sm_file) {
        h.update(len.to_le_bytes());
        h.update(dig);
    } else if let Ok(entries) = fs::read_dir(smod_dir) {
        let mut mod_files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        mod_files.sort();
        for mf in mod_files {
            if let Ok((len, dig)) = stat_cache.hash_file(&mf) {
                h.update(len.to_le_bytes());
                h.update(dig);
            }
        }
    }
    h.finalize().into()
}

pub(super) fn hash_file_len_prefixed(p: &Path) -> Result<[u8; 32]> {
    let bytes = fs::read(p).with_context(|| format!("reading link input {}", p.display()))?;
    let mut h = Sha256::new();
    h.update((bytes.len() as u64).to_le_bytes());
    h.update(&bytes);
    Ok(h.finalize().into())
}

const MAX_DIR_WALK_DEPTH: usize = 64;

pub(super) fn collect_dir_files_sorted(
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut active_ancestors = BTreeSet::new();
    if let Ok(canon) = fs::canonicalize(dir) {
        active_ancestors.insert(canon);
    }
    collect_dir_files_sorted_inner(dir, prefix, 0, &mut active_ancestors, out)
}

fn collect_dir_files_sorted_inner(
    dir: &Path,
    prefix: &str,
    depth: usize,
    active_ancestors: &mut BTreeSet<PathBuf>,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    if depth >= MAX_DIR_WALK_DEPTH || !dir.is_dir() {
        return Ok(());
    }
    let mut children: Vec<PathBuf> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name == ".DS_Store" {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.to_string()
        } else {
            format!("{prefix}/{name}")
        };
        let sym_meta = fs::symlink_metadata(&child)?;
        let ft = sym_meta.file_type();
        if ft.is_symlink() {
            let Ok(target_meta) = fs::metadata(&child) else {
                // Skip dangling symlinks safely.
                continue;
            };
            if target_meta.is_dir() {
                if let Ok(canon) = fs::canonicalize(&child)
                    && active_ancestors.insert(canon.clone())
                {
                    collect_dir_files_sorted_inner(&child, &rel, depth + 1, active_ancestors, out)?;
                    active_ancestors.remove(&canon);
                }
            } else if target_meta.is_file() {
                out.push((rel, child));
            }
        } else if ft.is_dir() {
            let inserted = fs::canonicalize(&child)
                .ok()
                .filter(|c| active_ancestors.insert(c.clone()));
            collect_dir_files_sorted_inner(&child, &rel, depth + 1, active_ancestors, out)?;
            if let Some(c) = inserted {
                active_ancestors.remove(&c);
            }
        } else if ft.is_file() {
            out.push((rel, child));
        }
    }
    Ok(())
}

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

pub(super) fn hash_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Cache hit test for a directory entry: present, and its seal (when it has one) agrees with its
/// contents. A sealed entry that fails its check is moved aside and reads as a miss, so the
/// rebuild that follows publishes a clean replacement. Hits count toward
/// [`cas_entry::recompute_totals`].
pub(super) fn cas_hit_dir(entry: &Path) -> bool {
    entry.is_dir() && cas_entry::record_hit(entry)
}

/// File counterpart of [`cas_hit_dir`].
pub(super) fn cas_hit_file(entry: &Path) -> bool {
    entry.is_file() && cas_entry::record_hit(entry)
}

/// [`cas_hit_file`] without counting a reuse toward [`cas_entry::recompute_totals`], which counts
/// one per compiled entry taken from the cache. For side outputs of an entry counted on its own
/// (the diagnostics, `.swiftconstvalues`, or generated header next to an object) and for entries
/// whose output the worktree already holds.
pub(super) fn cas_valid_file(entry: &Path) -> bool {
    entry.is_file() && cas_entry::usable_or_quarantine(entry)
}

/// Directory counterpart of [`cas_valid_file`].
pub(super) fn cas_valid_dir(entry: &Path) -> bool {
    entry.is_dir() && cas_entry::usable_or_quarantine(entry)
}

/// Clone a CAS output that is about to be handed to a tool into the build's `mat_dir`, keeping
/// its path relative to the cache root (`<work_dir>/cas-mat/<bucket>/<key>/...`, which the
/// cache-key normalizer maps to the same token in every worktree). Paths outside the context's
/// cache roots, and contexts without a `mat_dir`, are returned unchanged. The copy is reused when
/// it already exists with the same size: the key in the path pins its content.
pub(super) fn materialize_cas_output(ctx: &DirectBuildCtx<'_>, path: &Path) -> Result<PathBuf> {
    let Some(mat_dir) = ctx.mat_dir else {
        return Ok(path.to_path_buf());
    };
    let rel = std::iter::once(ctx.cache_dir)
        .chain(ctx.global_cache_dir)
        .find_map(|root| path.strip_prefix(root).ok());
    let Some(rel) = rel else {
        return Ok(path.to_path_buf());
    };
    let dest = mat_dir.join(rel);
    let reusable = match (fs::metadata(path), fs::metadata(&dest)) {
        (Ok(src), Ok(dst)) => src.is_file() && dst.is_file() && src.len() == dst.len(),
        _ => false,
    };
    if !reusable {
        cas_entry::materialize(path, &dest)
            .with_context(|| format!("materializing {} for the build", path.display()))?;
    }
    Ok(dest)
}

/// Syncable whole-target bucket for clean two-pass `swift-frontend` outputs of targets that
/// would otherwise use `swiftc -incremental` (Debug multi-file targets).
pub(super) const SWIFT_2PASS_BUCKET: &str = "swift-2pass";

/// Paths never published into a `swift-2pass` entry: the `.wt` worktree symlink, any
/// `swiftc -incremental` driver state left in `swift-inc/` by an earlier fallback build, and
/// `deps/` (per-file `.d` / `.swiftdeps` that name this machine's absolute paths; a whole-target
/// hit does not read them, and per-file CAS records them separately).
pub(super) const SWIFT_2PASS_COMMIT_EXCLUDES: &[&str] = &[
    ".wt",
    "master.priors",
    "master.swiftdeps",
    "ofm.json",
    "deps",
];

/// True when restored search arguments name an absolute path missing on this machine, as in an
/// entry pulled from `--remote-cas` that was built under a different cache root.
pub(super) fn search_args_reference_missing_paths(args: &[String]) -> bool {
    args.iter().any(|a| {
        let p = a
            .strip_prefix("-fmodule-map-file=")
            .or_else(|| a.strip_prefix("-I"))
            .or_else(|| a.strip_prefix("-F"))
            .unwrap_or(a);
        p.starts_with('/') && !Path::new(p).exists()
    })
}

/// Drop restored search arguments that name paths missing on this machine (an entry built
/// under another machine's cache root or checkout). Both lists are cleared together, so hot
/// reload takes its fallback branch and rebuilds `-I`, `-fmodule-map-file=`, and the bridging
/// header from the target's local inputs instead of reusing a half-empty list. The framework
/// arguments in those lists are already this machine's (`outputs_from_swift_state` regenerates
/// them), so they move into `base_flags`, which the fallback branch keeps. Returns true when
/// the lists were dropped.
pub(super) fn drop_stale_search_args(
    base_flags: &mut Vec<String>,
    dep_search_args: &mut Vec<String>,
    header_and_bridge_args: &mut Vec<String>,
) -> bool {
    if !search_args_reference_missing_paths(dep_search_args)
        && !search_args_reference_missing_paths(header_and_bridge_args)
    {
        return false;
    }
    let mut seen: BTreeSet<Vec<String>> = BTreeSet::new();
    for args in [&*header_and_bridge_args, &*dep_search_args] {
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            let group: Vec<String> = match (a, args.get(i + 1)) {
                ("-import-underlying-module", _) => vec![a.to_string()],
                ("-F", Some(dir)) => vec![a.to_string(), dir.clone()],
                ("-Xcc", Some(f)) if f.starts_with("-F") => vec![a.to_string(), f.clone()],
                _ => Vec::new(),
            };
            i += group.len().max(1);
            if !group.is_empty() && seen.insert(group.clone()) {
                base_flags.extend(group);
            }
        }
    }
    dep_search_args.clear();
    header_and_bridge_args.clear();
    true
}

pub(super) fn atomic_commit_dir_to_cas(
    src_dir: &Path,
    cas_target: &Path,
    meta: PublishMeta,
) -> Result<()> {
    atomic_commit_dir_to_cas_excluding(src_dir, cas_target, &[], meta)
}

/// Copy `src_dir` into the cache as `cas_target` through the sealed publish path
/// ([`xcloom_core::cas_entry::publish_dir`]): a valid entry already in place is kept, an entry
/// that fails its seal (or predates seals) is moved aside and replaced, never silently trusted.
/// `meta` is the producer cost recorded in the seal ([`PublishMeta::default`] when unmeasured).
pub(super) fn atomic_commit_dir_to_cas_excluding(
    src_dir: &Path,
    cas_target: &Path,
    exclude_rel_files: &[&str],
    meta: PublishMeta,
) -> Result<()> {
    if src_dir == cas_target || cas_entry::check(cas_target) == cas_entry::EntryState::Valid {
        return Ok(());
    }
    let tmp_stage = commit_stage_path(cas_target, "stage")?;
    clone_or_copy_entry(src_dir, &tmp_stage)?;
    cas_entry::publish_dir(&tmp_stage, cas_target, exclude_rel_files, meta)
        .map(|_| ())
        .with_context(|| format!("committing CAS directory {}", cas_target.display()))
}

/// File counterpart of [`atomic_commit_dir_to_cas_excluding`].
pub(super) fn atomic_commit_file_to_cas(
    src_file: &Path,
    cas_target: &Path,
    meta: PublishMeta,
) -> Result<()> {
    if src_file == cas_target || cas_entry::check(cas_target) == cas_entry::EntryState::Valid {
        return Ok(());
    }
    let tmp_stage = commit_stage_path(cas_target, "stage-file")?;
    clone_or_copy_entry(src_file, &tmp_stage)?;
    cas_entry::publish_file(&tmp_stage, cas_target, meta)
        .map(|_| ())
        .with_context(|| format!("committing CAS file {}", cas_target.display()))
}

/// Copy the cache entry `src` from another cache root (global to local, or back) as
/// `cas_target`, keeping the producer cost sealed with `src`, so hits on the copy still count
/// what compiling it cost.
pub(super) fn replicate_file_to_cas(src: &Path, cas_target: &Path) -> Result<()> {
    atomic_commit_file_to_cas(src, cas_target, cas_entry::recorded_meta(src))
}

fn commit_stage_path(cas_target: &Path, kind: &str) -> Result<PathBuf> {
    let parent = cas_target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("invalid CAS target {}", cas_target.display()))?;
    fs::create_dir_all(parent)?;
    let seq = NEXT_STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    Ok(parent.join(format!(
        ".{kind}-{}-{}-{seq}",
        cas_target
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("entry"),
        std::process::id(),
    )))
}
