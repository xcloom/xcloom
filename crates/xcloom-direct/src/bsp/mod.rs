//! Build Server Protocol (BSP) 2.0 JSON-RPC stdio server backed by Direct Engine's
//! parsed `.xcodeproj` / `.xcworkspace` / `project.yml` / `Package.swift` target graph,
//! live source watching, and per-file compiler flags (including `hot-index.json` metadata)
//! for `sourcekit-lsp`.

mod options;
mod workspace;

#[cfg(test)]
mod tests;

use crate::direct_macos::{probe_macos_direct_toolchain, DirectHotIndex, DirectHotTargetEntry};
use crate::pbxproj_build::{PbxSourceFile, SourceLanguage};
use anyhow::{bail, Context, Result};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use xcloom_core::cache_root::cache_root;
use xcloom_core::config::{repo_id_for_dir, ApplePlatform};

use options::build_sourcekit_options;
use workspace::{capture_watch_snapshot, collect_target_output_paths, load_bsp_workspace};

/// Maximum permitted JSON-RPC `Content-Length` payload size (64 MiB).
pub const MAX_BSP_CONTENT_LENGTH: usize = 64 * 1024 * 1024;
const MAX_BSP_HEADER_COUNT: usize = 64;
const MAX_BSP_HEADER_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum BspTargetPlatform {
    MacOs,
    IosSimulator,
    Ios,
    WatchOsSimulator,
    WatchOs,
    TvOsSimulator,
    TvOs,
    VisionOsSimulator,
    VisionOs,
}

impl BspTargetPlatform {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::MacOs => "macos",
            Self::IosSimulator => "ios-simulator",
            Self::Ios => "ios",
            Self::WatchOsSimulator => "watchos-simulator",
            Self::WatchOs => "watchos",
            Self::TvOsSimulator => "tvos-simulator",
            Self::TvOs => "tvos",
            Self::VisionOsSimulator => "visionos-simulator",
            Self::VisionOs => "visionos",
        }
    }

    pub(super) fn as_apple_platform(self) -> ApplePlatform {
        match self {
            Self::MacOs => ApplePlatform::MacOs,
            Self::IosSimulator => ApplePlatform::IosSimulator,
            Self::Ios => ApplePlatform::Ios,
            Self::WatchOsSimulator | Self::WatchOs => ApplePlatform::WatchOs,
            Self::TvOsSimulator | Self::TvOs => ApplePlatform::TvOs,
            Self::VisionOsSimulator | Self::VisionOs => ApplePlatform::VisionOs,
        }
    }

    pub(super) fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "macos" | "macosx" | "mac" | "mac_os" => Some(Self::MacOs),
            "ios-simulator" | "iphonesimulator" | "ios_simulator" | "simulator" | "sim" => {
                Some(Self::IosSimulator)
            }
            "ios" | "iphoneos" => Some(Self::Ios),
            "watchos-simulator" | "watchsimulator" | "watchos_simulator" => {
                Some(Self::WatchOsSimulator)
            }
            "watchos" | "watch" | "watch_os" => Some(Self::WatchOs),
            "tvos-simulator" | "appletvsimulator" | "tvos_simulator" => Some(Self::TvOsSimulator),
            "tvos" | "appletvos" | "tv" | "tv_os" => Some(Self::TvOs),
            "visionos-simulator" | "xrsimulator" | "visionos_simulator" => {
                Some(Self::VisionOsSimulator)
            }
            "visionos" | "xros" | "vision" | "vision_os" => Some(Self::VisionOs),
            _ => None,
        }
    }

    pub(super) fn target_triple(self, min_os: &str) -> String {
        match self {
            Self::MacOs => format!("arm64-apple-macos{min_os}"),
            Self::IosSimulator => format!("arm64-apple-ios{min_os}-simulator"),
            Self::Ios => format!("arm64-apple-ios{min_os}"),
            Self::WatchOsSimulator => format!("arm64-apple-watchos{min_os}-simulator"),
            Self::WatchOs => format!("arm64-apple-watchos{min_os}"),
            Self::TvOsSimulator => format!("arm64-apple-tvos{min_os}-simulator"),
            Self::TvOs => format!("arm64-apple-tvos{min_os}"),
            Self::VisionOsSimulator => format!("arm64-apple-xros{min_os}-simulator"),
            Self::VisionOs => format!("arm64-apple-xros{min_os}"),
        }
    }

    fn simulator_sdk_relpath(self) -> Option<&'static str> {
        match self {
            Self::WatchOsSimulator => {
                Some("Platforms/WatchSimulator.platform/Developer/SDKs/WatchSimulator.sdk")
            }
            Self::TvOsSimulator => {
                Some("Platforms/AppleTVSimulator.platform/Developer/SDKs/AppleTVSimulator.sdk")
            }
            Self::VisionOsSimulator => {
                Some("Platforms/XRSimulator.platform/Developer/SDKs/XRSimulator.sdk")
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct BspTargetRecord {
    pub(super) uri: String,
    pub(super) display_name: String,
    pub(super) module_name: String,
    pub(super) base_dir: PathBuf,
    pub(super) platform: BspTargetPlatform,
    pub(super) min_os: String,
    pub(super) is_app: bool,
    pub(super) is_test: bool,
    pub(super) is_appex: bool,
    pub(super) is_spm: bool,
    pub(super) sources: Vec<PbxSourceFile>,
    pub(super) generated_sources: Vec<PathBuf>,
    pub(super) source_dirs: Vec<PathBuf>,
    pub(super) exclude_paths: Vec<PathBuf>,
    pub(super) header_search_dirs: Vec<PathBuf>,
    pub(super) framework_search_dirs: Vec<PathBuf>,
    pub(super) bridging_header: Option<PathBuf>,
    pub(super) build_settings: BTreeMap<String, String>,
    pub(super) dep_uris: Vec<String>,
    pub(super) dep_module_search_dirs: Vec<PathBuf>,
    pub(super) hot_entry: Option<DirectHotTargetEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TargetFingerprint {
    display_name: String,
    module_name: String,
    platform: BspTargetPlatform,
    min_os: String,
    sources: Vec<PathBuf>,
    generated_sources: Vec<PathBuf>,
    hot_flags_len: usize,
    hot_dep_search_len: usize,
    hot_modulemaps: Vec<PathBuf>,
    hot_swiftmodules: Vec<PathBuf>,
}

impl TargetFingerprint {
    fn from_target(t: &BspTargetRecord) -> Self {
        let mut sources: Vec<PathBuf> = t
            .sources
            .iter()
            .map(|s| fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone()))
            .collect();
        sources.sort();
        sources.dedup();
        let mut generated_sources = t.generated_sources.clone();
        generated_sources.sort();
        generated_sources.dedup();
        let (hot_flags_len, hot_dep_search_len, hot_modulemaps, hot_swiftmodules) =
            match &t.hot_entry {
                Some(e) => (
                    e.base_flags.len(),
                    e.dep_search_args.len(),
                    e.dep_modulemaps.clone(),
                    e.dep_swiftmodule_dirs.clone(),
                ),
                None => (0, 0, Vec::new(), Vec::new()),
            };
        Self {
            display_name: t.display_name.clone(),
            module_name: t.module_name.clone(),
            platform: t.platform,
            min_os: t.min_os.clone(),
            sources,
            generated_sources,
            hot_flags_len,
            hot_dep_search_len,
            hot_modulemaps,
            hot_swiftmodules,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct WatchSnapshot {
    pub(super) files: BTreeMap<PathBuf, Option<(SystemTime, u64)>>,
    pub(super) dirs: BTreeMap<PathBuf, Option<(SystemTime, Vec<String>)>>,
}

pub(super) struct LoadedBspWorkspace {
    pub(super) targets: Vec<BspTargetRecord>,
    pub(super) hot_index: Option<DirectHotIndex>,
    pub(super) watched_files: BTreeSet<PathBuf>,
    pub(super) watched_dirs: BTreeSet<PathBuf>,
}

/// Stateful BSP 2.0 server backed by Direct Engine's project/workspace/SPM target graph.
pub struct BspServer {
    root: PathBuf,
    work_dir: PathBuf,
    index_store_path: PathBuf,
    index_database_path: PathBuf,
    sdk_cache: BTreeMap<String, Option<PathBuf>>,
    targets: Vec<BspTargetRecord>,
    hot_index: Option<DirectHotIndex>,
    watched_files: BTreeSet<PathBuf>,
    watched_dirs: BTreeSet<PathBuf>,
    watch_snapshot: WatchSnapshot,
    registered_documents: BTreeSet<String>,
    pending_notifications: Vec<Value>,
    loaded: bool,
    shutdown_requested: bool,
    exited: bool,
}

impl BspServer {
    /// Create a BSP server rooted at `root` (lazily parsing targets on first query or initialize).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        let raw_root = root.into();
        let root = fs::canonicalize(&raw_root).unwrap_or(raw_root);
        let work_dir = discover_bsp_work_dir(&root);
        let (index_store_path, index_database_path) = resolve_index_paths(&work_dir);
        Self {
            index_store_path,
            index_database_path,
            root,
            work_dir,
            sdk_cache: BTreeMap::new(),
            targets: Vec::new(),
            hot_index: None,
            watched_files: BTreeSet::new(),
            watched_dirs: BTreeSet::new(),
            watch_snapshot: WatchSnapshot::default(),
            registered_documents: BTreeSet::new(),
            pending_notifications: Vec::new(),
            loaded: false,
            shutdown_requested: false,
            exited: false,
        }
    }

    pub fn should_exit(&self) -> bool {
        self.exited
    }

    pub fn exit_code(&self) -> i32 {
        if self.shutdown_requested {
            0
        } else {
            1
        }
    }

    pub fn work_dir(&self) -> &Path {
        &self.work_dir
    }

    pub fn index_store_path(&self) -> &Path {
        &self.index_store_path
    }

    pub fn index_database_path(&self) -> &Path {
        &self.index_database_path
    }

    /// Return the set of document URIs currently registered via `textDocument/registerForChanges`.
    pub fn registered_documents(&self) -> &BTreeSet<String> {
        &self.registered_documents
    }

    /// Drain any queued server-to-client JSON-RPC notifications (such as `buildTarget/didChange`).
    pub fn take_notifications(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.pending_notifications)
    }

    fn reload_targets(&mut self, emit_did_change: bool) {
        let old_fps: BTreeMap<String, TargetFingerprint> = if emit_did_change && self.loaded {
            self.targets
                .iter()
                .map(|t| (t.uri.clone(), TargetFingerprint::from_target(t)))
                .collect()
        } else {
            BTreeMap::new()
        };

        let ws = load_bsp_workspace(&self.root, &self.work_dir);
        self.targets = ws.targets;
        self.hot_index = ws.hot_index;
        self.watched_files = ws.watched_files;
        self.watched_dirs = ws.watched_dirs;
        self.watch_snapshot = capture_watch_snapshot(&self.watched_files, &self.watched_dirs);

        if emit_did_change && self.loaded {
            let new_fps: BTreeMap<String, TargetFingerprint> = self
                .targets
                .iter()
                .map(|t| (t.uri.clone(), TargetFingerprint::from_target(t)))
                .collect();
            let mut changes: Vec<Value> = Vec::new();
            for (uri, new_fp) in &new_fps {
                match old_fps.get(uri) {
                    None => changes.push(json!({
                        "target": { "uri": uri },
                        "kind": 1,
                    })),
                    Some(old_fp) if old_fp != new_fp => changes.push(json!({
                        "target": { "uri": uri },
                        "kind": 2,
                    })),
                    Some(_) => {}
                }
            }
            for uri in old_fps.keys() {
                if !new_fps.contains_key(uri) {
                    changes.push(json!({
                        "target": { "uri": uri },
                        "kind": 3,
                    }));
                }
            }
            if !changes.is_empty() {
                self.pending_notifications.push(json!({
                    "jsonrpc": "2.0",
                    "method": "buildTarget/didChange",
                    "params": {
                        "changes": changes,
                    },
                }));
            }
        }
        self.loaded = true;
    }

    fn ensure_loaded(&mut self) {
        if !self.loaded {
            self.reload_targets(false);
        }
    }

    fn refresh_if_changed(&mut self) {
        if !self.loaded {
            self.reload_targets(false);
            return;
        }
        let discovered_work = discover_bsp_work_dir(&self.root);
        if discovered_work != self.work_dir {
            self.work_dir = discovered_work;
            let (store, db) = resolve_index_paths(&self.work_dir);
            self.index_store_path = store;
            self.index_database_path = db;
            self.reload_targets(true);
            return;
        }
        let current_snap = capture_watch_snapshot(&self.watched_files, &self.watched_dirs);
        if current_snap != self.watch_snapshot {
            self.reload_targets(true);
        }
    }

    fn sdk_path_for_platform(
        &mut self,
        platform: BspTargetPlatform,
        hot_entry: Option<&DirectHotTargetEntry>,
    ) -> Option<PathBuf> {
        if let Some(entry_sdk) = hot_entry
            .and_then(|e| e.sdk_path.as_ref())
            .filter(|p| !p.as_os_str().is_empty())
        {
            return Some(entry_sdk.clone());
        }
        let key = platform.as_str().to_string();
        if let Some(cached) = self.sdk_cache.get(&key) {
            return cached.clone();
        }
        let resolved = probe_sdk_for_bsp_platform(platform).or_else(|| {
            self.hot_index.as_ref().and_then(|idx| {
                let idx_matches = idx.default_platform.is_empty()
                    || BspTargetPlatform::parse(&idx.default_platform) == Some(platform);
                if idx_matches && !idx.sdk_path.as_os_str().is_empty() {
                    Some(idx.sdk_path.clone())
                } else {
                    None
                }
            })
        });
        self.sdk_cache.insert(key, resolved.clone());
        resolved
    }

    /// Dispatch a single decoded JSON-RPC 2.0 message, returning `Some(response)` for requests
    /// and `None` for notifications. Any server-initiated notifications (e.g.
    /// `buildTarget/didChange`) are queued and retrieved via [`Self::take_notifications`].
    pub fn handle_message(&mut self, msg: Value) -> Option<Value> {
        let id = msg.get("id").cloned().filter(|v| !v.is_null());
        let Some(method) = msg.get("method").and_then(Value::as_str) else {
            return id
                .map(|req_id| jsonrpc_error(req_id, -32600, "Invalid Request: missing method"));
        };
        let params = msg.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "build/initialize" => {
                if let Some(root_uri) = params.get("rootUri").and_then(Value::as_str)
                    && let Some(p) = file_uri_to_path(root_uri)
                    && p.is_dir()
                {
                    self.root = fs::canonicalize(&p).unwrap_or(p);
                    self.work_dir = discover_bsp_work_dir(&self.root);
                    let (store, db) = resolve_index_paths(&self.work_dir);
                    self.index_store_path = store;
                    self.index_database_path = db;
                }
                self.loaded = false;
                self.reload_targets(false);
                let result = json!({
                    "displayName": "xcloom",
                    "version": env!("CARGO_PKG_VERSION"),
                    "bspVersion": "2.0.0",
                    "capabilities": {
                        "sourceKitOptionsProvider": true,
                        "outputPathsProvider": true,
                        "inverseSourcesProvider": true,
                    },
                    "dataKind": "sourceKit",
                    "data": {
                        "indexDatabasePath": self.index_database_path.display().to_string(),
                        "indexStorePath": self.index_store_path.display().to_string(),
                        "sourceKitOptionsProvider": true,
                        "prepareProvider": true,
                    },
                });
                id.map(|req_id| jsonrpc_result(req_id, result))
            }
            "build/initialized" => None,
            "workspace/buildTargets" => {
                self.refresh_if_changed();
                let targets: Vec<Value> = self.targets.iter().map(render_bsp_target).collect();
                id.map(|req_id| jsonrpc_result(req_id, json!({ "targets": targets })))
            }
            "workspace/waitForBuildSystemUpdates" => {
                self.refresh_if_changed();
                id.map(|req_id| jsonrpc_result(req_id, Value::Null))
            }
            "workspace/reload" => {
                self.ensure_loaded();
                self.reload_targets(true);
                id.map(|req_id| jsonrpc_result(req_id, Value::Null))
            }
            "buildTarget/prepare" => {
                self.refresh_if_changed();
                id.map(|req_id| jsonrpc_result(req_id, json!({})))
            }
            "buildTarget/sources" => {
                self.refresh_if_changed();
                let requested = extract_requested_target_uris(&params);
                let mut items: Vec<Value> = Vec::new();
                for t in &self.targets {
                    if !requested.is_empty() && !requested.iter().any(|u| u == &t.uri) {
                        continue;
                    }
                    let mut seen_uris: BTreeSet<String> = BTreeSet::new();
                    let mut sources: Vec<Value> = Vec::new();
                    for s in &t.sources {
                        let abs = fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone());
                        let uri = path_to_file_uri(&abs);
                        if seen_uris.insert(uri.clone()) {
                            sources.push(json!({
                                "uri": uri,
                                "kind": 1,
                                "generated": false,
                            }));
                        }
                    }
                    for gp in &t.generated_sources {
                        let abs = fs::canonicalize(gp).unwrap_or_else(|_| gp.clone());
                        let uri = path_to_file_uri(&abs);
                        if seen_uris.insert(uri.clone()) {
                            sources.push(json!({
                                "uri": uri,
                                "kind": 1,
                                "generated": true,
                            }));
                        }
                    }
                    items.push(json!({
                        "target": { "uri": t.uri },
                        "sources": sources,
                    }));
                }
                id.map(|req_id| jsonrpc_result(req_id, json!({ "items": items })))
            }
            "buildTarget/outputPaths" => {
                self.refresh_if_changed();
                let requested = extract_requested_target_uris(&params);
                let mut items: Vec<Value> = Vec::new();
                for t in &self.targets {
                    if !requested.is_empty() && !requested.iter().any(|u| u == &t.uri) {
                        continue;
                    }
                    let output_paths = collect_target_output_paths(t, &self.work_dir);
                    items.push(json!({
                        "target": { "uri": t.uri },
                        "outputPaths": output_paths,
                    }));
                }
                id.map(|req_id| jsonrpc_result(req_id, json!({ "items": items })))
            }
            "buildTarget/inverseSources" => {
                self.refresh_if_changed();
                let target_uris = self.handle_inverse_sources(&params);
                let targets: Vec<Value> = target_uris
                    .into_iter()
                    .map(|u| json!({ "uri": u }))
                    .collect();
                id.map(|req_id| jsonrpc_result(req_id, json!({ "targets": targets })))
            }
            "textDocument/registerForChanges" => {
                self.refresh_if_changed();
                if let Some(uri) = params
                    .get("uri")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        params
                            .get("textDocument")
                            .and_then(|td| td.get("uri"))
                            .and_then(Value::as_str)
                    })
                    .filter(|s| !s.is_empty())
                {
                    let action = params
                        .get("action")
                        .and_then(Value::as_str)
                        .unwrap_or("register");
                    if action.eq_ignore_ascii_case("unregister") {
                        self.registered_documents.remove(uri);
                    } else {
                        self.registered_documents.insert(uri.to_string());
                    }
                }
                id.map(|req_id| jsonrpc_result(req_id, Value::Null))
            }
            "textDocument/sourceKitOptions" => {
                self.refresh_if_changed();
                let result = self.handle_sourcekit_options(&params);
                id.map(|req_id| jsonrpc_result(req_id, result))
            }
            "build/shutdown" => {
                self.shutdown_requested = true;
                id.map(|req_id| jsonrpc_result(req_id, Value::Null))
            }
            "build/exit" => {
                self.exited = true;
                None
            }
            _ => id.map(|req_id| {
                jsonrpc_error(req_id, -32601, &format!("Method not found: {method}"))
            }),
        }
    }

    fn handle_inverse_sources(&self, params: &Value) -> Vec<String> {
        let doc_uri = params
            .get("textDocument")
            .and_then(|td| td.get("uri"))
            .and_then(Value::as_str)
            .or_else(|| params.get("uri").and_then(Value::as_str));
        let Some(doc_uri) = doc_uri else {
            return Vec::new();
        };
        let Some(raw_doc_path) = file_uri_to_path(doc_uri) else {
            return Vec::new();
        };
        let doc_path = fs::canonicalize(&raw_doc_path).unwrap_or(raw_doc_path);
        let mut matched: Vec<String> = Vec::new();
        for t in &self.targets {
            let owns = t.sources.iter().any(|s| {
                s.path == doc_path
                    || fs::canonicalize(&s.path)
                        .ok()
                        .is_some_and(|c| c == doc_path)
            }) || t.generated_sources.iter().any(|gp| {
                gp == &doc_path || fs::canonicalize(gp).ok().is_some_and(|c| c == doc_path)
            });
            if owns {
                matched.push(t.uri.clone());
            }
        }
        if matched.is_empty()
            && let Some(idx) = self.find_target_for_document(&doc_path, None)
        {
            matched.push(self.targets[idx].uri.clone());
        }
        matched
    }

    fn handle_sourcekit_options(&mut self, params: &Value) -> Value {
        let doc_uri = params
            .get("textDocument")
            .and_then(|td| td.get("uri"))
            .and_then(Value::as_str)
            .or_else(|| params.get("uri").and_then(Value::as_str));
        let Some(doc_uri) = doc_uri else {
            return Value::Null;
        };
        let Some(raw_doc_path) = file_uri_to_path(doc_uri) else {
            return Value::Null;
        };
        let doc_path = fs::canonicalize(&raw_doc_path).unwrap_or(raw_doc_path);
        let requested_target_uri = params
            .get("target")
            .and_then(|t| t.get("uri"))
            .and_then(Value::as_str);
        let requested_language = params.get("language").and_then(Value::as_str);

        let target_idx = self.find_target_for_document(&doc_path, requested_target_uri);
        let Some(idx) = target_idx else {
            return Value::Null;
        };
        let target = self.targets[idx].clone();
        let sdk_path = self.sdk_path_for_platform(target.platform, target.hot_entry.as_ref());
        let hot_source_root = self
            .hot_index
            .as_ref()
            .filter(|i| !i.source_root.as_os_str().is_empty())
            .map(|i| i.source_root.as_path())
            .unwrap_or(&self.root);
        let options = build_sourcekit_options(
            &target,
            &doc_path,
            requested_language,
            sdk_path.as_deref(),
            &self.index_store_path,
            hot_source_root,
        );
        json!({
            "options": options,
            "workingDirectory": target.base_dir.display().to_string(),
        })
    }

    fn find_target_for_document(
        &self,
        doc_path: &Path,
        requested_target_uri: Option<&str>,
    ) -> Option<usize> {
        if let Some(req_uri) = requested_target_uri
            && let Some(pos) = self.targets.iter().position(|t| t.uri == req_uri)
        {
            return Some(pos);
        }
        // 1. Exact membership in a target's compiled or generated sources.
        for (idx, t) in self.targets.iter().enumerate() {
            if t.sources.iter().any(|s| {
                s.path == doc_path
                    || fs::canonicalize(&s.path)
                        .ok()
                        .is_some_and(|c| c == doc_path)
            }) || t.generated_sources.iter().any(|gp| {
                gp == doc_path || fs::canonicalize(gp).ok().is_some_and(|c| c == doc_path)
            }) {
                return Some(idx);
            }
        }
        // 2. Sibling / nearest ancestor directory fallback (for headers or unsaved new files).
        let doc_dir = doc_path.parent()?;
        let mut best: Option<((usize, usize), usize)> = None;
        for (idx, t) in self.targets.iter().enumerate() {
            for s in &t.sources {
                let sp = fs::canonicalize(&s.path).unwrap_or_else(|_| s.path.clone());
                let Some(sdir) = sp.parent() else {
                    continue;
                };
                let score = if sdir == doc_dir {
                    Some((3usize, sdir.components().count()))
                } else if doc_dir.starts_with(sdir) {
                    Some((2usize, sdir.components().count()))
                } else {
                    doc_dir
                        .ancestors()
                        .find(|anc| {
                            anc.starts_with(&self.root) && *anc != self.root && sp.starts_with(anc)
                        })
                        .map(|anc| (1usize, anc.components().count()))
                };
                if let Some(sc) = score
                    && best.is_none_or(|(b_sc, _)| sc > b_sc)
                {
                    best = Some((sc, idx));
                }
            }
        }
        best.map(|(_, idx)| idx)
    }
}

/// Run the BSP 2.0 JSON-RPC server over an arbitrary `BufRead` / `Write` pair using
/// `Content-Length` framing, returning the BSP 2.0 process exit code (`0` when `build/shutdown`
/// preceded exit, `1` otherwise).
pub fn run_bsp_io<R: BufRead, W: Write>(root: &Path, mut reader: R, mut writer: W) -> Result<i32> {
    let mut server = BspServer::new(root);
    while let Some(msg) = read_lsp_frame(&mut reader)? {
        let resp = server.handle_message(msg);
        for notif in server.take_notifications() {
            write_lsp_frame(&mut writer, &notif)?;
        }
        if let Some(resp) = resp {
            write_lsp_frame(&mut writer, &resp)?;
        }
        if server.should_exit() {
            break;
        }
    }
    Ok(server.exit_code())
}

/// Run the BSP 2.0 JSON-RPC server over process `stdin` / `stdout`, returning the BSP 2.0
/// process exit code (`0` after `build/shutdown` + `build/exit`, `1` otherwise).
pub fn run_bsp_stdio(root: &Path) -> Result<i32> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    run_bsp_io(root, reader, writer)
}

/// Read one `Content-Length: N\r\n\r\n<json>` framed JSON-RPC message; returns `Ok(None)` on
/// clean EOF before any header bytes. Rejects frames exceeding [`MAX_BSP_CONTENT_LENGTH`] (64 MiB)
/// before allocating any body buffer.
pub(crate) fn read_lsp_frame<R: BufRead>(reader: &mut R) -> Result<Option<Value>> {
    let mut content_length: Option<usize> = None;
    let mut saw_any_header = false;
    let mut header_count = 0usize;
    loop {
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take((MAX_BSP_HEADER_LINE_BYTES + 1) as u64)
            .read_line(&mut line)
            .context("reading BSP JSON-RPC header line")?;
        if n == 0 {
            if !saw_any_header {
                return Ok(None);
            }
            bail!("unexpected EOF while reading BSP JSON-RPC headers");
        }
        if line.len() > MAX_BSP_HEADER_LINE_BYTES {
            bail!(
                "BSP JSON-RPC header line exceeds maximum allowed {} bytes",
                MAX_BSP_HEADER_LINE_BYTES
            );
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if saw_any_header {
                break;
            }
            continue;
        }
        saw_any_header = true;
        header_count += 1;
        if header_count > MAX_BSP_HEADER_COUNT {
            bail!(
                "BSP JSON-RPC frame exceeded maximum {} header lines",
                MAX_BSP_HEADER_COUNT
            );
        }
        if let Some((name, val)) = trimmed.split_once(':')
            && name.trim().eq_ignore_ascii_case("Content-Length")
        {
            let len: usize = val.trim().parse().with_context(|| {
                format!("invalid Content-Length header value: '{}'", val.trim())
            })?;
            if len > MAX_BSP_CONTENT_LENGTH {
                bail!(
                    "BSP JSON-RPC Content-Length {} exceeds maximum allowed {} bytes",
                    len,
                    MAX_BSP_CONTENT_LENGTH
                );
            }
            content_length = Some(len);
        }
    }
    let len = content_length
        .ok_or_else(|| anyhow::anyhow!("missing Content-Length header in BSP JSON-RPC frame"))?;
    if len > MAX_BSP_CONTENT_LENGTH {
        bail!(
            "BSP JSON-RPC Content-Length {} exceeds maximum allowed {} bytes",
            len,
            MAX_BSP_CONTENT_LENGTH
        );
    }
    let mut body = vec![0u8; len];
    reader
        .read_exact(&mut body)
        .with_context(|| format!("reading {len}-byte BSP JSON-RPC body"))?;
    let val: Value = serde_json::from_slice(&body).context("parsing BSP JSON-RPC JSON payload")?;
    Ok(Some(val))
}

/// Write one `Content-Length: N\r\n\r\n<json>` framed JSON-RPC message and flush.
pub(crate) fn write_lsp_frame<W: Write>(writer: &mut W, msg: &Value) -> Result<()> {
    let payload = serde_json::to_vec(msg).context("serializing BSP JSON-RPC message")?;
    write!(writer, "Content-Length: {}\r\n\r\n", payload.len())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn extract_requested_target_uris(params: &Value) -> Vec<String> {
    params
        .get("targets")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|t| t.get("uri").and_then(Value::as_str).map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn absolutize_env_path(raw: &str) -> PathBuf {
    let p = PathBuf::from(raw);
    if p.is_absolute() {
        p
    } else {
        std::path::absolute(&p).unwrap_or(p)
    }
}

fn has_direct_bsp_artifacts(dir: &Path) -> bool {
    dir.join("Index.noindex/DataStore").is_dir()
        || dir.join("index-store").is_dir()
        || dir.join("hot-index.json").is_file()
}

fn resolve_index_paths(work_dir: &Path) -> (PathBuf, PathBuf) {
    let index_root = work_dir.join("Index.noindex");
    let data_store = index_root.join("DataStore");
    let alt_store = work_dir.join("index-store");
    let store = if data_store.is_dir() || !alt_store.is_dir() {
        data_store
    } else {
        alt_store
    };
    (store, index_root.join("IndexDatabase"))
}

/// Resolve Direct Engine's `direct-build` work directory using the exact derived-data layout
/// from `local_pipeline/direct.rs`:
/// 1. `$XCLOOM_LOCAL_DERIVED_DATA_DIR/direct-build` (when set)
/// 2. `<cache_root>/derived-data/<repo_id>/direct-build`
/// 3. Legacy repo-local fallbacks (`.xcloom/direct-build`, `.xcloom`, `.build/xcloom/direct`)
///    only when they already hold artifacts and none of the primary paths do.
///
/// When no candidate holds artifacts yet, defaults to the primary Direct Engine path so
/// `buildServer.json` and `build/initialize` align with subsequent `xcloom build` runs.
pub(crate) fn discover_bsp_work_dir(root: &Path) -> PathBuf {
    let dd_override = std::env::var("XCLOOM_LOCAL_DERIVED_DATA_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| absolutize_env_path(&s));
    let cache_base = cache_root();
    discover_bsp_work_dir_with(root, dd_override.as_deref(), &cache_base)
}

pub(crate) fn discover_bsp_work_dir_with(
    root: &Path,
    dd_override: Option<&Path>,
    cache_base: &Path,
) -> PathBuf {
    let repo_id = repo_id_for_dir(root);
    let mut dd_roots: Vec<PathBuf> = Vec::with_capacity(2);
    if let Some(dd) = dd_override.filter(|p| !p.as_os_str().is_empty()) {
        dd_roots.push(dd.to_path_buf());
    }
    dd_roots.push(cache_base.join("derived-data").join(&repo_id));

    for dd in &dd_roots {
        for cand in crate::direct_macos::candidate_direct_work_dirs(dd, false) {
            if has_direct_bsp_artifacts(&cand) {
                return cand;
            }
        }
    }

    let legacy = [
        root.join(".xcloom/direct-build"),
        root.join(".xcloom"),
        root.join(".build/xcloom/direct"),
    ];
    for cand in &legacy {
        if has_direct_bsp_artifacts(cand) {
            return cand.clone();
        }
    }

    crate::direct_macos::direct_build_work_dir(
        &dd_roots[0],
        &crate::direct_macos::BuildVariant::plain(),
    )
}

fn probe_sdk_for_bsp_platform(platform: BspTargetPlatform) -> Option<PathBuf> {
    if let Some(sim_rel) = platform.simulator_sdk_relpath()
        && let Ok(mac_tc) = probe_macos_direct_toolchain(ApplePlatform::MacOs, None)
    {
        let cand = mac_tc.developer_dir.join(sim_rel);
        if cand.is_dir() {
            return Some(cand);
        }
    }
    probe_macos_direct_toolchain(platform.as_apple_platform(), None)
        .ok()
        .map(|tc| tc.sdk_path)
}

fn target_language_ids(target: &BspTargetRecord) -> Vec<&'static str> {
    let mut langs: BTreeSet<&'static str> = BTreeSet::new();
    for src in &target.sources {
        match src.language {
            SourceLanguage::Swift => {
                langs.insert("swift");
            }
            SourceLanguage::ObjC => {
                langs.insert("objective-c");
            }
            SourceLanguage::ObjCpp => {
                langs.insert("objective-cpp");
            }
            SourceLanguage::C => {
                langs.insert("c");
            }
            SourceLanguage::Cpp => {
                langs.insert("cpp");
            }
            SourceLanguage::Assembly => {}
        }
    }
    if langs.is_empty() {
        langs.insert("swift");
    }
    langs.into_iter().collect()
}

fn render_bsp_target(target: &BspTargetRecord) -> Value {
    let tag = if target.is_test {
        "test"
    } else if target.is_app {
        "application"
    } else {
        "library"
    };
    let deps: Vec<Value> = target
        .dep_uris
        .iter()
        .map(|u| json!({ "uri": u }))
        .collect();
    json!({
        "id": { "uri": target.uri },
        "displayName": target.display_name,
        "baseDirectory": path_to_file_uri(&target.base_dir),
        "tags": [tag],
        "languageIds": target_language_ids(target),
        "dependencies": deps,
        "capabilities": {
            "canCompile": false,
            "canTest": false,
            "canRun": false,
            "canDebug": false,
        },
    })
}

pub(super) fn target_uri_for(kind: &str, name: &str) -> String {
    format!("xcloom://{kind}/{}", percent_encode_component(name))
}

/// RFC 3986 unreserved characters stay literal; every other byte is `%XX` encoded.
const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
/// Like [`URI_COMPONENT`], but path separators and drive-style colons stay literal.
const URI_PATH: &AsciiSet = &URI_COMPONENT.remove(b'/').remove(b':');

fn percent_encode_component(s: &str) -> String {
    utf8_percent_encode(s, URI_COMPONENT).to_string()
}

pub(crate) fn path_to_file_uri(path: &Path) -> String {
    format!(
        "file://{}",
        utf8_percent_encode(&path.to_string_lossy(), URI_PATH)
    )
}

pub(crate) fn file_uri_to_path(uri: &str) -> Option<PathBuf> {
    let raw = uri
        .strip_prefix("file://localhost")
        .or_else(|| uri.strip_prefix("file://"))?;
    percent_decode_str(raw)
        .decode_utf8()
        .ok()
        .map(|p| PathBuf::from(p.as_ref()))
}
