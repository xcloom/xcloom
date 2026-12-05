use super::*;
use crate::pbxproj_build::{
    display_rel, finish_checked_output, unique_cache_tmp_path, SourceLanguage,
};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use xcloom_core::fs_clone::clone_or_copy_entry;

static PLUGIN_STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Sentinel file written into a plugin output directory only after every plugin command succeeds
/// and all emitted files are staged, preventing crashes or interrupted runs from serving partial
/// cached output directories as hits.
pub(crate) const PLUGIN_COMPLETE_SENTINEL: &str = ".xcloom-plugin-complete";

pub(crate) fn resolve_git_head_identity(package_root: &Path) -> Vec<u8> {
    let dot_git = package_root.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let Ok(raw) = fs::read_to_string(&dot_git) else {
            return Vec::new();
        };
        let Some(rest) = raw
            .lines()
            .find_map(|l| l.trim().strip_prefix("gitdir:"))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Vec::new();
        };
        let p = Path::new(rest);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            package_root.join(p)
        }
    } else {
        return Vec::new();
    };

    let Ok(head_bytes) = fs::read(git_dir.join("HEAD")) else {
        return Vec::new();
    };
    let mut out = head_bytes.clone();
    out.push(0);

    let head_str = String::from_utf8_lossy(&head_bytes);
    if let Some(ref_name) = head_str.trim().strip_prefix("ref:").map(str::trim)
        && !ref_name.is_empty()
        && !ref_name.starts_with('/')
        && !ref_name.contains("..")
        && !ref_name.contains('\\')
    {
        let common_dir = fs::read_to_string(git_dir.join("commondir"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| {
                let p = Path::new(&s);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    git_dir.join(p)
                }
            });
        let mut resolved_sha: Option<String> = None;
        for base in std::iter::once(&git_dir).chain(common_dir.iter()) {
            if let Ok(raw_ref) = fs::read_to_string(base.join(ref_name)) {
                let sha = raw_ref.trim();
                if !sha.is_empty() {
                    resolved_sha = Some(sha.to_string());
                    break;
                }
            }
        }
        if resolved_sha.is_none() {
            for base in std::iter::once(&git_dir).chain(common_dir.iter()) {
                if let Ok(packed) = fs::read_to_string(base.join("packed-refs")) {
                    for line in packed.lines() {
                        let line = line.trim();
                        if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                            continue;
                        }
                        if let Some((sha, r)) = line.split_once(char::is_whitespace)
                            && r.trim() == ref_name
                            && !sha.is_empty()
                        {
                            resolved_sha = Some(sha.trim().to_string());
                            break;
                        }
                    }
                    if resolved_sha.is_some() {
                        break;
                    }
                }
            }
        }
        if let Some(sha) = resolved_sha {
            out.extend_from_slice(sha.as_bytes());
        }
    }
    out
}

pub(crate) fn host_macos_sdk_identity(macos_sdk: &Path) -> String {
    if let Ok(raw) = fs::read_to_string(macos_sdk.join("SDKSettings.json"))
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        let cname = val
            .get("CanonicalName")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ver = val.get("Version").and_then(|v| v.as_str()).unwrap_or("");
        if !cname.is_empty() || !ver.is_empty() {
            return format!("{cname}:{ver}");
        }
    }
    if let Ok(plist::Value::Dictionary(dict)) =
        plist::Value::from_file(macos_sdk.join("SDKSettings.plist"))
    {
        let cname = dict
            .get("CanonicalName")
            .and_then(|v| v.as_string())
            .unwrap_or("");
        let ver = dict
            .get("Version")
            .and_then(|v| v.as_string())
            .unwrap_or("");
        if !cname.is_empty() || !ver.is_empty() {
            return format!("{cname}:{ver}");
        }
    }
    fs::canonicalize(macos_sdk)
        .unwrap_or_else(|_| macos_sdk.to_path_buf())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("MacOSX.sdk")
        .to_string()
}

fn collect_plugin_dir_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        let Some(name) = child.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if crate::pbxproj_build::support::is_skipped_scratch_or_vcs_dir_name(name) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_plugin_dir_files_sorted(&child, out);
        } else if meta.is_file() {
            out.push(child);
        }
    }
}

pub(crate) fn compute_spm_plugin_out_key(
    target: &ResolvedSpmTarget,
    plugin_target: &ResolvedSpmTarget,
    graph: &FullSpmGraph,
    plugin_name: &str,
    swift_version: &str,
    macos_sdk: &Path,
) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-spm-plugin-out-v2\0");
    h.update(swift_version.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(host_macos_sdk_identity(macos_sdk).as_bytes());
    h.update(b"\0");
    h.update(target.package_identity.as_bytes());
    h.update(b"\0");
    h.update(target.name.as_bytes());
    h.update(b"\0");
    h.update(plugin_name.as_bytes());
    h.update(b"\0");
    if let Ok(b) = fs::read(target.package_root.join("Package.swift")) {
        h.update((b.len() as u64).to_le_bytes());
        h.update(&b);
    }
    h.update(b"\0pkg-root-files\0");
    if let Ok(rd) = fs::read_dir(&target.package_root) {
        let mut root_files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        root_files.sort();
        for rf in root_files {
            if rf.is_file()
                && let Ok(b) = fs::read(&rf)
            {
                h.update(display_rel(&rf, &target.package_root).as_bytes());
                h.update(b"\0");
                h.update((b.len() as u64).to_le_bytes());
                h.update(&b);
            }
        }
    }
    h.update(b"\0git-head\0");
    let git_id = resolve_git_head_identity(&target.package_root);
    h.update((git_id.len() as u64).to_le_bytes());
    h.update(&git_id);

    // Hash every file under `target.target_dir` so non-Swift data/templates/schemas and added/deleted
    // files inside the target directory invalidate the plugin cache.
    h.update(b"\0target-dir-files\0");
    let mut target_dir_files = Vec::new();
    if target.target_dir.is_dir() {
        collect_plugin_dir_files_sorted(&target.target_dir, &mut target_dir_files);
    }
    for tf in &target_dir_files {
        if let Ok(b) = fs::read(tf) {
            h.update(display_rel(tf, &target.target_dir).as_bytes());
            h.update(b"\0");
            h.update((b.len() as u64).to_le_bytes());
            h.update(&b);
        }
    }

    // Hash explicit `target.sources` (covers sources referenced outside `target.target_dir` as well).
    h.update(b"\0target-sources\0");
    let mut tgt_srcs: Vec<(String, &PathBuf)> = target
        .sources
        .iter()
        .map(|s| (display_rel(&s.path, &target.package_root), &s.path))
        .collect();
    tgt_srcs.sort_by(|a, b| a.0.cmp(&b.0));
    for (rel, path) in tgt_srcs {
        h.update(rel.as_bytes());
        h.update(b"\0");
        if let Ok(b) = fs::read(path) {
            h.update((b.len() as u64).to_le_bytes());
            h.update(&b);
        }
    }

    h.update(b"\0plugin-sources\0");
    for sf in &plugin_target.sources {
        h.update(display_rel(&sf.path, &plugin_target.package_root).as_bytes());
        h.update(b"\0");
        if let Ok(b) = fs::read(&sf.path) {
            h.update((b.len() as u64).to_le_bytes());
            h.update(&b);
        }
    }
    h.update(b"\0tool-sources\0");
    for dkey in &plugin_target.dependency_keys {
        if let Some(tool_tgt) = graph.targets.get(dkey) {
            for sf in &tool_tgt.sources {
                h.update(display_rel(&sf.path, &tool_tgt.package_root).as_bytes());
                h.update(b"\0");
                if let Ok(b) = fs::read(&sf.path) {
                    h.update((b.len() as u64).to_le_bytes());
                    h.update(&b);
                }
            }
        }
    }
    hex::encode(&h.finalize()[..20])
}

/// Pure-Swift minimal `PackagePlugin` host shim enabling generic execution of any SwiftPM
/// `BuildToolPlugin` directly via Xcode's `swiftc` with zero `swift build` overhead.
const PACKAGE_PLUGIN_HOST_SHIM: &str = r#"import Foundation

public struct Path: Hashable, CustomStringConvertible, Sendable {
    public let string: String
    public init(_ string: String) { self.string = string }
    public var description: String { string }
    public func appending(_ subpaths: [String]) -> Path {
        var u = URL(fileURLWithPath: string)
        for s in subpaths { u.appendPathComponent(s) }
        return Path(u.path)
    }
    public func appending(_ subpaths: String...) -> Path { appending(subpaths) }
    public func removingLastComponent() -> Path {
        Path(URL(fileURLWithPath: string).deletingLastPathComponent().path)
    }
    public var lastComponent: String { URL(fileURLWithPath: string).lastPathComponent }
    public var stem: String { URL(fileURLWithPath: string).deletingPathExtension().lastPathComponent }
    public var `extension`: String? {
        let e = URL(fileURLWithPath: string).pathExtension
        return e.isEmpty ? nil : e
    }
}

public struct File: Sendable {
    public let path: Path
    public let url: URL
    public init(path: String) {
        self.path = Path(path)
        self.url = URL(fileURLWithPath: path)
    }
}

public struct FileList: Sequence, Sendable {
    public let files: [File]
    public init(_ files: [File]) { self.files = files }
    public func makeIterator() -> IndexingIterator<[File]> { files.makeIterator() }
}

public protocol Target: Sendable {
    var id: String { get }
    var name: String { get }
    var directory: Path { get }
    var directoryURL: URL { get }
}

public struct SourceModuleTarget: Target, Sendable {
    public let id: String
    public let name: String
    public let directory: Path
    public let directoryURL: URL
    public let sourceFiles: FileList
    public init(name: String, directory: String, files: [String]) {
        self.id = name
        self.name = name
        self.directory = Path(directory)
        self.directoryURL = URL(fileURLWithPath: directory)
        self.sourceFiles = FileList(files.map(File.init))
    }
}

public struct Package: Sendable {
    public let id: String
    public let displayName: String
    public let directory: Path
    public let directoryURL: URL
    public init(name: String, directory: String) {
        self.id = name
        self.displayName = name
        self.directory = Path(directory)
        self.directoryURL = URL(fileURLWithPath: directory)
    }
}

public struct PluginContext: Sendable {
    public struct Tool: Sendable {
        public let name: String
        public let path: Path
        public let url: URL
        public init(name: String, path: String) {
            self.name = name
            self.path = Path(path)
            self.url = URL(fileURLWithPath: path)
        }
    }
    public let package: Package
    public let pluginWorkDirectory: Path
    public let pluginWorkDirectoryURL: URL
    private let tools: [String: String]
    public init(package: Package, workDir: String, tools: [String: String]) {
        self.package = package
        self.pluginWorkDirectory = Path(workDir)
        self.pluginWorkDirectoryURL = URL(fileURLWithPath: workDir)
        self.tools = tools
    }
    public func tool(named name: String) throws -> Tool {
        guard let p = tools[name] else {
            throw NSError(domain: "XCLoomPlugin", code: 1, userInfo: [NSLocalizedDescriptionKey: "tool not found: \(name)"])
        }
        return Tool(name: name, path: p)
    }
}

public struct Command: Codable, Sendable {
    public let kind: String
    public let displayName: String?
    public let executable: String
    public let arguments: [String]
    public let environment: [String: String]
    public let outputFiles: [String]

    public static func buildCommand(
        displayName: String?,
        executable: URL,
        arguments: [String],
        environment: [String: String] = [:],
        inputFiles: [URL] = [],
        outputFiles: [URL] = []
    ) -> Command {
        Command(kind: "build", displayName: displayName, executable: executable.path,
                arguments: arguments, environment: environment,
                outputFiles: outputFiles.map(\.path))
    }

    public static func buildCommand(
        displayName: String?,
        executable: Path,
        arguments: [CustomStringConvertible],
        environment: [String: CustomStringConvertible] = [:],
        inputFiles: [Path] = [],
        outputFiles: [Path] = []
    ) -> Command {
        Command(kind: "build", displayName: displayName, executable: executable.string,
                arguments: arguments.map(\.description),
                environment: environment.mapValues(\.description),
                outputFiles: outputFiles.map(\.string))
    }

    public static func prebuildCommand(
        displayName: String?,
        executable: URL,
        arguments: [String],
        environment: [String: String] = [:],
        outputFilesDirectory: URL
    ) -> Command {
        Command(kind: "prebuild", displayName: displayName, executable: executable.path,
                arguments: arguments, environment: environment,
                outputFiles: [outputFilesDirectory.path])
    }

    public static func prebuildCommand(
        displayName: String?,
        executable: Path,
        arguments: [CustomStringConvertible],
        environment: [String: CustomStringConvertible] = [:],
        outputFilesDirectory: Path
    ) -> Command {
        Command(kind: "prebuild", displayName: displayName, executable: executable.string,
                arguments: arguments.map(\.description),
                environment: environment.mapValues(\.description),
                outputFiles: [outputFilesDirectory.string])
    }
}

public protocol BuildToolPlugin {
    init()
    func createBuildCommands(context: PluginContext, target: Target) async throws -> [Command]
}

private struct _XCLoomPluginInput: Decodable {
    let packageName: String
    let packageDir: String
    let targetName: String
    let targetDir: String
    let sourceFiles: [String]
    let workDir: String
    let tools: [String: String]
}

public extension BuildToolPlugin {
    static func main() async throws {
        let data = FileHandle.standardInput.readDataToEndOfFile()
        let inp = try JSONDecoder().decode(_XCLoomPluginInput.self, from: data)
        let pkg = Package(name: inp.packageName, directory: inp.packageDir)
        let ctx = PluginContext(package: pkg, workDir: inp.workDir, tools: inp.tools)
        let tgt = SourceModuleTarget(name: inp.targetName, directory: inp.targetDir, files: inp.sourceFiles)
        let plugin = Self()
        let cmds = try await plugin.createBuildCommands(context: ctx, target: tgt)
        let out = try JSONEncoder().encode(cmds)
        FileHandle.standardOutput.write(out)
    }
}
"#;

#[derive(Debug, Deserialize)]
struct PluginEmittedCommand {
    executable: String,
    arguments: Vec<String>,
    #[serde(default)]
    environment: BTreeMap<String, String>,
    #[serde(default, rename = "outputFiles")]
    output_files: Vec<String>,
}

fn ensure_host_plugin_shim(
    swiftc_bin: &Path,
    developer_dir: &Path,
    macos_sdk: &Path,
    swift_version: &str,
    cache_dir: &Path,
) -> Result<(PathBuf, PathBuf)> {
    let mut h = Sha256::new();
    h.update(b"xcloom-plugin-shim-v1\0");
    h.update(swift_version.as_bytes());
    h.update(PACKAGE_PLUGIN_HOST_SHIM.as_bytes());
    let key = hex::encode(&h.finalize()[..16]);

    let shim_dir = cache_dir.join("plugin-shim").join(&key);
    let mod_file = shim_dir.join("PackagePlugin.swiftmodule");
    let obj_file = shim_dir.join("PackagePlugin.o");
    if mod_file.is_file() && obj_file.is_file() {
        return Ok((shim_dir, obj_file));
    }

    let stage = cache_dir.join("plugin-shim").join(format!(
        ".work-{}-{}",
        std::process::id(),
        PLUGIN_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&stage)?;
    let src_file = stage.join("PackagePlugin.swift");
    fs::write(&src_file, PACKAGE_PLUGIN_HOST_SHIM)?;
    let stage_mod = stage.join("PackagePlugin.swiftmodule");
    let stage_obj = stage.join("PackagePlugin.o");

    let host_mc = cache_dir.join("host-module-cache");
    let _ = fs::create_dir_all(&host_mc);
    let mut cmd = Command::new(swiftc_bin);
    cmd.args([
        "-c",
        "-Onone",
        "-parse-as-library",
        "-module-name",
        "PackagePlugin",
        "-swift-version",
        "6",
        "-sdk",
    ])
    .arg(macos_sdk)
    .arg("-module-cache-path")
    .arg(&host_mc)
    .args(["-emit-module", "-emit-module-path"])
    .arg(&stage_mod)
    .arg("-o")
    .arg(&stage_obj)
    .arg(&src_file)
    .env("DEVELOPER_DIR", developer_dir);
    let res = finish_checked_output(cmd, swiftc_bin, "swiftc (PackagePlugin shim)");
    if let Err(e) = res {
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }
    let _ = fs::remove_file(&src_file);
    fs::create_dir_all(shim_dir.parent().unwrap())?;
    if fs::rename(&stage, &shim_dir).is_err() {
        let _ = fs::remove_dir_all(&stage);
    }
    Ok((shim_dir, obj_file))
}

#[allow(clippy::too_many_arguments)]
fn compile_host_swift_executable_cached(
    swiftc_bin: &Path,
    developer_dir: &Path,
    macos_sdk: &Path,
    swift_version: &str,
    cache_dir: &Path,
    name: &str,
    swift_files: &[PathBuf],
    extra_args: &[String],
) -> Result<PathBuf> {
    let mut h = Sha256::new();
    h.update(b"xcloom-host-exec-v1\0");
    h.update(swift_version.as_bytes());
    h.update(b"\0");
    h.update(name.as_bytes());
    h.update(b"\0");
    for a in extra_args {
        h.update(a.as_bytes());
        h.update(b"\0");
    }
    for f in swift_files {
        let bytes = fs::read(f).with_context(|| format!("reading {}", f.display()))?;
        h.update((bytes.len() as u64).to_le_bytes());
        h.update(&bytes);
    }
    let key = hex::encode(&h.finalize()[..16]);
    let bin_dir = cache_dir.join("spm-plugin-tools").join(&key);
    let bin_path = bin_dir.join(name);
    if bin_path.is_file() {
        return Ok(bin_path);
    }

    fs::create_dir_all(&bin_dir)?;
    let host_mc = cache_dir.join("host-module-cache");
    let _ = fs::create_dir_all(&host_mc);
    let tmp = unique_cache_tmp_path(&bin_dir, &key, "bin");
    let mut cmd = Command::new(swiftc_bin);
    cmd.args(["-parse-as-library", "-sdk"])
        .arg(macos_sdk)
        .arg("-module-cache-path")
        .arg(&host_mc)
        .args(extra_args)
        .args(["-o"])
        .arg(&tmp)
        .args(swift_files)
        .env("DEVELOPER_DIR", developer_dir);
    if let Err(e) = finish_checked_output(cmd, swiftc_bin, &format!("swiftc (host tool {name})")) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if fs::rename(&tmp, &bin_path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
    Ok(bin_path)
}

/// Execute any SwiftPM `BuildToolPlugin`s declared on `target` (trusted builds only) and return
/// all generated `.swift` files from CAS (`<cache_dir>/spm-plugin-out/<key>/`).
#[allow(clippy::too_many_arguments)]
pub fn run_spm_build_tool_plugins_cached(
    target: &ResolvedSpmTarget,
    graph: &FullSpmGraph,
    swiftc_bin: &Path,
    developer_dir: &Path,
    swift_version: &str,
    cache_dir: &Path,
    allow_untrusted_plugins: bool,
) -> Result<Vec<PathBuf>> {
    if target.plugin_usages.is_empty() {
        return Ok(Vec::new());
    }
    if !allow_untrusted_plugins {
        bail!(
            "XCLOOM-DIRECT-UNSUPPORTED: SwiftPM build-tool plugin(s) {:?} on target '{}' refused when allow_untrusted_plugins=false",
            target.plugin_usages,
            target.name
        );
    }

    let macos_sdk = developer_dir.join("Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk");
    if !macos_sdk.is_dir() {
        bail!(
            "macOS SDK required to run SwiftPM build-tool plugin on host: {}",
            macos_sdk.display()
        );
    }

    let mut generated_swift: Vec<PathBuf> = Vec::new();
    for (plugin_name, pkg_hint) in &target.plugin_usages {
        let plugin_key = if let Some(ph) = pkg_hint {
            format!("{ph}::{plugin_name}")
        } else {
            format!("{}::{plugin_name}", target.package_identity)
        };
        let plugin_target = graph
            .targets
            .get(&plugin_key)
            .or_else(|| {
                graph
                    .targets
                    .values()
                    .find(|t| t.name == *plugin_name && t.target_type == SpmTargetType::Plugin)
            })
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "SwiftPM build-tool plugin '{}' referenced by target '{}' not found in package graph",
                    plugin_name,
                    target.name
                )
            })?;

        // Compute content hash covering target sources/target_dir, plugin/tool sources,
        // Package.swift, resolved git HEAD SHA, and host macOS SDK version/arch.
        let out_key = compute_spm_plugin_out_key(
            target,
            plugin_target,
            graph,
            plugin_name,
            swift_version,
            &macos_sdk,
        );
        let cas_out_dir = cache_dir.join("spm-plugin-out").join(&out_key);
        let cas_sentinel = cas_out_dir.join(PLUGIN_COMPLETE_SENTINEL);
        if cas_out_dir.is_dir() && cas_sentinel.is_file() {
            collect_generated_swift_files(&cas_out_dir, &mut generated_swift)?;
            continue;
        }

        // Compile host tools depended on by the plugin AND the PackagePlugin host shim in parallel
        // with `-Onone` + shared host module cache (saving ~15s off cold SwiftTerm plugin builds).
        let tool_specs: Vec<(String, Vec<PathBuf>)> = plugin_target
            .dependency_keys
            .iter()
            .filter_map(|dkey| graph.targets.get(dkey))
            .filter_map(|tool_tgt| {
                let srcs: Vec<PathBuf> = tool_tgt
                    .sources
                    .iter()
                    .filter(|s| s.language == SourceLanguage::Swift)
                    .map(|s| s.path.clone())
                    .collect();
                (!srcs.is_empty()).then(|| (tool_tgt.name.clone(), srcs))
            })
            .collect();

        let macos_sdk_ref = &macos_sdk;
        let (tool_map, (shim_dir, shim_obj)) = std::thread::scope(
            |s| -> Result<(BTreeMap<String, String>, (PathBuf, PathBuf))> {
                let shim_handle = s.spawn(|| {
                    ensure_host_plugin_shim(
                        swiftc_bin,
                        developer_dir,
                        macos_sdk_ref,
                        swift_version,
                        cache_dir,
                    )
                });
                let tool_handles: Vec<_> = tool_specs
                    .iter()
                    .map(|(tname, tsrcs)| {
                        s.spawn(move || -> Result<(String, String)> {
                            let bin = compile_host_swift_executable_cached(
                                swiftc_bin,
                                developer_dir,
                                macos_sdk_ref,
                                swift_version,
                                cache_dir,
                                tname,
                                tsrcs,
                                &["-Onone".into()],
                            )?;
                            Ok((tname.clone(), bin.display().to_string()))
                        })
                    })
                    .collect();
                let mut tmap = BTreeMap::new();
                for th in tool_handles {
                    let (k, v) = th.join().unwrap()?;
                    tmap.insert(k, v);
                }
                let shim = shim_handle.join().unwrap()?;
                Ok((tmap, shim))
            },
        )?;

        let plugin_srcs: Vec<PathBuf> = plugin_target
            .sources
            .iter()
            .filter(|s| s.language == SourceLanguage::Swift)
            .map(|s| s.path.clone())
            .collect();
        let plugin_bin = compile_host_swift_executable_cached(
            swiftc_bin,
            developer_dir,
            &macos_sdk,
            swift_version,
            cache_dir,
            plugin_name,
            &plugin_srcs,
            &[
                "-Onone".into(),
                "-I".into(),
                shim_dir.display().to_string(),
                shim_obj.display().to_string(),
            ],
        )?;

        let stage_dir = cache_dir.join("spm-plugin-out").join(format!(
            ".work-{}-{}",
            std::process::id(),
            PLUGIN_STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&stage_dir)?;
        let input_json = serde_json::json!({
            "packageName": target.package_name,
            "packageDir": target.package_root.display().to_string(),
            "targetName": target.name,
            "targetDir": target.target_dir.display().to_string(),
            "sourceFiles": target.sources.iter().map(|s| s.path.display().to_string()).collect::<Vec<_>>(),
            "workDir": stage_dir.display().to_string(),
            "tools": tool_map,
        });

        let p_in = stage_dir.join(".plugin-in.json");
        let p_out = stage_dir.join(".plugin-out.json");
        let p_err = stage_dir.join(".plugin-err.log");
        fs::write(&p_in, serde_json::to_vec(&input_json)?)?;
        let in_f = fs::File::open(&p_in)?;
        let out_f = fs::File::create(&p_out)?;
        let err_f = fs::File::create(&p_err)?;
        let status = Command::new(&plugin_bin)
            .stdin(std::process::Stdio::from(in_f))
            .stdout(std::process::Stdio::from(out_f))
            .stderr(std::process::Stdio::from(err_f))
            .status()
            .with_context(|| format!("spawning build-tool plugin {}", plugin_bin.display()))?;
        let out_bytes = fs::read(&p_out).unwrap_or_default();
        let err_str = fs::read_to_string(&p_err).unwrap_or_default();
        let _ = fs::remove_file(&p_in);
        let _ = fs::remove_file(&p_out);
        let _ = fs::remove_file(&p_err);
        if !status.success() {
            let _ = fs::remove_dir_all(&stage_dir);
            bail!(
                "SwiftPM build-tool plugin '{}' failed: {}",
                plugin_name,
                err_str
            );
        }
        let cmds: Vec<PluginEmittedCommand> = serde_json::from_slice(&out_bytes)
            .with_context(|| format!("parsing commands emitted by plugin '{plugin_name}'"))?;

        for pcmd in cmds {
            let mut cmd = Command::new(&pcmd.executable);
            cmd.args(&pcmd.arguments)
                .env("DEVELOPER_DIR", developer_dir);
            for (k, v) in &pcmd.environment {
                cmd.env(k, v);
            }
            if let Err(e) = finish_checked_output(
                cmd,
                Path::new(&pcmd.executable),
                &format!("build-tool plugin {plugin_name}"),
            ) {
                let _ = fs::remove_dir_all(&stage_dir);
                return Err(e);
            }
            for of in &pcmd.output_files {
                let p = PathBuf::from(of);
                if p.is_file()
                    && !p.starts_with(&stage_dir)
                    && let Some(fname) = p.file_name()
                {
                    let _ = clone_or_copy_entry(&p, &stage_dir.join(fname));
                }
            }
        }

        fs::write(stage_dir.join(PLUGIN_COMPLETE_SENTINEL), b"ok\n")?;
        fs::create_dir_all(cas_out_dir.parent().unwrap())?;
        if cas_out_dir.is_dir() && !cas_sentinel.is_file() {
            let _ = fs::remove_dir_all(&cas_out_dir);
        }
        if fs::rename(&stage_dir, &cas_out_dir).is_err() {
            if !cas_sentinel.is_file() {
                let _ = fs::remove_dir_all(&cas_out_dir);
                if fs::rename(&stage_dir, &cas_out_dir).is_err() {
                    let _ = fs::remove_dir_all(&stage_dir);
                }
            } else {
                let _ = fs::remove_dir_all(&stage_dir);
            }
        }
        collect_generated_swift_files(&cas_out_dir, &mut generated_swift)?;
    }

    generated_swift.sort();
    Ok(generated_swift)
}

fn collect_generated_swift_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut children: Vec<PathBuf> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
    children.sort();
    for child in children {
        if child.is_dir() {
            collect_generated_swift_files(&child, out)?;
        } else if child
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("swift"))
        {
            out.push(child);
        }
    }
    Ok(())
}
