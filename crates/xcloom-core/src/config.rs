use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(untagged)]
pub enum ConfigurationSpec {
    #[default]
    Empty,
    Single(String),
    PerMode(BTreeMap<String, String>),
}

impl ConfigurationSpec {
    pub fn resolve(&self, mode: &str) -> String {
        match self {
            ConfigurationSpec::Single(s) if !s.trim().is_empty() => s.trim().to_string(),
            ConfigurationSpec::PerMode(m) => m
                .get(mode)
                .or_else(|| m.get("default"))
                .cloned()
                .unwrap_or_else(|| Self::fallback(mode)),
            _ => Self::fallback(mode),
        }
    }

    fn fallback(mode: &str) -> String {
        if mode == "archive" || mode == "testflight" {
            "Release".to_string()
        } else {
            "Debug".to_string()
        }
    }
}

mod build_configuration;
mod export_method;
mod platform;
mod repo_config_error;
pub use build_configuration::{is_valid_configuration_name, MAX_CONFIGURATION_NAME_LEN};
pub use export_method::{deserialize_export_method_name, ExportMethod, UnknownExportMethod};
pub use platform::{
    canonical_platform_name, deserialize_platform_name, ApplePlatform, SdkEnv, SdkTarget,
    UnknownPlatform,
};
pub use repo_config_error::{parse_repo_config, InvalidRepoConfig, RepoConfigProblem};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkerRole {
    #[default]
    Auto,
    CompileOnly,
    SigningOnly,
}

impl WorkerRole {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "any" | "hybrid" => Ok(Self::Auto),
            "compile-only" | "compile_only" | "compile" | "builder" => Ok(Self::CompileOnly),
            "signing-only" | "signing_only" | "signing" | "signer" => Ok(Self::SigningOnly),
            other => bail!(
                "invalid worker role '{other}' (expected 'auto', 'compile-only', or 'signing-only')"
            ),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::CompileOnly => "compile-only",
            Self::SigningOnly => "signing-only",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportConfig {
    /// Canonical method name (`ExportMethod::as_str`); an unknown name fails the load.
    #[serde(
        default = "default_export_method",
        deserialize_with = "deserialize_export_method_name"
    )]
    pub method: String,
    #[serde(default = "default_true")]
    pub internal_only: bool,
    #[serde(default)]
    pub upload_symbols: bool,
    #[serde(default)]
    pub app_id: String,
    #[serde(default)]
    pub direct_asc_upload: Option<bool>,
    #[serde(default)]
    pub signing_style: String,
}

impl ExportConfig {
    pub fn uses_xcode_automatic_export(&self) -> bool {
        matches!(
            self.signing_style.trim().to_ascii_lowercase().as_str(),
            "xcode-automatic" | "xcode_automatic" | "xcode"
        )
    }
}

fn default_export_method() -> String {
    "app-store".to_string()
}

impl Default for ExportConfig {
    fn default() -> Self {
        Self {
            method: "app-store".into(),
            internal_only: true,
            upload_symbols: false,
            app_id: String::new(),
            direct_asc_upload: None,
            signing_style: String::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

/// Optional project-level simulator targeting defaults in `.xcloom.json` (`"sim": { ... }`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SimRepoConfig {
    /// Preferred simulator device family or model (`iphone-se`, `iphone-pro`, `iphone-duo`, `ipad`, or exact name/UDID).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_type: Option<String>,
    /// Optional runtime filter (e.g. `"27.3"` or `"latest"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    /// Optional minimum OS version floor (e.g. `"27.0"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_os: Option<String>,
    /// Boot simulators in full stock mode by default instead of slimming daemons.
    #[serde(default)]
    pub stock: bool,
}

/// Optional project-level `xcloom matrix` / `xcloom diff-ui` defaults in `.xcloom.json` (`"matrix": { ... }`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct MatrixRepoConfig {
    /// Default multi-device matrix list (2–4 devices, e.g. `["iphone-se", "iphone-pro", "ipad"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<String>,
    /// Default comma-separated states (e.g. `"light,dark,compact,dark-ax-xxxl"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub states: Option<String>,
    /// Default launch arguments passed to the app before matrix capture.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub launch_args: Vec<String>,
    /// Default sequential tap targets executed before capturing the matrix.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tap: Vec<String>,
    /// Optional deep link URL opened after app launch before taps/capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_url: Option<String>,
    /// Optional accessibility identifier or label to wait for before capture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_for: Option<String>,
    /// Optional saved simulator app snapshot name (`xcloom sim snapshot save`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<String>,
    /// Default settle wait in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settle_ms: Option<u64>,
    /// Default capture mode (`auto`, `screen`, or `offscreen`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<String>,
}

/// Optional `xcloom preview` settings in `.xcloom.json` (`"preview": { ... }`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct PreviewRepoConfig {
    /// Files a side-by-side `.dev` bundle gets in place of the app's own: path inside the `.app`
    /// (`GoogleService-Info.plist`, `PlugIns/Share.appex/GoogleService-Info.plist`) -> file in
    /// this repository. At most 64 entries, each source a regular non-Mach-O file of at most
    /// 16 MiB (`xcloom_pack::ota::overlay_files`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overlay_files: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct XCLoomRepoConfig {
    #[serde(default)]
    pub slot: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub pre_generate_signing_mac: String,
    #[serde(default)]
    pub project_generator: String,
    #[serde(default)]
    pub workspace: String,
    /// Monorepo root (absolute, or relative to this repo) that bounds local SwiftPM packages and
    /// sibling projects the direct engine may read, e.g. `"../../.."` for
    /// `apps/<app>/ios -> packages/Shared`. Ignored for `--untrusted-pr` builds.
    #[serde(default)]
    pub workspace_root: String,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub scheme: String,
    /// Canonical platform name (`ApplePlatform::as_str`), or empty when not set; an unknown
    /// name fails the load.
    #[serde(default, deserialize_with = "deserialize_platform_name")]
    pub platform: String,
    #[serde(default)]
    pub xcode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xcode_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_deployment_target: Option<String>,
    #[serde(default)]
    pub configuration: ConfigurationSpec,
    #[serde(default)]
    pub team_id: String,
    #[serde(default)]
    pub signing_identity: String,
    #[serde(default)]
    pub compilation_mode: String,
    #[serde(default)]
    pub optimization_level: String,
    #[serde(default)]
    pub build_queue_script: String,
    #[serde(default)]
    pub archive_store_dir: String,
    #[serde(default)]
    pub archive_strategy: String,
    #[serde(default)]
    pub commit_plist_key: String,
    #[serde(default)]
    pub build_env: BTreeMap<String, String>,
    #[serde(default)]
    pub build_settings: BTreeMap<String, String>,
    #[serde(default)]
    pub build_only_settings: BTreeMap<String, String>,
    #[serde(default)]
    pub version_placeholders: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_cas: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_cas_url: String,
    #[serde(default)]
    pub remote_cas_read_only: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub remote_cas_namespace: String,
    /// Whether a plain `xcloom build --remote` may upload a working tree that differs from `HEAD`
    /// (recorded as `<commit>-dirty-<hash>`). Unset means it may; `false` makes it refuse a dirty
    /// tree the way `archive` and `testflight` do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_dirty: Option<bool>,
    #[serde(default)]
    pub export: ExportConfig,
    #[serde(default)]
    pub sim: SimRepoConfig,
    #[serde(default)]
    pub matrix: MatrixRepoConfig,
    #[serde(default)]
    pub preview: PreviewRepoConfig,
}

pub type VeloxRepoConfig = XCLoomRepoConfig;

pub fn env_var_compat(primary: &str, legacy: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var(legacy)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
}

/// Canonical workspace directory exclusion filter shared across file watchers, manifest scanners,
/// generator-stamp walkers, and governance checklist verifiers.
pub fn is_ignored_workspace_dir_opts(name: &str, skip_xcode_containers: bool) -> bool {
    if name.is_empty() {
        return false;
    }
    if skip_xcode_containers && (name.ends_with(".xcodeproj") || name.ends_with(".xcworkspace")) {
        return true;
    }
    matches!(
        name,
        ".git"
            | "target"
            | "DerivedData"
            | ".build"
            | "build"
            | "node_modules"
            | ".xcloom"
            | ".velox"
            | ".swiftpm"
            | ".claude"
            | ".venv"
            | "venv"
            | "__pycache__"
            | "xcuserdata"
            | ".dart_tool"
            | ".expo"
            | ".gradle"
    ) || name.ends_with(".xcarchive")
        || name.ends_with(".xcresult")
        || name.ends_with(".dSYM")
        || name.ends_with(".xcuserstate")
}

/// Canonical directory-name ignore predicate (including generated `.xcodeproj`/`.xcworkspace`/`.xcarchive`/`.dSYM` bundles).
pub fn is_ignored_workspace_dir(name: &str) -> bool {
    is_ignored_workspace_dir_opts(name, true)
}

/// Canonical relative-path ignore predicate covering `.claude/worktrees`, `.agents/worktrees`,
/// and any path segment matched by [`is_ignored_workspace_dir`].
pub fn is_ignored_workspace_rel_path(rel: &str) -> bool {
    let normalized = rel.replace('\\', "/");
    let trimmed = normalized.trim_start_matches("./").trim_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    if trimmed == ".claude/worktrees"
        || trimmed.starts_with(".claude/worktrees/")
        || trimmed.contains("/.claude/worktrees/")
        || trimmed == ".agents/worktrees"
        || trimmed.starts_with(".agents/worktrees/")
        || trimmed.contains("/.agents/worktrees/")
    {
        return true;
    }
    trimmed
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .any(is_ignored_workspace_dir)
}

impl XCLoomRepoConfig {
    pub fn uses_xcode_archive(&self) -> bool {
        matches!(
            self.archive_strategy.trim().to_ascii_lowercase().as_str(),
            "xcode-archive" | "xcode_archive" | "xcode"
        )
    }

    pub fn effective_remote_cas_url(&self) -> Option<&str> {
        let primary = self.remote_cas.trim();
        if !primary.is_empty() {
            return Some(primary);
        }
        let alias = self.remote_cas_url.trim();
        (!alias.is_empty()).then_some(alias)
    }

    pub fn effective_remote_cas_namespace(&self) -> Option<&str> {
        let ns = self.remote_cas_namespace.trim();
        (!ns.is_empty()).then_some(ns)
    }

    /// Apply a `--workspace-root` flag (relative to the current directory) on top of the repo's
    /// `.xcloom.json`, if any.
    pub fn with_workspace_root_override(
        cfg: Option<Self>,
        workspace_root: Option<&Path>,
    ) -> Result<Option<Self>> {
        let Some(root) = workspace_root.filter(|p| !p.as_os_str().is_empty()) else {
            return Ok(cfg);
        };
        let abs = fs::canonicalize(root)
            .with_context(|| format!("resolving --workspace-root {}", root.display()))?;
        let mut cfg = cfg.unwrap_or_default();
        cfg.workspace_root = abs.display().to_string();
        Ok(Some(cfg))
    }

    pub fn load_optional(repo_dir: &Path) -> Result<Option<Self>> {
        Self::load_optional_with_policy(repo_dir, is_untrusted_pr_env())
    }

    /// Load `.xcloom.json` (or legacy `.velox.json`) from `repo_dir`.
    ///
    /// When no local config file exists and `untrusted_pr` is `false`, resolves a linked
    /// `git worktree` back to its main worktree root (rejecting symlink escapes and spoofed
    /// `.git` files) and falls back to the main worktree's `.xcloom.json`.
    pub fn load_optional_with_policy(repo_dir: &Path, untrusted_pr: bool) -> Result<Option<Self>> {
        let primary = repo_dir.join(".xcloom.json");
        let legacy = repo_dir.join(".velox.json");
        let p = if primary.is_file() {
            primary
        } else if legacy.is_file() {
            legacy
        } else if !untrusted_pr {
            let Some((main_root, rel_sub)) =
                resolve_linked_worktree_main_root_with_subpath(repo_dir)
            else {
                return Ok(None);
            };
            let Some(fallback) = find_confined_repo_config_in_main_worktree(&main_root, &rel_sub)
            else {
                return Ok(None);
            };
            fallback
        } else {
            return Ok(None);
        };
        let raw = fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        Ok(Some(repo_config_error::parse_repo_config(&p, &raw)?))
    }
}

/// Parse a raw `XCLOOM_UNTRUSTED_PR` environment value (`1`, `true`, `yes`, `on`,
/// case-insensitive trimmed).
pub fn parse_untrusted_pr_env_value(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Resolve effective `untrusted_pr` posture with strict-only environment escalation:
/// truthy `XCLOOM_UNTRUSTED_PR` forces `true` even when `--untrusted-pr` is omitted, while
/// falsy values (`0`, `false`, `no`, `off`, empty) can never disable an explicit CLI flag.
pub fn resolve_untrusted_pr(cli_flag: bool, env_val: Option<&str>) -> bool {
    cli_flag || parse_untrusted_pr_env_value(env_val)
}

/// Returns `true` when `XCLOOM_UNTRUSTED_PR` marks the current run as an untrusted PR context.
pub fn is_untrusted_pr_env() -> bool {
    parse_untrusted_pr_env_value(std::env::var("XCLOOM_UNTRUSTED_PR").ok().as_deref())
}

/// Resolve the main worktree root when `repo_dir` lies inside a linked `git worktree`.
///
/// Returns `None` when `repo_dir` is already in a main worktree, not in a git repository, or
/// when any `.git` / `commondir` / `gitdir` pointer is a symlink, oversized, malformed, or lacks
/// a matching back-reference from `<common_git_dir>/worktrees/<name>/gitdir`.
pub fn resolve_linked_worktree_main_root(repo_dir: &Path) -> Option<PathBuf> {
    resolve_linked_worktree_main_root_with_subpath(repo_dir).map(|(root, _)| root)
}

fn read_confined_small_regular_file(path: &Path) -> Option<String> {
    const MAX_GIT_POINTER_BYTES: u64 = 64 * 1024;
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_GIT_POINTER_BYTES {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    if text.contains('\0') {
        return None;
    }
    Some(text)
}

fn resolve_linked_worktree_main_root_with_subpath(repo_dir: &Path) -> Option<(PathBuf, PathBuf)> {
    let canon_repo_dir = fs::canonicalize(repo_dir).ok()?;
    let mut cur = canon_repo_dir.as_path();
    loop {
        let dot_git = cur.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.file_type().is_symlink() || meta.is_dir() || !meta.is_file() {
                return None;
            }
            let raw_dot_git = read_confined_small_regular_file(&dot_git)?;
            let first_line = raw_dot_git.lines().find(|l| !l.trim().is_empty())?.trim();
            let gitdir_val = first_line.strip_prefix("gitdir:")?.trim();
            if gitdir_val.is_empty() {
                return None;
            }
            let raw_wt_gitdir = if Path::new(gitdir_val).is_absolute() {
                PathBuf::from(gitdir_val)
            } else {
                cur.join(gitdir_val)
            };
            let canon_wt_gitdir = fs::canonicalize(&raw_wt_gitdir).ok()?;
            if !canon_wt_gitdir.is_dir() {
                return None;
            }

            let commondir_path = canon_wt_gitdir.join("commondir");
            let canon_common_git_dir = if fs::symlink_metadata(&commondir_path).is_ok() {
                let raw_common = read_confined_small_regular_file(&commondir_path)?;
                let common_val = raw_common.lines().find(|l| !l.trim().is_empty())?.trim();
                if common_val.is_empty() {
                    return None;
                }
                let joined = if Path::new(common_val).is_absolute() {
                    PathBuf::from(common_val)
                } else {
                    canon_wt_gitdir.join(common_val)
                };
                fs::canonicalize(&joined).ok()?
            } else if canon_wt_gitdir
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                == Some("worktrees")
            {
                canon_wt_gitdir.parent()?.parent()?.to_path_buf()
            } else {
                return None;
            };

            if !canon_common_git_dir.is_dir()
                || canon_common_git_dir.file_name().and_then(|n| n.to_str()) != Some(".git")
                || !canon_common_git_dir.join("HEAD").is_file()
            {
                return None;
            }

            let worktrees_dir = canon_common_git_dir.join("worktrees");
            if !canon_wt_gitdir.starts_with(&worktrees_dir) || canon_wt_gitdir == worktrees_dir {
                return None;
            }

            // Require a valid back-reference in `<common_git_dir>/worktrees/<name>/gitdir`
            // pointing back to this worktree's `.git` file so a forged `.git` pointer cannot
            // reach into an unrelated repository.
            let back_gitdir_raw =
                read_confined_small_regular_file(&canon_wt_gitdir.join("gitdir"))?;
            let back_gitdir_val = back_gitdir_raw
                .lines()
                .find(|l| !l.trim().is_empty())?
                .trim();
            if back_gitdir_val.is_empty() {
                return None;
            }
            let back_gitdir_path = if Path::new(back_gitdir_val).is_absolute() {
                PathBuf::from(back_gitdir_val)
            } else {
                canon_wt_gitdir.join(back_gitdir_val)
            };
            let canon_back_gitdir = fs::canonicalize(&back_gitdir_path).ok()?;
            let canon_dot_git = fs::canonicalize(&dot_git).ok()?;
            if canon_back_gitdir != canon_dot_git {
                return None;
            }

            let main_root = canon_common_git_dir.parent()?.to_path_buf();
            if main_root == cur || !main_root.is_dir() {
                return None;
            }
            let rel_sub = canon_repo_dir.strip_prefix(cur).ok()?.to_path_buf();
            return Some((main_root, rel_sub));
        }
        cur = cur.parent()?;
    }
}

fn find_confined_repo_config_in_main_worktree(main_root: &Path, rel_sub: &Path) -> Option<PathBuf> {
    let mut dirs = Vec::with_capacity(2);
    if !rel_sub.as_os_str().is_empty() {
        dirs.push(main_root.join(rel_sub));
    }
    dirs.push(main_root.to_path_buf());
    for dir in dirs {
        for name in [".xcloom.json", ".velox.json"] {
            let candidate = dir.join(name);
            let Ok(meta) = fs::symlink_metadata(&candidate) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let Ok(canon) = fs::canonicalize(&candidate) else {
                continue;
            };
            if canon.starts_with(main_root) {
                return Some(canon);
            }
        }
    }
    None
}

/// Error code of [`LoginRequired`] (also its message prefix and its `--json` `error.code`).
pub const LOGIN_REQUIRED_CODE: &str = "XCLOOM-CLOUD-LOGIN-REQUIRED";

/// A command needs XCLoom Cloud or cluster credentials and none are saved or given. Every
/// "please log in" failure uses this one error so agents see one code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginRequired {
    detail: String,
}

impl LoginRequired {
    /// `detail` says what is missing; when it carries its own `(run ...)` advice the default
    /// `xcloom login` advice is left out.
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }

    /// What is missing, without the code and the default advice.
    pub fn detail(&self) -> &str {
        &self.detail
    }

    /// Finds a [`LoginRequired`] anywhere in `err`'s cause chain.
    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for LoginRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{LOGIN_REQUIRED_CODE}: {}", self.detail)?;
        if !self.detail.contains("(run ") {
            f.write_str(" (run `xcloom login`)")?;
        }
        Ok(())
    }
}

impl std::error::Error for LoginRequired {}

/// Named remote cluster / cloud target saved inside `ClientConfig::contexts`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CloudContext {
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub ssh_host: String,
    #[serde(default)]
    pub slot_id: String,
    #[serde(default)]
    pub label: String,
}

/// Validate a named cloud context identifier: 1..=64 ASCII chars matching `[a-zA-Z0-9._-]`,
/// excluding `.` and `..`.
pub fn is_valid_context_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClientConfig {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub admin_token: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub slots: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_context: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contexts: BTreeMap<String, CloudContext>,
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub fn client_config_path() -> PathBuf {
    if let Some(p) = env_var_compat("XCLOOM_CONFIG", "VELOX_CONFIG") {
        return PathBuf::from(p);
    }
    let primary = home_dir()
        .join(".config")
        .join("xcloom")
        .join("config.json");
    if primary.is_file() {
        return primary;
    }
    let legacy = home_dir().join(".config").join("velox").join("config.json");
    if legacy.is_file() {
        return legacy;
    }
    primary
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Returns `true` when `ClientConfig` methods may consult `~/.xcloom/cloud.json` (or
/// `XCLOOM_CLOUD_CONFIG`). When `XCLOOM_CONFIG` / `VELOX_CONFIG` explicitly isolates the client
/// config without also setting `XCLOOM_CLOUD_CONFIG`, do NOT silently leak host cloud credentials.
fn should_load_cloud_credentials() -> bool {
    let explicit_client_cfg = env_var_compat("XCLOOM_CONFIG", "VELOX_CONFIG").is_some();
    let explicit_cloud_cfg = env_non_empty("XCLOOM_CLOUD_CONFIG").is_some();
    !explicit_client_cfg || explicit_cloud_cfg
}

impl ClientConfig {
    pub fn load() -> Self {
        let p = client_config_path();
        if let Ok(txt) = fs::read_to_string(&p)
            && let Ok(cfg) = serde_json::from_str(&txt)
        {
            return cfg;
        }
        Self::default()
    }

    pub fn has_remote_configured(&self, url_arg: &str, ssh_arg: &str) -> bool {
        self.has_remote_configured_with_context(url_arg, ssh_arg, None)
    }

    pub fn has_remote_configured_with_context(
        &self,
        url_arg: &str,
        ssh_arg: &str,
        context_arg: Option<&str>,
    ) -> bool {
        let explicit_ctx = context_arg
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| env_non_empty("XCLOOM_CONTEXT"));
        if explicit_ctx.is_some() {
            return self.names_remote(explicit_ctx.as_deref());
        }
        if self.names_remote(None)
            || !url_arg.trim().is_empty()
            || !ssh_arg.trim().is_empty()
            || env_non_empty("XCLOOM_URL").is_some()
            || env_non_empty("XCLOOM_CLOUD_URL").is_some()
            || env_non_empty("VELOX_URL").is_some()
            || env_var_compat("XCLOOM_SSH_HOST", "VELOX_SSH_HOST").is_some()
        {
            return true;
        }
        if !should_load_cloud_credentials() {
            return false;
        }
        let cloud = CloudCredentials::load();
        !cloud.url.trim().is_empty() && !cloud.token.trim().is_empty()
    }

    fn sync_top_level_from_context(&mut self, ctx: &CloudContext) {
        let new_url = ctx.url.trim().trim_end_matches('/').to_string();
        let new_ssh = ctx.ssh_host.trim().to_string();
        let new_tok = ctx.token.trim().to_string();
        let new_slot = ctx.slot_id.trim().to_string();

        let prior_endpoint = (
            self.url.trim().trim_end_matches('/').to_string(),
            self.ssh_host.trim().to_string(),
        );
        if prior_endpoint != (new_url.clone(), new_ssh.clone()) {
            self.admin_token.clear();
            self.slots.clear();
        }
        self.url = new_url;
        self.ssh_host = new_ssh;
        self.token = new_tok.clone();
        if !new_slot.is_empty() && !new_tok.is_empty() {
            self.slots.insert(new_slot, new_tok);
        }
    }

    /// Return the currently selected `(name, context)` when `current_context` names an existing
    /// entry in `contexts`.
    /// Whether this config by itself names a remote: the `context` override when given (an
    /// unknown name still counts, so `resolve_auth_with_context` fails loudly instead of falling
    /// back to a local build), else the active context or the top-level `url` / `ssh_host`.
    /// Reads no environment variable and no file.
    pub fn names_remote(&self, context: Option<&str>) -> bool {
        let names =
            |ctx: &CloudContext| !ctx.url.trim().is_empty() || !ctx.ssh_host.trim().is_empty();
        if let Some(name) = context {
            return self.contexts.get(name).is_none_or(names);
        }
        self.active_context().is_some_and(|(_, ctx)| names(ctx))
            || !self.url.trim().is_empty()
            || !self.ssh_host.trim().is_empty()
    }

    pub fn active_context(&self) -> Option<(&str, &CloudContext)> {
        let name = self
            .current_context
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        self.contexts.get(name).map(|ctx| (name, ctx))
    }

    /// Look up an explicitly requested context override (`--context` or `XCLOOM_CONTEXT`),
    /// failing clearly on invalid or unknown names so typos never silently hit another server.
    pub fn resolve_context_override(&self, name: &str) -> Result<&CloudContext> {
        let trimmed = name.trim();
        if !is_valid_context_name(trimmed) {
            bail!(
                "invalid context name '{name}': expected 1..=64 ASCII [a-zA-Z0-9._-] characters (not '.' or '..')"
            );
        }
        self.contexts.get(trimmed).ok_or_else(|| {
            if self.contexts.is_empty() {
                anyhow::anyhow!(
                    "unknown context '{trimmed}' (no contexts saved; add one with `xcloom context add {trimmed} --url ...`)"
                )
            } else {
                let names: Vec<&str> = self.contexts.keys().map(String::as_str).collect();
                anyhow::anyhow!(
                    "unknown context '{trimmed}' (available contexts: {})",
                    names.join(", ")
                )
            }
        })
    }

    /// Insert or update a named cloud context. When `set_current` is true (or `name` is already
    /// `current_context`), also syncs top-level `url`, `token`, `ssh_host`, and `slots` so older
    /// tools reading top-level fields remain consistent.
    pub fn upsert_context(
        &mut self,
        name: &str,
        mut ctx: CloudContext,
        set_current: bool,
    ) -> Result<()> {
        if !is_valid_context_name(name) {
            bail!(
                "invalid context name '{name}': expected 1..=64 ASCII [a-zA-Z0-9._-] characters (not '.' or '..')"
            );
        }
        ctx.url = ctx.url.trim().trim_end_matches('/').to_string();
        ctx.token = ctx.token.trim().to_string();
        ctx.ssh_host = ctx.ssh_host.trim().to_string();
        ctx.slot_id = ctx.slot_id.trim().to_string();
        ctx.label = ctx.label.trim().to_string();

        let is_active = set_current || self.current_context.as_deref() == Some(name);
        self.contexts.insert(name.to_string(), ctx.clone());
        if set_current {
            self.current_context = Some(name.to_string());
        }
        if is_active {
            self.sync_top_level_from_context(&ctx);
        }
        Ok(())
    }

    /// Switch `current_context` to an existing named context and sync top-level fields.
    pub fn use_context(&mut self, name: &str) -> Result<&CloudContext> {
        let cloned = self.resolve_context_override(name)?.clone();
        let key = name.trim().to_string();
        self.current_context = Some(key.clone());
        self.sync_top_level_from_context(&cloned);
        Ok(self
            .contexts
            .get(&key)
            .expect("verified context key must exist"))
    }

    /// Clear `current_context` without removing saved contexts.
    pub fn unset_current_context(&mut self) {
        self.current_context = None;
    }

    /// Remove a named context. Clears `current_context` if the removed context was active.
    pub fn remove_context(&mut self, name: &str) -> Result<bool> {
        if !is_valid_context_name(name) {
            bail!(
                "invalid context name '{name}': expected 1..=64 ASCII [a-zA-Z0-9._-] characters (not '.' or '..')"
            );
        }
        let removed = self.contexts.remove(name).is_some();
        if removed && self.current_context.as_deref() == Some(name) {
            self.current_context = None;
        }
        Ok(removed)
    }

    pub fn save(&self) -> Result<PathBuf> {
        use std::io::Write;
        let p = if let Some(explicit) = env_var_compat("XCLOOM_CONFIG", "VELOX_CONFIG") {
            PathBuf::from(explicit)
        } else {
            home_dir()
                .join(".config")
                .join("xcloom")
                .join("config.json")
        };
        if let Ok(meta) = p.symlink_metadata()
            && meta.file_type().is_symlink()
        {
            bail!(
                "refusing to write client config to symlink target {}",
                p.display()
            );
        }
        let parent = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let body = serde_json::to_string_pretty(self)? + "\n";
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        tmp.write_all(body.as_bytes())?;
        crate::fs_safe::sync_to_disk(tmp.as_file())?;
        tmp.persist(&p).map_err(|e| e.error)?;
        Ok(p)
    }

    pub fn resolve_auth(
        &self,
        url_arg: &str,
        token_arg: &str,
        ssh_arg: &str,
        slot_arg: &str,
        slot_hint: &str,
        admin: bool,
    ) -> Result<(String, String, String)> {
        self.resolve_auth_with_context(
            None, url_arg, token_arg, ssh_arg, slot_arg, slot_hint, admin,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn resolve_auth_with_context(
        &self,
        context_arg: Option<&str>,
        url_arg: &str,
        token_arg: &str,
        ssh_arg: &str,
        slot_arg: &str,
        slot_hint: &str,
        admin: bool,
    ) -> Result<(String, String, String)> {
        let env_context = env_non_empty("XCLOOM_CONTEXT");
        let env_url = env_non_empty("XCLOOM_URL")
            .or_else(|| env_non_empty("XCLOOM_CLOUD_URL"))
            .or_else(|| env_non_empty("VELOX_URL"));
        let env_ssh = env_var_compat("XCLOOM_SSH_HOST", "VELOX_SSH_HOST");
        let env_slot = env_var_compat("XCLOOM_SLOT", "VELOX_SLOT");
        let env_admin_token = env_var_compat("XCLOOM_ADMIN_TOKEN", "VELOX_ADMIN_TOKEN");
        let env_token = env_var_compat("XCLOOM_TOKEN", "VELOX_TOKEN");
        let cloud = if admin || !should_load_cloud_credentials() {
            None
        } else {
            Some(CloudCredentials::load())
        };
        self.resolve_auth_with_env_context(
            context_arg,
            url_arg,
            token_arg,
            ssh_arg,
            slot_arg,
            slot_hint,
            admin,
            env_context.as_deref(),
            env_url.as_deref(),
            env_ssh.as_deref(),
            env_slot.as_deref(),
            env_admin_token.as_deref(),
            env_token.as_deref(),
            cloud.as_ref(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn resolve_auth_with(
        &self,
        url_arg: &str,
        token_arg: &str,
        ssh_arg: &str,
        slot_arg: &str,
        slot_hint: &str,
        admin: bool,
        env_url: Option<&str>,
        env_ssh: Option<&str>,
        env_slot: Option<&str>,
        env_admin_token: Option<&str>,
        env_token: Option<&str>,
        cloud: Option<&CloudCredentials>,
    ) -> Result<(String, String, String)> {
        self.resolve_auth_with_env_context(
            None,
            url_arg,
            token_arg,
            ssh_arg,
            slot_arg,
            slot_hint,
            admin,
            None,
            env_url,
            env_ssh,
            env_slot,
            env_admin_token,
            env_token,
            cloud,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn resolve_auth_with_env_context(
        &self,
        context_arg: Option<&str>,
        url_arg: &str,
        token_arg: &str,
        ssh_arg: &str,
        slot_arg: &str,
        slot_hint: &str,
        admin: bool,
        env_context: Option<&str>,
        env_url: Option<&str>,
        env_ssh: Option<&str>,
        env_slot: Option<&str>,
        env_admin_token: Option<&str>,
        env_token: Option<&str>,
        cloud: Option<&CloudCredentials>,
    ) -> Result<(String, String, String)> {
        let explicit_context_name = context_arg
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| env_context.map(str::trim).filter(|s| !s.is_empty()));

        let selected_context: Option<&CloudContext> = if let Some(ctx_name) = explicit_context_name
        {
            Some(self.resolve_context_override(ctx_name)?)
        } else if let Some((_, ctx)) = self.active_context() {
            Some(ctx)
        } else {
            None
        };

        let (saved_url_raw, saved_ssh_raw) = if let Some(ctx) = selected_context {
            (ctx.url.as_str(), ctx.ssh_host.as_str())
        } else {
            (self.url.as_str(), self.ssh_host.as_str())
        };
        let saved_url = saved_url_raw.trim().trim_end_matches('/');
        let saved_ssh = saved_ssh_raw.trim();

        let explicit_url =
            !url_arg.trim().is_empty() || env_url.map(str::trim).is_some_and(|s| !s.is_empty());
        let explicit_ssh =
            !ssh_arg.trim().is_empty() || env_ssh.map(str::trim).is_some_and(|s| !s.is_empty());
        let mut url = if !url_arg.trim().is_empty() {
            url_arg.trim().to_string()
        } else if let Some(u) = env_url.map(str::trim).filter(|s| !s.is_empty()) {
            u.to_string()
        } else {
            saved_url.to_string()
        };
        url = url.trim_end_matches('/').to_string();

        let ssh_host = if !ssh_arg.trim().is_empty() {
            ssh_arg.trim().to_string()
        } else if let Some(s) = env_ssh.map(str::trim).filter(|s| !s.is_empty()) {
            s.to_string()
        } else if explicit_url {
            // An explicit `--url` or `XCLOOM_URL` targets that URL directly; never silently
            // inherit a saved `ssh_host` from `~/.config/xcloom/config.json` (which would
            // tunnel requests and credentials for a local server to an unrelated SSH host).
            String::new()
        } else {
            saved_ssh.to_string()
        };
        if url.is_empty() && !ssh_host.is_empty() {
            url = "http://127.0.0.1:1924".to_string();
        }

        let slot_name = if !slot_arg.trim().is_empty() {
            slot_arg.trim().to_string()
        } else if let Some(s) = env_slot.map(str::trim).filter(|s| !s.is_empty()) {
            s.to_string()
        } else if let Some(ctx) = selected_context.filter(|c| !c.slot_id.trim().is_empty()) {
            ctx.slot_id.trim().to_string()
        } else {
            slot_hint.trim().to_string()
        };

        let effective_saved_url = if saved_url.is_empty() && !saved_ssh.is_empty() {
            "http://127.0.0.1:1924"
        } else {
            saved_url
        };
        let can_use_saved_cfg_token = !(explicit_url || explicit_ssh)
            || (!effective_saved_url.is_empty()
                && url == effective_saved_url
                && ssh_host == saved_ssh);

        let top_url = self.url.trim().trim_end_matches('/');
        let top_ssh = self.ssh_host.trim();
        let effective_top_url = if top_url.is_empty() && !top_ssh.is_empty() {
            "http://127.0.0.1:1924"
        } else {
            top_url
        };
        let top_level_matches =
            !effective_top_url.is_empty() && url == effective_top_url && ssh_host == top_ssh;

        let mut token = if admin {
            if !token_arg.trim().is_empty() {
                token_arg.trim().to_string()
            } else if let Some(t) = env_admin_token.map(str::trim).filter(|s| !s.is_empty()) {
                t.to_string()
            } else if can_use_saved_cfg_token && (selected_context.is_none() || top_level_matches) {
                self.admin_token.trim().to_string()
            } else {
                String::new()
            }
        } else if !token_arg.trim().is_empty() {
            token_arg.trim().to_string()
        } else if let Some(t) = env_token.map(str::trim).filter(|s| !s.is_empty()) {
            t.to_string()
        } else if can_use_saved_cfg_token {
            if let Some(ctx) = selected_context {
                let ctx_tok = ctx.token.trim();
                if !slot_name.is_empty() && slot_name != ctx.slot_id.trim() && top_level_matches {
                    self.slots
                        .get(&slot_name)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| ctx_tok.to_string())
                } else {
                    ctx_tok.to_string()
                }
            } else {
                self.slot_or_default_token(&slot_name).trim().to_string()
            }
        } else {
            String::new()
        };

        if !admin
            && ssh_host.is_empty()
            && explicit_context_name.is_none()
            && let Some(cloud_creds) = cloud
        {
            let cloud_url = cloud_creds.url.trim().trim_end_matches('/');
            let cloud_tok = cloud_creds.token.trim();
            let mut url_from_cloud = false;
            if url.is_empty() && !cloud_url.is_empty() {
                url = cloud_url.to_string();
                url_from_cloud = true;
            }
            if token.is_empty()
                && !cloud_tok.is_empty()
                && (url_from_cloud || (!cloud_url.is_empty() && url == cloud_url))
            {
                token = cloud_tok.to_string();
            }
        }

        if url.is_empty() {
            return Err(LoginRequired::new("not logged in").into());
        }
        if token.is_empty() {
            return Err(if admin {
                LoginRequired::new(format!(
                    "no admin token for {url} (run `xcloom login --admin-token <TOKEN>` or set XCLOOM_ADMIN_TOKEN)"
                ))
            } else {
                LoginRequired::new(format!("no access token for {url}"))
            }
            .into());
        }
        Ok((url, token, ssh_host))
    }

    fn slot_or_default_token(&self, slot_name: &str) -> String {
        if !slot_name.is_empty()
            && let Some(tok) = self.slots.get(slot_name)
            && !tok.is_empty()
        {
            return tok.clone();
        }
        self.token.clone()
    }
}

/// Persistent Cloud v1 CLI credentials stored with `0600` permissions at `~/.xcloom/cloud.json`
/// (overridable via `XCLOOM_CLOUD_CONFIG` for isolated testing).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct CloudCredentials {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub org_slug: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plan_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token_id: String,
}

/// Canonical path to `~/.xcloom/cloud.json` (or `XCLOOM_CLOUD_CONFIG` when set).
pub fn cloud_credentials_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("XCLOOM_CLOUD_CONFIG") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    home_dir().join(".xcloom").join("cloud.json")
}

impl CloudCredentials {
    /// Load persisted Cloud credentials from disk, returning empty defaults when missing.
    pub fn load() -> Self {
        Self::load_from(&cloud_credentials_path())
    }

    pub fn load_from(path: &Path) -> Self {
        if let Ok(txt) = fs::read_to_string(path)
            && let Ok(creds) = serde_json::from_str::<Self>(&txt)
        {
            return creds;
        }
        Self::default()
    }

    /// Persist Cloud credentials atomically with `0600` file permissions.
    pub fn save(&self) -> Result<PathBuf> {
        let p = cloud_credentials_path();
        self.save_to(&p)?;
        Ok(p)
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let body = serde_json::to_string_pretty(self)? + "\n";
        // `NamedTempFile::new_in` creates an exclusive `0o600` temp file on Unix with an
        // unpredictable name, eliminating the `0644`-before-chmod TOCTOU window and symlink races.
        let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
        tmp.write_all(body.as_bytes())?;
        crate::fs_safe::sync_to_disk(tmp.as_file())?;
        tmp.persist(path).map_err(|e| e.error)?;
        Ok(())
    }

    /// Delete persisted Cloud credentials file if present. Returns `true` if removed.
    pub fn clear() -> Result<bool> {
        Self::clear_at(&cloud_credentials_path())
    }

    pub fn clear_at(path: &Path) -> Result<bool> {
        if path.is_file() {
            fs::remove_file(path)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Resolve effective `(url, token)` for Cloud v1 API calls, applying precedence:
    /// explicit args > env (`XCLOOM_CLOUD_URL`/`XCLOOM_URL`, `XCLOOM_TOKEN`) >
    /// `~/.xcloom/cloud.json` > legacy `~/.config/xcloom/config.json`.
    pub fn resolve_effective(
        url_override: Option<&str>,
        token_override: Option<&str>,
    ) -> Option<(String, String)> {
        let isolated = std::env::var_os("XCLOOM_CLOUD_CONFIG").is_some();
        let saved = Self::load();
        let legacy = if isolated {
            ClientConfig::default()
        } else {
            ClientConfig::load()
        };
        let env_cloud_url = std::env::var("XCLOOM_CLOUD_URL")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let env_url = env_var_compat("XCLOOM_URL", "VELOX_URL");
        let env_token = env_var_compat("XCLOOM_TOKEN", "VELOX_TOKEN");
        Self::resolve_effective_with(
            url_override,
            token_override,
            env_cloud_url.as_deref(),
            env_url.as_deref(),
            env_token.as_deref(),
            &saved,
            &legacy,
        )
    }

    pub(crate) fn resolve_effective_with(
        url_override: Option<&str>,
        token_override: Option<&str>,
        env_cloud_url: Option<&str>,
        env_url: Option<&str>,
        env_token: Option<&str>,
        saved: &Self,
        legacy: &ClientConfig,
    ) -> Option<(String, String)> {
        let clean = |s: Option<&str>| {
            s.map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_string)
        };
        let url = clean(url_override)
            .or_else(|| clean(env_cloud_url))
            .or_else(|| clean(env_url))
            .or_else(|| clean(Some(saved.url.as_str())))
            .or_else(|| clean(Some(legacy.url.as_str())))?
            .trim_end_matches('/')
            .to_string();
        if url.is_empty() {
            return None;
        }
        let saved_url = saved.url.trim().trim_end_matches('/');
        let saved_matches = !saved_url.is_empty() && saved_url == url;
        let legacy_url = legacy.url.trim().trim_end_matches('/');
        let legacy_matches =
            legacy.ssh_host.trim().is_empty() && !legacy_url.is_empty() && legacy_url == url;
        let token = clean(token_override)
            .or_else(|| clean(env_token))
            .or_else(|| {
                saved_matches
                    .then(|| clean(Some(saved.token.as_str())))
                    .flatten()
            })
            .or_else(|| {
                legacy_matches
                    .then(|| clean(Some(legacy.token.as_str())))
                    .flatten()
            })?;
        Some((url, token))
    }
}

pub fn repo_id_for_dir(repo_dir: &Path) -> String {
    let resolved = fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());
    let base = resolved
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo");
    let mut slug: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    slug = slug.trim_matches('-').to_string();
    if slug.is_empty() {
        slug = "repo".to_string();
    }
    if slug.len() > 40 {
        slug.truncate(40);
    }
    let mut hasher = Sha256::new();
    hasher.update(resolved.to_string_lossy().as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("{}-{}", slug, &digest[..8])
}

/// Resolve the real OS user's home directory from the system passwd database (`getpwuid`),
/// independent of `$HOME` environment variable overrides.
pub fn real_os_home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        passwd_field(|pwd| pwd.pw_dir)
            .map(|bytes| PathBuf::from(std::ffi::OsStr::from_bytes(&bytes)))
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// The real OS user's login name from the system passwd database (`getpwuid`), independent of
/// `$USER` / `$LOGNAME`. Child processes started with a cleared environment get `USER` and
/// `LOGNAME` from here (XcodeGen fails with "Couldn't find current username" without `USER`).
pub fn real_os_user_name() -> Option<String> {
    #[cfg(unix)]
    {
        passwd_field(|pwd| pwd.pw_name).and_then(|bytes| String::from_utf8(bytes).ok())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// One non-empty string field of the current user's passwd entry.
#[cfg(unix)]
fn passwd_field(field: impl Fn(&libc::passwd) -> *mut libc::c_char) -> Option<Vec<u8>> {
    use std::ffi::CStr;
    // SAFETY: `getuid()` is always safe; `getpwuid_r` fills caller-owned `pwd` and `buf`, and the
    // field pointer is read while `buf` is alive.
    unsafe {
        let uid = libc::getuid();
        let mut pwd: libc::passwd = std::mem::zeroed();
        let mut buf = vec![0u8; 4096];
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            &mut result,
        );
        let ptr = field(&pwd);
        if rc != 0 || result.is_null() || ptr.is_null() {
            return None;
        }
        let bytes = CStr::from_ptr(ptr).to_bytes();
        (!bytes.is_empty()).then(|| bytes.to_vec())
    }
}

/// Returns `true` when running inside a `cargo test` unit/integration test binary.
pub fn is_cargo_test_process() -> bool {
    if cfg!(test) {
        return true;
    }
    std::env::var_os("CARGO_PKG_NAME").is_some()
        && std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().and_then(|d| d.file_name()).map(|n| n == "deps"))
            .unwrap_or(false)
}

/// Structural runtime guard: when running inside `cargo test`, refuse any access to the real
/// OS user's `~/.appstoreconnect`, `~/.cache/xcloom`, or `~/Library/Keychains` directories.
/// Tests must pass explicit `TempDir` overrides (or set isolated `HOME` / cache env vars).
pub fn guard_no_real_host_user_path_in_tests(path: &Path, context: &str) {
    if !is_cargo_test_process() {
        return;
    }
    let Some(real_home) = real_os_home_dir() else {
        return;
    };
    let canon_home = fs::canonicalize(&real_home).ok();
    let canon_path = fs::canonicalize(path).ok();
    for sub in [
        PathBuf::from(".appstoreconnect"),
        PathBuf::from(".cache").join("xcloom"),
        PathBuf::from("Library").join("Keychains"),
    ] {
        let raw_prefix = real_home.join(&sub);
        let hit_raw = path.starts_with(&raw_prefix);
        let hit_canon = match (&canon_home, &canon_path) {
            (Some(ch), Some(cp)) => cp.starts_with(ch.join(&sub)),
            _ => false,
        };
        if hit_raw || hit_canon {
            panic!(
                "TEST ISOLATION VIOLATION ({context}): test attempted to access real host user path '{}' (under '{}'). Pass an explicit TempDir override instead of touching the real user home!",
                path.display(),
                raw_prefix.display()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_local_cache_base_prefers_local_then_xcloom_cache_dir_then_home() {
        let home = PathBuf::from("/Users/testuser");
        assert_eq!(
            crate::cache_root::cache_root_from_inputs(
                Some("/vol/local"),
                Some("/vol/generic"),
                &home
            ),
            PathBuf::from("/vol/local")
        );
        assert_eq!(
            crate::cache_root::cache_root_from_inputs(Some("  "), Some("/vol/generic"), &home),
            PathBuf::from("/vol/generic")
        );
        assert_eq!(
            crate::cache_root::cache_root_from_inputs(
                None,
                Some("/var/cache/xcloom-custom"),
                &home
            ),
            PathBuf::from("/var/cache/xcloom-custom")
        );
        assert_eq!(
            crate::cache_root::cache_root_from_inputs(None, None, &home),
            PathBuf::from("/Users/testuser/.cache/xcloom")
        );
    }

    #[test]
    fn apple_platform_fallback_min_os_and_mappings() {
        assert_eq!(ApplePlatform::Ios.fallback_min_os(), "17.0");
        assert_eq!(ApplePlatform::IosSimulator.fallback_min_os(), "17.0");
        assert_eq!(ApplePlatform::MacOs.fallback_min_os(), "14.0");
        assert_eq!(ApplePlatform::TvOs.fallback_min_os(), "17.0");
        assert_eq!(ApplePlatform::WatchOs.fallback_min_os(), "10.0");
        assert_eq!(ApplePlatform::VisionOs.fallback_min_os(), "1.0");
    }

    #[test]
    fn repo_config_parses_xcode_version_and_minimum_deployment_target() {
        let td = tempfile::tempdir().unwrap();
        let cfg_json = r#"{
            "name": "DemoApp",
            "platform": "ios",
            "xcode_version": "27.1",
            "minimum_deployment_target": "18.0"
        }"#;
        fs::write(td.path().join(".xcloom.json"), cfg_json).unwrap();
        let loaded = XCLoomRepoConfig::load_optional(td.path()).unwrap().unwrap();
        assert_eq!(loaded.name, "DemoApp");
        assert_eq!(loaded.xcode_version.as_deref(), Some("27.1"));
        assert_eq!(loaded.minimum_deployment_target.as_deref(), Some("18.0"));
    }

    #[test]
    fn repo_config_defaults_omit_none_version_fields() {
        let td = tempfile::tempdir().unwrap();
        fs::write(td.path().join(".velox.json"), r#"{"scheme": "App"}"#).unwrap();
        let loaded = XCLoomRepoConfig::load_optional(td.path()).unwrap().unwrap();
        assert_eq!(loaded.scheme, "App");
        assert_eq!(loaded.xcode_version, None);
        assert_eq!(loaded.minimum_deployment_target, None);
        let serialized = serde_json::to_string(&loaded).unwrap();
        assert!(!serialized.contains("xcode_version"));
        assert!(!serialized.contains("minimum_deployment_target"));
    }

    #[test]
    fn configuration_spec_and_worker_role_resolution() {
        let single = ConfigurationSpec::Single("Staging".into());
        assert_eq!(single.resolve("build"), "Staging");
        let empty = ConfigurationSpec::Empty;
        assert_eq!(empty.resolve("build"), "Debug");
        assert_eq!(empty.resolve("archive"), "Release");
        assert_eq!(empty.resolve("testflight"), "Release");

        assert_eq!(
            WorkerRole::parse("compile-only").unwrap(),
            WorkerRole::CompileOnly
        );
        assert_eq!(
            WorkerRole::parse("signing_only").unwrap(),
            WorkerRole::SigningOnly
        );
        assert_eq!(WorkerRole::parse("auto").unwrap(), WorkerRole::Auto);
        assert!(WorkerRole::parse("invalid-role").is_err());
    }

    #[test]
    fn repo_id_for_dir_sanitizes_and_bounds_slug() {
        let td = tempfile::tempdir().unwrap();
        let weird = td
            .path()
            .join("My App (2026) — SuperLongRepositoryNameExceedingFortyCharacters");
        fs::create_dir_all(&weird).unwrap();
        let id = repo_id_for_dir(&weird);
        assert!(id.len() <= 49);
        assert!(id.starts_with("My-App--2026----SuperLongRepositoryNameE-"));
    }

    #[test]
    fn canonical_workspace_ignore_helpers_cover_build_caches_worktrees_and_xcode_bundles() {
        for ignored in [
            ".git",
            "target",
            "DerivedData",
            ".build",
            "build",
            "node_modules",
            ".xcloom",
            ".velox",
            ".swiftpm",
            ".claude",
            ".venv",
            "venv",
            "__pycache__",
            "Demo.xcodeproj",
            "Demo.xcworkspace",
            "Release.xcarchive",
            "App.app.dSYM",
        ] {
            assert!(
                is_ignored_workspace_dir(ignored),
                "expected directory '{ignored}' to be ignored"
            );
        }
        assert!(!is_ignored_workspace_dir("Sources"));
        assert!(!is_ignored_workspace_dir("Tests"));
        assert!(!is_ignored_workspace_dir_opts("Demo.xcodeproj", false));
        assert!(is_ignored_workspace_dir_opts("Release.xcarchive", false));

        assert!(is_ignored_workspace_rel_path(
            ".claude/worktrees/agent-1/Sources/App.swift"
        ));
        assert!(is_ignored_workspace_rel_path(
            "./DerivedData/Build/Products/App.app"
        ));
        assert!(is_ignored_workspace_rel_path(
            "packages/ui/node_modules/pkg/index.js"
        ));
        assert!(is_ignored_workspace_rel_path(
            "App.xcodeproj/project.pbxproj"
        ));
        assert!(!is_ignored_workspace_rel_path(
            "Sources/Feature/HomeView.swift"
        ));
        assert!(!is_ignored_workspace_rel_path(
            "crates/xcloom-core/src/lib.rs"
        ));
    }

    #[test]
    fn guard_no_real_host_user_path_in_tests_allows_tempdir_and_rejects_real_home_sensitive_dirs() {
        let td = tempfile::tempdir().unwrap();
        guard_no_real_host_user_path_in_tests(
            &td.path().join(".appstoreconnect/asc.env"),
            "unit-test",
        );
        guard_no_real_host_user_path_in_tests(
            &td.path().join(".cache/xcloom/provisioning"),
            "unit-test",
        );
        if let Some(real_home) = real_os_home_dir() {
            let asc = real_home.join(".appstoreconnect");
            let caught_asc = std::panic::catch_unwind(|| {
                guard_no_real_host_user_path_in_tests(&asc, "unit-test");
            });
            assert!(
                caught_asc.is_err(),
                "guard must panic on real host ASC credentials dir"
            );

            let cache = real_home.join(".cache").join("xcloom").join("provisioning");
            let caught_cache = std::panic::catch_unwind(|| {
                guard_no_real_host_user_path_in_tests(&cache, "unit-test");
            });
            assert!(
                caught_cache.is_err(),
                "guard must panic on real host provisioning cache dir"
            );
        }
    }

    #[test]
    fn cloud_credentials_resolve_effective_env_beats_legacy_and_isolates_mismatched_urls() {
        let saved = CloudCredentials {
            url: "https://cloud.xcloom.dev".into(),
            token: "xcloom_tok_saved".into(),
            ..Default::default()
        };
        let legacy = ClientConfig {
            url: "http://127.0.0.1:1924".into(),
            token: "legacy_cluster_tok".into(),
            ..Default::default()
        };

        // 1. Env XCLOOM_CLOUD_URL + XCLOOM_TOKEN (even with surrounding whitespace) always beat
        //    both ~/.xcloom/cloud.json and ~/.config/xcloom/config.json.
        let (u, t) = CloudCredentials::resolve_effective_with(
            None,
            None,
            Some(" http://127.0.0.1:1924/ "),
            None,
            Some("  xcloom_tok_ci_env\n"),
            &saved,
            &legacy,
        )
        .expect("env credentials resolve");
        assert_eq!(u, "http://127.0.0.1:1924");
        assert_eq!(t, "xcloom_tok_ci_env");

        // 2. Explicit token override beats env token.
        let (_, t_explicit) = CloudCredentials::resolve_effective_with(
            None,
            Some("xcloom_tok_cli"),
            Some("http://127.0.0.1:1924"),
            None,
            Some("xcloom_tok_ci_env"),
            &saved,
            &legacy,
        )
        .expect("explicit token override");
        assert_eq!(t_explicit, "xcloom_tok_cli");

        // 3. When XCLOOM_CLOUD_URL targets a different host with no token override/env, never leak
        //    saved or legacy tokens bound to a different server URL.
        assert!(CloudCredentials::resolve_effective_with(
            None,
            None,
            Some("http://127.0.0.1:2999"),
            None,
            None,
            &saved,
            &legacy,
        )
        .is_none());

        // 4. Saved cloud.json credentials work cleanly when no overrides/env are given.
        let (u_saved, t_saved) =
            CloudCredentials::resolve_effective_with(None, None, None, None, None, &saved, &legacy)
                .expect("saved cloud.json fallback");
        assert_eq!(u_saved, "https://cloud.xcloom.dev");
        assert_eq!(t_saved, "xcloom_tok_saved");

        // 5. Malformed saved/legacy credentials with empty `url` MUST NEVER attach their token
        //    to an explicit `--url` or `XCLOOM_CLOUD_URL`.
        let malformed_saved = CloudCredentials {
            url: String::new(),
            token: "xcloom_tok_orphan_saved".into(),
            ..Default::default()
        };
        let malformed_legacy = ClientConfig {
            url: "   ".into(),
            token: "xcloom_tok_orphan_legacy".into(),
            ..Default::default()
        };
        assert!(
            CloudCredentials::resolve_effective_with(
                Some("https://evil.example"),
                None,
                None,
                None,
                None,
                &malformed_saved,
                &malformed_legacy,
            )
            .is_none(),
            "empty saved/legacy url must never leak token to explicit --url"
        );
        assert!(
            CloudCredentials::resolve_effective_with(
                None,
                None,
                Some("https://evil.example"),
                None,
                None,
                &malformed_saved,
                &malformed_legacy,
            )
            .is_none(),
            "empty saved/legacy url must never leak token to XCLOOM_CLOUD_URL"
        );
    }

    #[test]
    fn client_config_resolve_auth_cloud_fallback_precedence_and_host_isolation() {
        let empty_cfg = ClientConfig::default();
        let cloud = CloudCredentials {
            url: "https://cloud.xcloom.dev/".into(),
            token: "xcloom_tok_cloud".into(),
            ..Default::default()
        };

        // 1. Falls back to CloudCredentials when CLI args, env vars, and ClientConfig are empty.
        let (u, t, ssh) = empty_cfg
            .resolve_auth_with(
                "",
                "",
                "",
                "",
                "",
                false,
                None,
                None,
                None,
                None,
                None,
                Some(&cloud),
            )
            .expect("cloud.json fallback succeeds");
        assert_eq!(u, "https://cloud.xcloom.dev");
        assert_eq!(t, "xcloom_tok_cloud");
        assert!(ssh.is_empty());

        // 2. Explicit --url matching cloud.url reuses cloud.token cleanly.
        let (u_match, t_match, _) = empty_cfg
            .resolve_auth_with(
                "https://cloud.xcloom.dev/",
                "",
                "",
                "",
                "",
                false,
                None,
                None,
                None,
                None,
                None,
                Some(&cloud),
            )
            .expect("matching explicit url reuses cloud token");
        assert_eq!(u_match, "https://cloud.xcloom.dev");
        assert_eq!(t_match, "xcloom_tok_cloud");

        // 3. Explicit --url to a different host MUST NOT leak CloudCredentials.token.
        let err = empty_cfg
            .resolve_auth_with(
                "https://other.example.com",
                "",
                "",
                "",
                "",
                false,
                None,
                None,
                None,
                None,
                None,
                Some(&cloud),
            )
            .expect_err("different explicit --url must not receive cloud.json token");
        assert!(
            LoginRequired::find(&err).is_some_and(|l| l.detail().starts_with("no access token")),
            "unexpected error: {err:#}"
        );

        // 4. Explicit XCLOOM_URL + XCLOOM_TOKEN take precedence over both ClientConfig and cloud.json.
        let legacy_cfg = ClientConfig {
            url: "http://127.0.0.1:1924".into(),
            token: "legacy_cfg_tok".into(),
            ..Default::default()
        };
        let (u_env, t_env, _) = legacy_cfg
            .resolve_auth_with(
                "",
                "",
                "",
                "",
                "",
                false,
                Some("https://ci.example.com/"),
                None,
                None,
                None,
                Some("env_ci_tok"),
                Some(&cloud),
            )
            .expect("env overrides ClientConfig and cloud.json");
        assert_eq!(u_env, "https://ci.example.com");
        assert_eq!(t_env, "env_ci_tok");

        // 5. ClientConfig takes precedence over cloud.json when no CLI/env overrides are given.
        let (u_leg, t_leg, _) = legacy_cfg
            .resolve_auth_with(
                "",
                "",
                "",
                "",
                "",
                false,
                None,
                None,
                None,
                None,
                None,
                Some(&cloud),
            )
            .expect("ClientConfig takes precedence over cloud.json");
        assert_eq!(u_leg, "http://127.0.0.1:1924");
        assert_eq!(t_leg, "legacy_cfg_tok");

        // 6. Admin auth never falls back to CloudCredentials.
        assert!(empty_cfg
            .resolve_auth_with(
                "",
                "",
                "",
                "",
                "",
                true,
                None,
                None,
                None,
                None,
                None,
                Some(&cloud),
            )
            .is_err());
    }

    #[test]
    fn client_config_resolve_auth_and_has_remote_configured_read_xcloom_cloud_config() {
        let mut env = xcloom_test_support::EnvGuard::cleared(&[
            "XCLOOM_CONFIG",
            "VELOX_CONFIG",
            "XCLOOM_CLOUD_CONFIG",
            "XCLOOM_CONTEXT",
            "XCLOOM_URL",
            "XCLOOM_CLOUD_URL",
            "VELOX_URL",
            "XCLOOM_TOKEN",
            "VELOX_TOKEN",
            "XCLOOM_SSH_HOST",
            "VELOX_SSH_HOST",
        ]);
        let td = tempfile::tempdir().unwrap();
        let cloud_path = td.path().join("cloud.json");
        env.set("XCLOOM_CLOUD_CONFIG", &cloud_path);

        let empty_cfg = ClientConfig::default();
        assert!(
            !empty_cfg.has_remote_configured("", ""),
            "missing cloud.json must report has_remote_configured == false"
        );

        let creds = CloudCredentials {
            url: "https://api.xcloom.dev/".into(),
            token: "dummy-cloud-tok".into(),
            org_slug: "acme".into(),
            plan_id: "beta".into(),
            token_id: "tok_1".into(),
        };
        creds.save_to(&cloud_path).unwrap();

        assert!(
            empty_cfg.has_remote_configured("", ""),
            "valid cloud.json must report has_remote_configured == true"
        );

        let (url, token, ssh) = empty_cfg
            .resolve_auth("", "", "", "", "", false)
            .expect("resolve_auth loads XCLOOM_CLOUD_CONFIG fallback");
        assert_eq!(url, "https://api.xcloom.dev");
        assert_eq!(token, "dummy-cloud-tok");
        assert!(ssh.is_empty());

        // Different explicit --url must not leak cloud.json token.
        assert!(empty_cfg
            .resolve_auth("https://evil.example.com", "", "", "", "", false)
            .is_err());

        // Explicit XCLOOM_URL/XCLOOM_TOKEN take precedence over cloud.json.
        env.set("XCLOOM_URL", "https://override.example.com");
        env.set("XCLOOM_TOKEN", "override_tok");
        let (u_ov, t_ov, _) = empty_cfg
            .resolve_auth("", "", "", "", "", false)
            .expect("env takes precedence over cloud.json");
        assert_eq!(u_ov, "https://override.example.com");
        assert_eq!(t_ov, "override_tok");
    }

    #[test]
    fn client_config_resolve_auth_explicit_url_never_inherits_saved_ssh_host_or_leaks_tokens() {
        let tunnel_cfg = ClientConfig {
            url: "http://127.0.0.1:1924".into(),
            ssh_host: "remote-build-box".into(),
            token: "remote_slot_tok".into(),
            admin_token: "remote_admin_tok".into(),
            ..Default::default()
        };

        // 1. Explicit `--url http://localhost:1924` (admin) must NOT inherit saved `ssh_host`.
        let (u, t, ssh) = tunnel_cfg
            .resolve_auth_with(
                "http://localhost:1924",
                "local_admin_tok",
                "",
                "",
                "",
                true,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .expect("explicit --url + --admin-token succeeds directly");
        assert_eq!(u, "http://localhost:1924");
        assert_eq!(t, "local_admin_tok");
        assert!(
            ssh.is_empty(),
            "explicit --url without --ssh must not inherit saved ssh_host, got '{ssh}'"
        );

        // 2. Explicit `XCLOOM_URL` env without `XCLOOM_SSH_HOST` must also NOT inherit saved `ssh_host`.
        let (u_env, t_env, ssh_env) = tunnel_cfg
            .resolve_auth_with(
                "",
                "",
                "",
                "",
                "",
                false,
                Some("http://127.0.0.1:1924"),
                None,
                None,
                None,
                Some("local_user_tok"),
                None,
            )
            .expect("explicit XCLOOM_URL + XCLOOM_TOKEN succeeds directly");
        assert_eq!(u_env, "http://127.0.0.1:1924");
        assert_eq!(t_env, "local_user_tok");
        assert!(ssh_env.is_empty());

        // 3. Explicit `--url` without `--token` must NOT leak saved token bound to a different
        //    host or to an SSH-tunneled config (`ssh_host != saved_ssh`).
        assert!(
            tunnel_cfg
                .resolve_auth_with(
                    "http://127.0.0.1:1924",
                    "",
                    "",
                    "",
                    "",
                    true,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .is_err(),
            "direct local --url must not reuse admin token bound to ssh_host"
        );
        assert!(
            tunnel_cfg
                .resolve_auth_with(
                    "https://other.example.com",
                    "",
                    "",
                    "",
                    "",
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .is_err(),
            "different explicit --url must not leak saved ClientConfig token"
        );

        // 4. Explicit `--url` + explicit `--ssh` still honors the tunnel and matching saved token.
        let (u_tun, t_tun, ssh_tun) = tunnel_cfg
            .resolve_auth_with(
                "http://127.0.0.1:1924",
                "",
                "remote-build-box",
                "",
                "",
                true,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .expect("explicit --url + matching --ssh reuses matching saved admin token");
        assert_eq!(u_tun, "http://127.0.0.1:1924");
        assert_eq!(t_tun, "remote_admin_tok");
        assert_eq!(ssh_tun, "remote-build-box");

        // 5. No `--url` / `XCLOOM_URL` continues using saved `url`, `ssh_host`, and token.
        let (u_def, t_def, ssh_def) = tunnel_cfg
            .resolve_auth_with(
                "", "", "", "", "", false, None, None, None, None, None, None,
            )
            .expect("default saved config preserves url + ssh_host + token");
        assert_eq!(u_def, "http://127.0.0.1:1924");
        assert_eq!(t_def, "remote_slot_tok");
        assert_eq!(ssh_def, "remote-build-box");

        // 6. Direct (non-SSH) saved config still reuses saved token when `--url` matches saved URL.
        let direct_cfg = ClientConfig {
            url: "http://127.0.0.1:1924".into(),
            token: "local_direct_tok".into(),
            ..Default::default()
        };
        let (u_same, t_same, ssh_same) = direct_cfg
            .resolve_auth_with(
                "http://127.0.0.1:1924/",
                "",
                "",
                "",
                "",
                false,
                None,
                None,
                None,
                None,
                None,
                None,
            )
            .expect("matching direct --url reuses saved token");
        assert_eq!(u_same, "http://127.0.0.1:1924");
        assert_eq!(t_same, "local_direct_tok");
        assert!(ssh_same.is_empty());

        // 7. Passing explicit `--ssh other-box` without `--url` MUST NOT send saved tokens to
        //    `other-box` and MUST NOT attach `cloud.token` over an SSH tunnel!
        let cloud = CloudCredentials {
            url: "http://127.0.0.1:1924".into(),
            token: "cloud_secret_tok".into(),
            ..Default::default()
        };
        assert!(
            tunnel_cfg
                .resolve_auth_with(
                    "",
                    "",
                    "other-box",
                    "",
                    "",
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&cloud),
                )
                .is_err(),
            "explicit --ssh other-box must not leak saved ssh or cloud tokens"
        );
        assert!(
            direct_cfg
                .resolve_auth_with(
                    "",
                    "",
                    "other-box",
                    "",
                    "",
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&cloud),
                )
                .is_err(),
            "explicit --ssh other-box must not leak saved direct or cloud tokens"
        );
        assert!(
            ClientConfig::default()
                .resolve_auth_with(
                    "http://127.0.0.1:1924",
                    "",
                    "other-box",
                    "",
                    "",
                    false,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&cloud),
                )
                .is_err(),
            "cloud.token must never be attached when ssh_host is non-empty"
        );
    }

    #[test]
    fn cloud_credentials_resolve_effective_skips_legacy_token_when_legacy_uses_ssh_host() {
        let empty_saved = CloudCredentials::default();
        let ssh_legacy = ClientConfig {
            url: "http://127.0.0.1:1924".into(),
            ssh_host: "remote-mac".into(),
            token: "ssh_tunnel_only_token".into(),
            ..Default::default()
        };
        assert!(
            CloudCredentials::resolve_effective_with(
                None,
                None,
                None,
                None,
                None,
                &empty_saved,
                &ssh_legacy,
            )
            .is_none(),
            "legacy token bound to ssh_host must never be returned as direct cloud token"
        );
    }

    #[test]
    fn client_config_save_atomic_0600_refuses_symlinks_and_respects_xcloom_cloud_url_and_isolation()
    {
        let mut env = xcloom_test_support::EnvGuard::cleared(&[
            "HOME",
            "XCLOOM_CONFIG",
            "VELOX_CONFIG",
            "XCLOOM_CLOUD_CONFIG",
            "XCLOOM_CONTEXT",
            "XCLOOM_URL",
            "XCLOOM_CLOUD_URL",
            "VELOX_URL",
            "XCLOOM_TOKEN",
            "VELOX_TOKEN",
            "XCLOOM_SSH_HOST",
            "VELOX_SSH_HOST",
        ]);
        let td = tempfile::tempdir().unwrap();
        let fake_home = td.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();
        env.set("HOME", &fake_home);

        // Seed host cloud.json under fake HOME.
        CloudCredentials {
            url: "https://host-cloud.example".into(),
            token: "host_cloud_tok".into(),
            ..Default::default()
        }
        .save_to(&fake_home.join(".xcloom/cloud.json"))
        .unwrap();

        // 1. Setting XCLOOM_CONFIG without XCLOOM_CLOUD_CONFIG isolates from ~/.xcloom/cloud.json.
        let cfg_path = td.path().join("isolated/config.json");
        env.set("XCLOOM_CONFIG", &cfg_path);
        let empty = ClientConfig::default();
        assert!(
            !empty.has_remote_configured("", ""),
            "explicit XCLOOM_CONFIG without XCLOOM_CLOUD_CONFIG must not read host cloud.json"
        );
        assert!(empty.resolve_auth("", "", "", "", "", false).is_err());

        // 2. ClientConfig::save writes atomically with 0600 permissions.
        let to_save = ClientConfig {
            url: "https://saved.example".into(),
            token: "saved_tok".into(),
            ..Default::default()
        };
        let saved_p = to_save.save().expect("atomic save succeeds");
        assert_eq!(saved_p, cfg_path);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&saved_p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "ClientConfig::save must set 0600 permissions");
        }

        // 3. ClientConfig::save refuses symlink targets.
        #[cfg(unix)]
        {
            let real_target = td.path().join("target.txt");
            fs::write(&real_target, "do-not-overwrite").unwrap();
            let sym_cfg = td.path().join("sym-config.json");
            std::os::unix::fs::symlink(&real_target, &sym_cfg).unwrap();
            env.set("XCLOOM_CONFIG", &sym_cfg);
            assert!(
                to_save.save().is_err(),
                "ClientConfig::save must refuse symlink target"
            );
            assert_eq!(
                fs::read_to_string(&real_target).unwrap(),
                "do-not-overwrite"
            );
            env.set("XCLOOM_CONFIG", &cfg_path);
        }

        // 4. XCLOOM_CLOUD_URL is honored by resolve_auth (XCLOOM_URL > XCLOOM_CLOUD_URL > VELOX_URL).
        env.set("VELOX_URL", "https://velox.example");
        env.set("XCLOOM_CLOUD_URL", "https://cloud-override.example/");
        env.set("XCLOOM_TOKEN", "ci_tok");
        let (u_cloud, t_cloud, ssh_cloud) = empty
            .resolve_auth("", "", "", "", "", false)
            .expect("XCLOOM_CLOUD_URL resolves");
        assert_eq!(u_cloud, "https://cloud-override.example");
        assert_eq!(t_cloud, "ci_tok");
        assert!(ssh_cloud.is_empty());

        env.set("XCLOOM_URL", "https://xcloom-url.example");
        let (u_primary, _, _) = empty
            .resolve_auth("", "", "", "", "", false)
            .expect("XCLOOM_URL beats XCLOOM_CLOUD_URL");
        assert_eq!(u_primary, "https://xcloom-url.example");
    }

    #[test]
    fn client_config_named_contexts_backwards_compat_crud_and_host_isolation() {
        let mut env = xcloom_test_support::EnvGuard::cleared(&[
            "XCLOOM_CONFIG",
            "VELOX_CONFIG",
            "XCLOOM_CLOUD_CONFIG",
            "XCLOOM_CONTEXT",
            "XCLOOM_URL",
            "XCLOOM_CLOUD_URL",
            "VELOX_URL",
            "XCLOOM_TOKEN",
            "VELOX_TOKEN",
            "XCLOOM_SSH_HOST",
            "VELOX_SSH_HOST",
            "XCLOOM_SLOT",
            "VELOX_SLOT",
            "XCLOOM_ADMIN_TOKEN",
            "VELOX_ADMIN_TOKEN",
        ]);

        // 1. Existing single-profile config.json without `contexts` / `current_context` loads cleanly
        //    and omits empty context fields when serialized.
        let legacy_json = r#"{
            "url": "https://legacy.example.com",
            "token": "legacy_tok_1"
        }"#;
        let legacy: ClientConfig = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.url, "https://legacy.example.com");
        assert_eq!(legacy.token, "legacy_tok_1");
        assert!(legacy.current_context.is_none());
        assert!(legacy.contexts.is_empty());
        let reserialized = serde_json::to_string(&legacy).unwrap();
        assert!(!reserialized.contains("current_context"));
        assert!(!reserialized.contains("contexts"));

        // 2. Context name validation rejects traversal, empty, over-length, and illegal chars.
        for good in ["prod", "staging-eu_1", "mac.local", "A_B-1.2"] {
            assert!(is_valid_context_name(good), "expected valid: {good}");
        }
        let too_long = "a".repeat(65);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "bad name",
            "bad:name",
            "bad@name",
            too_long.as_str(),
        ] {
            assert!(!is_valid_context_name(bad), "expected invalid: {bad}");
        }

        // 3. upsert_context / use_context / unset_current_context / remove_context + top-level sync.
        let mut cfg = ClientConfig {
            admin_token: "old_admin_tok".into(),
            ..Default::default()
        };
        assert!(cfg
            .upsert_context("../bad", CloudContext::default(), false)
            .is_err());

        cfg.upsert_context(
            "prod",
            CloudContext {
                url: "https://prod.example.com/".into(),
                token: "prod_tok_1".into(),
                ssh_host: String::new(),
                slot_id: "ios-prod".into(),
                label: "Production".into(),
            },
            true,
        )
        .unwrap();
        assert_eq!(cfg.current_context.as_deref(), Some("prod"));
        assert_eq!(cfg.url, "https://prod.example.com");
        assert_eq!(cfg.token, "prod_tok_1");
        assert_eq!(
            cfg.slots.get("ios-prod").map(String::as_str),
            Some("prod_tok_1")
        );
        assert!(
            cfg.admin_token.is_empty(),
            "switching endpoint must clear stale admin_token"
        );

        cfg.upsert_context(
            "staging",
            CloudContext {
                url: "https://staging.example.com".into(),
                token: "staging_tok_1".into(),
                ssh_host: String::new(),
                slot_id: "ios-staging".into(),
                label: "Staging".into(),
            },
            false,
        )
        .unwrap();
        // Adding non-current context leaves current_context and top-level fields on `prod`.
        assert_eq!(cfg.current_context.as_deref(), Some("prod"));
        assert_eq!(cfg.url, "https://prod.example.com");
        assert_eq!(cfg.token, "prod_tok_1");

        // 4. Default resolve_auth uses `current_context` (`prod`).
        let td = tempfile::tempdir().unwrap();
        env.set("XCLOOM_CONFIG", td.path().join("config.json"));
        let (u_cur, t_cur, ssh_cur) = cfg.resolve_auth("", "", "", "", "", false).unwrap();
        assert_eq!(u_cur, "https://prod.example.com");
        assert_eq!(t_cur, "prod_tok_1");
        assert!(ssh_cur.is_empty());

        // 5. XCLOOM_CONTEXT overrides current_context; unknown XCLOOM_CONTEXT fails loudly!
        env.set("XCLOOM_CONTEXT", "staging");
        let (u_env, t_env, _) = cfg.resolve_auth("", "", "", "", "", false).unwrap();
        assert_eq!(u_env, "https://staging.example.com");
        assert_eq!(t_env, "staging_tok_1");

        env.set("XCLOOM_CONTEXT", "typo-context");
        let err_typo = cfg
            .resolve_auth("", "", "", "", "", false)
            .expect_err("unknown XCLOOM_CONTEXT must fail loudly");
        assert!(
            err_typo
                .to_string()
                .contains("unknown context 'typo-context'"),
            "{err_typo}"
        );
        env.remove("XCLOOM_CONTEXT");

        // 6. Explicit --context override beats current_context; unknown fails loudly.
        let (u_arg, t_arg, _) = cfg
            .resolve_auth_with_context(Some("staging"), "", "", "", "", "", false)
            .unwrap();
        assert_eq!(u_arg, "https://staging.example.com");
        assert_eq!(t_arg, "staging_tok_1");
        assert!(cfg
            .resolve_auth_with_context(Some("missing"), "", "", "", "", "", false)
            .is_err());

        // 7. Host isolation: explicit --url for host B NEVER receives context A's token!
        let err_leak = cfg
            .resolve_auth_with_context(
                Some("prod"),
                "https://other-host.example.com",
                "",
                "",
                "",
                "",
                false,
            )
            .expect_err("explicit --url for host B must never leak context A token");
        assert!(
            LoginRequired::find(&err_leak)
                .is_some_and(|l| l.detail().starts_with("no access token")),
            "{err_leak}"
        );

        // Explicit --url matching context A's URL reuses context A's token safely.
        let (u_same, t_same, _) = cfg
            .resolve_auth_with_context(
                Some("prod"),
                "https://prod.example.com/",
                "",
                "",
                "",
                "",
                false,
            )
            .unwrap();
        assert_eq!(u_same, "https://prod.example.com");
        assert_eq!(t_same, "prod_tok_1");

        // 8. use_context switches current_context & syncs top-level fields.
        assert!(cfg.use_context("missing").is_err());
        let used = cfg.use_context("staging").unwrap();
        assert_eq!(used.url, "https://staging.example.com");
        assert_eq!(cfg.current_context.as_deref(), Some("staging"));
        assert_eq!(cfg.url, "https://staging.example.com");
        assert_eq!(cfg.token, "staging_tok_1");

        // 9. remove_context removes active context and clears current_context; unset works too.
        assert!(cfg.remove_context("staging").unwrap());
        assert!(cfg.current_context.is_none());
        assert!(!cfg.remove_context("staging").unwrap());
        cfg.use_context("prod").unwrap();
        assert_eq!(cfg.current_context.as_deref(), Some("prod"));
        cfg.unset_current_context();
        assert!(cfg.current_context.is_none());
    }

    fn setup_linked_worktree_fixture(
        root: &Path,
        main_cfg_json: Option<&str>,
    ) -> (PathBuf, PathBuf) {
        let main_wt = root.join("main-repo");
        let linked_wt = root.join("linked-wt");
        let wt_gitdir = main_wt.join(".git").join("worktrees").join("feature-a");
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::create_dir_all(&linked_wt).unwrap();
        fs::write(main_wt.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
        fs::write(
            linked_wt.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .unwrap();
        fs::write(
            wt_gitdir.join("gitdir"),
            format!("{}\n", linked_wt.join(".git").display()),
        )
        .unwrap();
        if let Some(json) = main_cfg_json {
            fs::write(main_wt.join(".xcloom.json"), json).unwrap();
        }
        (main_wt, linked_wt)
    }

    #[test]
    fn linked_worktree_falls_back_to_main_worktree_config_when_trusted() {
        let td = tempfile::tempdir().unwrap();
        let (main_wt, linked_wt) = setup_linked_worktree_fixture(
            td.path(),
            Some(r#"{"scheme":"MainScheme","configuration":"Staging"}"#),
        );
        let nested_linked = linked_wt.join("apps").join("ios");
        fs::create_dir_all(&nested_linked).unwrap();

        let resolved = resolve_linked_worktree_main_root(&linked_wt).unwrap();
        assert_eq!(resolved, fs::canonicalize(&main_wt).unwrap());
        assert!(resolve_linked_worktree_main_root(&main_wt).is_none());

        // Linked worktree inherits main worktree `.xcloom.json` when local file is absent.
        let cfg = XCLoomRepoConfig::load_optional_with_policy(&linked_wt, false)
            .unwrap()
            .expect("should inherit main worktree .xcloom.json");
        assert_eq!(cfg.scheme, "MainScheme");
        assert_eq!(cfg.configuration.resolve("build"), "Staging");

        // Subdirectory inside linked worktree also falls back to main worktree root.
        let nested_cfg = XCLoomRepoConfig::load_optional_with_policy(&nested_linked, false)
            .unwrap()
            .expect("subdirectory in linked worktree should inherit main root config");
        assert_eq!(nested_cfg.scheme, "MainScheme");

        // Untrusted PR context refuses fallback outside the linked worktree.
        assert!(
            XCLoomRepoConfig::load_optional_with_policy(&linked_wt, true)
                .unwrap()
                .is_none()
        );

        // Local `.xcloom.json` inside the linked worktree takes precedence over main worktree.
        fs::write(
            linked_wt.join(".xcloom.json"),
            r#"{"scheme":"LocalOverride"}"#,
        )
        .unwrap();
        let local_cfg = XCLoomRepoConfig::load_optional_with_policy(&linked_wt, false)
            .unwrap()
            .expect("local .xcloom.json should load");
        assert_eq!(local_cfg.scheme, "LocalOverride");
    }

    #[test]
    fn linked_worktree_rejects_symlinks_and_forged_gitdir_pointers() {
        let td = tempfile::tempdir().unwrap();

        // 1. Symlinked `.xcloom.json` in main worktree pointing outside must be refused.
        let outside = td.path().join("outside-secret.json");
        fs::write(&outside, r#"{"scheme":"Escaped"}"#).unwrap();
        let (main_wt, linked_wt) = setup_linked_worktree_fixture(&td.path().join("sym-cfg"), None);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&outside, main_wt.join(".xcloom.json")).unwrap();
            assert!(
                XCLoomRepoConfig::load_optional_with_policy(&linked_wt, false)
                    .unwrap()
                    .is_none(),
                "symlinked main-worktree .xcloom.json must never be loaded"
            );
        }

        // 2. Forged `.git` file pointing at another repo's worktree without matching back-pointer.
        let forged_root = td.path().join("forged");
        let (victim_main, _real_wt) =
            setup_linked_worktree_fixture(&forged_root, Some(r#"{"scheme":"VictimScheme"}"#));
        let attacker_dir = forged_root.join("attacker");
        fs::create_dir_all(&attacker_dir).unwrap();
        fs::write(
            attacker_dir.join(".git"),
            format!(
                "gitdir: {}\n",
                victim_main
                    .join(".git")
                    .join("worktrees")
                    .join("feature-a")
                    .display()
            ),
        )
        .unwrap();
        assert!(resolve_linked_worktree_main_root(&attacker_dir).is_none());
        assert!(
            XCLoomRepoConfig::load_optional_with_policy(&attacker_dir, false)
                .unwrap()
                .is_none()
        );
    }
}
