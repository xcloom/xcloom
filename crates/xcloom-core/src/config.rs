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
#[path = "config_tests.rs"]
mod tests;
