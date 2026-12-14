//! Project framework types, detection result, and error definitions.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

/// Supported project framework classifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameworkKind {
    ReactNative,
    Expo,
    Flutter,
    Kmp,
    CocoaPodsOnly,
    NativeXcode,
    NativeSwiftPm,
}

impl FrameworkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReactNative => "react_native",
            Self::Expo => "expo",
            Self::Flutter => "flutter",
            Self::Kmp => "kmp",
            Self::CocoaPodsOnly => "cocoapods_only",
            Self::NativeXcode => "native_xcode",
            Self::NativeSwiftPm => "native_swift_pm",
        }
    }
}

impl fmt::Display for FrameworkKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported JavaScript package managers inferred from lockfiles and `package.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsPackageManager {
    Npm,
    Pnpm,
    Yarn,
    Bun,
}

impl JsPackageManager {
    pub fn lockfile_name(self) -> &'static str {
        match self {
            Self::Npm => "package-lock.json",
            Self::Pnpm => "pnpm-lock.yaml",
            Self::Yarn => "yarn.lock",
            Self::Bun => "bun.lock",
        }
    }

    pub fn binary_name(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Yarn => "yarn",
            Self::Bun => "bun",
        }
    }

    pub fn frozen_install_command(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Npm => ("npm", &["ci"]),
            Self::Pnpm => ("pnpm", &["install", "--frozen-lockfile"]),
            Self::Yarn => ("yarn", &["install", "--frozen-lockfile"]),
            Self::Bun => ("bun", &["install", "--frozen-lockfile"]),
        }
    }
}

/// A missing or stale prerequisite detected before invoking the native build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingPrerequisite {
    pub code: String,
    pub description: String,
    pub expected_path: PathBuf,
    pub remediation: String,
}

/// Deterministic project detection output for a repository root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectDetection {
    pub repo_root: PathBuf,
    pub framework: FrameworkKind,
    pub ios_dir: Option<PathBuf>,
    pub workspace_or_project: Option<PathBuf>,
    pub podfile: Option<PathBuf>,
    pub podfile_lock: Option<PathBuf>,
    pub pods_dir: Option<PathBuf>,
    pub pods_manifest_lock: Option<PathBuf>,
    pub node_modules_dir: Option<PathBuf>,
    pub js_lockfile: Option<PathBuf>,
    pub js_package_manager: Option<JsPackageManager>,
    pub pubspec_yaml: Option<PathBuf>,
    pub flutter_generated_xcconfig: Option<PathBuf>,
    pub gradle_wrapper: Option<PathBuf>,
    pub package_swift: Option<PathBuf>,
    pub missing_prerequisites: Vec<MissingPrerequisite>,
    /// Monorepo / JS workspace root when `repo_root` is a workspace package (or itself a workspace root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_root: Option<PathBuf>,
    /// True when the project is a Flutter module using a hidden `.ios/` host directory.
    #[serde(default)]
    pub is_flutter_module: bool,
    /// True when a native iOS host integrates a Flutter module (add-to-app via `podhelper.rb`).
    #[serde(default)]
    pub is_flutter_add_to_app: bool,
}

/// Explicit error returned when detection cannot safely proceed.
#[derive(Debug)]
pub enum DetectError {
    InvalidRepoRoot {
        path: PathBuf,
        detail: String,
    },
    SymlinkEscape {
        path: PathBuf,
        target: PathBuf,
        repo_root: PathBuf,
    },
    MalformedManifest {
        path: PathBuf,
        detail: String,
    },
    UnrecognizedProject {
        repo_root: PathBuf,
    },
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
}

impl fmt::Display for DetectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRepoRoot { path, detail } => {
                write!(f, "invalid repository root {}: {detail}", path.display())
            }
            Self::SymlinkEscape {
                path,
                target,
                repo_root,
            } => write!(
                f,
                "symlink {} -> {} escapes repository root {}",
                path.display(),
                target.display(),
                repo_root.display()
            ),
            Self::MalformedManifest { path, detail } => {
                write!(f, "malformed manifest {}: {detail}", path.display())
            }
            Self::UnrecognizedProject { repo_root } => {
                write!(
                    f,
                    "no supported Apple or cross-platform project markers found in {}",
                    repo_root.display()
                )
            }
            Self::Io { path, source } => {
                write!(f, "I/O error probing {}: {source}", path.display())
            }
        }
    }
}

impl std::error::Error for DetectError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
