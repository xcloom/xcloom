//! Direct Engine preflight eligibility checks, scheme/configuration validation,
//! cached PBX project plan loading, and trusted confinement-root resolution.

mod app;
mod pbx_cache;
mod tests_elig;
mod validation;

pub use app::{
    preflight_direct_macos_eligibility, preflight_direct_macos_eligibility_with_cache,
    preflight_direct_macos_eligibility_with_developer_dir,
};
pub(crate) use pbx_cache::resolve_workspace_confine_root;
pub(in crate::direct_macos) use pbx_cache::{
    collect_xcconfig_files, load_or_parse_xcodeproj_cached_confined,
    load_or_parse_xcworkspace_cached_confined, resolve_standalone_spm_confine_root,
    standalone_spm_effective_source_packages_dirs,
};
pub use pbx_cache::{explain_confine_root_error, resolve_trusted_project_confine_root};
#[cfg(test)]
pub(in crate::direct_macos) use pbx_cache::{
    load_or_parse_xcodeproj_cached, load_or_parse_xcworkspace_cached,
};
#[cfg(test)]
pub(in crate::direct_macos) use tests_elig::assembled_targets;
pub(in crate::direct_macos) use tests_elig::{
    classify_pbx_direct_test_filters, plan_test_bundle_graph,
};
pub use tests_elig::{
    filter_first_path_segment, filter_matches_target_aliases, filter_unmatched_target_label,
    looks_like_swift_testing_id, preflight_direct_macos_test_eligibility,
    preflight_direct_macos_test_eligibility_with_filters,
    preflight_direct_macos_test_eligibility_with_specs, DirectTestFilterSpec,
};
#[cfg(test)]
use validation::local_spm_manifest_mentions_scheme;
pub use validation::validate_local_build_configuration;
#[cfg(test)]
pub(in crate::direct_macos) use validation::{
    archive_or_build_mode_reason, format_unsupported_preflight_reason,
};
pub(in crate::direct_macos) use validation::{
    collect_container_scheme_names, detect_unknown_configuration_error,
    detect_unknown_scheme_error, filter_direct_plan_unsupported_inputs,
    resolve_preflight_project_candidate,
};

#[cfg(test)]
use pbx_cache::infer_non_git_monorepo_root_from_pbxproj;

use crate::pbxproj_build::LinuxProjectKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DirectInvalidInputKind {
    UnknownScheme,
    UnknownConfiguration,
}

impl DirectInvalidInputKind {
    /// Stable CLI `--json` error code corresponding to this input error.
    pub fn cli_error_code(self) -> &'static str {
        match self {
            Self::UnknownScheme => "scheme_not_detected",
            Self::UnknownConfiguration => "usage_error",
        }
    }
}

// The scheme list at the end of an unknown-scheme message, written by
// `detect_unknown_scheme_error` and read back by `DirectInvalidInputError::available_schemes`.
pub(super) const AVAILABLE_SCHEMES: &str = "available schemes: ";
pub(super) const AVAILABLE_TARGETS: &str = "available targets: ";
pub(super) const AND_TARGETS: &str = "; targets: ";
pub(super) const LIST_SEP: &str = ", ";

/// Typed user-input error emitted when a build/test invocation specifies an invalid `--scheme` or
/// `--configuration` against the project's declared schemes/targets/configurations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectInvalidInputError {
    pub kind: DirectInvalidInputKind,
    pub message: String,
}

impl DirectInvalidInputError {
    pub fn new(kind: DirectInvalidInputKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn unknown_scheme(message: impl Into<String>) -> Self {
        Self::new(DirectInvalidInputKind::UnknownScheme, message)
    }

    pub fn unknown_configuration(message: impl Into<String>) -> Self {
        Self::new(DirectInvalidInputKind::UnknownConfiguration, message)
    }

    pub fn code(&self) -> &'static str {
        self.kind.cli_error_code()
    }

    /// The `--scheme` values an unknown-scheme message lists: the shared schemes, or the targets
    /// when the project has no shared scheme. Reads the list `detect_unknown_scheme_error` writes
    /// at the end of the message; empty for other kinds and when the project lists none.
    pub fn available_schemes(&self) -> Vec<String> {
        if self.kind != DirectInvalidInputKind::UnknownScheme {
            return Vec::new();
        }
        let Some(start) = self.message.rfind(" (available ") else {
            return Vec::new();
        };
        let tail = self.message[start + 2..].trim_end_matches(')');
        let Some(list) = tail
            .strip_prefix(AVAILABLE_SCHEMES)
            .or_else(|| tail.strip_prefix(AVAILABLE_TARGETS))
        else {
            return Vec::new();
        };
        let list = list.split(AND_TARGETS).next().unwrap_or("");
        list.split(LIST_SEP)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }
}

impl std::fmt::Display for DirectInvalidInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for DirectInvalidInputError {}

/// Fast preflight verdict for `--engine auto` deciding whether `build_macos_direct` can own a local
/// macOS build (Debug, Release, or custom configuration) or whether to fall back explicitly to
/// `xcodebuild` with a reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectAutoPreflight {
    Eligible {
        project_kind: LinuxProjectKind,
    },
    NeedsRemoteSpmResolve {
        project_kind: LinuxProjectKind,
        missing_identities: Vec<String>,
    },
    /// The caller supplied an invalid user input (such as a nonexistent `--scheme` or misspelled
    /// `--configuration`) that neither the Direct Engine nor `xcodebuild` can build cleanly. Fail
    /// fast with actionable choices instead of falling back to `xcodebuild`.
    InvalidInput {
        kind: DirectInvalidInputKind,
        reason: String,
    },
    Fallback {
        reason: String,
    },
}

impl DirectAutoPreflight {
    /// Human-readable fallback reason when direct-engine preflight is not immediately eligible.
    pub fn fallback_reason(&self) -> Option<String> {
        match self {
            Self::Eligible { .. } => None,
            Self::InvalidInput { reason, .. } | Self::Fallback { reason } => Some(reason.clone()),
            Self::NeedsRemoteSpmResolve {
                missing_identities, ..
            } => {
                let first = missing_identities
                    .first()
                    .map(String::as_str)
                    .unwrap_or("unknown");
                Some(format!(
                    "remote SwiftPM package '{first}' has no pre-seeded local SourcePackages checkout"
                ))
            }
        }
    }

    /// Actionable user-input error when preflight proved the requested build cannot succeed on any
    /// engine (for example, an unknown `--scheme` or misspelled `--configuration`).
    pub fn invalid_input_reason(&self) -> Option<&str> {
        match self {
            Self::InvalidInput { reason, .. } => Some(reason.as_str()),
            _ => None,
        }
    }

    /// Structured user-input error kind + message when preflight rejected invalid input.
    pub fn invalid_input_error(&self) -> Option<DirectInvalidInputError> {
        match self {
            Self::InvalidInput { kind, reason } => {
                Some(DirectInvalidInputError::new(*kind, reason.clone()))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "../preflight_tests.rs"]
mod trusted_confine_tests;

#[cfg(test)]
#[path = "../preflight_guard_tests.rs"]
mod guard_tests;
