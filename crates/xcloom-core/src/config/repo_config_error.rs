//! Why a `.xcloom.json` could not be loaded, in terms a user can act on: the file, whether it
//! is broken JSON or a field with a value XCLoom does not accept, the field's path, and the edit
//! that fixes it. The CLI reports it as `invalid_config` with exit code 2, like a bad
//! `--platform` on the command line.

use super::export_method::ExportMethod;
use super::platform::ApplePlatform;
use serde::de::DeserializeOwned;
use std::fmt;
use std::path::{Path, PathBuf};

/// A `.xcloom.json` that is not JSON, or whose field has a value XCLoom does not accept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidRepoConfig {
    pub path: PathBuf,
    pub problem: RepoConfigProblem,
    /// 1-based position serde reported.
    pub line: usize,
    pub column: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepoConfigProblem {
    /// The text is not JSON (or ends early).
    Syntax { detail: String },
    /// The text is JSON but not an object (`[]`, `"x"`).
    NotAnObject { detail: String },
    /// The JSON is fine, but the value at `field` (`platform`, `configuration.debug`) is not
    /// accepted. `valid` lists the accepted values and `suggestion` the closest one, when the
    /// field has a fixed set of values.
    Field {
        field: String,
        detail: String,
        valid: Vec<&'static str>,
        suggestion: Option<&'static str>,
    },
}

impl InvalidRepoConfig {
    /// The first [`InvalidRepoConfig`] in `err`'s chain.
    pub fn find(err: &anyhow::Error) -> Option<&Self> {
        err.chain().find_map(|e| e.downcast_ref::<Self>())
    }

    /// The `next_command` of the error: `xcloom init --force --repo <dir>` when the file is not
    /// a JSON object (rewriting it loses nothing that still parses), else the edit that fixes the
    /// field, as one capitalized sentence because no command edits `.xcloom.json`.
    pub fn fix(&self) -> String {
        let path = self.path.display();
        match &self.problem {
            RepoConfigProblem::Syntax { .. } | RepoConfigProblem::NotAnObject { .. } => {
                let dir = self.path.parent().unwrap_or_else(|| Path::new("."));
                format!(
                    "xcloom init --force --repo {}",
                    shell_word(&dir.display().to_string())
                )
            }
            RepoConfigProblem::Field {
                field,
                suggestion: Some(s),
                ..
            } => format!("Set `{field}` to \"{s}\" in {path}"),
            RepoConfigProblem::Field { field, valid, .. } if !valid.is_empty() => {
                format!("Set `{field}` in {path} to one of: {}", valid.join(", "))
            }
            RepoConfigProblem::Field { field, .. } => format!(
                "Fix `{field}` at line {}, column {} of {path}",
                self.line, self.column
            ),
        }
    }

    /// The `likely_cause` of the error: what is wrong with the file, in one sentence.
    pub fn cause(&self) -> String {
        let path = self.path.display();
        let at = format!("line {}, column {}", self.line, self.column);
        match &self.problem {
            RepoConfigProblem::Syntax { detail } => format!(
                "{path} is not valid JSON at {at} ({detail}); `xcloom init --force` rewrites it from the project."
            ),
            RepoConfigProblem::NotAnObject { detail } => format!(
                "{path} must hold one JSON object ({detail}); `xcloom init --force` rewrites it from the project."
            ),
            RepoConfigProblem::Field { field, detail, .. } => {
                format!("`{field}` in {path} ({at}) has a value XCLoom does not accept: {detail}.")
            }
        }
    }
}

/// `s` as one POSIX shell word: unchanged when it has only characters the shell treats
/// literally, else in single quotes.
fn shell_word(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./,:@%+=".contains(c));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

impl fmt::Display for InvalidRepoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.display();
        match &self.problem {
            RepoConfigProblem::Syntax { detail } => {
                write!(f, "{path} is not valid JSON: {detail}")?
            }
            RepoConfigProblem::NotAnObject { detail } => {
                write!(f, "{path} is not a JSON object: {detail}")?
            }
            RepoConfigProblem::Field { field, detail, .. } => {
                write!(f, "{path}: invalid `{field}`: {detail}")?
            }
        }
        write!(f, " (line {}, column {})", self.line, self.column)
    }
}

impl std::error::Error for InvalidRepoConfig {}

/// Parse `raw`, the text of the config file at `path`, reporting a failure as
/// [`InvalidRepoConfig`] with the path of the field that failed.
pub fn parse_repo_config<T: DeserializeOwned>(path: &Path, raw: &str) -> anyhow::Result<T> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let value = serde_path_to_error::deserialize(&mut de).map_err(|e| {
        let field = e.path().to_string();
        let inner = e.into_inner();
        let (line, column) = (inner.line(), inner.column());
        let detail = message_without_position(&inner);
        let problem = if !inner.is_data() {
            RepoConfigProblem::Syntax { detail }
        } else if field == "." {
            RepoConfigProblem::NotAnObject { detail }
        } else {
            let (valid, suggestion) = known_values(&field, raw);
            RepoConfigProblem::Field {
                field,
                detail,
                valid,
                suggestion,
            }
        };
        anyhow::Error::new(InvalidRepoConfig {
            path: path.to_path_buf(),
            problem,
            line,
            column,
        })
    })?;
    // Text after the object (`{...} xyz`) is a syntax error, as with `serde_json::from_str`.
    de.end().map_err(|inner| {
        anyhow::Error::new(InvalidRepoConfig {
            path: path.to_path_buf(),
            problem: RepoConfigProblem::Syntax {
                detail: message_without_position(&inner),
            },
            line: inner.line(),
            column: inner.column(),
        })
    })?;
    Ok(value)
}

/// serde_json's message without its trailing ` at line L column C`, which the caller reports
/// once in its own words.
fn message_without_position(e: &serde_json::Error) -> String {
    let text = e.to_string();
    let suffix = format!(" at line {} column {}", e.line(), e.column());
    text.strip_suffix(&suffix).unwrap_or(&text).to_string()
}

/// The accepted values of a field with a fixed set, and the closest one to what `raw` holds.
fn known_values(field: &str, raw: &str) -> (Vec<&'static str>, Option<&'static str>) {
    let value = serde_json::from_str::<serde_json::Value>(raw).ok();
    let given = |pointer: &str| {
        value
            .as_ref()
            .and_then(|v| v.pointer(pointer))
            .and_then(|p| p.as_str())
            .map(str::to_string)
    };
    match field {
        "platform" => {
            let suggestion =
                given("/platform").and_then(|g| g.parse::<ApplePlatform>().err()?.suggestion);
            (ApplePlatform::NAMES.to_vec(), suggestion)
        }
        "export.method" => {
            let suggestion =
                given("/export/method").and_then(|g| g.parse::<ExportMethod>().err()?.suggestion);
            (ExportMethod::NAMES.to_vec(), suggestion)
        }
        _ => (Vec::new(), None),
    }
}

#[cfg(test)]
#[path = "repo_config_error_tests.rs"]
mod tests;
