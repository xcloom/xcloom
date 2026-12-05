//! Distribution methods and the one parser for the method names a user or agent types.
//!
//! `--method` (`preflight`, `pack-ipa`), the MCP `method` argument and `.xcloom.json`
//! `export.method` all go through [`ExportMethod::from_str`]. An unknown name is an error that
//! names the closest method; there is no fallback to `app-store`.

use serde::Deserializer;
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportMethod {
    #[default]
    AppStore,
    AdHoc,
    Development,
    Enterprise,
}

/// A method name that is not one of [`ExportMethod::NAMES`] or their aliases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownExportMethod {
    /// What was given, trimmed.
    pub input: String,
    /// Canonical name of the closest method, when one is close.
    pub suggestion: Option<&'static str>,
}

impl fmt::Display for UnknownExportMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.input.is_empty() {
            f.write_str("distribution method is empty")?;
        } else {
            write!(f, "unknown distribution method '{}'", self.input)?;
        }
        if let Some(s) = self.suggestion {
            write!(f, " (did you mean '{s}'?)")?;
        }
        write!(f, "; valid methods: {}", ExportMethod::NAMES.join(", "))
    }
}

impl std::error::Error for UnknownExportMethod {}

impl ExportMethod {
    /// Every method, in the order help text and errors list them.
    pub const ALL: [Self; 4] = [
        Self::AppStore,
        Self::AdHoc,
        Self::Development,
        Self::Enterprise,
    ];

    /// Canonical names of [`Self::ALL`], in the same order (what [`Self::as_str`] returns).
    pub const NAMES: [&'static str; 4] = ["app-store", "ad-hoc", "development", "enterprise"];

    /// Other names accepted for this method, compared case-insensitively: the names
    /// `xcodebuild -exportArchive` uses (`app-store-connect`, `release-testing`, `debugging`),
    /// spellings without the dash, and short forms.
    pub fn aliases(self) -> &'static [&'static str] {
        match self {
            Self::AppStore => &["app-store-connect", "appstore", "app_store"],
            Self::AdHoc => &["adhoc", "ad_hoc", "release-testing"],
            Self::Development => &["dev", "debugging"],
            Self::Enterprise => &["in-house"],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AppStore => "app-store",
            Self::AdHoc => "ad-hoc",
            Self::Development => "development",
            Self::Enterprise => "enterprise",
        }
    }

    pub fn xcodebuild_method(&self) -> &'static str {
        match self {
            Self::AppStore => "app-store-connect",
            Self::AdHoc => "release-testing",
            Self::Development => "debugging",
            Self::Enterprise => "enterprise",
        }
    }

    fn matches_name(self, lower: &str) -> bool {
        self.as_str() == lower || self.aliases().contains(&lower)
    }
}

impl FromStr for ExportMethod {
    type Err = UnknownExportMethod;

    /// Strict, case-insensitive: a canonical name from [`Self::NAMES`] or one of its
    /// [`Self::aliases`]. Anything else, including an empty string, is an error.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let input = s.trim();
        let lower = input.to_ascii_lowercase();
        if let Some(m) = Self::ALL.into_iter().find(|m| m.matches_name(&lower)) {
            return Ok(m);
        }
        let suggestion = (!lower.is_empty())
            .then(|| {
                let names = Self::ALL
                    .into_iter()
                    .flat_map(|m| std::iter::once(m.as_str()).chain(m.aliases().iter().copied()));
                crate::suggest::closest_name(&lower, names)
            })
            .flatten()
            .and_then(|name| Self::ALL.into_iter().find(|m| m.matches_name(name)))
            .map(Self::as_str);
        Err(UnknownExportMethod {
            input: input.to_string(),
            suggestion,
        })
    }
}

impl fmt::Display for ExportMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Serde `deserialize_with` for `.xcloom.json` `export.method`: the canonical name of a valid
/// method; an unknown name fails the load.
pub fn deserialize_export_method_name<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let raw: String = serde::Deserialize::deserialize(d)?;
    raw.parse::<ExportMethod>()
        .map(|m| m.as_str().to_string())
        .map_err(serde::de::Error::custom)
}

#[cfg(test)]
#[path = "export_method_tests.rs"]
mod tests;
