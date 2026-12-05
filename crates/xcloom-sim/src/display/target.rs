//! The one display-target type for multi-display simulators.
//!
//! Every CLI flag, MCP argument, and daemon request parses its display string here once, at the
//! boundary. Everything below the boundary passes `Option<SimDisplayTarget>`; no other module
//! keeps its own alias table.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;

/// Which display of a simulator an action, capture, or tree read targets.
///
/// `None` (as `Option<SimDisplayTarget>`) means "the device's default display".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SimDisplayTarget {
    /// The display CoreSimulator names `primary` (iPhone Duo: the cover display).
    Primary,
    /// The display CoreSimulator names `primary-1` (iPhone Duo: the inner display).
    Primary1,
    /// A display addressed by its CoreSimulator screen ID (`simctl io <udid> enumerate`).
    ScreenId(u32),
}

/// Accepted spellings, listed once. Matching is case-insensitive after trimming.
const PRIMARY_ALIASES: &[&str] = &["primary", "cover", "outer", "folded"];
const PRIMARY1_ALIASES: &[&str] = &[
    "primary-1",
    "primary_1",
    "primary1",
    "inner",
    "unfolded",
    "main",
    "secondary",
    // Older posture names that always meant the inner display. Its orientation is read from the
    // device, so they select the display only.
    "unfolded_portrait",
    "unfolded-portrait",
    "tent",
];

/// Error for a display string that names no known display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayParseError {
    pub input: String,
}

impl fmt::Display for DisplayParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown display '{}': use primary (aliases: {}), primary-1 (aliases: {}), or a numeric screen ID from `xcrun simctl io <udid> enumerate`",
            self.input,
            PRIMARY_ALIASES[1..].join(", "),
            PRIMARY1_ALIASES[1..].join(", "),
        )
    }
}

impl std::error::Error for DisplayParseError {}

impl SimDisplayTarget {
    /// Every accepted spelling, for CLI help and the MCP JSON schema `enum`.
    pub fn accepted_names() -> Vec<&'static str> {
        PRIMARY_ALIASES
            .iter()
            .chain(PRIMARY1_ALIASES.iter())
            .copied()
            .collect()
    }

    /// Parse an optional boundary string. Absent, empty, and whitespace-only input mean the
    /// default display (`None`); unknown names are an error.
    pub fn parse_opt(raw: Option<&str>) -> Result<Option<Self>, DisplayParseError> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None => Ok(None),
            Some(s) => s.parse().map(Some),
        }
    }

    /// Value for `simctl io <udid> screenshot --display=<…>` and other `simctl` flags.
    pub fn simctl_arg(self) -> String {
        match self {
            Self::Primary => "primary".to_string(),
            Self::Primary1 => "primary-1".to_string(),
            Self::ScreenId(id) => id.to_string(),
        }
    }

    /// CoreSimulator `deviceName` of the display, when the target names one.
    pub fn device_name(self) -> Option<&'static str> {
        match self {
            Self::Primary => Some("primary"),
            Self::Primary1 => Some("primary-1"),
            Self::ScreenId(_) => None,
        }
    }

    /// Stable suffix for per-display caches (`@eN` refs, tree caches, sessions).
    pub fn cache_suffix(self) -> String {
        match self {
            Self::Primary => "primary".to_string(),
            Self::Primary1 => "primary-1".to_string(),
            Self::ScreenId(id) => format!("screen-{id}"),
        }
    }

    /// `true` for the inner display of an iPhone Duo (`primary-1`).
    pub fn is_inner_unfolded(self) -> bool {
        matches!(self, Self::Primary1)
    }

    /// `true` for any display other than the default `primary` one.
    pub fn is_non_primary(self) -> bool {
        !matches!(self, Self::Primary)
    }
}

/// `true` when `display` explicitly targets a display other than the default one.
pub fn is_non_primary(display: Option<SimDisplayTarget>) -> bool {
    display.is_some_and(SimDisplayTarget::is_non_primary)
}

/// Cache-key suffix for an optional target; the default display is `primary`.
pub fn cache_suffix(display: Option<SimDisplayTarget>) -> String {
    display
        .map(SimDisplayTarget::cache_suffix)
        .unwrap_or_else(|| "primary".to_string())
}

impl FromStr for SimDisplayTarget {
    type Err = DisplayParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let low = s.trim().to_ascii_lowercase();
        if PRIMARY_ALIASES.contains(&low.as_str()) {
            return Ok(Self::Primary);
        }
        if PRIMARY1_ALIASES.contains(&low.as_str()) {
            return Ok(Self::Primary1);
        }
        if !low.is_empty()
            && low.bytes().all(|b| b.is_ascii_digit())
            && let Ok(id) = low.parse::<u32>()
        {
            return Ok(Self::ScreenId(id));
        }
        Err(DisplayParseError {
            input: s.trim().to_string(),
        })
    }
}

impl fmt::Display for SimDisplayTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.simctl_arg())
    }
}

impl Serialize for SimDisplayTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.simctl_arg())
    }
}

impl<'de> Deserialize<'de> for SimDisplayTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Text(String),
            Number(u32),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Text(s) => s.parse().map_err(serde::de::Error::custom),
            Raw::Number(id) => Ok(Self::ScreenId(id)),
        }
    }
}

impl SimDisplayTarget {
    /// Parse a JSON argument (MCP): `null`, absent, or an empty string is the default display; a
    /// string goes through the alias table; a non-negative integer is a screen ID.
    pub fn from_json(v: Option<&serde_json::Value>) -> Result<Option<Self>, DisplayParseError> {
        match v {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(serde_json::Value::String(s)) => Self::parse_opt(Some(s)),
            Some(serde_json::Value::Number(n)) => n
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .map(|id| Some(Self::ScreenId(id)))
                .ok_or_else(|| DisplayParseError {
                    input: n.to_string(),
                }),
            Some(other) => Err(DisplayParseError {
                input: other.to_string(),
            }),
        }
    }
}

/// `#[serde(deserialize_with = "...")]` for `Option<SimDisplayTarget>` fields filled from user
/// JSON: an empty string means the default display.
pub fn deserialize_opt_display<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<SimDisplayTarget>, D::Error> {
    let v = Option::<serde_json::Value>::deserialize(deserializer)?;
    SimDisplayTarget::from_json(v.as_ref()).map_err(serde::de::Error::custom)
}
