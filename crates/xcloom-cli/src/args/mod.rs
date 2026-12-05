//! Domain-organized clap argument definitions and shared `#[command(flatten)]` groups.

pub(crate) mod build_args;
pub(crate) mod cas_args;
pub(crate) mod device_args;
#[cfg(feature = "cloud-server")]
pub(crate) mod server_args;
pub(crate) mod sign_args;
pub(crate) mod sim_args;
pub(crate) mod ux_args;

pub(crate) use build_args::*;
pub(crate) use cas_args::*;
pub(crate) use device_args::*;
#[cfg(feature = "cloud-server")]
pub(crate) use server_args::*;
pub(crate) use sign_args::*;
pub(crate) use sim_args::*;
pub(crate) use ux_args::*;

use clap::Args;
use std::path::PathBuf;

/// Value parser for every `--platform` flag that names an Apple platform. It accepts the names
/// and aliases [`xcloom_core::config::ApplePlatform`] accepts, yields the canonical name (empty
/// stays empty: "not set"), and turns anything else into a clap usage error (exit 2) that lists
/// the valid names and the closest one.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PlatformValueParser;

impl clap::builder::TypedValueParser for PlatformValueParser {
    type Value = String;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<String, clap::Error> {
        use xcloom_core::config::{canonical_platform_name, ApplePlatform};
        canonical_platform_name(&value.to_string_lossy()).map_err(|e| {
            invalid_value(
                cmd,
                arg,
                "--platform",
                e.input,
                &ApplePlatform::NAMES,
                e.suggestion,
            )
        })
    }
}

/// Value parser for every `--method` flag that names a distribution method (`preflight`,
/// `pack-ipa`, `ci report`). It accepts what [`xcloom_core::config::ExportMethod`] accepts and
/// yields the canonical name; with `allow_strict`, a `-strict` suffix (`app-store-strict`) is
/// kept for preflight. Anything else is a clap usage error (exit 2) naming the closest method,
/// where the method used to fall back to `app-store` without a word.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ExportMethodValueParser {
    pub(crate) allow_strict: bool,
}

impl clap::builder::TypedValueParser for ExportMethodValueParser {
    type Value = String;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<String, clap::Error> {
        use xcloom_core::config::ExportMethod;
        let raw = value.to_string_lossy();
        let parsed = if self.allow_strict {
            xcloom_pack::parse_preflight_method(&raw)
        } else {
            raw.parse::<ExportMethod>().map(|m| (m, false))
        };
        match parsed {
            Ok((m, true)) => Ok(format!("{}-strict", m.as_str())),
            Ok((m, false)) => Ok(m.as_str().to_string()),
            Err(e) => Err(invalid_value(
                cmd,
                arg,
                "--method",
                e.input,
                &ExportMethod::NAMES,
                e.suggestion,
            )),
        }
    }
}

/// The clap `InvalidValue` error (exit 2) for `input` given to `arg`, listing `valid` and the
/// closest value.
fn invalid_value(
    cmd: &clap::Command,
    arg: Option<&clap::Arg>,
    default_flag: &str,
    input: String,
    valid: &[&str],
    suggestion: Option<&str>,
) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    let mut err = clap::Error::new(ErrorKind::InvalidValue).with_cmd(cmd);
    let arg = arg.map_or_else(|| default_flag.to_string(), ToString::to_string);
    err.insert(ContextKind::InvalidArg, ContextValue::String(arg));
    err.insert(ContextKind::InvalidValue, ContextValue::String(input));
    let names = valid.iter().map(|v| v.to_string()).collect();
    err.insert(ContextKind::ValidValue, ContextValue::Strings(names));
    if let Some(s) = suggestion {
        err.insert(ContextKind::SuggestedValue, ContextValue::String(s.into()));
    }
    err
}

/// Shared simulator target flags (`--udid`, `--bundle-id`) flattened across simulator UI actions.
#[derive(Args, Clone, Debug)]
pub(crate) struct SimTarget {
    /// Simulator UDID or name (default: the booted simulator)
    #[arg(long, default_value = "booted")]
    pub(crate) udid: String,
    /// App the telemetry and logs are collected for
    #[arg(long = "bundle-id")]
    pub(crate) bundle_id: Option<String>,
}

/// Shared Keychain-less signing inputs (`--cert`, `--key`, `--chain`, `--p12`, `--p12-password-env`).
#[derive(Args, Clone, Debug)]
pub(crate) struct SigningInputs {
    /// PEM/DER X.509 signing certificate for Keychain-less signing
    #[arg(long = "cert")]
    pub(crate) cert: Option<PathBuf>,
    /// PEM/DER RSA or ECDSA P-256 private key matching --cert
    #[arg(long = "key")]
    pub(crate) key: Option<PathBuf>,
    /// Optional intermediate CA certificate chain PEM/DER
    #[arg(long = "chain")]
    pub(crate) chain: Option<PathBuf>,
    /// PKCS#12 (.p12) keystore file for Keychain-less signing
    #[arg(long = "p12")]
    pub(crate) p12: Option<PathBuf>,
    /// Name of the environment variable that holds the --p12 password
    #[arg(long = "p12-password-env", default_value = "XCLOOM_P12_PASSWORD")]
    pub(crate) p12_password_env: String,
}

impl Default for SigningInputs {
    fn default() -> Self {
        Self {
            cert: None,
            key: None,
            chain: None,
            p12: None,
            p12_password_env: "XCLOOM_P12_PASSWORD".to_string(),
        }
    }
}

/// Shared E2EE relay room addressing flags (`--relay-url`, `--room-id`/`--room`, `--room-token`/`--token`).
#[derive(Args, Clone, Debug, Default)]
pub(crate) struct RelayRoom {
    /// Relay URL (defaults to $XCLOOM_TUNNEL_URL, then the room saved by `tunnel start`)
    #[arg(long = "relay-url")]
    pub(crate) relay_url: Option<String>,
    /// Room ID (defaults to $XCLOOM_ROOM_ID, then the saved room)
    #[arg(long = "room-id", visible_alias = "room")]
    pub(crate) room_id: Option<String>,
    /// Room access token (defaults to $XCLOOM_ROOM_TOKEN, then the saved room)
    #[arg(long = "room-token", visible_alias = "token")]
    pub(crate) room_token: Option<String>,
}

/// Shared project directory and scheme selection flags (`--repo`, `--scheme`).
#[derive(Args, Clone, Debug)]
pub(crate) struct RepoScheme {
    /// Project directory containing the Xcode project, workspace or Package.swift
    #[arg(long, default_value = ".")]
    pub(crate) repo: PathBuf,
    /// Xcode scheme to build (detected automatically when omitted)
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) scheme: String,
}
