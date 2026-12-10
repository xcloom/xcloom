//! Which public HTTPS transport `xcloom preview` uses (`--tunnel auto|relay|cloudflare`).
//!
//! `auto`, the default, takes the XCLoom relay (`relay.xcloom.dev`: 24 h OTA links, the 6-digit
//! in-app pair code, the reusable host pair slot, E2EE hot reload over cellular) when this Mac is
//! signed in with `xcloom login`, and the local hub behind a Cloudflare quick tunnel otherwise.
//! If the XCLoom relay refuses the run's room or its upload (401, 402, 403, 413, 429 or 503), the
//! run stops with [`AutoRelayFallback`] and the preview starts again on the local tunnel with a
//! one-line notice. `--tunnel relay` and `--relay-url` never fall back: their errors stop the run.

use super::relay_auth::HOSTED_RELAY_URL;
use crate::output::CliError;

/// Printed when `auto` uses the local tunnel because this Mac is not signed in.
pub(crate) const NOT_SIGNED_IN_NOTICE: &str = "Using local cloudflared tunnel; run 'xcloom login' for 24h relay links and 6-digit in-app pair codes";

/// Relay answers that make an `auto` run fall back to the local tunnel.
pub(crate) const FALLBACK_STATUSES: [u16; 6] = [401, 402, 403, 413, 429, 503];

/// An `auto` run the XCLoom relay refused with `status`: the preview starts again on the local
/// tunnel. Carried as context on the relay's error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AutoRelayFallback {
    pub(crate) status: u16,
}

impl std::fmt::Display for AutoRelayFallback {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", fallback_notice(self.status))
    }
}

/// The transport one run uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TunnelPlan {
    /// Publish through a relay. `fallback` is set only for `auto` on the XCLoom relay.
    Relay { base: String, fallback: bool },
    /// Local hub behind a Cloudflare quick tunnel, with the notice to print (if any).
    Cloudflare { notice: Option<&'static str> },
}

impl TunnelPlan {
    pub(crate) fn relay_base(&self) -> Option<&str> {
        match self {
            Self::Relay { base, .. } => Some(base),
            Self::Cloudflare { .. } => None,
        }
    }

    pub(crate) fn may_fall_back(&self) -> bool {
        matches!(self, Self::Relay { fallback: true, .. })
    }
}

/// Pick the transport from `--tunnel`, `--relay-url` (already trimmed, not yet validated) and
/// whether this Mac holds `xcloom login` credentials for the XCLoom relay. `Err` is the text of an
/// unsupported `--tunnel` value.
pub(crate) fn plan_preview_tunnel(
    tunnel: &str,
    relay_url: Option<&str>,
    signed_in: bool,
) -> Result<TunnelPlan, String> {
    let mode = tunnel.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "" | "auto" | "relay" | "cloudflare") {
        return Err(format!(
            "unsupported --tunnel '{}' (expected auto, relay or cloudflare)",
            tunnel.trim()
        ));
    }
    if let Some(url) = relay_url.map(str::trim).filter(|u| !u.is_empty()) {
        return Ok(TunnelPlan::Relay {
            base: url.to_string(),
            fallback: false,
        });
    }
    Ok(match mode.as_str() {
        "relay" => TunnelPlan::Relay {
            base: HOSTED_RELAY_URL.to_string(),
            fallback: false,
        },
        "cloudflare" => TunnelPlan::Cloudflare { notice: None },
        _ if signed_in => TunnelPlan::Relay {
            base: HOSTED_RELAY_URL.to_string(),
            fallback: true,
        },
        _ => TunnelPlan::Cloudflare {
            notice: Some(NOT_SIGNED_IN_NOTICE),
        },
    })
}

/// The HTTP status of a relay refusal that lets an `auto` run fall back: a
/// [`RelayHttpStatus`](xcloom_core::edge_tunnel::RelayHttpStatus) in `err`'s chain with one of
/// [`FALLBACK_STATUSES`].
pub(crate) fn fallback_status(err: &anyhow::Error) -> Option<u16> {
    err.chain()
        .find_map(|c| c.downcast_ref::<xcloom_core::edge_tunnel::RelayHttpStatus>())
        .map(|r| r.status)
        .filter(|s| FALLBACK_STATUSES.contains(s))
}

/// `err` marked for the local-tunnel retry when `plan` may fall back and the relay refused with
/// a fallback status; otherwise `err` as it is.
pub(crate) fn mark_auto_fallback(plan: &TunnelPlan, err: anyhow::Error) -> anyhow::Error {
    match fallback_status(&err).filter(|_| plan.may_fall_back()) {
        Some(status) => err.context(AutoRelayFallback { status }),
        None => err,
    }
}

/// The notice for an `auto` run that the XCLoom relay refused.
pub(crate) fn fallback_notice(status: u16) -> String {
    let why = match status {
        401 => "did not accept this Mac's login (run 'xcloom login')",
        402 => "needs a plan that covers this preview",
        403 => "refused this account",
        413 => "does not take an app this large",
        429 => "says this month's previews are used up",
        _ => "is unavailable",
    };
    format!(
        "The XCLoom relay {why} (HTTP {status}); using a local cloudflared tunnel instead. Pass --tunnel relay to stop here instead."
    )
}

/// Code of `--relay-url` naming a relay that does not take `xcloom login` credentials, with no
/// `--relay-token`.
pub(crate) const RELAY_TOKEN_REQUIRED: &str = "XCLOOM-PREVIEW-RELAY-TOKEN-REQUIRED";

/// Publishing to `relay_base` found no upload credentials. The XCLoom relay takes the
/// `xcloom login` credentials, so that case is the shared login-required error; any other relay
/// never receives them and needs its own `--relay-token`.
pub(super) fn relay_credentials_missing_error(relay_base: &str) -> anyhow::Error {
    relay_credentials_missing_error_for(
        relay_base,
        super::relay_auth::relay_takes_login_credentials(relay_base),
    )
}

pub(super) fn relay_credentials_missing_error_for(
    relay_base: &str,
    takes_login_credentials: bool,
) -> anyhow::Error {
    // `relay_base` is the user's `--relay-url` and may carry `user:password@`.
    let relay_base = crate::sensitive_args::redact_url_arg(relay_base);
    if takes_login_credentials {
        return xcloom_core::config::LoginRequired::new(format!(
            "publishing a preview to {relay_base} needs XCLoom Cloud credentials"
        ))
        .into();
    }
    CliError::with_facts(
        "usage_error",
        format!(
            "{RELAY_TOKEN_REQUIRED}: {relay_base} is not an XCLoom relay, so `xcloom login` credentials are never sent to it; pass the upload token that relay issued with `--relay-token <TOKEN>`, or use `--tunnel cloudflare`"
        ),
        crate::error_guidance::ErrorFacts {
            next_command: Some(format!(
                "xcloom preview --relay-url {} --relay-token <TOKEN>",
                crate::error_guidance::quote(&relay_base)
            )),
            ..Default::default()
        },
    )
}

#[cfg(test)]
#[path = "tunnel_plan_tests.rs"]
mod tests;
