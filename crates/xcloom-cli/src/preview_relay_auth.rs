//! Shared relay authentication token resolution for `preview`, `ota`, `tunnel`, `dev --device tunnel`,
//! and R-5 room rotation.
//!
//! Cloud bearer tokens (`XCLOOM_TOKEN` / stored `CloudCredentials` from `xcloom login`) are ONLY
//! attached when targeting a trusted XCLoom Cloud relay origin (`https://xcloom.dev`,
//! `https://*.xcloom.dev`, the configured cloud origin, or an explicit `XCLOOM_TRUSTED_RELAY_URL`)
//! so credentials are never leaked to arbitrary third-party relays.

use xcloom_core::config::{env_var_compat, CloudCredentials};

/// The XCLoom Cloud relay that error messages suggest for `--relay-url`. It is an `*.xcloom.dev`
/// origin, so [`is_trusted_xcloom_relay_origin`] sends it the `xcloom login` credentials.
pub(crate) const HOSTED_RELAY_URL: &str = "https://relay.xcloom.dev";

fn canonical_http_origin(raw: &str) -> Option<(String, String, u16)> {
    let parsed = reqwest::Url::parse(raw.trim()).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed
        .host_str()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = parsed.port_or_known_default()?;
    Some((scheme, host, port))
}

pub(crate) fn is_trusted_xcloom_relay_origin(
    relay_url: &str,
    cloud_url: Option<&str>,
    env_cloud_url: Option<&str>,
    env_xcloom_url: Option<&str>,
    env_trusted_relay_url: Option<&str>,
) -> bool {
    let Some(relay_origin) = canonical_http_origin(relay_url) else {
        return false;
    };
    // Official XCLoom Cloud relay hosts (`relay.xcloom.dev` or `*.xcloom.dev` over `https://`).
    if relay_origin.0 == "https"
        && !relay_origin.1.starts_with('.')
        && (relay_origin.1 == "xcloom.dev" || relay_origin.1.ends_with(".xcloom.dev"))
    {
        return true;
    }
    for cand in [cloud_url, env_cloud_url, env_xcloom_url]
        .into_iter()
        .flatten()
    {
        if canonical_http_origin(cand).as_ref() == Some(&relay_origin) {
            return true;
        }
    }
    if let Some(trusted_raw) = env_trusted_relay_url {
        for cand in trusted_raw.split(',') {
            if canonical_http_origin(cand).as_ref() == Some(&relay_origin) {
                return true;
            }
        }
    }
    false
}

/// Resolve the bearer token for relay OTA bundle uploads (`PUT /v1/ota/bundles/...`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_relay_upload_token_with(
    relay_url: &str,
    explicit: Option<&str>,
    env_xcloom_ota_token: Option<&str>,
    env_ota_token: Option<&str>,
    env_xcloom_token: Option<&str>,
    cloud_token: Option<&str>,
    cloud_url: Option<&str>,
    env_cloud_url: Option<&str>,
    env_xcloom_url: Option<&str>,
    env_trusted_relay_url: Option<&str>,
) -> Option<String> {
    if let Some(tok) = [explicit, env_xcloom_ota_token, env_ota_token]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
    {
        return Some(tok.to_string());
    }
    if !is_trusted_xcloom_relay_origin(
        relay_url,
        cloud_url,
        env_cloud_url,
        env_xcloom_url,
        env_trusted_relay_url,
    ) {
        return None;
    }
    [env_xcloom_token, cloud_token]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(String::from)
}

pub(crate) fn resolve_relay_upload_token(
    explicit: Option<&str>,
    relay_url: &str,
) -> Option<String> {
    let env_xcloom_ota = std::env::var("XCLOOM_OTA_UPLOAD_TOKEN").ok();
    let env_ota = std::env::var("OTA_UPLOAD_TOKEN").ok();
    let env_xcloom_tok = env_var_compat("XCLOOM_TOKEN", "VELOX_TOKEN");
    let env_cloud_url = std::env::var("XCLOOM_CLOUD_URL").ok();
    let env_xcloom_url = env_var_compat("XCLOOM_URL", "VELOX_URL");
    let env_trusted_relay = std::env::var("XCLOOM_TRUSTED_RELAY_URL").ok();
    let cloud = saved_cloud_credentials();
    resolve_relay_upload_token_with(
        relay_url,
        explicit,
        env_xcloom_ota.as_deref(),
        env_ota.as_deref(),
        env_xcloom_tok.as_deref(),
        (!cloud.token.trim().is_empty()).then_some(cloud.token.as_str()),
        (!cloud.url.trim().is_empty()).then_some(cloud.url.as_str()),
        env_cloud_url.as_deref(),
        env_xcloom_url.as_deref(),
        env_trusted_relay.as_deref(),
    )
}

/// The saved `xcloom login` credentials. Inside `cargo test` the file is read only when
/// `XCLOOM_CLOUD_CONFIG` names one, so a developer's own login never sends a test preview to the
/// hosted relay; the environment tokens count as usual.
fn saved_cloud_credentials() -> CloudCredentials {
    if xcloom_core::config::is_cargo_test_process()
        && std::env::var_os("XCLOOM_CLOUD_CONFIG").is_none()
    {
        return CloudCredentials::default();
    }
    CloudCredentials::load()
}

/// The first non-empty of `XCLOOM_TOKEN` / `VELOX_TOKEN` and the saved `xcloom login` token.
/// Pure.
pub(crate) fn login_token_from(
    env_token: Option<&str>,
    saved_token: Option<&str>,
) -> Option<String> {
    [env_token, saved_token]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(String::from)
}

/// The `xcloom login` credential: the only one `--tunnel auto` counts as signed in and sends to
/// the XCLoom relay. OTA upload tokens (`--relay-token`, `XCLOOM_OTA_UPLOAD_TOKEN`,
/// `OTA_UPLOAD_TOKEN`) are for the user's own relay and do not count.
pub(crate) fn xcloom_login_token() -> Option<String> {
    let cloud = saved_cloud_credentials();
    login_token_from(
        env_var_compat("XCLOOM_TOKEN", "VELOX_TOKEN").as_deref(),
        Some(cloud.token.as_str()),
    )
}

/// Whether this Mac is signed in with `xcloom login`, so `--tunnel auto` can use the XCLoom relay.
pub(crate) fn hosted_relay_signed_in() -> bool {
    xcloom_login_token().is_some()
}

/// Whether `relay_url` gets the `xcloom login` credentials: [`is_trusted_xcloom_relay_origin`]
/// with the saved Cloud URL and the environment [`resolve_relay_upload_token`] reads.
pub(crate) fn relay_takes_login_credentials(relay_url: &str) -> bool {
    let cloud = saved_cloud_credentials();
    is_trusted_xcloom_relay_origin(
        relay_url,
        (!cloud.url.trim().is_empty()).then_some(cloud.url.as_str()),
        std::env::var("XCLOOM_CLOUD_URL").ok().as_deref(),
        env_var_compat("XCLOOM_URL", "VELOX_URL").as_deref(),
        std::env::var("XCLOOM_TRUSTED_RELAY_URL").ok().as_deref(),
    )
}

/// Resolve the bearer token for edge tunnel room creation & R-5 room rotation (`POST /v1/edge/rooms`).
///
/// Precedence:
/// 1. Explicit token (e.g., saved local-hub `create_room_token` or `--relay-token`).
/// 2. `XCLOOM_EDGE_CREATE_TOKEN` / `EDGE_ROOM_CREATE_TOKEN`.
/// 3. For trusted XCLoom Cloud relay origins only (`https://relay.xcloom.dev`, `*.xcloom.dev`,
///    configured Cloud origin, or `XCLOOM_TRUSTED_RELAY_URL`): `XCLOOM_TOKEN` / `VELOX_TOKEN` or
///    stored `CloudCredentials` (`xcloom login`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_relay_edge_create_token_with(
    relay_url: &str,
    explicit: Option<&str>,
    env_xcloom_edge_token: Option<&str>,
    env_edge_token: Option<&str>,
    env_xcloom_token: Option<&str>,
    cloud_token: Option<&str>,
    cloud_url: Option<&str>,
    env_cloud_url: Option<&str>,
    env_xcloom_url: Option<&str>,
    env_trusted_relay_url: Option<&str>,
) -> Option<String> {
    resolve_relay_upload_token_with(
        relay_url,
        explicit,
        env_xcloom_edge_token,
        env_edge_token,
        env_xcloom_token,
        cloud_token,
        cloud_url,
        env_cloud_url,
        env_xcloom_url,
        env_trusted_relay_url,
    )
}

pub(crate) fn resolve_relay_edge_create_token(
    explicit: Option<&str>,
    relay_url: &str,
) -> Option<String> {
    let env_xcloom_edge = std::env::var("XCLOOM_EDGE_CREATE_TOKEN").ok();
    let env_edge = std::env::var("EDGE_ROOM_CREATE_TOKEN").ok();
    let env_xcloom_tok = env_var_compat("XCLOOM_TOKEN", "VELOX_TOKEN");
    let env_cloud_url = std::env::var("XCLOOM_CLOUD_URL").ok();
    let env_xcloom_url = env_var_compat("XCLOOM_URL", "VELOX_URL");
    let env_trusted_relay = std::env::var("XCLOOM_TRUSTED_RELAY_URL").ok();
    let cloud = saved_cloud_credentials();
    resolve_relay_edge_create_token_with(
        relay_url,
        explicit,
        env_xcloom_edge.as_deref(),
        env_edge.as_deref(),
        env_xcloom_tok.as_deref(),
        (!cloud.token.trim().is_empty()).then_some(cloud.token.as_str()),
        (!cloud.url.trim().is_empty()).then_some(cloud.url.as_str()),
        env_cloud_url.as_deref(),
        env_xcloom_url.as_deref(),
        env_trusted_relay.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_create_token_falls_back_to_cloud_token_only_for_trusted_origins() {
        // Trusted official relay falls back to stored CloudCredentials token when no env override.
        assert_eq!(
            resolve_relay_edge_create_token_with(
                "https://relay.xcloom.dev",
                None,
                None,
                None,
                None,
                Some("xcloom_tok_stored_login"),
                Some("https://cloud.xcloom.dev"),
                None,
                None,
                None,
            )
            .as_deref(),
            Some("xcloom_tok_stored_login")
        );

        // XCLOOM_TOKEN beats stored CloudCredentials on trusted origins.
        assert_eq!(
            resolve_relay_edge_create_token_with(
                "https://relay.xcloom.dev",
                None,
                None,
                None,
                Some("xcloom_tok_env"),
                Some("xcloom_tok_stored_login"),
                Some("https://cloud.xcloom.dev"),
                None,
                None,
                None,
            )
            .as_deref(),
            Some("xcloom_tok_env")
        );

        // Explicit local-hub or --relay-token beats XCLOOM_EDGE_CREATE_TOKEN and Cloud token.
        assert_eq!(
            resolve_relay_edge_create_token_with(
                "https://relay.xcloom.dev",
                Some("local_hub_secret"),
                Some("edge_env_tok"),
                Some("legacy_edge_tok"),
                Some("xcloom_tok_env"),
                Some("xcloom_tok_stored_login"),
                None,
                None,
                None,
                None,
            )
            .as_deref(),
            Some("local_hub_secret")
        );

        // XCLOOM_EDGE_CREATE_TOKEN works on self-hosted/untrusted origins without leaking Cloud token.
        assert_eq!(
            resolve_relay_edge_create_token_with(
                "https://self-hosted.example.com",
                None,
                Some("edge_env_tok"),
                None,
                Some("xcloom_tok_env"),
                Some("xcloom_tok_stored_login"),
                None,
                None,
                None,
                None,
            )
            .as_deref(),
            Some("edge_env_tok")
        );

        // Untrusted third-party origin NEVER receives XCLOOM_TOKEN or stored CloudCredentials.
        assert_eq!(
            resolve_relay_edge_create_token_with(
                "https://evil-relay.example.com",
                None,
                None,
                None,
                Some("xcloom_tok_env"),
                Some("xcloom_tok_stored_login"),
                Some("https://cloud.xcloom.dev"),
                None,
                None,
                None,
            ),
            None
        );

        // Explicit XCLOOM_TRUSTED_RELAY_URL allows staging/local loopback test relays cleanly.
        assert_eq!(
            resolve_relay_edge_create_token_with(
                "http://127.0.0.1:8787",
                None,
                None,
                None,
                None,
                Some("xcloom_tok_staging"),
                None,
                None,
                None,
                Some("http://127.0.0.1:8787"),
            )
            .as_deref(),
            Some("xcloom_tok_staging")
        );
    }
}
