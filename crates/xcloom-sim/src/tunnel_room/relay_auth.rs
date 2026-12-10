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
pub const HOSTED_RELAY_URL: &str = "https://relay.xcloom.dev";

/// Inputs for pure relay-token resolution (grouped to avoid long positional parameter lists).
#[derive(Clone, Copy, Default)]
pub struct RelayTokenSources<'a> {
    pub explicit: Option<&'a str>,
    pub env_primary: Option<&'a str>,
    pub env_legacy: Option<&'a str>,
    pub env_xcloom_token: Option<&'a str>,
    pub cloud_token: Option<&'a str>,
    pub cloud_url: Option<&'a str>,
    pub env_cloud_url: Option<&'a str>,
    pub env_xcloom_url: Option<&'a str>,
    pub env_trusted_relay_url: Option<&'a str>,
}

impl std::fmt::Debug for RelayTokenSources<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |opt: Option<&str>| opt.map(|_| "[REDACTED]");
        f.debug_struct("RelayTokenSources")
            .field("explicit", &redact(self.explicit))
            .field("env_primary", &redact(self.env_primary))
            .field("env_legacy", &redact(self.env_legacy))
            .field("env_xcloom_token", &redact(self.env_xcloom_token))
            .field("cloud_token", &redact(self.cloud_token))
            .field("cloud_url", &self.cloud_url)
            .field("env_cloud_url", &self.env_cloud_url)
            .field("env_xcloom_url", &self.env_xcloom_url)
            .field("env_trusted_relay_url", &self.env_trusted_relay_url)
            .finish()
    }
}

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

pub fn is_trusted_xcloom_relay_origin(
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

/// Resolve the bearer token for relay OTA bundle uploads or edge room creation from explicit
/// inputs without touching process environment variables.
pub fn resolve_relay_token_from(relay_url: &str, src: &RelayTokenSources<'_>) -> Option<String> {
    if let Some(tok) = [src.explicit, src.env_primary, src.env_legacy]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
    {
        return Some(tok.to_string());
    }
    if !is_trusted_xcloom_relay_origin(
        relay_url,
        src.cloud_url,
        src.env_cloud_url,
        src.env_xcloom_url,
        src.env_trusted_relay_url,
    ) {
        return None;
    }
    [src.env_xcloom_token, src.cloud_token]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty())
        .map(String::from)
}

pub fn resolve_relay_upload_token(explicit: Option<&str>, relay_url: &str) -> Option<String> {
    let env_xcloom_ota = std::env::var("XCLOOM_OTA_UPLOAD_TOKEN").ok();
    let env_ota = std::env::var("OTA_UPLOAD_TOKEN").ok();
    let env_xcloom_tok = env_var_compat("XCLOOM_TOKEN", "VELOX_TOKEN");
    let env_cloud_url = std::env::var("XCLOOM_CLOUD_URL").ok();
    let env_xcloom_url = env_var_compat("XCLOOM_URL", "VELOX_URL");
    let env_trusted_relay = std::env::var("XCLOOM_TRUSTED_RELAY_URL").ok();
    let cloud = saved_cloud_credentials();
    resolve_relay_token_from(
        relay_url,
        &RelayTokenSources {
            explicit,
            env_primary: env_xcloom_ota.as_deref(),
            env_legacy: env_ota.as_deref(),
            env_xcloom_token: env_xcloom_tok.as_deref(),
            cloud_token: (!cloud.token.trim().is_empty()).then_some(cloud.token.as_str()),
            cloud_url: (!cloud.url.trim().is_empty()).then_some(cloud.url.as_str()),
            env_cloud_url: env_cloud_url.as_deref(),
            env_xcloom_url: env_xcloom_url.as_deref(),
            env_trusted_relay_url: env_trusted_relay.as_deref(),
        },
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
pub fn login_token_from(env_token: Option<&str>, saved_token: Option<&str>) -> Option<String> {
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
pub fn xcloom_login_token() -> Option<String> {
    let cloud = saved_cloud_credentials();
    login_token_from(
        env_var_compat("XCLOOM_TOKEN", "VELOX_TOKEN").as_deref(),
        Some(cloud.token.as_str()),
    )
}

/// Whether this Mac is signed in with `xcloom login`, so `--tunnel auto` can use the XCLoom relay.
pub fn hosted_relay_signed_in() -> bool {
    xcloom_login_token().is_some()
}

/// Whether `relay_url` gets the `xcloom login` credentials: [`is_trusted_xcloom_relay_origin`]
/// with the saved Cloud URL and the environment [`resolve_relay_upload_token`] reads.
pub fn relay_takes_login_credentials(relay_url: &str) -> bool {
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
pub fn resolve_relay_edge_create_token(explicit: Option<&str>, relay_url: &str) -> Option<String> {
    let env_xcloom_edge = std::env::var("XCLOOM_EDGE_CREATE_TOKEN").ok();
    let env_edge = std::env::var("EDGE_ROOM_CREATE_TOKEN").ok();
    let env_xcloom_tok = env_var_compat("XCLOOM_TOKEN", "VELOX_TOKEN");
    let env_cloud_url = std::env::var("XCLOOM_CLOUD_URL").ok();
    let env_xcloom_url = env_var_compat("XCLOOM_URL", "VELOX_URL");
    let env_trusted_relay = std::env::var("XCLOOM_TRUSTED_RELAY_URL").ok();
    let cloud = saved_cloud_credentials();
    resolve_relay_token_from(
        relay_url,
        &RelayTokenSources {
            explicit,
            env_primary: env_xcloom_edge.as_deref(),
            env_legacy: env_edge.as_deref(),
            env_xcloom_token: env_xcloom_tok.as_deref(),
            cloud_token: (!cloud.token.trim().is_empty()).then_some(cloud.token.as_str()),
            cloud_url: (!cloud.url.trim().is_empty()).then_some(cloud.url.as_str()),
            env_cloud_url: env_cloud_url.as_deref(),
            env_xcloom_url: env_xcloom_url.as_deref(),
            env_trusted_relay_url: env_trusted_relay.as_deref(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_token_sources_debug_redacts_all_secret_fields() {
        let src = RelayTokenSources {
            explicit: Some("tok_explicit_secret"),
            env_primary: Some("tok_primary_secret"),
            env_legacy: Some("tok_legacy_secret"),
            env_xcloom_token: Some("tok_xcloom_secret"),
            cloud_token: Some("tok_cloud_secret"),
            cloud_url: Some("https://cloud.xcloom.dev"),
            env_cloud_url: None,
            env_xcloom_url: None,
            env_trusted_relay_url: None,
        };
        let dbg = format!("{src:?}");
        for secret in [
            "tok_explicit_secret",
            "tok_primary_secret",
            "tok_legacy_secret",
            "tok_xcloom_secret",
            "tok_cloud_secret",
        ] {
            assert!(!dbg.contains(secret), "Debug leaked {secret}: {dbg}");
        }
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        assert!(dbg.contains("https://cloud.xcloom.dev"), "{dbg}");
    }

    #[test]
    fn edge_create_token_falls_back_to_cloud_token_only_for_trusted_origins() {
        // Trusted official relay falls back to stored CloudCredentials token when no env override.
        assert_eq!(
            resolve_relay_token_from(
                "https://relay.xcloom.dev",
                &RelayTokenSources {
                    cloud_token: Some("xcloom_tok_stored_login"),
                    cloud_url: Some("https://cloud.xcloom.dev"),
                    ..Default::default()
                },
            )
            .as_deref(),
            Some("xcloom_tok_stored_login")
        );

        // XCLOOM_TOKEN beats stored CloudCredentials on trusted origins.
        assert_eq!(
            resolve_relay_token_from(
                "https://relay.xcloom.dev",
                &RelayTokenSources {
                    env_xcloom_token: Some("xcloom_tok_env"),
                    cloud_token: Some("xcloom_tok_stored_login"),
                    cloud_url: Some("https://cloud.xcloom.dev"),
                    ..Default::default()
                },
            )
            .as_deref(),
            Some("xcloom_tok_env")
        );

        // Explicit local-hub or --relay-token beats XCLOOM_EDGE_CREATE_TOKEN and Cloud token.
        assert_eq!(
            resolve_relay_token_from(
                "https://relay.xcloom.dev",
                &RelayTokenSources {
                    explicit: Some("local_hub_secret"),
                    env_primary: Some("edge_env_tok"),
                    env_legacy: Some("legacy_edge_tok"),
                    env_xcloom_token: Some("xcloom_tok_env"),
                    cloud_token: Some("xcloom_tok_stored_login"),
                    ..Default::default()
                },
            )
            .as_deref(),
            Some("local_hub_secret")
        );

        // XCLOOM_EDGE_CREATE_TOKEN works on self-hosted/untrusted origins without leaking Cloud token.
        assert_eq!(
            resolve_relay_token_from(
                "https://self-hosted.example.com",
                &RelayTokenSources {
                    env_primary: Some("edge_env_tok"),
                    env_xcloom_token: Some("xcloom_tok_env"),
                    cloud_token: Some("xcloom_tok_stored_login"),
                    ..Default::default()
                },
            )
            .as_deref(),
            Some("edge_env_tok")
        );

        // Untrusted third-party origin NEVER receives XCLOOM_TOKEN or stored CloudCredentials.
        assert_eq!(
            resolve_relay_token_from(
                "https://evil-relay.example.com",
                &RelayTokenSources {
                    env_xcloom_token: Some("xcloom_tok_env"),
                    cloud_token: Some("xcloom_tok_stored_login"),
                    cloud_url: Some("https://cloud.xcloom.dev"),
                    ..Default::default()
                },
            ),
            None
        );

        // Explicit XCLOOM_TRUSTED_RELAY_URL allows staging/local loopback test relays cleanly.
        assert_eq!(
            resolve_relay_token_from(
                "http://127.0.0.1:8787",
                &RelayTokenSources {
                    cloud_token: Some("xcloom_tok_staging"),
                    env_trusted_relay_url: Some("http://127.0.0.1:8787"),
                    ..Default::default()
                },
            )
            .as_deref(),
            Some("xcloom_tok_staging")
        );
    }
}
