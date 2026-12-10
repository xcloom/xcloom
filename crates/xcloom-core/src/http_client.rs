//! Outbound `reqwest` clients that load the platform root certificates once, at the first TLS
//! handshake of the process.
//!
//! `reqwest::ClientBuilder::build` with `rustls-tls-native-roots` reads the whole platform trust
//! store on every call. On macOS that is `SecTrustSettingsCopyCertificates` (an XPC round trip
//! to `trustd` plus trust-settings plist parsing, slower still when the executable's directory
//! holds many files); on Linux it reads every file under the CA directory. The server builds clients per request (email, R2 deletes, OAuth,
//! Turnstile, JWKS) and one per `Store::open`, the CLI one per command step and the MCP server
//! one per tool call, and the CAS one per `S3Client` and Direct-CAS session. Most of those
//! clients, and every test that opens a store or a CLI command, never make an HTTPS request.
//!
//! [`builder`] hands reqwest one process-wide rustls `ClientConfig` whose certificate verifier is
//! rustls's own [`WebPkiServerVerifier`] (the verifier `with_root_certificates` installs, which is
//! what reqwest uses), built from the platform roots on the first certificate it has to check.
//! Building a client costs no trust-store read; the first handshake pays the load once. The
//! roots kept are the ones reqwest keeps (certificates `rustls` cannot parse are skipped), the
//! protocol versions and ALPN list are reqwest's defaults, and an empty or unreadable trust
//! store fails every handshake. Trust-store changes take effect at the next process start.
//!
//! Because TLS settings live in that shared config, TLS options set on the returned builder
//! (`add_root_certificate`, `min_tls_version`, `http1_only`'s ALPN, `danger_*`) are ignored.
//! Code that needs its own TLS settings starts from `reqwest::Client::builder()` instead.

use anyhow::{bail, Context, Result as AnyResult};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};

/// Return a `reqwest::ClientBuilder` whose TLS verifies servers against the platform root
/// certificates, loaded once per process at the first handshake.
pub fn builder() -> reqwest::ClientBuilder {
    static CONFIG: OnceLock<rustls::ClientConfig> = OnceLock::new();
    let config = CONFIG.get_or_init(|| {
        let provider = crypto_provider();
        client_config(
            Arc::new(LazyRootsVerifier::new(
                provider.clone(),
                load_platform_roots,
            )),
            provider,
        )
    });
    let b = reqwest::Client::builder().use_preconfigured_tls(config.clone());
    // Under `cargo test`, skip per-build macOS `SCDynamicStoreCopyProxies` IPC to `configd`.
    // Unit tests talk only to loopback servers and must not serialize on host proxy lookups
    // (or route loopback traffic through an ambient developer shell proxy).
    if crate::config::is_cargo_test_process() {
        b.no_proxy()
    } else {
        b
    }
}

/// Builder for clients that only speak plain HTTP to loopback (local servers, unit tests): skips
/// the trust-store load and the system proxy lookup, both of which are per-build IPC on macOS.
/// A client built from it cannot verify any TLS server.
pub fn loopback_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
}

/// [`loopback_builder`] with default settings.
///
/// Shares one process-wide `reqwest::Client` (`Arc`-backed) so callers do not rebuild a new
/// rustls config and hyper pool on every request or unit test.
pub fn loopback_client() -> reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            loopback_builder()
                .pool_max_idle_per_host(4)
                .build()
                .expect("a client without TLS roots or proxies always builds")
        })
        .clone()
}

/// Outbound HTTP client that refuses redirects (so auth headers never cross origins), uses
/// `TCP_NODELAY`, a 10 s connect timeout, and `timeout` overall. Shares a process-wide client for
/// the common 10 s timeout.
pub fn no_redirect_client(timeout: Duration) -> AnyResult<reqwest::Client> {
    if timeout == Duration::from_secs(10) {
        static CLIENT_10S: OnceLock<std::result::Result<reqwest::Client, String>> = OnceLock::new();
        let res = CLIENT_10S.get_or_init(|| {
            builder()
                .redirect(reqwest::redirect::Policy::none())
                .tcp_nodelay(true)
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|e| e.to_string())
        });
        return match res {
            Ok(c) => Ok(c.clone()),
            Err(msg) => bail!("building no-redirect HTTP client: {msg}"),
        };
    }
    builder()
        .redirect(reqwest::redirect::Policy::none())
        .tcp_nodelay(true)
        .connect_timeout(Duration::from_secs(10))
        .timeout(timeout)
        .build()
        .context("building no-redirect HTTP client")
}

/// Read at most `limit` bytes of a response body and decode it as JSON; larger bodies fail
/// instead of growing memory without bound.
pub async fn read_json_capped<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
    limit: usize,
    what: &str,
) -> AnyResult<T> {
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        bail!("{what} response is larger than {limit} bytes");
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("reading {what} response"))?
    {
        if body.len() + chunk.len() > limit {
            bail!("{what} response is larger than {limit} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).with_context(|| format!("decoding {what} response"))
}

/// Read at most `limit` bytes of an HTTP error response body as lossy UTF-8 text so an oversized
/// error body from a misbehaving server cannot exhaust memory.
pub async fn read_error_text_capped(mut resp: reqwest::Response, limit: usize) -> String {
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = limit.saturating_sub(body.len());
        if room == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if body.len() >= limit {
            break;
        }
    }
    String::from_utf8_lossy(&body).into_owned()
}

/// The provider reqwest itself picks: an installed process default, else `ring`.
fn crypto_provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()))
}

/// reqwest's default rustls settings (all protocol versions, SNI on, ALPN `h2` then
/// `http/1.1`) around `verifier`.
fn client_config(
    verifier: Arc<LazyRootsVerifier>,
    provider: Arc<CryptoProvider>,
) -> rustls::ClientConfig {
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(rustls::ALL_VERSIONS)
        .expect("rustls's provider supports rustls's own protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

fn load_platform_roots() -> Vec<CertificateDer<'static>> {
    // Like reqwest's own loader, read errors for single entries are skipped; an empty result
    // makes every handshake fail with the error below.
    rustls_native_certs::load_native_certs().certs
}

/// Keep the DER certificates `rustls` can use as trust anchors. Platform stores carry a few that
/// fail to parse; reqwest skips those during its own load, and so does this.
fn usable_roots(certs: Vec<CertificateDer<'static>>) -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.add_parsable_certificates(certs);
    store
}

/// A [`WebPkiServerVerifier`] over roots that `load` returns, created on first use.
///
/// Signature checks do not involve roots, so they use the provider's algorithms directly, as
/// `WebPkiServerVerifier` does.
#[derive(Debug)]
struct LazyRootsVerifier {
    provider: Arc<CryptoProvider>,
    load: fn() -> Vec<CertificateDer<'static>>,
    webpki: OnceLock<Result<Arc<WebPkiServerVerifier>, String>>,
}

impl LazyRootsVerifier {
    fn new(provider: Arc<CryptoProvider>, load: fn() -> Vec<CertificateDer<'static>>) -> Self {
        Self {
            provider,
            load,
            webpki: OnceLock::new(),
        }
    }

    fn webpki(&self) -> Result<&WebPkiServerVerifier, rustls::Error> {
        self.webpki
            .get_or_init(|| {
                let roots = usable_roots((self.load)());
                if roots.is_empty() {
                    return Err(
                        "no usable certificate in the platform root store; cannot verify TLS servers"
                            .to_string(),
                    );
                }
                WebPkiServerVerifier::builder_with_provider(Arc::new(roots), self.provider.clone())
                    .build()
                    .map_err(|err| format!("platform root store: {err}"))
            })
            .as_deref()
            .map_err(|msg| rustls::Error::General(msg.clone()))
    }
}

impl ServerCertVerifier for LazyRootsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.webpki()?.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests;
