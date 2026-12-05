use super::*;
use rustls::pki_types::pem::PemObject;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

/// ISRG Root X1, a public root CA certificate (no key material), as a well-formed trust anchor.
const ISRG_ROOT_X1_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw\n\
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh\n\
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4\n\
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu\n\
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY\n\
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc\n\
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+\n\
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U\n\
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW\n\
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH\n\
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC\n\
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv\n\
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn\n\
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn\n\
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw\n\
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI\n\
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV\n\
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq\n\
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL\n\
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ\n\
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK\n\
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5\n\
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur\n\
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC\n\
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc\n\
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq\n\
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA\n\
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d\n\
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=\n\
-----END CERTIFICATE-----\n";

/// A test root CA and a leaf for `xcloom.test` that it signed, both valid from 2026-11-30 to
/// 2126-11-06. Public certificates only; the keys were discarded after signing.
const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBgzCCASigAwIBAgIUfMMVoHTIo2C6AZAEX/3W/JgPn48wCgYIKoZIzj0EAwIw\n\
HjEcMBoGA1UEAwwTWENMb29tIFRlc3QgUm9vdCBDQTAgFw0yNjExMzAyMjM4NTRa\n\
GA8yMTI2MTEwNjIyMzg1NFowHjEcMBoGA1UEAwwTWENMb29tIFRlc3QgUm9vdCBD\n\
QTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMzWXxWC/xIOgI729RLgnkwevzdY\n\
0u9jONSLMHMf/XJdUlB0M2edI5lDreyXWp8PsVrLVNq5hdfYJr5LS0/tXjajQjBA\n\
MB0GA1UdDgQWBBRh7wlhV+KgHvEZPHnaFWTzbTwqfTAPBgNVHRMBAf8EBTADAQH/\n\
MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNJADBGAiEA5nl8awIWQZ4w9c+d\n\
rUXtLfmC11lerY7Mb6zwWJVtYewCIQDTXS7maBX/nnwhA6c4uwcTEssgbdqRe25E\n\
DUGtake/TQ==\n\
-----END CERTIFICATE-----\n";
const TEST_LEAF_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBhTCCASugAwIBAgIUJhL44ZjbrhlFPcU2JwH731m15QMwCgYIKoZIzj0EAwIw\n\
HjEcMBoGA1UEAwwTWENMb29tIFRlc3QgUm9vdCBDQTAgFw0yNjExMzAyMjM4NTRa\n\
GA8yMTI2MTEwNjIyMzg1NFowFjEUMBIGA1UEAwwLeGNsb29tLnRlc3QwWTATBgcq\n\
hkjOPQIBBggqhkjOPQMBBwNCAARojdh+C8hkPtauFruXYFKsc1VG1WWAeFVEDPsh\n\
Gud9cwCkgEJbzbjErhrbc9oP+Rn5So1AomVqXKndso2uxC7no00wSzAMBgNVHRMB\n\
Af8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAWBgNV\n\
HREEDzANggt4Y2xvb20udGVzdDAKBggqhkjOPQQDAgNIADBFAiEA07gs4Rjv5DUk\n\
NoI3WAIOF3cylVWwJ/IgXWnp62GdkngCIDXeIUOQVRd+j2fxv0GIm+6/voZn5MsE\n\
giba6U6IL4BC\n\
-----END CERTIFICATE-----\n";

fn der(pem: &str) -> CertificateDer<'static> {
    CertificateDer::from_pem_slice(pem.as_bytes()).expect("fixture PEM")
}

fn test_ca() -> Vec<CertificateDer<'static>> {
    vec![der(TEST_CA_PEM)]
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn verify_leaf_at(
    verifier: &LazyRootsVerifier,
    name: &str,
    secs: u64,
) -> Result<ServerCertVerified, rustls::Error> {
    verifier.verify_server_cert(
        &der(TEST_LEAF_PEM),
        &[],
        &ServerName::try_from(name.to_string()).expect("DNS name"),
        &[],
        UnixTime::since_unix_epoch(Duration::from_secs(secs)),
    )
}

/// 2027-01-01T00:00:00Z, inside the fixtures' validity.
const JAN_2027: u64 = 1_798_761_600;

#[test]
fn building_clients_does_not_read_the_trust_store_until_the_first_verification() {
    static LOADS: AtomicUsize = AtomicUsize::new(0);
    fn counted_test_ca() -> Vec<CertificateDer<'static>> {
        LOADS.fetch_add(1, SeqCst);
        test_ca()
    }
    let verifier = Arc::new(LazyRootsVerifier::new(provider(), counted_test_ca));
    let config = client_config(verifier.clone(), provider());
    assert_eq!(
        config.alpn_protocols,
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    for _ in 0..3 {
        reqwest::Client::builder()
            .no_proxy()
            .use_preconfigured_tls(config.clone())
            .build()
            .expect("reqwest takes the shared rustls config");
    }
    assert_eq!(
        LOADS.load(SeqCst),
        0,
        "building clients must not load roots"
    );

    verify_leaf_at(&verifier, "xcloom.test", JAN_2027).expect("leaf chains to the loaded root");
    verify_leaf_at(&verifier, "xcloom.test", JAN_2027).expect("second verification");
    assert_eq!(
        LOADS.load(SeqCst),
        1,
        "the store is read once, at the first verification"
    );
}

#[test]
fn the_shared_builder_builds_clients_reqwest_accepts() {
    // `use_preconfigured_tls` drops a config from a different rustls version without an error;
    // `build()` then fails with "Unknown TLS backend", so this pins the version match.
    builder().build().expect("default client");
    builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("client with options");
}

#[test]
fn lazily_loaded_roots_verify_as_strictly_as_webpki() {
    let verifier = LazyRootsVerifier::new(provider(), test_ca);
    verify_leaf_at(&verifier, "xcloom.test", JAN_2027).expect("valid chain and name");

    let err = verify_leaf_at(&verifier, "other.test", JAN_2027).unwrap_err();
    assert!(format!("{err:?}").contains("NotValidForName"), "{err:?}");
    // 2127-01-01, after both certificates expired.
    let err = verify_leaf_at(&verifier, "xcloom.test", 4_954_435_200).unwrap_err();
    assert!(format!("{err:?}").contains("Expired"), "{err:?}");

    fn isrg_only() -> Vec<CertificateDer<'static>> {
        vec![der(ISRG_ROOT_X1_PEM)]
    }
    let other_roots = LazyRootsVerifier::new(provider(), isrg_only);
    let err = verify_leaf_at(&other_roots, "xcloom.test", JAN_2027).unwrap_err();
    assert!(format!("{err:?}").contains("UnknownIssuer"), "{err:?}");
}

#[test]
fn an_empty_or_unparsable_trust_store_fails_every_handshake_but_not_the_build() {
    fn empty() -> Vec<CertificateDer<'static>> {
        Vec::new()
    }
    fn garbage() -> Vec<CertificateDer<'static>> {
        vec![CertificateDer::from(b"not a certificate".to_vec())]
    }
    for load in [empty as fn() -> Vec<CertificateDer<'static>>, garbage] {
        let verifier = Arc::new(LazyRootsVerifier::new(provider(), load));
        reqwest::Client::builder()
            .no_proxy()
            .use_preconfigured_tls(client_config(verifier.clone(), provider()))
            .build()
            .expect("the build does not look at roots");
        for _ in 0..2 {
            let err = verify_leaf_at(&verifier, "xcloom.test", JAN_2027).unwrap_err();
            assert!(
                matches!(&err, rustls::Error::General(m) if m.contains("no usable certificate in the platform root store")),
                "{err:?}"
            );
        }
    }
}

#[test]
fn unparsable_platform_roots_are_dropped() {
    let good = der(ISRG_ROOT_X1_PEM);
    let truncated = CertificateDer::from(good.as_ref()[..good.len() / 2].to_vec());
    let garbage = CertificateDer::from(b"not a certificate".to_vec());

    let store = usable_roots(vec![garbage, good, truncated]);
    assert_eq!(store.len(), 1, "only the well-formed root survives");
}
