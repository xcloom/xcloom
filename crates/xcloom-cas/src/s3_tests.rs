use super::*;
use chrono::TimeZone;
use hmac::{Hmac, KeyInit, Mac};
use proptest::prelude::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type HmacSha256 = Hmac<Sha256>;

fn at(y: i32, mo: u32, d: u32, h: u32) -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(y, mo, d, h, 0, 0).unwrap()
}

fn authorization(headers: &[(String, String)]) -> &str {
    headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .map(|(_, v)| v.as_str())
        .expect("authorization header")
}

#[test]
fn s3_client_parses_endpoint_prefix_and_signs_date_scoped_headers() {
    let cli = S3Client::new(S3Config {
        endpoint: "http://127.0.0.1:1925/s3-prefix/".into(),
        region: "us-east-1".into(),
        bucket: "xcloom-slot-test".into(),
        access_key: "ak".into(),
        secret_key: "sk-secret".into(),
    })
    .unwrap();
    assert_eq!(cli.bucket(), "xcloom-slot-test");
    assert_eq!(cli.path_prefix, "/s3-prefix");
    assert_eq!(cli.base_url, "http://127.0.0.1:1925");

    let sign = |t: chrono::DateTime<Utc>| {
        cli.sign_headers_at(
            "PUT",
            "/s3-prefix/xcloom-slot-test/cas/ab",
            &[],
            "deadbeef",
            SystemTime::from(t),
        )
        .unwrap()
    };
    let day1 = sign(at(2026, 11, 18, 0));
    assert_eq!(day1, sign(at(2026, 11, 18, 0)));
    assert_ne!(day1, sign(at(2026, 11, 19, 0)));

    let mut names: Vec<&str> = day1.iter().map(|(k, _)| k.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["authorization", "x-amz-content-sha256", "x-amz-date"]
    );
    assert!(day1.contains(&("x-amz-content-sha256".to_string(), "deadbeef".to_string())));
    assert!(day1.contains(&("x-amz-date".to_string(), "20261118T000000Z".to_string())));
    assert!(authorization(&day1).starts_with(
        "AWS4-HMAC-SHA256 Credential=ak/20261118/us-east-1/s3/aws4_request, \
         SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
    ));
}

/// `(method, path_and_query, extra signed headers, payload hash, SignedHeaders, signature)`.
type HeaderAuthCase<'a> = (
    &'a str,
    &'a str,
    &'a [(&'a str, &'a str)],
    &'a str,
    &'a str,
    &'a str,
);

fn aws_example_client() -> S3Client {
    S3Client::new(S3Config {
        endpoint: "https://examplebucket.s3.amazonaws.com".into(),
        region: "us-east-1".into(),
        bucket: "examplebucket".into(),
        access_key: "AKIAIOSFODNN7EXAMPLE".into(),
        secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
    })
    .unwrap()
}

/// The header-auth examples in the Amazon S3 API reference ("Signature Calculations for the
/// Authorization Header: Transferring Payload in a Single Chunk"), signed at
/// 2013-05-24T00:00:00Z.
#[test]
fn sigv4_header_auth_matches_aws_s3_documented_examples() {
    let cli = aws_example_client();
    let t = SystemTime::from(at(2013, 5, 24, 0));
    let put_hash = "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072";
    assert_eq!(
        hex::encode(Sha256::digest(b"Welcome to Amazon S3.")),
        put_hash
    );
    let cases: [HeaderAuthCase; 4] = [
        (
            "GET",
            "/test.txt",
            &[("range", "bytes=0-9")],
            EMPTY_PAYLOAD_SHA256,
            "host;range;x-amz-content-sha256;x-amz-date",
            "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
        ),
        (
            "PUT",
            "/test%24file.text",
            &[
                ("date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ],
            put_hash,
            "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class",
            "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
        ),
        (
            "GET",
            "/?lifecycle",
            &[],
            EMPTY_PAYLOAD_SHA256,
            "host;x-amz-content-sha256;x-amz-date",
            "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
        ),
        (
            "GET",
            "/?max-keys=2&prefix=J",
            &[],
            EMPTY_PAYLOAD_SHA256,
            "host;x-amz-content-sha256;x-amz-date",
            "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
        ),
    ];
    for (method, path, headers, payload_hash, signed, signature) in cases {
        let out = cli
            .sign_headers_at(method, path, headers, payload_hash, t)
            .unwrap();
        assert_eq!(
            authorization(&out),
            format!(
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
                 SignedHeaders={signed}, Signature={signature}"
            ),
            "{method} {path}"
        );
    }
}

/// The presigned-URL example in the Amazon S3 API reference ("Authenticating Requests: Using
/// Query Parameters"): `GET /test.txt`, 86400 s, signed at 2013-05-24T00:00:00Z.
#[test]
fn sigv4_presign_matches_aws_s3_documented_example() {
    let url = aws_example_client()
        .presign_path_at("GET", "/test.txt", 86_400, &[], &[], at(2013, 5, 24, 0))
        .unwrap();
    assert_eq!(
        url,
        "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256\
         &X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request\
         &X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\
         &X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
    );
}

/// Signatures recorded from the hand-rolled SigV4 signer this crate used before `aws-sigv4`
/// (commit b74d9eaa), for the request shapes the client sends: path-style with an endpoint
/// path prefix, region `auto`, reserved and non-ASCII key bytes, and a listing query. The listing
/// signature was re-derived when its example prefix was renamed, with an independent SigV4
/// implementation (Python `hashlib`/`hmac`) that reproduces every other recorded value here.
#[test]
fn sigv4_signatures_match_previous_hand_rolled_signer() {
    let cli = S3Client::new(S3Config {
        endpoint: "http://127.0.0.1:9000/s3-prefix/".into(),
        region: "auto".into(),
        bucket: "xcloom-r2".into(),
        access_key: "ak_test".into(),
        secret_key: "sk_test/+=".into(),
    })
    .unwrap();
    let now = at(2026, 11, 28, 12);
    let t = SystemTime::from(now);
    let hello = hex::encode(Sha256::digest(b"hello"));
    let get_uri = cli.object_uri("previews/my app+1.ipa");
    assert_eq!(get_uri, "/s3-prefix/xcloom-r2/previews/my%20app%2B1.ipa");
    let put_uri = cli.object_uri("cas/ab/\u{fc} key");
    assert_eq!(put_uri, "/s3-prefix/xcloom-r2/cas/ab/%C3%BC%20key");
    let list_query = encode_query(
        [
            ("list-type", "2"),
            ("prefix", "snapshots/db 1/"),
            ("delimiter", "/"),
            ("continuation-token", "1/a+b=c"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string())),
    );
    assert_eq!(
        list_query,
        "continuation-token=1%2Fa%2Bb%3Dc&delimiter=%2F&list-type=2&prefix=snapshots%2Fdb%201%2F"
    );
    let header_cases = [
        (
            "GET",
            get_uri.clone(),
            EMPTY_PAYLOAD_SHA256,
            "71d5abd08ced0ff3762c738e04b17f9d44cf531ff13634a8ff18df08f2e9c72b",
        ),
        (
            "PUT",
            put_uri,
            hello.as_str(),
            "f02e88766a5d87107b0662c4109e403418742ad15a846d1f1e734e8abe311fc1",
        ),
        (
            "HEAD",
            get_uri,
            EMPTY_PAYLOAD_SHA256,
            "c29783c01f22e9efa3a6b8416e1cf30c143152fab7eb36628084918c8cce96b8",
        ),
        (
            "GET",
            format!("/s3-prefix/xcloom-r2?{list_query}"),
            EMPTY_PAYLOAD_SHA256,
            "d9ece3b27b878178df60973296a59053db7bb6bcb47812c79abc715b507c2a15",
        ),
        (
            "PUT",
            "/s3-prefix/xcloom-r2".to_string(),
            EMPTY_PAYLOAD_SHA256,
            "9f264f72efcb445ff4cb053e6a23923530a7a8fc7b37056f84baad1e998438e7",
        ),
    ];
    for (method, path, payload_hash, signature) in header_cases {
        let out = cli
            .sign_headers_at(method, &path, &[], payload_hash, t)
            .unwrap();
        assert_eq!(
            authorization(&out),
            format!(
                "AWS4-HMAC-SHA256 Credential=ak_test/20261128/auto/s3/aws4_request, \
                 SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={signature}"
            ),
            "{method} {path}"
        );
    }

    let base = "http://127.0.0.1:9000/s3-prefix/xcloom-r2";
    let auth = "X-Amz-Algorithm=AWS4-HMAC-SHA256\
        &X-Amz-Credential=ak_test%2F20261128%2Fauto%2Fs3%2Faws4_request&X-Amz-Date=20261128T120000Z";
    assert_eq!(
        cli.presign_url_at("GET", "artifacts/org/app bundle.zip", 300, now),
        format!("{base}/artifacts/org/app%20bundle.zip?{auth}&X-Amz-Expires=300&X-Amz-SignedHeaders=host\
            &X-Amz-Signature=95e37687d8f0866f74fc123190494436197f01f27df08f634ee738e0f97238e4")
    );
    assert_eq!(
        cli.presign_url_at("PUT", "artifacts/org/app bundle.zip", 900, now),
        format!("{base}/artifacts/org/app%20bundle.zip?{auth}&X-Amz-Expires=900&X-Amz-SignedHeaders=host\
            &X-Amz-Signature=d80530aa7386474623565e04a2da37c185de1fddc18a1449fb66f8bb6ed554a2")
    );
    assert_eq!(
        cli.presign_url_with_query_at(
            "GET",
            "artifacts/org/bld_1.ipa",
            300,
            &[(
                "response-content-disposition",
                "attachment; filename=\"demo-bld_1.ipa\""
            )],
            now,
        ),
        format!(
            "{base}/artifacts/org/bld_1.ipa?{auth}&X-Amz-Expires=300&X-Amz-SignedHeaders=host\
            &response-content-disposition=attachment%3B%20filename%3D%22demo-bld_1.ipa%22\
            &X-Amz-Signature=5b9ffaeca78d7ced5fbd9236aae85bcdd8ce83c9991917bac96b23ff8f895569"
        )
    );
    let put = cli
        .presign_put_url_with_headers_at(
            "direct-cas/ns/ab/cd",
            600,
            Some("application/octet-stream"),
            Some(42),
            Some(&hello),
            true,
            now,
        )
        .unwrap();
    assert_eq!(
        put.url,
        format!("{base}/direct-cas/ns/ab/cd?{auth}&X-Amz-Expires=600\
            &X-Amz-SignedHeaders=content-length%3Bcontent-type%3Bhost%3Bif-none-match%3Bx-amz-checksum-sha256\
            &X-Amz-Signature=24760e983aaddcc611d7321606b456bd5d7bd16206a6a441ccd9b4278429f27c")
    );
    assert_eq!(
        put.headers,
        [
            ("content-length", "42"),
            ("content-type", "application/octet-stream"),
            ("if-none-match", "*"),
            (
                "x-amz-checksum-sha256",
                "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ="
            ),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()))
    );
}

/// Independent SigV4 reference for the two request shapes the client signs, written from the
/// AWS specification: returns the hex signature of `canonical_request`.
fn reference_signature(
    secret: &str,
    region: &str,
    amz_date: &str,
    canonical_request: &str,
) -> String {
    let mac = |key: &[u8], msg: &[u8]| -> Vec<u8> {
        let mut m = HmacSha256::new_from_slice(key).unwrap();
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    };
    let date = &amz_date[..8];
    let k = mac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = mac(&k, region.as_bytes());
    let k = mac(&k, b"s3");
    let k = mac(&k, b"aws4_request");
    let sts = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{date}/{region}/s3/aws4_request\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    hex::encode(mac(&k, sts.as_bytes()))
}

/// One client per region, built once: `reqwest` loads the system root certificates on every
/// `Client` build, which would dominate the property test's run time.
fn reference_clients() -> &'static [S3Client] {
    static CLIENTS: std::sync::OnceLock<Vec<S3Client>> = std::sync::OnceLock::new();
    CLIENTS.get_or_init(|| {
        ["auto", "us-east-1", "eu-west-3"]
            .map(|region| {
                S3Client::new(S3Config {
                    endpoint: "https://acct.r2.example.com:8443/pfx".into(),
                    region: region.into(),
                    bucket: "bkt".into(),
                    access_key: "AKID".into(),
                    secret_key: "secret/+key".into(),
                })
                .unwrap()
            })
            .to_vec()
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    /// Header auth and presigned URLs agree with the reference for arbitrary keys (reserved,
    /// percent, and non-ASCII bytes), regions, times, expiries, and disposition values.
    #[test]
    fn sigv4_agrees_with_reference_for_arbitrary_keys(
        key in "[a-zA-Z0-9 /+=&%?#~._\\-\u{fc}\u{20ac}\u{1f600}]{1,40}",
        region_idx in 0usize..3,
        secs in 1_600_000_000i64..2_000_000_000i64,
        expires in 0u32..700_000,
        disposition in proptest::option::of("[ -~\u{e9}]{0,24}"),
        payload in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let cli = &reference_clients()[region_idx];
        let region = cli.cfg.region.clone();
        let now = Utc.timestamp_opt(secs, 0).unwrap();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let host = "acct.r2.example.com:8443";
        let uri = cli.object_uri(&key);

        let payload_hash = hex::encode(Sha256::digest(&payload));
        let out = cli
            .sign_headers_at("PUT", &uri, &[], &payload_hash, SystemTime::from(now))
            .unwrap();
        let canonical = format!(
            "PUT\n{uri}\n\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n\n\
             host;x-amz-content-sha256;x-amz-date\n{payload_hash}"
        );
        let signature = reference_signature("secret/+key", &region, &amz_date, &canonical);
        let expected = format!("Signature={signature}");
        prop_assert!(authorization(&out).ends_with(&expected));

        let extra: Vec<(&str, &str)> = disposition
            .iter()
            .map(|d| ("response-content-disposition", d.as_str()))
            .collect();
        let url = cli.presign_url_with_query_at("GET", &key, expires, &extra, now);
        let mut query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKID%2F{}%2F{region}%2Fs3%2Faws4_request\
             &X-Amz-Date={amz_date}&X-Amz-Expires={}&X-Amz-SignedHeaders=host",
            &amz_date[..8],
            expires.clamp(1, 604_800)
        );
        if let Some(d) = &disposition {
            query.push_str(&format!("&response-content-disposition={}", sigv4_encode(d)));
        }
        let canonical = format!("GET\n{uri}\n{query}\nhost:{host}\n\nhost\nUNSIGNED-PAYLOAD");
        let signature = reference_signature("secret/+key", &region, &amz_date, &canonical);
        prop_assert_eq!(
            url,
            format!("https://{host}{uri}?{query}&X-Amz-Signature={signature}")
        );
    }
}

#[tokio::test]
async fn s3_client_put_get_404_and_create_bucket_over_loopback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // Handle 4 sequential requests: PUT bucket (409), PUT obj (200), GET obj (200), GET missing (404)
        let responses = [
            (
                "HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b"".as_slice(),
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b"".as_slice(),
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n",
                b"hello-s3-v9".as_slice(),
            ),
            (
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b"".as_slice(),
            ),
        ];
        for (hdr, body) in responses {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            sock.write_all(hdr.as_bytes()).await.unwrap();
            if !body.is_empty() {
                sock.write_all(body).await.unwrap();
            }
        }
    });

    let cli = S3Client::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "us-east-1".into(),
        bucket: "cas-bucket".into(),
        access_key: "xcloom".into(),
        secret_key: "secret".into(),
    })
    .unwrap();

    // 409 BucketAlreadyOwnedByYou is treated as idempotent success
    cli.create_bucket_idempotent().await.unwrap();
    cli.put_object("cas/0123", Bytes::from_static(b"hello-s3-v9"))
        .await
        .unwrap();
    let got = cli.get_object("cas/0123").await.unwrap();
    assert_eq!(got.as_deref(), Some(b"hello-s3-v9".as_slice()));
    let miss = cli.get_object("cas/missing").await.unwrap();
    assert!(miss.is_none());

    srv.await.unwrap();
}

#[test]
fn s3_client_rejects_malformed_endpoint_url() {
    let res = S3Client::new(S3Config {
        endpoint: "not a valid url".into(),
        region: "us-east-1".into(),
        bucket: "b".into(),
        access_key: "a".into(),
        secret_key: "s".into(),
    });
    assert!(res.is_err());
}

#[test]
fn s3_client_default_port_omits_colon_in_host_header() {
    let cli = S3Client::new(S3Config {
        endpoint: "https://cas.example.com/".into(),
        region: "eu-west-1".into(),
        bucket: "bkt".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    })
    .unwrap();
    assert_eq!(cli.path_prefix, "");
    assert_eq!(cli.base_url, "https://cas.example.com");
}

#[tokio::test]
async fn s3_client_propagates_500_on_get_and_403_on_create_bucket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        for hdr in [
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndenied",
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nboom",
        ] {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            sock.write_all(hdr.as_bytes()).await.unwrap();
        }
    });

    let cli = S3Client::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "us-east-1".into(),
        bucket: "denied-bkt".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    })
    .unwrap();

    assert!(cli.create_bucket_idempotent().await.is_err());
    assert!(cli.get_object("cas/abc").await.is_err());
    srv.await.unwrap();
}

#[tokio::test]
async fn s3_client_percent_encodes_keys_and_retries_transient_503() {
    assert_eq!(
        encode_s3_key_uri("/org-a/my file+v1 (final).ipa"),
        "org-a/my%20file%2Bv1%20%28final%29.ipa"
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let mut seen_paths = Vec::new();
        for hdr in [
            "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        ] {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req_line = String::from_utf8_lossy(&buf[..n])
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            seen_paths.push(req_line);
            sock.write_all(hdr.as_bytes()).await.unwrap();
        }
        seen_paths
    });

    let cli = S3Client::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "auto".into(),
        bucket: "xcloom-r2".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    })
    .unwrap()
    .with_max_retries(2);

    let body = cli.get_object("previews/my app+1.ipa").await.unwrap();
    assert_eq!(body.as_deref(), Some(b"ok".as_slice()));
    let paths = srv.await.unwrap();
    assert_eq!(paths.len(), 2);
    assert!(
        paths[0].starts_with("GET /xcloom-r2/previews/my%20app%2B1.ipa "),
        "expected SigV4 percent-encoded request path, got: {}",
        paths[0]
    );
}

#[tokio::test]
async fn s3_get_object_retries_transient_body_read_error_and_enforces_size_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // Request 1: advertise Content-Length: 12 (within 16B cap) but drop connection after 3 bytes.
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nabc",
            )
            .await
            .unwrap();
        }
        // Request 2 (retry): complete body succeeds.
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixedok",
            )
            .await
            .unwrap();
        }
        // Request 3: response body exceeds configured cap (chunked, no Content-Length).
        {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            sock.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n14\r\n01234567890123456789\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        }
    });

    let cli = S3Client::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "us-east-1".into(),
        bucket: "bkt".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    })
    .unwrap()
    .with_max_retries(2)
    .with_max_object_bytes(16);

    let recovered = cli.get_object("cas/truncated").await.unwrap();
    assert_eq!(recovered.as_deref(), Some(b"fixedok".as_slice()));

    let err = cli.get_object("cas/too-big").await.unwrap_err();
    assert!(
        err.to_string().contains("exceeds max object limit"),
        "unexpected error: {err:#}"
    );
    srv.await.unwrap();
}

#[tokio::test]
async fn s3_get_with_etag_and_conditional_put_send_preconditions_and_handle_412_without_retry() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let mut captured = Vec::new();
        let responses = [
            // 1. GET returns ETag
            (
                "HTTP/1.1 200 OK\r\nETag: \"etag-v1\"\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
                b"data".as_slice(),
            ),
            // 2. Conditional PUT with If-Match: "etag-v1" succeeds
            (
                "HTTP/1.1 200 OK\r\nETag: \"etag-v2\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b"".as_slice(),
            ),
            // 3. Conditional PUT with stale If-Match returns 412 (must NOT retry!)
            (
                "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b"".as_slice(),
            ),
            // 4. Conditional PUT with If-None-Match: * hits transient 503 then succeeds
            (
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\n",
                b"busy".as_slice(),
            ),
            (
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                b"".as_slice(),
            ),
        ];
        for (hdr, body) in responses {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            captured.push(String::from_utf8_lossy(&buf[..n]).into_owned());
            sock.write_all(hdr.as_bytes()).await.unwrap();
            if !body.is_empty() {
                sock.write_all(body).await.unwrap();
            }
        }
        captured
    });

    let cli = S3Client::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "auto".into(),
        bucket: "bkt".into(),
        access_key: "ak".into(),
        secret_key: "sk".into(),
    })
    .unwrap()
    .with_max_retries(2);

    let (bytes, etag) = cli
        .get_object_with_etag("manifests/a.json")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bytes.as_ref(), b"data");
    assert_eq!(etag.as_deref(), Some("\"etag-v1\""));

    let r1 = cli
        .put_object_conditional(
            "manifests/a.json",
            Bytes::from_static(b"{}"),
            "application/json",
            Some("\"etag-v1\""),
            false,
        )
        .await
        .unwrap();
    assert_eq!(r1, S3ConditionalPut::Written);

    let r2 = cli
        .put_object_conditional(
            "manifests/a.json",
            Bytes::from_static(b"{}"),
            "application/json",
            Some("\"etag-stale\""),
            false,
        )
        .await
        .unwrap();
    assert_eq!(r2, S3ConditionalPut::PreconditionFailed);

    let r3 = cli
        .put_object_conditional(
            "manifests/new.json",
            Bytes::from_static(b"{}"),
            "application/json",
            None,
            true,
        )
        .await
        .unwrap();
    assert_eq!(r3, S3ConditionalPut::Written);

    let reqs = srv.await.unwrap();
    assert_eq!(reqs.len(), 5, "412 must not retry, 503 must retry once");
    assert!(reqs[1]
        .to_ascii_lowercase()
        .contains("if-match: \"etag-v1\""));
    assert!(reqs[1]
        .to_ascii_lowercase()
        .contains("content-type: application/json"));
    assert!(reqs[2]
        .to_ascii_lowercase()
        .contains("if-match: \"etag-stale\""));
    assert!(reqs[3].to_ascii_lowercase().contains("if-none-match: *"));
    assert!(reqs[4].to_ascii_lowercase().contains("if-none-match: *"));
}

#[tokio::test]
async fn s3_presign_url_matches_sigv4_and_head_object_size_parses_content_length() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let responses = [
            "HTTP/1.1 200 OK\r\nContent-Length: 4096\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ];
        for hdr in responses {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await.unwrap();
            sock.write_all(hdr.as_bytes()).await.unwrap();
        }
    });

    let cli = S3Client::new(S3Config {
        endpoint: format!("http://{addr}"),
        region: "auto".into(),
        bucket: "bkt".into(),
        access_key: "test_ak_1111".into(),
        secret_key: "test_sk_1111".into(),
    })
    .unwrap();

    assert_eq!(
        cli.head_object_size("artifacts/org/a.ipa").await.unwrap(),
        Some(4096)
    );
    assert_eq!(
        cli.head_object_size("artifacts/org/missing.ipa")
            .await
            .unwrap(),
        None
    );
    srv.await.unwrap();

    let fixed_now = Utc.with_ymd_and_hms(2026, 11, 27, 6, 0, 0).unwrap();
    let put_url = cli.presign_url_at("PUT", "artifacts/org/app bundle.zip", 900, fixed_now);
    let get_url = cli.presign_url_at("GET", "artifacts/org/app bundle.zip", 300, fixed_now);
    assert!(put_url.contains("/bkt/artifacts/org/app%20bundle.zip?"));
    assert!(put_url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
    assert!(put_url.contains("X-Amz-Credential=test_ak_1111%2F20261127%2Fauto%2Fs3%2Faws4_request"));
    assert!(put_url.contains("X-Amz-Date=20261127T060000Z"));
    assert!(put_url.contains("X-Amz-Expires=900"));
    assert!(put_url.contains("X-Amz-SignedHeaders=host&X-Amz-Signature="));
    assert_ne!(put_url, get_url, "PUT and GET signatures must differ");

    // Verify deterministic signature length (64 lowercase hex chars) and clamping.
    let sig = put_url.rsplit("X-Amz-Signature=").next().unwrap();
    assert_eq!(sig.len(), 64);
    assert!(sig.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let clamped = cli.presign_url_at("GET", "k", 0, fixed_now);
    assert!(clamped.contains("X-Amz-Expires=1"));

    // Verify extra signed query parameters (e.g. response-content-disposition) are sorted
    // lexicographically into the SigV4 canonical query string and change the signature.
    let disp_url = cli.presign_url_with_query_at(
        "GET",
        "artifacts/org/bld_1.ipa",
        300,
        &[(
            "response-content-disposition",
            "attachment; filename=\"demo-bld_1.ipa\"",
        )],
        fixed_now,
    );
    let plain_url = cli.presign_url_at("GET", "artifacts/org/bld_1.ipa", 300, fixed_now);
    assert!(
        disp_url.contains("X-Amz-SignedHeaders=host&response-content-disposition=attachment%3B%20filename%3D%22demo-bld_1.ipa%22&X-Amz-Signature="),
        "unexpected presigned disposition URL: {disp_url}"
    );
    assert_ne!(disp_url, plain_url);
}

#[test]
fn checksum_presigned_put_signs_checksum_and_if_none_match_headers() {
    let cli = S3Client::new(S3Config {
        endpoint: "https://acct.r2.example.com".into(),
        region: "auto".into(),
        bucket: "bkt".into(),
        access_key: "ak_test".into(),
        secret_key: "sk_test".into(),
    })
    .unwrap();
    let now = Utc.with_ymd_and_hms(2026, 11, 28, 12, 0, 0).unwrap();
    // SHA-256 of the empty string; its base64 form is a published constant.
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert_eq!(
        sha256_hex_to_base64(sha).unwrap(),
        "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
    );
    assert!(sha256_hex_to_base64("abc").is_err());
    assert!(sha256_hex_to_base64(&"ab".repeat(31)).is_err());

    let put = cli
        .presign_put_url_with_checksum_at("artifact-tasks/s1/sha256/x", 900, sha, now)
        .unwrap();
    assert_eq!(
        put.headers,
        vec![
            ("if-none-match".to_string(), "*".to_string()),
            (
                "x-amz-checksum-sha256".to_string(),
                "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=".to_string()
            ),
        ]
    );

    let signed = [
        ("if-none-match", "*"),
        (
            "x-amz-checksum-sha256",
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
        ),
    ];
    let url = cli
        .presign_signed_at("PUT", "artifact-tasks/s1/sha256/x", 900, &[], &signed, now)
        .unwrap();
    assert_eq!(url, put.url);
    let expected_query = "X-Amz-Algorithm=AWS4-HMAC-SHA256\
        &X-Amz-Credential=ak_test%2F20261128%2Fauto%2Fs3%2Faws4_request\
        &X-Amz-Date=20261128T120000Z\
        &X-Amz-Expires=900\
        &X-Amz-SignedHeaders=host%3Bif-none-match%3Bx-amz-checksum-sha256";
    let expected_canonical = format!(
        "PUT\n/bkt/artifact-tasks/s1/sha256/x\n{expected_query}\n\
         host:acct.r2.example.com\n\
         if-none-match:*\n\
         x-amz-checksum-sha256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n\
         \n\
         host;if-none-match;x-amz-checksum-sha256\n\
         UNSIGNED-PAYLOAD"
    );
    // Recompute the signature independently from the expected canonical request.
    let mac = |key: &[u8], msg: &[u8]| -> Vec<u8> {
        let mut m = HmacSha256::new_from_slice(key).unwrap();
        m.update(msg);
        m.finalize().into_bytes().to_vec()
    };
    let k = mac(b"AWS4sk_test", b"20261128");
    let k = mac(&k, b"auto");
    let k = mac(&k, b"s3");
    let k = mac(&k, b"aws4_request");
    let sts = format!(
        "AWS4-HMAC-SHA256\n20261128T120000Z\n20261128/auto/s3/aws4_request\n{}",
        hex::encode(Sha256::digest(expected_canonical.as_bytes()))
    );
    let sig = hex::encode(mac(&k, sts.as_bytes()));
    assert_eq!(
        url,
        format!(
            "https://acct.r2.example.com/bkt/artifact-tasks/s1/sha256/x?{expected_query}&X-Amz-Signature={sig}"
        )
    );

    // The plain presign keeps signing `host` only, and the checksum changes the signature.
    let plain = cli.presign_url_at("PUT", "artifact-tasks/s1/sha256/x", 900, now);
    assert!(plain.contains("X-Amz-SignedHeaders=host&X-Amz-Signature="));
    assert_ne!(plain, put.url);
    let other = cli
        .presign_put_url_with_checksum_at("artifact-tasks/s1/sha256/x", 900, &"ab".repeat(32), now)
        .unwrap();
    assert_ne!(other.url, put.url);
}

#[test]
fn resolve_s3_config_from_uri_parses_s3_r2_and_skips_http() {
    let env_s3 = |k: &str| match k {
        "AWS_ACCESS_KEY_ID" => Some("ak_s3".into()),
        "AWS_SECRET_ACCESS_KEY" => Some("sk_s3".into()),
        "AWS_REGION" => Some("us-west-2".into()),
        _ => None,
    };
    let (cfg, prefix) = resolve_s3_config_from_uri_with_env("s3://team-cas/ios/prod/", env_s3)
        .unwrap()
        .expect("s3:// must resolve");
    assert_eq!(cfg.bucket, "team-cas");
    assert_eq!(cfg.region, "us-west-2");
    assert_eq!(cfg.endpoint, "https://s3.us-west-2.amazonaws.com");
    assert_eq!(prefix, "ios/prod");

    let env_r2 = |k: &str| match k {
        "R2_ACCOUNT_ID" => Some("acct42".into()),
        "R2_ACCESS_KEY_ID" => Some("ak_r2".into()),
        "R2_SECRET_ACCESS_KEY" => Some("sk_r2".into()),
        _ => None,
    };
    let (r2_cfg, r2_prefix) = resolve_s3_config_from_uri_with_env("r2://r2-cas/team", env_r2)
        .unwrap()
        .expect("r2:// must resolve");
    assert_eq!(r2_cfg.bucket, "r2-cas");
    assert_eq!(r2_cfg.region, "auto");
    assert_eq!(r2_cfg.endpoint, "https://acct42.r2.cloudflarestorage.com");
    assert_eq!(r2_prefix, "team");

    assert!(
        resolve_s3_config_from_uri_with_env("https://cas.example.test", env_s3)
            .unwrap()
            .is_none(),
        "https:// URLs are Direct Engine HTTP CAS, not S3/R2 URIs"
    );

    let err = resolve_s3_config_from_uri_with_env("s3://team-cas", |_| None).unwrap_err();
    assert!(
        format!("{err:#}").contains("AWS_ACCESS_KEY_ID"),
        "missing S3 credentials must return explicit error: {err:#}"
    );
}

#[test]
fn list_objects_v2_page_reads_aws_and_minio_bodies_and_rejects_other_documents() {
    // AWS/R2 shape: namespace, no whitespace, escaped key, CommonPrefixes, truncation.
    let aws = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>bkt</Name><Prefix>a/</Prefix><KeyCount>2</KeyCount><MaxKeys>1000</MaxKeys><IsTruncated>true</IsTruncated><Contents><Key>a/x&amp;y&lt;1&gt;</Key><LastModified>2026-11-28T09:20:00.000Z</LastModified><ETag>&quot;e&quot;</ETag><Size>1024</Size><StorageClass>STANDARD</StorageClass></Contents><Contents><Key>a/z</Key><Size>0</Size></Contents><CommonPrefixes><Prefix>a/gen/</Prefix></CommonPrefixes><NextContinuationToken>tok&amp;+/=1</NextContinuationToken></ListBucketResult>"#;
    let page = ListObjectsV2Page::parse(aws).unwrap();
    assert!(page.is_truncated);
    assert_eq!(page.next_continuation_token.as_deref(), Some("tok&+/=1"));
    assert_eq!(
        page.contents,
        vec![
            ListedObject {
                key: "a/x&y<1>".into(),
                last_modified: Some("2026-11-28T09:20:00.000Z".into()),
                size: Some(1024),
            },
            ListedObject {
                key: "a/z".into(),
                last_modified: None,
                size: Some(0),
            },
        ]
    );
    assert_eq!(
        page.common_prefixes,
        vec![ListedPrefix {
            prefix: "a/gen/".into()
        }]
    );

    // MinIO shape: pretty-printed, owner block, empty result.
    let minio = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\n  <Name>bkt</Name>\n  <KeyCount>0</KeyCount>\n  <IsTruncated>false</IsTruncated>\n</ListBucketResult>\n";
    assert_eq!(
        ListObjectsV2Page::parse(minio).unwrap(),
        ListObjectsV2Page::default()
    );

    // An error document or a proxy page must not read as an empty listing.
    for body in [
        "<?xml version=\"1.0\"?><Error><Code>AccessDenied</Code></Error>",
        "<html><body>502 Bad Gateway</body></html>",
        "",
        "<ListBucketResult><Contents><Key>a</Key>",
    ] {
        assert!(ListObjectsV2Page::parse(body).is_err(), "{body:?}");
    }
}
