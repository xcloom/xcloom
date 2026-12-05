use super::*;
use reqwest::StatusCode;
use xcloom_cas::direct_remote::DirectCasHttpStatus;

#[test]
fn decision_table() {
    use RemoteCasReadDecision::*;
    use RemoteCasReadFailure::*;
    for (failure, required, want) in [
        (Unreachable, false, BuildLocally),
        (Unreachable, true, FailUnreachable),
        (Refused, false, FailAsIs),
        (Refused, true, FailAsIs),
    ] {
        assert_eq!(
            decide_remote_cas_read_failure(failure, required),
            want,
            "{failure:?} required={required}"
        );
    }
}

fn http_status(code: StatusCode) -> anyhow::Error {
    anyhow::Error::new(DirectCasHttpStatus::new(
        "GET",
        "https://cache.example/v1/direct-cas/manifest/abc",
        code,
        "<html>bad gateway</html>".into(),
    ))
    .context("prefetching remote CAS scopes")
}

#[test]
fn http_answers_split_into_unavailable_and_refused() {
    for code in [
        StatusCode::BAD_GATEWAY,
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::GATEWAY_TIMEOUT,
        StatusCode::INTERNAL_SERVER_ERROR,
        StatusCode::REQUEST_TIMEOUT,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        assert_eq!(
            classify_remote_cas_read_error(&http_status(code)),
            RemoteCasReadFailure::Unreachable,
            "{code}"
        );
    }
    for code in [
        StatusCode::UNAUTHORIZED,
        StatusCode::FORBIDDEN,
        StatusCode::BAD_REQUEST,
        StatusCode::PAYLOAD_TOO_LARGE,
    ] {
        assert_eq!(
            classify_remote_cas_read_error(&http_status(code)),
            RemoteCasReadFailure::Refused,
            "{code}"
        );
    }
    let decode = anyhow::anyhow!("decoding GET https://cache.example/x JSON: expected value");
    assert_eq!(
        classify_remote_cas_read_error(&decode),
        RemoteCasReadFailure::Refused
    );
    let io = anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionRefused))
        .context("GET https://cache.example/v1/direct-cas/manifest/abc");
    assert_eq!(
        classify_remote_cas_read_error(&io),
        RemoteCasReadFailure::Unreachable
    );
}

/// A real refused connection from reqwest, the audit's `--remote-cas http://127.0.0.1:9` case:
/// a port that was just closed refuses at once, so the test needs no network and no timeout.
#[tokio::test]
async fn refused_connection_is_unreachable_and_the_note_names_url_and_cause() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let base = format!("http://ci:hunter2@127.0.0.1:{port}");
    let http = xcloom_core::http_client::builder().build().unwrap();
    let err = http
        .get(format!("{base}/v1/direct-cas/manifest/abc"))
        .send()
        .await
        .map_err(anyhow::Error::new)
        .unwrap_err()
        .context(format!("GET {base}/v1/direct-cas/manifest/abc"));
    assert_eq!(
        classify_remote_cas_read_error(&err),
        RemoteCasReadFailure::Unreachable,
        "{err:#}"
    );
    let reason = remote_cas_failure_reason(&err);
    assert!(!reason.is_empty() && !reason.contains('\n'), "{reason}");
    let note = remote_cas_fallback_note(&base, &reason);
    assert!(note.starts_with(&format!(
        "remote cache unreachable (http://<redacted>@127.0.0.1:{port}: "
    )));
    assert!(note.ends_with("), built locally"), "{note}");
    assert!(!note.contains("hunter2"), "{note}");
    let required = RemoteCacheUnreachable {
        base_url: base.clone(),
        reason,
    };
    assert!(!required.to_string().contains("hunter2"), "{required}");
    let wrapped = anyhow::Error::new(required.clone()).context("direct build");
    assert_eq!(RemoteCacheUnreachable::find(&wrapped), Some(&required));
}

#[test]
fn after_read_error_follows_the_table() {
    let base = "https://cache.example";
    let note = after_read_error(false, base, http_status(StatusCode::BAD_GATEWAY)).unwrap();
    assert!(
        note.starts_with("remote cache unreachable (https://cache.example: GET "),
        "{note}"
    );
    let err = after_read_error(true, base, http_status(StatusCode::BAD_GATEWAY)).unwrap_err();
    assert!(RemoteCacheUnreachable::find(&err).is_some(), "{err:#}");
    for required in [false, true] {
        let err =
            after_read_error(required, base, http_status(StatusCode::UNAUTHORIZED)).unwrap_err();
        assert!(RemoteCacheUnreachable::find(&err).is_none(), "{err:#}");
        assert!(format!("{err:#}").contains("401"), "{err:#}");
    }
}
