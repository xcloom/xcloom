use super::*;

fn headers_for(repo: Option<&str>) -> reqwest::header::HeaderMap {
    let mut cfg = DirectRemoteCasConfig::new("http://cas.invalid");
    cfg.repo = repo.map(str::to_string);
    let client = DirectRemoteCasClient::new(cfg).unwrap();
    let http = xcloom_core::http_client::loopback_client();
    client
        .apply_auth(http.get("http://cas.invalid/v1/direct-cas/missing"))
        .build()
        .unwrap()
        .headers()
        .clone()
}

#[test]
fn repo_header_is_sent_when_set_and_omitted_otherwise() {
    let with_repo = headers_for(Some(" MyApp-1a2b3c4d "));
    assert_eq!(
        with_repo
            .get(DIRECT_CAS_REPO_HEADER)
            .and_then(|v| v.to_str().ok()),
        Some("MyApp-1a2b3c4d")
    );

    for repo in [None, Some(""), Some("   ")] {
        let hdrs = headers_for(repo);
        assert!(
            hdrs.get(DIRECT_CAS_REPO_HEADER).is_none(),
            "{DIRECT_CAS_REPO_HEADER} must be omitted for {repo:?}"
        );
    }
    assert!(DirectRemoteCasConfig::default().repo.is_none());
}
