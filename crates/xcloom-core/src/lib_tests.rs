use super::{
    constant_time_eq, escape_html, evaluate_http_byte_range, parse_single_http_byte_range,
    percent_encode_url_query, sanitize_http_host_header,
};

#[test]
fn constant_time_eq_checks_content_and_length() {
    assert!(constant_time_eq(b"", b""));
    assert!(!constant_time_eq(b"", b"a"));
    assert!(!constant_time_eq(b"secret", b"secret1"));
    assert!(constant_time_eq(b"token_1234", b"token_1234"));
    assert!(!constant_time_eq(b"token_1234", b"token_1235"));
}

#[test]
fn percent_encode_and_escape_html_handle_special_chars() {
    assert_eq!(
        percent_encode_url_query("https://xcloom.dev/p/abc?a=1&b=2"),
        "https%3A%2F%2Fxcloom.dev%2Fp%2Fabc%3Fa%3D1%26b%3D2"
    );
    assert_eq!(
        escape_html("<script>'\"&\0</script>"),
        "&lt;script&gt;&#x27;&quot;&amp;&lt;/script&gt;"
    );
}

#[test]
fn sanitize_http_host_header_enforces_strict_host_and_port_syntax() {
    for ok in [
        "127.0.0.1:1924",
        "localhost",
        "cloud.xcloom.dev",
        "cloud.xcloom.dev:443",
        "[::1]",
        "[::1]:1924",
        "[2001:db8::1]:443",
    ] {
        assert_eq!(sanitize_http_host_header(ok).as_deref(), Some(ok));
    }
    for bad in [
        "",
        "evil.com/path",
        "evil.com:0",
        "evil.com:99999",
        "-leading.example.com",
        "bad..dots.example.com",
        "[not-ipv6]:1924",
        "evil.com$(id)",
    ] {
        assert!(
            sanitize_http_host_header(bad).is_none(),
            "expected None for {bad}"
        );
    }
}

#[test]
fn http_byte_range_handles_rfc9110_cases_without_overflow() {
    assert_eq!(
        evaluate_http_byte_range("bytes=0-15", 100).unwrap(),
        Some((0, 15))
    );
    assert_eq!(
        evaluate_http_byte_range("bytes=50-500", 100).unwrap(),
        Some((50, 99))
    );
    assert_eq!(
        evaluate_http_byte_range("bytes=10-", 100).unwrap(),
        Some((10, 99))
    );
    assert_eq!(
        evaluate_http_byte_range("bytes=-10", 100).unwrap(),
        Some((90, 99))
    );
    assert_eq!(evaluate_http_byte_range("items=0-5", 100).unwrap(), None);
    assert_eq!(
        evaluate_http_byte_range("bytes=0-5, 10-15", 100).unwrap(),
        None
    );
    assert!(parse_single_http_byte_range("items=0-5", 100).is_err());
    assert!(evaluate_http_byte_range("bytes=100-120", 100).is_err());
    assert!(evaluate_http_byte_range("bytes=20-10", 100).is_err());
    assert!(evaluate_http_byte_range("bytes=-0", 100).is_err());
    assert!(evaluate_http_byte_range("bytes=0-0", 0).is_err());

    assert_eq!(
        evaluate_http_byte_range("bytes=-500", 100).unwrap(),
        Some((0, 99)),
        "a suffix longer than the resource selects all of it"
    );
    assert_eq!(
        evaluate_http_byte_range("Bytes= 5-9 ", 100).unwrap(),
        Some((5, 9))
    );
    assert_eq!(
        evaluate_http_byte_range("bytes=99-99", 100).unwrap(),
        Some((99, 99))
    );
    for bad in [
        "bytes=",
        "bytes=-",
        "bytes=a-5",
        "bytes=5-b",
        "bytes=1-2-3",
        "bytes=+1-5",
    ] {
        assert!(evaluate_http_byte_range(bad, 100).is_err(), "{bad}");
    }
}

#[test]
fn sanitize_sdk_build_version_strips_ansi_and_control_chars() {
    use super::sanitize_sdk_build_version;
    assert_eq!(
        sanitize_sdk_build_version("\x1b[31m23C54\x1b[0m\r\n\x1b]0;title\x07\x08"),
        "23C54"
    );
    assert_eq!(sanitize_sdk_build_version("  23C54  "), "23C54");
    assert_eq!(
        sanitize_sdk_build_version("\x1b]8;;https://evil\x1b\\ok"),
        "ok"
    );
}

#[test]
fn sha256_reader_retries_eintr_and_matches_digest() {
    use sha2::Digest as _;
    struct FlakyReader<'a> {
        data: &'a [u8],
        pos: usize,
        interrupt_next: bool,
    }
    impl std::io::Read for FlakyReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            if self.interrupt_next {
                self.interrupt_next = false;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "synthetic EINTR",
                ));
            }
            self.interrupt_next = true;
            let n = (self.data.len() - self.pos).min(7).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    let payload = b"the quick brown fox jumps over the lazy dog across multiple EINTR chunks";
    let expected_bytes: [u8; 32] = super::Sha256::digest(payload).into();
    let got_bytes = super::sha256_reader_bytes(FlakyReader {
        data: payload,
        pos: 0,
        interrupt_next: true,
    })
    .expect("sha256_reader_bytes must retry EINTR");
    assert_eq!(got_bytes, expected_bytes);

    let got_hex = super::sha256_reader_hex(FlakyReader {
        data: payload,
        pos: 0,
        interrupt_next: true,
    })
    .expect("sha256_reader_hex must retry EINTR");
    assert_eq!(got_hex, hex::encode(expected_bytes));
}
