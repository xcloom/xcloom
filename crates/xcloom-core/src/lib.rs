pub mod batch_codec;
pub mod build_num;
pub mod cache_root;
pub mod cas_entry;
pub mod ci_lint;
pub mod cms_ber;
pub mod config;
pub mod device_kill_ledger;
pub mod diagnostics;
pub mod disk;
pub mod edge_tunnel;
pub mod explain;
pub mod fs_clone;
pub mod fs_safe;
pub mod host_load;
#[cfg(feature = "http-client")]
pub mod http_client;
pub mod job_branch;
pub mod macho;
pub mod opt_trace;
pub mod parity_types;
pub mod pbxproj_cocoapods;
pub mod plist_ext;
pub mod process_guard;
pub mod proxy_env;
pub mod qr;
pub mod redact;
pub mod simctl_runner;
pub mod suggest;
pub mod swift_syntax;
pub mod tar_guard;
pub mod test_results;
pub mod toolchain;
pub mod trace;
pub mod tunnel;
pub mod units;
pub mod zip_read;

use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rand::rngs::SysRng;
use rand::TryRng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Fixed RFC 4122 UUID v4 sentinel attached to anonymous telemetry events when enabled solely via
/// `XCLOOM_TELEMETRY=1` without a persisted `~/.config/xcloom/telemetry.json`.
///
/// Shared across `xcloom-cli`, `xcloom-server`, and the Cloudflare edge contract fixture so
/// ephemeral env-only runs conform to the strict lowercase UUID v4 wire schema while being
/// excluded from distinct-install (DAU/WAU/MAU) counts and shared per-install rate limits.
pub const EPHEMERAL_ENV_INSTALL_ID: &str = "00000000-0000-4000-8000-000000000000";

/// Stream `reader` into a SHA-256 digest using a 64 KiB heap buffer, retrying `EINTR`
/// (`ErrorKind::Interrupted`) identically to `std::io::copy`.
pub fn sha256_reader_bytes(mut reader: impl std::io::Read) -> std::io::Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(hasher.finalize().into())
}

/// Stream `reader` into a lowercase hex SHA-256 digest (heap-buffered, retries `EINTR`).
pub fn sha256_reader_hex(reader: impl std::io::Read) -> std::io::Result<String> {
    Ok(hex::encode(sha256_reader_bytes(reader)?))
}

/// Generate a random RFC 4122 UUID v4 string (`xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx`).
pub fn generate_uuid_v4() -> String {
    let mut b = [0u8; 16];
    SysRng.try_fill_bytes(&mut b).expect("OS CSPRNG failed");
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Validate a lowercase RFC 4122 UUID v4 string (`xxxxxxxx-xxxx-4xxx-[89ab]xxx-xxxxxxxxxxxx`).
pub fn is_valid_uuid_v4(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &c) in bytes.iter().enumerate() {
        match i {
            8 | 13 | 18 | 23 => {
                if c != b'-' {
                    return false;
                }
            }
            14 => {
                if c != b'4' {
                    return false;
                }
            }
            19 => {
                if !matches!(c, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !matches!(c, b'0'..=b'9' | b'a'..=b'f') {
                    return false;
                }
            }
        }
    }
    true
}

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`) remain unencoded;
/// everything else is percent-encoded as uppercase `%XX`.
const RFC3986_QUERY_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Constant-time byte slice equality check resistant to both content and length timing leaks.
/// Uses `subtle::ConstantTimeEq` over SHA-256 digests and slice lengths so the compiler cannot
/// introduce secret-dependent branches.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let ha = Sha256::digest(a);
    let hb = Sha256::digest(b);
    let digest_eq = ha[..].ct_eq(&hb[..]);
    let len_eq = (a.len() as u64).ct_eq(&(b.len() as u64));
    bool::from(digest_eq & len_eq)
}

/// RFC 3986 percent-encoding for URL query parameter values (e.g. `itms-services://?url=...`).
pub fn percent_encode_url_query(raw: &str) -> String {
    utf8_percent_encode(raw, RFC3986_QUERY_ENCODE_SET).to_string()
}

/// Escape arbitrary text for safe inclusion inside HTML text nodes and quoted attributes,
/// stripping non-whitespace ASCII/Unicode control characters.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c if c.is_control() && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

/// Strip ANSI escape sequences (CSI/OSC/two-byte ESC) and control characters from a
/// worker-reported or local Apple SDK build version string before storing or printing it.
pub fn sanitize_sdk_build_version(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if !c.is_control() {
            out.push(c);
            if out.len() >= 64 {
                break;
            }
        }
    }
    out.trim().to_string()
}

/// Validate an HTTP `Host` header strictly as `hostname[:port]`, `ipv4[:port]`, or `[ipv6][:port]`.
/// Rejects quotes, shell metacharacters, whitespace, control characters, slashes, leading/trailing
/// hyphens, empty DNS labels, and port `0` or `> 65535`.
pub fn sanitize_http_host_header(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 253 {
        return None;
    }
    if raw.bytes().any(|b| !b.is_ascii_graphic()) {
        return None;
    }
    let parse_port = |p: &str| -> Option<u16> {
        if p.is_empty() || p.len() > 5 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let port: u16 = p.parse().ok()?;
        (port > 0).then_some(port)
    };

    if let Some(rest) = raw.strip_prefix('[') {
        let close = rest.find(']')?;
        let ipv6_str = &rest[..close];
        let _: std::net::Ipv6Addr = ipv6_str.parse().ok()?;
        let tail = &rest[close + 1..];
        if !tail.is_empty() {
            let port_str = tail.strip_prefix(':')?;
            parse_port(port_str)?;
        }
        return Some(raw.to_string());
    }

    let host = match raw.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return None;
            }
            parse_port(p)?;
            h
        }
        None => raw,
    };
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    let valid_host = host.parse::<std::net::Ipv4Addr>().is_ok()
        || host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
        });
    valid_host.then(|| raw.to_string())
}

/// Error returned when an RFC 9110 `Range: bytes=...` header cannot be satisfied against a
/// resource of length `total_len` (`HTTP 416 Range Not Satisfiable`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRangeError {
    pub total_len: u64,
    pub message: String,
}

impl std::fmt::Display for HttpRangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for HttpRangeError {}

/// Evaluate an RFC 9110 `Range` header against a resource of `total_len` bytes:
/// - Non-`bytes=` range unit or multi-range (`bytes=0-5, 10-15`): returns `Ok(None)` so callers
///   following RFC 9110 §14.2 may ignore `Range` and serve `200 OK`.
/// - Satisfiable single `bytes=` range (`start-end`, `start-`, `-suffix`): returns
///   `Ok(Some((start, end)))` with inclusive offsets in `0..total_len`.
/// - Empty resource or malformed/unsatisfiable single `bytes=` range: returns `Err(HttpRangeError)`.
pub fn evaluate_http_byte_range(
    range_header: &str,
    total_len: u64,
) -> std::result::Result<Option<(u64, u64)>, HttpRangeError> {
    let invalid = |message: String| HttpRangeError { total_len, message };
    let trimmed = range_header.trim();
    let Some((unit, spec)) = trimmed.split_once('=') else {
        return Ok(None);
    };
    // Range units are case-insensitive (RFC 9110 §14.1); http-range-header only takes "bytes=".
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return Ok(None);
    }
    if total_len == 0 {
        return Err(invalid(
            "cannot satisfy Range on empty resource".to_string(),
        ));
    }
    let parsed = http_range_header::parse_range_header(&format!("bytes={}", spec.trim()))
        .map_err(|e| invalid(format!("malformed byte range '{trimmed}': {e}")))?;
    if parsed.ranges.len() > 1 {
        return Ok(None);
    }
    match parsed.validate(total_len) {
        Ok(ranges) => Ok(ranges.first().map(|r| (*r.start(), *r.end()))),
        // A suffix longer than the representation selects all of it (RFC 9110 §14.1.2).
        Err(http_range_header::RangeUnsatisfiableError::FileSuffixOutOfBounds) => {
            Ok(Some((0, total_len - 1)))
        }
        Err(e) => Err(invalid(format!(
            "unsatisfiable byte range '{trimmed}' for {total_len} bytes: {e}"
        ))),
    }
}

/// Strict single-range parser requiring a satisfiable `bytes=` single range (`416` on non-`bytes=`
/// or multi-range headers).
pub fn parse_single_http_byte_range(
    range_header: &str,
    total_len: u64,
) -> std::result::Result<(u64, u64), HttpRangeError> {
    match evaluate_http_byte_range(range_header, total_len)? {
        Some(pair) => Ok(pair),
        None => Err(HttpRangeError {
            total_len,
            message: format!("range header '{range_header}' is not a single bytes range"),
        }),
    }
}

#[cfg(test)]
mod tests {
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
}
