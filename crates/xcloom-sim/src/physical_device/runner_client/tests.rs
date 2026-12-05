use super::*;
use std::net::TcpListener;
use std::sync::mpsc;
use std::thread;

const OK_ACT: &str = r#"{"ok":true,"detail":"tapped"}"#;
const READY_STATUS: &str = r#"{"value":{"ready":true,"runner":"xcloom-device-runner"}}"#;
const STOP: &str = "STOP";

fn read_request(reader: &mut BufReader<TcpStream>) -> Option<String> {
    let mut line = String::new();
    if reader.read_line(&mut line).ok()? == 0 {
        return None;
    }
    if line.trim() == STOP {
        return Some(STOP.to_string());
    }
    let mut cl = 0usize;
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).ok()?;
        if h == "\r\n" || h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            cl = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; cl];
    reader.read_exact(&mut body).ok()?;
    Some(line.trim().to_string())
}

fn reply(stream: &mut TcpStream, body: &str) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: keep-alive\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
}

/// Serves the first request on the first connection, then reads the second request on that
/// connection and drops it without replying. Afterwards it answers every request on new
/// connections (`second_body`) and counts them, until a connection sends `STOP`.
/// Returns the request lines seen on later connections.
fn serve_then_drop_after_reading(
    first_body: &'static str,
    second_body: &'static str,
) -> (u16, thread::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(first.try_clone().unwrap());
        read_request(&mut reader).unwrap();
        reply(&mut first, first_body);
        read_request(&mut reader).expect("second request on the kept-alive connection");
        drop(reader);
        drop(first);

        let mut later = Vec::new();
        for conn in listener.incoming() {
            let mut stream = conn.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            while let Some(line) = read_request(&mut reader) {
                if line == STOP {
                    return later;
                }
                later.push(line);
                reply(&mut stream, second_body);
            }
        }
        later
    });
    (port, handle)
}

fn stop_server(port: u16) {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(format!("{STOP}\r\n").as_bytes()).unwrap();
}

fn tap(x: f64, y: f64) -> DeviceActRequest {
    DeviceActRequest {
        op: "tap".into(),
        target: None,
        x: Some(x),
        y: Some(y),
        to_x: None,
        to_y: None,
        duration_secs: None,
        text: None,
        button: None,
        return_tree: false,
        include_screenshot: false,
    }
}

#[test]
fn a_post_that_reached_the_runner_is_not_sent_again_when_the_reply_is_lost() {
    let (port, server) = serve_then_drop_after_reading(OK_ACT, OK_ACT);
    let client = DeviceRunnerClient::localhost(port);
    client.act(&tap(1.0, 1.0)).unwrap();
    let err = client.act(&tap(2.0, 2.0)).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("not sent again"), "{text}");
    stop_server(port);
    let repeated = server.join().unwrap();
    assert!(
        repeated.is_empty(),
        "the tap was sent again on a new connection: {repeated:?}"
    );
}

#[test]
fn a_get_whose_reply_is_lost_is_retried_on_a_fresh_connection() {
    let (port, server) = serve_then_drop_after_reading(READY_STATUS, READY_STATUS);
    let client = DeviceRunnerClient::localhost(port);
    assert!(client.status().unwrap().ready);
    assert!(
        client.status().unwrap().ready,
        "GET /status is safe to repeat"
    );
    // Close the pooled fresh connection so the server moves on to the STOP connection.
    drop(client);
    stop_server(port);
    assert_eq!(server.join().unwrap(), vec!["GET /status HTTP/1.1"]);
}

#[test]
fn a_pooled_connection_the_runner_closed_is_replaced_before_sending() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (closed_tx, closed_rx) = mpsc::channel();
    let server = thread::spawn(move || {
        let mut seen = Vec::new();
        let (mut first, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(first.try_clone().unwrap());
        seen.push(read_request(&mut reader).unwrap());
        reply(&mut first, OK_ACT);
        first.shutdown(std::net::Shutdown::Both).unwrap();
        drop(reader);
        drop(first);
        closed_tx.send(()).unwrap();
        let (mut second, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(second.try_clone().unwrap());
        seen.push(read_request(&mut reader).unwrap());
        reply(&mut second, OK_ACT);
        seen
    });
    let client = DeviceRunnerClient::localhost(port);
    client.act(&tap(1.0, 1.0)).unwrap();
    closed_rx.recv().unwrap();
    client.act(&tap(2.0, 2.0)).unwrap();
    assert_eq!(
        server.join().unwrap(),
        vec!["POST /xcloom/act HTTP/1.1", "POST /xcloom/act HTTP/1.1"]
    );
}

#[test]
fn host_header_override_replaces_the_forwarded_local_port() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let mut head = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" {
                break;
            }
            head.push_str(&line);
        }
        reply(&mut s, READY_STATUS);
        head
    });
    DeviceRunnerClient::localhost(port)
        .with_host_header("127.0.0.1:8790")
        .status()
        .unwrap();
    let head = server.join().unwrap();
    assert!(head.contains("Host: 127.0.0.1:8790\r\n"), "{head}");
}

#[test]
fn swipe_points_follow_the_viewport_and_stay_inside_it() {
    let (sx, sy, ex, ey) = swipe_coords_in_viewport("up", 300.0, 466.0, 678.0).unwrap();
    assert_eq!((sx, ex), (233.0, 233.0));
    assert_eq!((sy, ey), (339.0 + 150.0, 339.0 - 150.0));
    let (sx, _, ex, _) = swipe_coords_in_viewport("right", 5000.0, 951.0, 669.0).unwrap();
    assert!(sx >= 24.0 && ex <= 951.0 - 24.0, "{sx}..{ex}");
    assert!(swipe_coords_in_viewport("diagonal", 100.0, 400.0, 800.0).is_err());
    assert!(swipe_coords_in_viewport("up", 100.0, 0.0, 0.0).is_err());
    assert!(swipe_coords_in_viewport("up", -5.0, 400.0, 800.0).is_err());
}

#[test]
fn act_screenshot_without_image_data_is_an_error_and_writes_nothing() {
    let tmp = tempfile::TempDir::new().unwrap();
    let out = tmp.path().join("after.png");
    let mut resp = DeviceActResponse {
        ok: true,
        op: "tap".into(),
        detail: "tapped".into(),
        roundtrip_ms: 1.0,
        layout_ms: None,
        phys_footprint_bytes: None,
        fps: None,
        used_pipelined_endpoint: true,
        tree: None,
        compact_tree: None,
        screenshot_png_base64: None,
        is_wireframe_fallback: false,
    };
    let err = resp.write_screenshot(&out).unwrap_err().to_string();
    assert!(err.contains("no screenshot"), "{err}");
    assert!(!out.exists());
    resp.screenshot_png_base64 = Some("not base64!".into());
    assert!(resp.write_screenshot(&out).is_err());
    assert!(!out.exists());
    resp.screenshot_png_base64 = Some("iVBORw0KGgo=".into());
    assert_eq!(resp.write_screenshot(&out).unwrap(), 8);
    assert_eq!(fs_read(&out)[..4], [0x89, b'P', b'N', b'G']);
}

fn fs_read(p: &std::path::Path) -> Vec<u8> {
    std::fs::read(p).unwrap()
}

#[test]
fn chunked_body_decodes_extensions_and_trailers_and_rejects_truncation() {
    use std::io::Cursor;
    let decode = |wire: &[u8], max: usize| read_chunked_body(&mut Cursor::new(wire), max);

    let ok = decode(
        b"4;name=v\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: 1\r\n\r\n",
        64,
    )
    .unwrap();
    assert_eq!(ok, b"Wikipedia");
    assert_eq!(decode(b"0\r\n\r\n", 64).unwrap(), b"");

    // Each of these used to decode as a shorter (or empty) body with no error.
    for (wire, why) in [
        (&b"zz\r\nWiki\r\n0\r\n\r\n"[..], "non-hex chunk size"),
        (b"\r\nWiki\r\n0\r\n\r\n", "empty chunk-size line"),
        (b"4\r\nWiki\r\n", "stream ends before the last chunk"),
        (b"4\r\nWiki", "stream ends after chunk data"),
        (
            b"4\r\nWikiXX5\r\npedia\r\n0\r\n\r\n",
            "chunk not followed by CRLF",
        ),
        (b"4\r\nWiki\r\n0\r\n", "stream ends inside the trailer"),
    ] {
        assert!(decode(wire, 64).is_err(), "{why} must be an error");
    }

    let err = decode(b"5\r\npedia\r\n0\r\n\r\n", 4).unwrap_err();
    assert!(err.to_string().contains("exceeds"), "{err}");
}

#[test]
fn reply_lines_and_field_sections_are_capped() {
    use std::io::Cursor;
    let decode = |wire: &[u8]| read_chunked_body(&mut Cursor::new(wire), 1 << 20);

    // A line of exactly MAX_LINE_BYTES (CRLF included) is accepted; one byte more is not.
    let pad = |len: usize| format!("X-P: {}\r\n", "a".repeat(len - 7));
    let at_cap = format!("1\r\nA\r\n0\r\n{}\r\n", pad(MAX_LINE_BYTES));
    assert_eq!(decode(at_cap.as_bytes()).unwrap(), b"A");
    let over = format!("1\r\nA\r\n0\r\n{}\r\n", pad(MAX_LINE_BYTES + 1));
    let err = decode(over.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("line exceeds"), "{err}");

    // A chunk-size line that never ends is refused after MAX_LINE_BYTES, not buffered.
    let endless_size = vec![b'0'; 1 << 20];
    let err = decode(&endless_size).unwrap_err();
    assert!(err.to_string().contains("line exceeds"), "{err}");

    // Many short trailer lines: refused once their total passes MAX_FIELD_SECTION_BYTES.
    let line = pad(1024);
    let n = MAX_FIELD_SECTION_BYTES / line.len() + 1;
    let many = format!("0\r\n{}\r\n", line.repeat(n));
    let err = decode(many.as_bytes()).unwrap_err();
    assert!(err.to_string().contains("trailer section exceeds"), "{err}");
    let fits = format!("0\r\n{}\r\n", line.repeat(n - 2));
    assert_eq!(decode(fits.as_bytes()).unwrap(), b"");
}

#[test]
fn an_oversized_reply_header_is_refused() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        read_request(&mut reader).unwrap();
        let huge = "a".repeat(MAX_LINE_BYTES * 4);
        let head = format!("HTTP/1.1 200 OK\r\nX-Huge: {huge}\r\nContent-Length: 2\r\n\r\n{{}}");
        let _ = stream.write_all(head.as_bytes());
    });
    let err = DeviceRunnerClient::localhost(port)
        .with_timeout(Duration::from_secs(10))
        .status()
        .unwrap_err();
    assert!(format!("{err:#}").contains("line exceeds"), "{err:#}");
    server.join().unwrap();
}
