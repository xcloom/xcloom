use super::*;
use crate::physical_device::usbmux::fake_usbmuxd::{self, UDID};
use crate::physical_device::usbmux::port_in_network_order;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

/// Request line and lower-cased headers the stand-in agent received.
type SeenRequest = (String, HashMap<String, String>);

/// A stand-in for the in-app agent's `/reload_dylib`: records the request line and headers.
fn spawn_agent() -> (u16, mpsc::Receiver<SeenRequest>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let mut headers = HashMap::new();
        loop {
            let mut h = String::new();
            reader.read_line(&mut h).unwrap();
            if h == "\r\n" {
                break;
            }
            let (k, v) = h.split_once(':').unwrap();
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
        let len: usize = headers["content-length"].parse().unwrap();
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).unwrap();
        tx.send((line.trim().to_string(), headers)).unwrap();
        let reply = r#"{"ok":true,"generation":3,"loaded_path":"/tmp/patch_3.dylib","rebound_swift":2,"rebound_objc":0}"#;
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            reply.len()
        );
        s.write_all(head.as_bytes()).unwrap();
        s.write_all(reply.as_bytes()).unwrap();
    });
    (port, rx)
}

#[test]
fn launch_env_carries_the_callers_token_and_agent_port() {
    let env = agent_launch_env("tok-1", 8790);
    assert_eq!(
        env,
        vec![
            ("XCLOOM_RUNNER_TOKEN".to_string(), "tok-1".to_string()),
            ("XCLOOM_HOT_AGENT_PORT".to_string(), "8790".to_string()),
        ]
    );
    assert_ne!(
        DEFAULT_HOT_AGENT_PORT,
        crate::physical_device::managed_runner::DEFAULT_RUNNER_DEVICE_PORT,
        "the agent and the XCTest runner must not share a port"
    );
}

#[test]
fn reload_reaches_the_agent_port_through_usbmux_with_the_launch_token() {
    let (agent_port, seen) = spawn_agent();
    // The fake phone forwards the usbmux stream to the stand-in agent.
    let (_dir, sock, connects) = fake_usbmuxd::spawn(0, move |dev| {
        let tcp = TcpStream::connect(("127.0.0.1", agent_port)).unwrap();
        let (mut dev_r, mut tcp_w) = (dev.try_clone().unwrap(), tcp.try_clone().unwrap());
        let up = std::thread::spawn(move || {
            let _ = std::io::copy(&mut dev_r, &mut tcp_w);
        });
        let (mut tcp_r, mut dev_w) = (tcp, dev);
        let _ = std::io::copy(&mut tcp_r, &mut dev_w);
        let _ = dev_w.shutdown(std::net::Shutdown::Both);
        let _ = up.join();
    });
    let link = PhysicalAgentLink::through_usbmux(&sock, UDID, DEFAULT_HOT_AGENT_PORT, "tok-launch")
        .unwrap();
    let mut dylib = vec![0u8; 64];
    dylib[..4].copy_from_slice(&0xcffa_edfeu32.to_be_bytes());
    let reload = link.push_and_reload_dylib(3, &dylib).unwrap();
    assert_eq!(reload.rebound_swift, 2);

    let (request_line, headers) = seen.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(request_line, "POST /reload_dylib?gen=3 HTTP/1.1");
    assert_eq!(headers["authorization"], "Bearer tok-launch");
    assert_eq!(
        headers["host"], "127.0.0.1:8790",
        "the agent only accepts its own port"
    );
    let connect = connects.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(
        connect.port_number,
        u64::from(port_in_network_order(DEFAULT_HOT_AGENT_PORT))
    );
}

#[test]
fn an_empty_token_is_refused_before_anything_is_started() {
    let err = PhysicalAgentLink::open("auto", "127.0.0.1", 8790, " ")
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("token is empty"), "{err}");
}

#[test]
fn loopback_hosts_are_recognized() {
    for h in ["127.0.0.1", "localhost", "::1", "[::1]"] {
        assert!(is_loopback_host(h), "{h}");
    }
    assert!(!is_loopback_host("192.168.1.20"));
}
