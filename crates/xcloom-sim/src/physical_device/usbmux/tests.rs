use super::fake_usbmuxd::{self, SeenConnect, DEVICE_ID, UDID};
use super::*;
use std::io::{BufRead, BufReader};
use tempfile::TempDir;

/// The device side used by these tests: sends `hello\n`, then echoes each line back prefixed
/// with `device:`.
fn echo_device(mut s: UnixStream) {
    s.write_all(b"hello\n").unwrap();
    let mut reader = BufReader::new(s.try_clone().unwrap());
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        s.write_all(format!("device:{line}").as_bytes()).unwrap();
        line.clear();
    }
}

fn spawn_fake_usbmuxd(
    connect_result: u64,
) -> (TempDir, PathBuf, std::sync::mpsc::Receiver<SeenConnect>) {
    fake_usbmuxd::spawn(connect_result, echo_device)
}

#[test]
fn message_header_is_length_version_plist_type_and_tag_little_endian() {
    let msg = encode_message(0x0102_0304, b"<plist/>").unwrap();
    assert_eq!(msg.len(), 16 + 8);
    assert_eq!(&msg[0..4], &24u32.to_le_bytes());
    assert_eq!(&msg[4..8], &1u32.to_le_bytes());
    assert_eq!(&msg[8..12], &8u32.to_le_bytes());
    assert_eq!(&msg[12..16], &0x0102_0304u32.to_le_bytes());
    assert_eq!(&msg[16..], b"<plist/>");
}

#[test]
fn port_number_is_sent_in_network_byte_order() {
    assert_eq!(
        port_in_network_order(8790).to_ne_bytes(),
        8790u16.to_be_bytes()
    );
    if cfg!(target_endian = "little") {
        assert_eq!(port_in_network_order(8100), 0xA41F);
    }
}

#[test]
fn forwarder_lists_the_device_connects_to_its_port_and_copies_both_ways() {
    let (_dir, sock, seen) = spawn_fake_usbmuxd(0);
    let fwd = UsbmuxForwarder::start(ForwardSpec {
        usbmuxd: sock,
        udid: UDID.to_ascii_lowercase(),
        device_port: 8790,
        local: "127.0.0.1:0".parse().unwrap(),
    })
    .unwrap();
    let mut tcp = TcpStream::connect(fwd.local_addr()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut reader = BufReader::new(tcp.try_clone().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "hello\n", "device-to-host bytes");
    tcp.write_all(b"ping\n").unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert_eq!(line, "device:ping\n", "host-to-device bytes");

    let connect = seen.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(
        connect,
        SeenConnect {
            device_id: DEVICE_ID,
            port_number: u64::from(port_in_network_order(8790)),
        }
    );
}

#[test]
fn connect_refused_by_usbmuxd_is_reported_with_the_port() {
    let (_dir, sock, _seen) = spawn_fake_usbmuxd(3);
    let err = UsbmuxClient::at(&sock)
        .connect(DEVICE_ID, 8100)
        .unwrap_err()
        .to_string();
    assert!(err.contains("connection refused"), "{err}");
    assert!(err.contains("8100"), "{err}");
}

#[test]
fn forwarded_connection_is_closed_when_the_device_refuses() {
    let (_dir, sock, _seen) = spawn_fake_usbmuxd(3);
    let fwd = UsbmuxForwarder::start(ForwardSpec {
        usbmuxd: sock,
        udid: UDID.into(),
        device_port: 8100,
        local: "127.0.0.1:0".parse().unwrap(),
    })
    .unwrap();
    let mut tcp = TcpStream::connect(fwd.local_addr()).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut buf = [0u8; 8];
    let n = tcp.read(&mut buf).unwrap_or(0);
    assert_eq!(n, 0, "the local side must see the connection closed");
}

#[test]
fn forwarder_refuses_a_device_usbmuxd_does_not_list() {
    let (_dir, sock, _seen) = spawn_fake_usbmuxd(0);
    let err = UsbmuxForwarder::start(ForwardSpec {
        usbmuxd: sock,
        udid: "00008110-FFFFFFFFFFFFFFFF".into(),
        device_port: 8790,
        local: "127.0.0.1:0".parse().unwrap(),
    })
    .err()
    .expect("unknown device must fail")
    .to_string();
    assert!(err.contains("not attached to usbmuxd"), "{err}");
    assert!(err.contains(UDID), "lists what usbmuxd sees: {err}");
}

#[test]
fn forwarder_listens_only_on_loopback() {
    let err = UsbmuxForwarder::start(ForwardSpec {
        usbmuxd: PathBuf::from("/nonexistent/usbmuxd"),
        udid: UDID.into(),
        device_port: 8790,
        local: "0.0.0.0:0".parse().unwrap(),
    })
    .err()
    .expect("non-loopback bind must fail")
    .to_string();
    assert!(err.contains("loopback"), "{err}");
}

#[test]
fn pick_device_ignores_case_and_dashes_and_prefers_usb() {
    let devices = vec![
        UsbmuxDevice {
            device_id: 1,
            serial: "00008110000A1B2C3D4E5F60".into(),
            connection_type: "Network".into(),
        },
        UsbmuxDevice {
            device_id: 2,
            serial: UDID.into(),
            connection_type: "USB".into(),
        },
    ];
    assert_eq!(
        pick_device(&devices, &UDID.to_lowercase())
            .unwrap()
            .device_id,
        2
    );
    assert!(pick_device(&devices, "").is_none());
    assert!(pick_device(&devices, "other").is_none());
}
