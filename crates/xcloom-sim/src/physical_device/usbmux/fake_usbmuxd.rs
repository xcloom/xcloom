//! A fake usbmuxd on a Unix socket, speaking the real framing, for tests.

use super::{encode_message, UsbmuxDevice};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{mpsc, Arc};
use tempfile::TempDir;

pub(crate) const UDID: &str = "00008110-000A1B2C3D4E5F60";
pub(crate) const DEVICE_ID: u64 = 7;

/// What the fake usbmuxd saw in one `Connect` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SeenConnect {
    pub(crate) device_id: u64,
    pub(crate) port_number: u64,
}

/// Reads one request with the real framing and checks the header fields.
fn read_request(stream: &mut UnixStream) -> Option<(u32, plist::Dictionary)> {
    let mut header = [0u8; 16];
    stream.read_exact(&mut header).ok()?;
    let word = |i: usize| u32::from_le_bytes(header[i * 4..i * 4 + 4].try_into().unwrap());
    assert_eq!(word(1), 1, "protocol version");
    assert_eq!(word(2), 8, "message type (plist)");
    let total = word(0) as usize;
    assert!(total >= 16);
    let mut payload = vec![0u8; total - 16];
    stream.read_exact(&mut payload).unwrap();
    let dict = plist::Value::from_reader(std::io::Cursor::new(payload))
        .unwrap()
        .into_dictionary()
        .unwrap();
    Some((word(3), dict))
}

fn write_reply(stream: &mut UnixStream, tag: u32, dict: plist::Dictionary) {
    let mut payload = Vec::new();
    plist::Value::Dictionary(dict)
        .to_writer_xml(&mut payload)
        .unwrap();
    stream
        .write_all(&encode_message(tag, &payload).unwrap())
        .unwrap();
}

fn device_list_reply(device: &UsbmuxDevice) -> plist::Dictionary {
    let mut props = plist::Dictionary::new();
    props.insert("SerialNumber".into(), device.serial.clone().into());
    props.insert(
        "ConnectionType".into(),
        device.connection_type.clone().into(),
    );
    props.insert(
        "DeviceID".into(),
        plist::Value::Integer(device.device_id.into()),
    );
    let mut dev = plist::Dictionary::new();
    dev.insert(
        "DeviceID".into(),
        plist::Value::Integer(device.device_id.into()),
    );
    dev.insert("MessageType".into(), "Attached".into());
    dev.insert("Properties".into(), plist::Value::Dictionary(props));
    let mut reply = plist::Dictionary::new();
    reply.insert(
        "DeviceList".into(),
        plist::Value::Array(vec![plist::Value::Dictionary(dev)]),
    );
    reply
}

fn result_reply(number: u64) -> plist::Dictionary {
    let mut reply = plist::Dictionary::new();
    reply.insert("MessageType".into(), "Result".into());
    reply.insert("Number".into(), plist::Value::Integer(number.into()));
    reply
}

/// Starts a fake usbmuxd that lists one USB device ([`UDID`], [`DEVICE_ID`]) and answers
/// `Connect` with `connect_result`. After a successful `Connect` the socket is handed to
/// `device`, which plays the device side of the TCP stream.
pub(crate) fn spawn(
    connect_result: u64,
    device: impl Fn(UnixStream) + Send + Sync + 'static,
) -> (TempDir, PathBuf, mpsc::Receiver<SeenConnect>) {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("usbmuxd");
    let listener = UnixListener::bind(&sock).unwrap();
    let (tx, rx) = mpsc::channel();
    let device = Arc::new(device);
    let listed = UsbmuxDevice {
        device_id: DEVICE_ID,
        serial: UDID.to_string(),
        connection_type: "USB".to_string(),
    };
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut s) = conn else { return };
            let tx = tx.clone();
            let device = device.clone();
            let listed = listed.clone();
            std::thread::spawn(move || {
                let Some((tag, req)) = read_request(&mut s) else {
                    return;
                };
                match req.get("MessageType").and_then(plist::Value::as_string) {
                    Some("ListDevices") => write_reply(&mut s, tag, device_list_reply(&listed)),
                    Some("Connect") => {
                        let _ = tx.send(SeenConnect {
                            device_id: req["DeviceID"].as_unsigned_integer().unwrap(),
                            port_number: req["PortNumber"].as_unsigned_integer().unwrap(),
                        });
                        write_reply(&mut s, tag, result_reply(connect_result));
                        if connect_result == 0 {
                            device(s);
                        }
                    }
                    other => panic!("unexpected usbmux request {other:?}"),
                }
            });
        }
    });
    (dir, sock, rx)
}
