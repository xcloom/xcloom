//! usbmuxd client and a loopback port forwarder to a port on an attached iPhone.
//!
//! The on-device XCLoomDeviceRunner and XCLoomHotAgent listen on the phone's own loopback
//! interface. usbmuxd (`/var/run/usbmuxd`) can open a TCP connection to such a port over USB (or
//! over the network for devices paired for it): the client sends `Connect` with the device's
//! usbmux `DeviceID` and the port, and once usbmuxd answers `Result` with `Number` 0 the Unix
//! socket carries the raw TCP stream.
//!
//! Each message is a 16-byte little-endian header (total length including the header,
//! protocol version 1, message type 8 for XML plist, and a tag echoed in the reply) followed by
//! the plist payload.
//!
//! [`UsbmuxForwarder`] accepts on `127.0.0.1:<local>` and opens one usbmux connection per
//! accepted TCP connection, copying bytes both ways until either side closes.

use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// The system usbmuxd socket on macOS and Linux.
pub const USBMUXD_SOCKET: &str = "/var/run/usbmuxd";

const HEADER_LEN: usize = 16;
const PROTOCOL_VERSION: u32 = 1;
const MESSAGE_PLIST: u32 = 8;
const MAX_MESSAGE_BYTES: u32 = 4 * 1024 * 1024;
const CONTROL_TIMEOUT: Duration = Duration::from_secs(10);
const PROG_NAME: &str = "xcloom";

/// One device usbmuxd knows about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UsbmuxDevice {
    /// usbmuxd's handle for the device; it changes when the device reconnects.
    pub device_id: u64,
    /// The device UDID (`SerialNumber`).
    pub serial: String,
    /// `USB` or `Network`.
    pub connection_type: String,
}

/// Encodes one usbmux message: the 16-byte header followed by `payload`.
pub fn encode_message(tag: u32, payload: &[u8]) -> Result<Vec<u8>> {
    let total = u32::try_from(HEADER_LEN + payload.len())
        .ok()
        .filter(|n| *n <= MAX_MESSAGE_BYTES)
        .ok_or_else(|| anyhow::anyhow!("usbmux message of {} bytes is too large", payload.len()))?;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&PROTOCOL_VERSION.to_le_bytes());
    out.extend_from_slice(&MESSAGE_PLIST.to_le_bytes());
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Reads one usbmux plist message and returns its tag and dictionary.
pub fn read_message(stream: &mut impl Read) -> Result<(u32, plist::Dictionary)> {
    let mut header = [0u8; HEADER_LEN];
    stream
        .read_exact(&mut header)
        .context("reading usbmux reply header")?;
    let word = |i: usize| u32::from_le_bytes(header[i * 4..i * 4 + 4].try_into().unwrap());
    let (total, version, kind, tag) = (word(0), word(1), word(2), word(3));
    if version != PROTOCOL_VERSION || kind != MESSAGE_PLIST {
        bail!("usbmuxd replied with protocol version {version}, message type {kind} (expected 1 and 8)");
    }
    if (total as usize) < HEADER_LEN || total > MAX_MESSAGE_BYTES {
        bail!("usbmuxd reply has an invalid length {total}");
    }
    let mut payload = vec![0u8; total as usize - HEADER_LEN];
    stream
        .read_exact(&mut payload)
        .context("reading usbmux reply payload")?;
    let dict = plist::Value::from_reader(std::io::Cursor::new(payload))
        .context("decoding usbmux plist reply")?
        .into_dictionary()
        .ok_or_else(|| anyhow::anyhow!("usbmux reply is not a plist dictionary"))?;
    Ok((tag, dict))
}

fn request_dict(message_type: &str) -> plist::Dictionary {
    let mut d = plist::Dictionary::new();
    d.insert("MessageType".into(), message_type.into());
    d.insert("ClientVersionString".into(), "xcloom-usbmux".into());
    d.insert("ProgName".into(), PROG_NAME.into());
    d.insert("kLibUSBMuxVersion".into(), plist::Value::Integer(3.into()));
    d
}

/// The `PortNumber` value usbmuxd expects: the port in network byte order, read as a host
/// integer (what `htons(port)` returns).
pub fn port_in_network_order(port: u16) -> u16 {
    port.to_be()
}

/// Text for a usbmuxd `Result` error number.
fn result_error_text(number: u64, port: u16) -> String {
    match number {
        1 => "usbmuxd rejected the request (bad command)".to_string(),
        2 => "the device is no longer attached to usbmuxd".to_string(),
        3 => format!("connection refused: nothing listens on port {port} on the device"),
        6 => "usbmuxd does not support this protocol version".to_string(),
        n => format!("usbmuxd returned error {n}"),
    }
}

/// A connection to usbmuxd.
pub struct UsbmuxClient {
    socket_path: PathBuf,
    tag: AtomicU32,
}

impl UsbmuxClient {
    /// The system usbmuxd at [`USBMUXD_SOCKET`].
    pub fn system() -> Self {
        Self::at(USBMUXD_SOCKET)
    }

    /// usbmuxd listening on `socket_path`.
    pub fn at(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            tag: AtomicU32::new(1),
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn open(&self) -> Result<UnixStream> {
        let s = UnixStream::connect(&self.socket_path).with_context(|| {
            format!(
                "connecting to usbmuxd at {} (is the device attached?)",
                self.socket_path.display()
            )
        })?;
        s.set_read_timeout(Some(CONTROL_TIMEOUT))?;
        s.set_write_timeout(Some(CONTROL_TIMEOUT))?;
        Ok(s)
    }

    fn exchange(
        &self,
        stream: &mut UnixStream,
        msg: plist::Dictionary,
    ) -> Result<plist::Dictionary> {
        let tag = self.tag.fetch_add(1, Ordering::Relaxed);
        let mut payload = Vec::new();
        plist::Value::Dictionary(msg)
            .to_writer_xml(&mut payload)
            .context("encoding usbmux request")?;
        stream
            .write_all(&encode_message(tag, &payload)?)
            .context("sending usbmux request")?;
        let (reply_tag, reply) = read_message(stream)?;
        if reply_tag != tag {
            bail!("usbmuxd answered tag {reply_tag} to request tag {tag}");
        }
        Ok(reply)
    }

    /// Devices usbmuxd currently sees.
    pub fn list_devices(&self) -> Result<Vec<UsbmuxDevice>> {
        let mut s = self.open()?;
        let reply = self.exchange(&mut s, request_dict("ListDevices"))?;
        let list = reply
            .get("DeviceList")
            .and_then(plist::Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("usbmuxd ListDevices reply has no DeviceList"))?;
        let mut out = Vec::new();
        for entry in list {
            let Some(d) = entry.as_dictionary() else {
                continue;
            };
            let props = d.get("Properties").and_then(plist::Value::as_dictionary);
            let device_id = d
                .get("DeviceID")
                .or_else(|| props.and_then(|p| p.get("DeviceID")))
                .and_then(plist::Value::as_unsigned_integer);
            let serial = props
                .and_then(|p| p.get("SerialNumber"))
                .and_then(plist::Value::as_string);
            let (Some(device_id), Some(serial)) = (device_id, serial) else {
                continue;
            };
            let connection_type = props
                .and_then(|p| p.get("ConnectionType"))
                .and_then(plist::Value::as_string)
                .unwrap_or("")
                .to_string();
            out.push(UsbmuxDevice {
                device_id,
                serial: serial.to_string(),
                connection_type,
            });
        }
        Ok(out)
    }

    /// Opens a TCP connection to `port` on the device's loopback interface. The returned socket
    /// carries the raw TCP stream.
    pub fn connect(&self, device_id: u64, port: u16) -> Result<UnixStream> {
        let mut s = self.open()?;
        let mut msg = request_dict("Connect");
        msg.insert("DeviceID".into(), plist::Value::Integer(device_id.into()));
        msg.insert(
            "PortNumber".into(),
            plist::Value::Integer(u64::from(port_in_network_order(port)).into()),
        );
        let reply = self.exchange(&mut s, msg)?;
        let number = reply
            .get("Number")
            .and_then(plist::Value::as_unsigned_integer)
            .ok_or_else(|| anyhow::anyhow!("usbmuxd Connect reply has no Result number"))?;
        if number != 0 {
            bail!("{}", result_error_text(number, port));
        }
        s.set_read_timeout(None)?;
        s.set_write_timeout(None)?;
        Ok(s)
    }

    /// The usbmux device whose UDID is `udid` (case and `-` ignored), preferring USB over the
    /// network when both are listed.
    pub fn find_device(&self, udid: &str) -> Result<UsbmuxDevice> {
        let devices = self.list_devices()?;
        pick_device(&devices, udid).cloned().ok_or_else(|| {
            let seen: Vec<&str> = devices.iter().map(|d| d.serial.as_str()).collect();
            anyhow::anyhow!(
                "device {udid} is not attached to usbmuxd (seen: {}); connect it with a USB cable",
                if seen.is_empty() {
                    "none".to_string()
                } else {
                    seen.join(", ")
                }
            )
        })
    }
}

fn normalized_udid(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The entry of `devices` for `udid`, preferring a USB connection.
pub fn pick_device<'a>(devices: &'a [UsbmuxDevice], udid: &str) -> Option<&'a UsbmuxDevice> {
    let want = normalized_udid(udid.trim());
    if want.is_empty() {
        return None;
    }
    let mut matching = devices
        .iter()
        .filter(|d| normalized_udid(&d.serial) == want);
    let first = matching.next()?;
    if first.connection_type.eq_ignore_ascii_case("USB") {
        return Some(first);
    }
    Some(
        matching
            .find(|d| d.connection_type.eq_ignore_ascii_case("USB"))
            .unwrap_or(first),
    )
}

/// What [`UsbmuxForwarder::start`] forwards.
pub struct ForwardSpec {
    pub usbmuxd: PathBuf,
    pub udid: String,
    /// Port on the device's loopback interface.
    pub device_port: u16,
    /// Local address to listen on; must be a loopback address. Port 0 picks a free port.
    pub local: SocketAddr,
}

/// Accepts TCP connections on a loopback address and forwards each to a port on the device.
/// Dropping it stops accepting; connections already open run until either side closes.
pub struct UsbmuxForwarder {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl UsbmuxForwarder {
    /// Checks that usbmuxd sees the device, binds the local address and starts accepting.
    pub fn start(spec: ForwardSpec) -> Result<Self> {
        if !spec.local.ip().is_loopback() {
            bail!(
                "refusing to forward a device port on {} (only loopback addresses are allowed)",
                spec.local
            );
        }
        let mux = Arc::new(UsbmuxClient::at(&spec.usbmuxd));
        mux.find_device(&spec.udid)?;
        let listener = TcpListener::bind(spec.local)
            .with_context(|| format!("listening on {} for the usbmux forward", spec.local))?;
        let local_addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let last_error = Arc::new(Mutex::new(None));
        let accept_thread = {
            let stop = stop.clone();
            let last_error = last_error.clone();
            let udid = spec.udid.clone();
            let device_port = spec.device_port;
            std::thread::Builder::new()
                .name(format!("usbmux-forward-{}", local_addr.port()))
                .spawn(move || {
                    for conn in listener.incoming() {
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        let Ok(tcp) = conn else { continue };
                        let mux = mux.clone();
                        let udid = udid.clone();
                        let last_error = last_error.clone();
                        std::thread::spawn(move || {
                            if let Err(e) = forward_one(&mux, &udid, device_port, tcp) {
                                *last_error.lock().unwrap() = Some(format!("{e:#}"));
                            }
                        });
                    }
                })?
        };
        Ok(Self {
            local_addr,
            stop,
            last_error,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The most recent failure to reach the device for an accepted connection.
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().unwrap().clone()
    }
}

impl Drop for UsbmuxForwarder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // Wake the blocking accept so the thread sees the stop flag.
        let _ = TcpStream::connect_timeout(&self.local_addr, Duration::from_secs(1));
        if let Some(t) = self.accept_thread.take() {
            let _ = t.join();
        }
    }
}

/// Opens the device side for one accepted connection and copies bytes both ways. The device ID
/// is looked up again for every connection because it changes when the phone reconnects.
fn forward_one(mux: &UsbmuxClient, udid: &str, device_port: u16, tcp: TcpStream) -> Result<()> {
    let device = mux.find_device(udid)?;
    let dev = match mux.connect(device.device_id, device_port) {
        Ok(s) => s,
        Err(e) => {
            let _ = tcp.shutdown(Shutdown::Both);
            return Err(e);
        }
    };
    let _ = tcp.set_nodelay(true);
    let (mut tcp_r, mut tcp_w) = (tcp.try_clone()?, tcp);
    let (mut dev_r, mut dev_w) = (dev.try_clone()?, dev);
    let upstream = std::thread::spawn(move || {
        let _ = std::io::copy(&mut tcp_r, &mut dev_w);
        let _ = dev_w.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut dev_r, &mut tcp_w);
    let _ = tcp_w.shutdown(Shutdown::Write);
    let _ = upstream.join();
    Ok(())
}

#[cfg(test)]
pub(crate) mod fake_usbmuxd;
#[cfg(test)]
mod tests;
