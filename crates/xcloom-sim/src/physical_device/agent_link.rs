//! The host side of the in-app `XCLoomHotAgent` on a USB-attached iPhone.
//!
//! The agent listens on the phone's loopback interface (default port 8790) and accepts only
//! requests carrying the token it was launched with. The caller generates that token, passes it
//! to the app at launch ([`agent_launch_env`]) and uses the same token in
//! [`PhysicalAgentLink`], which reaches the agent through a usbmux forward.

use super::usbmux::{ForwardSpec, UsbmuxForwarder, USBMUXD_SOCKET};
use super::DeviceRunnerClient;
use anyhow::{bail, Result};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;

/// Port the in-app `XCLoomHotAgent` listens on when the launch environment does not set one.
/// The XCTest runner uses 8100; the two never share a port.
pub const DEFAULT_HOT_AGENT_PORT: u16 = 8790;

/// Launch environment that makes the in-app agent listen on `port` and accept `token`.
/// Pass it to [`super::device_launch_app_with_env`] and the same token to
/// [`PhysicalAgentLink::open`].
pub fn agent_launch_env(token: &str, port: u16) -> Vec<(String, String)> {
    vec![
        ("XCLOOM_RUNNER_TOKEN".to_string(), token.to_string()),
        ("XCLOOM_HOT_AGENT_PORT".to_string(), port.to_string()),
    ]
}

/// A client for the in-app agent plus the usbmux forward it talks through (when the agent is on
/// the phone's loopback). Dereferences to [`DeviceRunnerClient`].
pub struct PhysicalAgentLink {
    client: DeviceRunnerClient,
    _forward: Option<UsbmuxForwarder>,
}

impl PhysicalAgentLink {
    /// Connects to the agent of the app on `device` (a selector for
    /// [`super::resolve_physical_device_id`]). With a loopback `host` the agent is reached
    /// through usbmuxd at `port` on the phone; any other `host` is dialed directly (an agent
    /// started with `XCLOOM_RUNNER_BIND` on a reachable address).
    pub fn open(device: &str, host: &str, port: u16, token: &str) -> Result<Self> {
        if token.trim().is_empty() {
            bail!("the agent token is empty; generate one and pass it to the app at launch");
        }
        if !is_loopback_host(host) {
            return Ok(Self {
                client: DeviceRunnerClient::new(host, port).with_token(token),
                _forward: None,
            });
        }
        let udid = super::resolve_physical_device_id(device)?;
        Self::through_usbmux(Path::new(USBMUXD_SOCKET), &udid, port, token)
    }

    /// Forwards a free local port to `device_port` on the phone with `udid` through the usbmuxd
    /// socket at `usbmuxd` and returns a client for it.
    pub fn through_usbmux(
        usbmuxd: &Path,
        udid: &str,
        device_port: u16,
        token: &str,
    ) -> Result<Self> {
        let forward = UsbmuxForwarder::start(ForwardSpec {
            usbmuxd: usbmuxd.to_path_buf(),
            udid: udid.to_string(),
            device_port,
            local: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        })?;
        let client = DeviceRunnerClient::new("127.0.0.1", forward.local_addr().port())
            .with_token(token)
            .with_host_header(format!("127.0.0.1:{device_port}"));
        Ok(Self {
            client,
            _forward: Some(forward),
        })
    }
}

impl std::ops::Deref for PhysicalAgentLink {
    type Target = DeviceRunnerClient;
    fn deref(&self) -> &DeviceRunnerClient {
        &self.client
    }
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests;
