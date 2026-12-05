//! Physical device (`xcloom device`) and macOS accessibility (`xcloom macos-ui`) CLI argument types.

use clap::{Args, Subcommand};
use serde::{Deserialize, Deserializer};
use std::path::PathBuf;
use xcloom_sim::physical_device::managed_runner::RunnerStartOptions;

/// Reads an optional TCP port, rejecting values outside 1..=65535 instead of truncating them.
fn port_opt<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u16>, D::Error> {
    use serde::de::Error;
    let raw = Option::<serde_json::Value>::deserialize(d)?;
    let Some(v) = raw.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let n = v.as_u64().ok_or_else(|| {
        D::Error::custom(format!("port must be an integer from 1 to 65535, got {v}"))
    })?;
    u16::try_from(n)
        .ok()
        .filter(|p| *p > 0)
        .map(Some)
        .ok_or_else(|| D::Error::custom(format!("port {n} is out of range (1-65535)")))
}

/// How to start the managed XCLoomDeviceRunner (`device runner start`). MCP `xcloom_device`
/// deserializes its arguments into the same struct.
#[derive(Args, Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(crate) struct RunnerStartArgs {
    /// Device UDID or name (default: the only connected device)
    #[arg(long, default_value = "auto")]
    pub(crate) device: String,
    /// Exported XCLoomDeviceRunner.xcodeproj to build (default: one xcloom exports into its state directory)
    #[arg(long)]
    pub(crate) project: Option<PathBuf>,
    /// Bundle identifier prefix used when xcloom exports the runner project
    #[arg(long = "bundle-id-prefix")]
    pub(crate) bundle_id_prefix: Option<String>,
    /// Apple Team ID that signs the runner
    #[arg(long = "team-id")]
    pub(crate) team_id: Option<String>,
    /// Port the runner listens on inside the phone (default 8100)
    #[arg(long = "runner-port")]
    #[serde(deserialize_with = "port_opt")]
    pub(crate) runner_port: Option<u16>,
    /// Local port forwarded to the runner over USB (default: a free port)
    #[arg(long = "local-port")]
    #[serde(deserialize_with = "port_opt")]
    pub(crate) local_port: Option<u16>,
    /// Seconds to wait for the runner to answer after launch (default 180)
    #[arg(long = "ready-timeout-secs")]
    pub(crate) ready_timeout_secs: Option<u64>,
}

impl RunnerStartArgs {
    pub(crate) fn to_options_with_bundle_id(
        &self,
        bundle_id: Option<String>,
    ) -> RunnerStartOptions {
        RunnerStartOptions {
            device: self.device.clone(),
            project: self.project.clone(),
            bundle_id_prefix: self.bundle_id_prefix.clone(),
            team_id: self.team_id.clone(),
            device_port: self.runner_port,
            local_port: self.local_port,
            ready_timeout_secs: self.ready_timeout_secs,
            bundle_id,
        }
    }
}

fn default_device_ack_timeout_secs() -> u64 {
    20
}

/// Which device transport `device tree/tap/type/swipe/screenshot/act` talk to. With `--room-id`,
/// they send encrypted commands directly over the paired E2EE tunnel room (no USB/runner needed).
/// Without `--room-id` and `--port`, they use the managed USB runner for `--device`, starting it
/// when none is running; with `--port`, they talk to a runner you started yourself.
#[derive(Args, Debug, Clone, Deserialize)]
#[serde(default)]
pub(crate) struct DeviceRunnerArgs {
    #[command(flatten)]
    #[serde(flatten)]
    pub(crate) start: RunnerStartArgs,
    /// Target app bundle identifier to launch/attach on the USB runner via POST /wda/apps/launch instead of SpringBoard
    #[arg(long = "bundle-id")]
    pub(crate) bundle_id: Option<String>,
    /// Host of a runner you started yourself (needs --port)
    #[arg(long)]
    pub(crate) host: Option<String>,
    /// Port of a runner you started yourself; skips the managed runner
    #[arg(long)]
    #[serde(deserialize_with = "port_opt")]
    pub(crate) port: Option<u16>,
    /// E2EE tunnel room ID (`xcloom preview --live` / `xcloom tunnel start`) for remote control without USB
    #[arg(long = "room-id", visible_alias = "room")]
    pub(crate) room_id: Option<String>,
    /// Approve the paired tunnel device with this key fingerprint without prompting
    #[arg(long = "accept-device", value_name = "FINGERPRINT")]
    pub(crate) accept_device: Option<String>,
    /// Seconds to wait for the device's encrypted E2EE reply (default 20)
    #[arg(
        long = "ack-timeout-secs",
        default_value_t = default_device_ack_timeout_secs()
    )]
    #[serde(default = "default_device_ack_timeout_secs")]
    pub(crate) ack_timeout_secs: u64,
}

impl DeviceRunnerArgs {
    pub(crate) fn to_start_options(&self) -> RunnerStartOptions {
        self.start.to_options_with_bundle_id(self.bundle_id.clone())
    }
}

impl Default for DeviceRunnerArgs {
    fn default() -> Self {
        Self {
            start: RunnerStartArgs::default(),
            bundle_id: None,
            host: None,
            port: None,
            room_id: None,
            accept_device: None,
            ack_timeout_secs: default_device_ack_timeout_secs(),
        }
    }
}

/// `device export-runner` options; MCP `export_runner` deserializes into the same struct.
#[derive(Args, Debug, Clone, Deserialize)]
#[serde(default)]
pub(crate) struct ExportRunnerArgs {
    /// Directory to write the Xcode project into
    pub(crate) out_dir: PathBuf,
    /// Bundle identifier prefix for the runner app
    #[arg(long = "bundle-id-prefix", default_value = "com.example.xcloomrunner")]
    pub(crate) bundle_id_prefix: String,
    /// Team ID to put in the project for signing
    #[arg(long = "team-id", default_value = "", hide_default_value = true)]
    pub(crate) team_id: String,
}

impl Default for ExportRunnerArgs {
    fn default() -> Self {
        Self {
            out_dir: PathBuf::from("./XCLoomDeviceRunner"),
            bundle_id_prefix: "com.example.xcloomrunner".to_string(),
            team_id: String::new(),
        }
    }
}

#[derive(Args)]
pub(crate) struct DeviceRunnerStartArgs {
    #[command(flatten)]
    pub(crate) opts: RunnerStartArgs,
    /// Target app bundle identifier to launch/attach on the runner via POST /wda/apps/launch
    #[arg(long = "bundle-id")]
    pub(crate) bundle_id: Option<String>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct DeviceRunnerAttachArgs {
    /// Bundle identifier of the target app to launch/attach on the runner
    pub(crate) bundle_id: String,
    #[command(flatten)]
    pub(crate) start: RunnerStartArgs,
    /// Host of a runner you started yourself (needs --port)
    #[arg(long)]
    pub(crate) host: Option<String>,
    /// Port of a runner you started yourself; skips the managed runner
    #[arg(long)]
    pub(crate) port: Option<u16>,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
    /// Optional arguments passed to the target app
    #[arg(trailing_var_arg = true)]
    pub(crate) args: Vec<String>,
}

#[derive(Subcommand)]
pub(crate) enum DeviceRunnerSub {
    /// Build the XCLoomDeviceRunner once, start it on the device and forward a local port to it over USB
    Start(Box<DeviceRunnerStartArgs>),
    /// Stop the managed runner and wait until its processes have exited
    Stop {
        /// Device UDID or name (default: the only recorded runner)
        #[arg(long, default_value = "auto")]
        device: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Report whether the managed runner is running and answering (`unavailable` with the reason otherwise)
    Status {
        /// Device UDID or name (default: the only recorded runner)
        #[arg(long, default_value = "auto")]
        device: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Launch and attach the USB XCLoomDeviceRunner to a target app bundle ID via POST /wda/apps/launch
    #[command(visible_alias = "launch")]
    Attach(Box<DeviceRunnerAttachArgs>),
    /// Internal: the supervisor process `start` launches
    #[command(hide = true)]
    Serve {
        /// Runner state file written by `start`
        #[arg(long)]
        state: PathBuf,
    },
}

#[derive(Args)]
pub(crate) struct MacosUiTreeArgs {
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Bundle identifier of the running app, e.g. com.apple.Calculator"
    )]
    pub(crate) bundle: String,
    #[arg(
        long,
        help = "Process ID of the running app (takes precedence over --bundle)"
    )]
    pub(crate) pid: Option<i32>,
    /// Bundle identifier or app name (alternative to --bundle)
    #[arg(default_value = "", hide_default_value = true)]
    pub(crate) target_app: String,
    /// Print the full tree as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct MacosUiTapArgs {
    /// Element to press: @eN from `tree`, label:<text> or id:<identifier>
    pub(crate) selector: String,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Bundle identifier of the running app, e.g. com.apple.Calculator"
    )]
    pub(crate) bundle: String,
    #[arg(
        long,
        help = "Process ID of the running app (takes precedence over --bundle)"
    )]
    pub(crate) pid: Option<i32>,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Bundle identifier or app name (used when --bundle and --pid are not given)"
    )]
    pub(crate) app: String,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct MacosUiTypeArgs {
    /// Text to set
    pub(crate) text: String,
    /// Field to set (default: the focused element)
    #[arg(long)]
    pub(crate) selector: Option<String>,
    /// Also send the field's confirm action (like pressing Return) after setting the text
    #[arg(long)]
    pub(crate) confirm: bool,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Bundle identifier of the running app, e.g. com.apple.Calculator"
    )]
    pub(crate) bundle: String,
    #[arg(
        long,
        help = "Process ID of the running app (takes precedence over --bundle)"
    )]
    pub(crate) pid: Option<i32>,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Bundle identifier or app name (used when --bundle and --pid are not given)"
    )]
    pub(crate) app: String,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct MacosUiScreenshotArgs {
    /// Output PNG path
    pub(crate) out: PathBuf,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Bundle identifier of the running app, e.g. com.apple.Calculator"
    )]
    pub(crate) bundle: String,
    #[arg(
        long,
        help = "Process ID of the running app (takes precedence over --bundle)"
    )]
    pub(crate) pid: Option<i32>,
    #[arg(
        long,
        default_value = "",
        hide_default_value = true,
        help = "Bundle identifier or app name (used when --bundle and --pid are not given)"
    )]
    pub(crate) app: String,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Subcommand)]
pub(crate) enum MacosUiSub {
    /// Print the app's accessibility tree with short element references (@e1, @e2, ...) without focusing it
    Tree(Box<MacosUiTreeArgs>),
    /// Press a UI element (@e1, label:..., id:...) without moving the cursor or taking focus
    Tap(Box<MacosUiTapArgs>),
    /// Set the text of a field through Accessibility, without sending keystrokes
    Type(Box<MacosUiTypeArgs>),
    /// Save a PNG of the app's window without bringing it to the front
    Screenshot(Box<MacosUiScreenshotArgs>),
}

#[derive(Args)]
pub(crate) struct DeviceTreeArgs {
    #[command(flatten)]
    pub(crate) runner: DeviceRunnerArgs,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct DeviceTapArgs {
    /// Element (@eN, label:..., id:...) or "x,y" point in points
    pub(crate) target: String,
    #[command(flatten)]
    pub(crate) runner: DeviceRunnerArgs,
    /// Do not return the UI tree after the action
    #[arg(long = "no-tree")]
    pub(crate) no_tree: bool,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct DeviceTypeArgs {
    /// Text to type
    pub(crate) text: String,
    /// Field to tap before typing (default: the focused field)
    #[arg(long)]
    pub(crate) target: Option<String>,
    #[command(flatten)]
    pub(crate) runner: DeviceRunnerArgs,
    /// Do not return the UI tree after the action
    #[arg(long = "no-tree")]
    pub(crate) no_tree: bool,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct DeviceSwipeArgs {
    /// up, down, left or right
    pub(crate) direction: String,
    /// Swipe length in points
    #[arg(long, default_value_t = 300.0)]
    pub(crate) distance: f64,
    #[command(flatten)]
    pub(crate) runner: DeviceRunnerArgs,
    /// Do not return the UI tree after the action
    #[arg(long = "no-tree")]
    pub(crate) no_tree: bool,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct DeviceScreenshotArgs {
    /// Output PNG path
    pub(crate) out: PathBuf,
    #[command(flatten)]
    pub(crate) runner: DeviceRunnerArgs,
    /// Print the result as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct DeviceActArgs {
    /// Action: tap, type, swipe, press_button or tree
    pub(crate) op: String,
    #[command(flatten)]
    pub(crate) runner: DeviceRunnerArgs,
    /// Element to act on (@eN, label:..., id:...)
    #[arg(long)]
    pub(crate) target: Option<String>,
    /// X coordinate in points (tap / swipe start)
    #[arg(long)]
    pub(crate) x: Option<f64>,
    /// Y coordinate in points (tap / swipe start)
    #[arg(long)]
    pub(crate) y: Option<f64>,
    /// Swipe end X coordinate in points
    #[arg(long = "to-x")]
    pub(crate) to_x: Option<f64>,
    /// Swipe end Y coordinate in points
    #[arg(long = "to-y")]
    pub(crate) to_y: Option<f64>,
    /// Swipe duration in seconds
    #[arg(long = "duration")]
    pub(crate) duration_secs: Option<f64>,
    /// Text to type (op `type`)
    #[arg(long)]
    pub(crate) text: Option<String>,
    /// Hardware button to press (op `press_button`), e.g. home or volumeUp
    #[arg(long)]
    pub(crate) button: Option<String>,
    /// Do not return the UI tree after the action
    #[arg(long = "no-tree")]
    pub(crate) no_tree: bool,
    /// Also save a screenshot taken after the action to this PNG path
    #[arg(long = "screenshot")]
    pub(crate) screenshot_out: Option<PathBuf>,
    /// Print the response as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Subcommand)]
pub(crate) enum DeviceSub {
    /// List connected iPhones and iPads
    List {
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Install an .app or .ipa on a device
    Install {
        /// The .app or .ipa to install
        app_path: PathBuf,
        /// Device UDID or name (default: the only connected device)
        #[arg(long, default_value = "auto")]
        device: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Launch an installed app on a device
    Launch {
        /// Bundle identifier of the app to launch
        bundle_id: String,
        /// Device UDID or name (default: the only connected device)
        #[arg(long, default_value = "auto")]
        device: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
        /// Arguments passed to the app
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
    },
    /// Stop a running app on a device
    Terminate {
        /// Bundle identifier (or PID) of the app to stop
        bundle_id: String,
        /// Device UDID or name (default: the only connected device)
        #[arg(long, default_value = "auto")]
        device: String,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Copy crash reports (.ips) from a device, optionally symbolicating them with --dsym
    Crashes {
        /// Directory to copy crash reports into
        #[arg(default_value = "./device-crashes")]
        out_dir: PathBuf,
        /// Device UDID or name (default: the only connected device)
        #[arg(long, default_value = "auto")]
        device: String,
        /// dSYM or .xcarchive used to symbolicate the copied reports
        #[arg(long)]
        dsym: Option<PathBuf>,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Start, stop or check the managed XCLoomDeviceRunner that tree/tap/type/swipe/screenshot/act use
    Runner {
        #[command(subcommand)]
        sub: DeviceRunnerSub,
    },
    /// Print the device screen's accessibility tree through the XCLoomDeviceRunner
    Tree(Box<DeviceTreeArgs>),
    /// Tap an element (@eN, label:..., id:...) or an "x,y" point on a device
    Tap(Box<DeviceTapArgs>),
    /// Type text into the focused field (or --target) on a device
    Type(Box<DeviceTypeArgs>),
    /// Swipe up, down, left or right on a device
    Swipe(Box<DeviceSwipeArgs>),
    /// Save a PNG screenshot from a device (a wireframe image if the screen is protected)
    Screenshot(Box<DeviceScreenshotArgs>),
    /// Run one UI action on a device and return the resulting UI tree
    Act(Box<DeviceActArgs>),
    /// Export the in-app hot-reload agent (`XCLoomHotAgent`, all `#if DEBUG`) as a local Swift package or a single file
    ExportAgent {
        /// Directory to write the package or file into
        #[arg(default_value = "./XCLoomHotAgentExport")]
        out_dir: PathBuf,
        #[arg(
            long,
            default_value = "spm",
            help = "spm = local Swift package `XCLoomHotAgent`; file = single `XCLoomDeviceAppHotAgent.swift`"
        )]
        format: String,
        /// Print the list of written files as JSON
        #[arg(long)]
        json: bool,
    },
    /// Write the XCLoomDeviceRunner Xcode project that device tree/tap/type/swipe need on the phone
    ExportRunner {
        #[command(flatten)]
        opts: ExportRunnerArgs,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
}
