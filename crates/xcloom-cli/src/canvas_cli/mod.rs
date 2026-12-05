pub mod matrix_cli;
mod mcp;

#[cfg(test)]
mod tests;

pub use matrix_cli::{
    execute_canvas_broadcast, execute_canvas_matrix_act, CanvasBroadcastArgs,
    CanvasBroadcastOptions, CanvasMatrixActArgs, CanvasMatrixActOptions,
};
#[cfg(test)]
pub use mcp::run_mcp_canvas;
pub use mcp::{confine_mcp_out_dir, run_mcp_canvas_async, run_mcp_canvas_with_cancel};

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use serde_json::{json, Value};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use xcloom_canvas::{
    default_canvas_bind_addr, hot_reload_host_flags, record_sim_motion_clip_with_cancel,
    rewrite_swiftui_modifier, serve_canvas_with_state, validate_explicit_simulator_udid,
    validate_record_duration_secs, BranchAxis, CancelOnDrop, CanvasServerState, CanvasWorkspace,
    ModifierRewriteRequest, MotionFrameMeta, MotionRecordCancel, NodeEnvProfile,
    DEFAULT_CANVAS_PORT, MACOS_PREVIEW_HOST_KIND,
};
use xcloom_core::config::env_var_compat;

pub(super) const NO_AGENT_HINT: &str = "no agent command configured (--agent-cmd or XCLOOM_CANVAS_AGENT_CMD): the variants only store the prompt (status `needs_agent`); nothing edited them. Run your agent in each node's worktree, or rerun with --agent-cmd '<agent> {worktree} {prompt}'";

#[derive(Args)]
pub struct CanvasPatchArgs {
    #[arg(
        long,
        default_value = ".",
        help = "Repository root that holds the `.xcloom/canvas` workspace"
    )]
    pub repo: PathBuf,
    #[arg(long, help = "Canvas node ID whose worktree receives the file")]
    pub node: String,
    #[arg(
        long = "file",
        visible_alias = "path",
        help = "File path, relative to the node's worktree, to write"
    )]
    pub path: String,
    #[arg(
        long,
        help = "New file contents passed inline (use this or --from-file)"
    )]
    pub content: Option<String>,
    #[arg(
        long = "from-file",
        help = "Read the new file contents from this local file (use this or --content)"
    )]
    pub from_file: Option<PathBuf>,
    #[arg(
        long = "module",
        help = "Swift module name for the hot-reload build (inferred when omitted; used with --compile)"
    )]
    pub module_name: Option<String>,
    #[arg(
        long = "compile",
        visible_alias = "auto-compile",
        help = "Compile the change into a dylib and hot-reload it into the running preview"
    )]
    pub auto_compile: bool,
    #[arg(long, help = "Print the result as JSON")]
    pub json: bool,
}

#[derive(Args)]
pub struct CanvasActArgs {
    #[arg(
        long,
        default_value = ".",
        help = "Repository root that holds the `.xcloom/canvas` workspace"
    )]
    pub repo: PathBuf,
    #[arg(long, help = "Canvas node ID to act on")]
    pub node: String,
    #[arg(help = "UI action to record or send: tap, type, or swipe")]
    pub op: String,
    #[arg(
        long,
        help = "Element selector the action targets (for example `@e3` or `label:Login`)"
    )]
    pub target: Option<String>,
    #[arg(long, help = "Text to enter when the action is `type`")]
    pub text: Option<String>,
    #[arg(
        long,
        help = "Swipe direction when the action is `swipe` (`up`, `down`, `left`, or `right`)"
    )]
    pub direction: Option<String>,
    #[arg(
        long = "branch-flow",
        help = "Create a child node for the screen reached by the action instead of updating this node"
    )]
    pub branch_flow: bool,
    #[arg(
        long = "capture-motion",
        help = "Also capture a short burst of frames around the action to spot animation hitches"
    )]
    pub capture_motion: bool,
    #[arg(
        long = "motion-frames",
        default_value_t = 6,
        help = "Number of frames to capture with --capture-motion (clamped to 2..=24)"
    )]
    pub motion_frames: usize,
    #[arg(
        long = "control-port",
        visible_alias = "port",
        help = "Local port of a running hot-reload preview to send the action to (defaults to the port stored on the node)"
    )]
    pub control_port: Option<u16>,
    #[arg(long, help = "Label for the child node created by --branch-flow")]
    pub label: Option<String>,
    #[arg(long, help = "Print the result as JSON")]
    pub json: bool,
}

#[derive(Args)]
pub struct CanvasModifiersArgs {
    #[arg(
        long,
        default_value = ".",
        help = "Repository root that holds the `.xcloom/canvas` workspace"
    )]
    pub repo: PathBuf,
    #[arg(
        long,
        default_value = "root",
        help = "Canvas node ID whose Swift source is inspected or edited"
    )]
    pub node: String,
    #[arg(
        long = "file",
        visible_alias = "path",
        help = "Swift file relative to the node's worktree (picked automatically when omitted)"
    )]
    pub file: Option<String>,
    #[arg(
        long = "rewrite-index",
        help = "Index (from the listing) of the modifier to rewrite in place"
    )]
    pub rewrite_index: Option<usize>,
    #[arg(
        long = "byte-start",
        help = "Start byte offset of the modifier to rewrite (use with --byte-end instead of --rewrite-index)"
    )]
    pub byte_start: Option<usize>,
    #[arg(
        long = "byte-end",
        help = "End byte offset of the modifier to rewrite (use with --byte-start)"
    )]
    pub byte_end: Option<usize>,
    #[arg(
        long = "value",
        help = "New primary value: padding, corner radius, font size, frame width, or opacity (0 to 1)"
    )]
    pub value: Option<f64>,
    #[arg(
        long = "secondary-value",
        help = "New secondary value: frame height in points"
    )]
    pub secondary_value: Option<f64>,
    #[arg(
        long = "preset",
        help = "Edge, font preset/weight, or frame alignment (e.g. .horizontal, .semibold, .leading)"
    )]
    pub preset: Option<String>,
    #[arg(
        long = "module",
        help = "Swift module name for the hot-reload build (inferred when omitted; used with --compile)"
    )]
    pub module_name: Option<String>,
    #[arg(
        long = "compile",
        visible_alias = "auto-compile",
        help = "After rewriting, compile the change and hot-reload it into the running preview"
    )]
    pub auto_compile: bool,
    #[arg(long, help = "Print the result as JSON")]
    pub json: bool,
}

#[derive(Subcommand)]
pub enum CanvasSub {
    #[cfg_attr(
        feature = "studio-ui",
        command(about = "Start the Canvas Studio web UI (serves on 127.0.0.1:7878 by default)")
    )]
    #[cfg_attr(
        not(feature = "studio-ui"),
        command(
            about = "Start the headless Canvas HTTP/SSE API server (serves on 127.0.0.1:7878 by default)"
        )
    )]
    Serve {
        #[cfg_attr(
            feature = "studio-ui",
            arg(
                long,
                default_value = ".",
                help = "Repository root to open in Canvas Studio"
            )
        )]
        #[cfg_attr(
            not(feature = "studio-ui"),
            arg(
                long,
                default_value = ".",
                help = "Repository root to serve via the headless Canvas HTTP/SSE API"
            )
        )]
        repo: PathBuf,
        #[arg(
            long,
            default_value = "127.0.0.1",
            help = "IP address to listen on (a non-loopback address prints a warning)"
        )]
        host: String,
        #[arg(long, default_value_t = DEFAULT_CANVAS_PORT, help = "TCP port to listen on")]
        port: u16,
        #[arg(long, help = "Label for the root node when the workspace is created")]
        label: Option<String>,
    },
    /// Create the Canvas workspace under `.xcloom/canvas/`, or rescan the root node if it already exists
    Init {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root to create the workspace in"
        )]
        repo: PathBuf,
        #[arg(long, help = "Label for the root node")]
        label: Option<String>,
        #[arg(long, help = "Print the workspace graph as JSON")]
        json: bool,
    },
    /// Show the Canvas node graph (nodes, parents, positions, change summary)
    Graph {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, help = "Print the full graph as JSON")]
        json: bool,
    },
    /// Find the app's SwiftUI previews and screens and add one node per screen to the canvas
    Populate {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(
            long = "discover-only",
            help = "List discovered screens without creating nodes"
        )]
        discover_only: bool,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    /// Copy a node into a new child node with its own worktree, to try a change in isolation
    Fork {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(
            long = "node",
            visible_alias = "parent",
            default_value = "root",
            help = "Node ID to copy from"
        )]
        node: String,
        #[arg(long, help = "Label for the new node")]
        label: Option<String>,
        #[arg(
            long,
            default_value = "variant",
            help = "How the new node relates to its parent: variant, flow, or fanout"
        )]
        axis: String,
        #[arg(
            long = "device",
            visible_alias = "device-model",
            help = "Optional device preset (e.g. `iphone-duo` auto-applies `466×678` / `951×669`)"
        )]
        device: Option<String>,
        #[arg(
            long = "posture",
            visible_alias = "duo-posture",
            help = "Optional `iPhone Duo` posture (`folded` | `unfolded` | `unfolded_portrait` | `tent`)"
        )]
        posture: Option<String>,
        #[arg(
            long,
            help = "Explicit viewport width in points (overrides device preset)"
        )]
        width: Option<u32>,
        #[arg(
            long,
            help = "Explicit viewport height in points (overrides device preset)"
        )]
        height: Option<u32>,
        #[arg(long, help = "Print the new node as JSON")]
        json: bool,
    },
    /// Create stress-test copies of a node (dark mode, small screen, largest text, right-to-left) to check layout
    Fanout {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(
            long,
            default_value = "root",
            help = "Node ID to create stress-test copies of"
        )]
        node: String,
        #[arg(
            long = "include-pseudo-2x",
            help = "Also create a copy with pseudo-localized text about twice as long"
        )]
        include_pseudo_2x: bool,
        #[arg(
            long = "include-duo",
            help = "Also spawn `iPhone Duo` Cover (`466×678`) + Unfolded (`951×669`) `FanOut` frames"
        )]
        include_duo: bool,
        #[arg(long, help = "Print the new nodes as JSON")]
        json: bool,
    },
    /// Create a linked iPhone Duo pair (folded cover screen and unfolded inner screen) under a node
    DuoPair {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, default_value = "root", help = "Parent node ID for the pair")]
        node: String,
        #[arg(long, help = "Print the new nodes as JSON")]
        json: bool,
    },
    /// Switch an iPhone Duo node between folded and unfolded size, or set a posture explicitly
    FoldToggle {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, default_value = "root", help = "Node ID to change")]
        node: String,
        #[arg(
            long = "posture",
            visible_alias = "duo-posture",
            help = "Optional explicit target posture (`folded` | `unfolded` | `unfolded_portrait` | `tent`)"
        )]
        posture: Option<String>,
        #[arg(long, help = "Print the updated node as JSON")]
        json: bool,
    },
    /// Create several child nodes from a design prompt, optionally running a coding agent in each
    Variants {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, default_value = "root", help = "Parent node ID for the variants")]
        node: String,
        #[arg(
            long,
            default_value_t = 3,
            help = "Number of variants to create (clamped to 1..=12)"
        )]
        count: usize,
        #[arg(
            long,
            help = "Design instruction for each variant (open pin comments and audit findings are appended)"
        )]
        prompt: String,
        #[arg(
            long = "agent-cmd",
            help = "Shell command run in each variant's worktree; `{worktree}`, `{prompt}` and `{node_id}` are substituted (defaults to $XCLOOM_CANVAS_AGENT_CMD)"
        )]
        agent_cmd: Option<String>,
        #[arg(long, help = "Print the new nodes as JSON")]
        json: bool,
    },
    /// Write a file into a node's worktree, optionally compiling and hot-reloading it
    Patch(Box<CanvasPatchArgs>),
    /// Record or send a UI action (tap, type, swipe) on a node, optionally branching a new node for the next screen
    Act(Box<CanvasActArgs>),
    /// Execute an optional UI action and capture a single-RunLoop 4-cell 1x composite trait/viewport matrix
    MatrixAct(Box<CanvasMatrixActArgs>),
    /// Broadcast a synchronized UI gesture across multiple Canvas nodes and compose a comparison strip
    Broadcast(Box<CanvasBroadcastArgs>),
    /// Check a node's screen against Apple layout guidelines (touch target size, truncation, overlap, overflow, slow frames)
    Audit {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, default_value = "root", help = "Node ID to audit")]
        node: String,
        #[arg(long, help = "Print the audit report as JSON")]
        json: bool,
    },
    /// List or edit SwiftUI `.padding`, `.cornerRadius`, `.opacity`, `.font` and `.frame` values in a node's source
    Modifiers(Box<CanvasModifiersArgs>),
    /// Capture or list short frame sequences of a node's animation, and export single frames
    Motion {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(
            long,
            default_value = "root",
            help = "Node ID whose frames are captured or listed"
        )]
        node: String,
        #[arg(long = "capture", help = "Capture a burst of N frames (2..=24)")]
        capture: Option<usize>,
        #[arg(long = "export-frame", help = "Frame index to write to --out")]
        export_frame: Option<usize>,
        #[arg(
            long = "out",
            help = "PNG path for the frame chosen with --export-frame"
        )]
        out: Option<PathBuf>,
        #[arg(long, help = "Print the frame list as JSON")]
        json: bool,
    },
    /// Attach an existing validated MP4 motion clip (`ftyp` + `moov`, <= 16 MiB) to a node
    AttachClip {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, help = "Canvas node ID to attach the MP4 clip to")]
        node: String,
        #[arg(
            long = "video",
            help = "Path to an existing regular MP4 file (`ftyp` + `moov`, <= 16 MiB)"
        )]
        video: PathBuf,
        #[arg(long, help = "Print the attached clip metadata as JSON")]
        json: bool,
    },
    /// Record an H.264 MP4 motion clip from an explicit booted iOS Simulator UUID and attach it to a node
    RecordClip {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(
            long,
            help = "Explicit booted iOS Simulator UUID (`booted` alias is rejected)"
        )]
        udid: String,
        #[arg(long, help = "Canvas node ID to attach the recorded clip to")]
        node: String,
        #[arg(
            long = "duration-secs",
            default_value_t = 3,
            help = "Recording length in seconds (1..=15)"
        )]
        duration_secs: u64,
        #[arg(
            long = "out",
            help = "Optional path to also write the validated MP4 clip"
        )]
        out: Option<PathBuf>,
        #[arg(long, help = "Print the recorded clip metadata as JSON")]
        json: bool,
    },
    /// Compare two nodes: pixel difference heatmap, share of changed pixels, and code diff
    Compare {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, help = "First (baseline) node ID")]
        a: String,
        #[arg(long, help = "Second (candidate) node ID")]
        b: String,
        #[arg(
            long = "out-png",
            help = "Also write the difference heatmap PNG to this path"
        )]
        out_png: Option<PathBuf>,
        #[arg(
            long,
            help = "Print the comparison (including the unified diff) as JSON"
        )]
        json: bool,
    },
    /// List a node's saved versions, or restore one with `--restore <version>`
    Versions {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, help = "Node ID whose versions are listed or restored")]
        node: String,
        #[arg(long, help = "Version number to restore")]
        restore: Option<u64>,
        #[arg(
            long = "fork-instead",
            help = "With --restore, put the old version in a new child node instead of overwriting this one"
        )]
        fork_instead: bool,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    /// Turn a node's changes into a `canvas/<name>` Git branch and/or apply them to the main checkout
    Promote {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, help = "Node ID to promote")]
        node: String,
        #[arg(
            long,
            help = "Branch name, prefixed with `canvas/` (defaults to the node label)"
        )]
        branch: Option<String>,
        #[arg(
            long = "apply-to-root",
            help = "Also apply the node's changes to the repository's working tree"
        )]
        apply_to_root: bool,
        #[arg(long, help = "Print the result as JSON")]
        json: bool,
    },
    /// Write before/after screenshots, a difference heatmap and a Markdown summary for a pull request
    PrBundle {
        #[arg(
            long,
            default_value = ".",
            help = "Repository root that holds the `.xcloom/canvas` workspace"
        )]
        repo: PathBuf,
        #[arg(long, help = "Node ID to export (compared against its parent node)")]
        node: String,
        #[arg(
            long = "out",
            help = "Output directory (defaults to the node's `pr_bundle` folder inside `.xcloom/canvas`)"
        )]
        out_dir: Option<PathBuf>,
        #[arg(long, help = "Print the bundle file paths as JSON")]
        json: bool,
    },
    /// Print the Swift compiler flags your app needs for hot-reload to work
    HotFlags {
        #[arg(long, help = "Print the flags as JSON")]
        json: bool,
    },
}

pub(super) fn parse_branch_axis(s: &str) -> BranchAxis {
    match s.trim().to_ascii_lowercase().as_str() {
        "flow" => BranchAxis::Flow,
        "fanout" | "fan-out" | "fan_out" => BranchAxis::FanOut,
        "root" => BranchAxis::Root,
        _ => BranchAxis::Variant,
    }
}

fn canonical_duo_posture(raw: &str) -> Result<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "folded" | "cover" | "outer" => Ok("folded"),
        "unfolded" | "inner" | "main" => Ok("unfolded"),
        "unfolded_portrait" | "unfolded-portrait" | "portrait" => Ok("unfolded_portrait"),
        "tent" => Ok("tent"),
        other => bail!(
            "unsupported iPhone Duo posture '{other}' (expected `folded`, `unfolded`, `unfolded_portrait`, or `tent`)"
        ),
    }
}

fn duo_preset_for_posture(base: &NodeEnvProfile, canonical_posture: &str) -> NodeEnvProfile {
    match canonical_posture {
        "unfolded" => base.iphone_duo_unfolded_preset(),
        "unfolded_portrait" => base.iphone_duo_unfolded_portrait_preset(),
        "tent" => base.iphone_duo_tent_preset(),
        _ => base.iphone_duo_folded_preset(),
    }
}

pub(crate) fn resolve_fork_duo_env(
    base_env: &NodeEnvProfile,
    device_model: Option<&str>,
    duo_posture: Option<&str>,
    width_opt: Option<u32>,
    height_opt: Option<u32>,
) -> Result<Option<NodeEnvProfile>> {
    let dev = device_model.map(str::trim).filter(|s| !s.is_empty());
    let post = duo_posture.map(str::trim).filter(|s| !s.is_empty());
    if dev.is_none() && post.is_none() && width_opt.is_none() && height_opt.is_none() {
        return Ok(None);
    }

    let is_duo_model = dev.is_some_and(|m| {
        m.eq_ignore_ascii_case("iphone-duo")
            || m.eq_ignore_ascii_case("duo")
            || xcloom_sim::is_iphone_duo_device_type(m)
    });
    let mut env = if is_duo_model || post.is_some() {
        let canon_post = match post {
            Some(p) => canonical_duo_posture(p)?,
            None => base_env.infer_duo_posture().unwrap_or("folded"),
        };
        let mut preset = duo_preset_for_posture(base_env, canon_post);
        if let Some(m) = dev
            && !is_duo_model
        {
            preset.device_model = Some(m.to_string());
        }
        preset
    } else {
        let mut custom = base_env.clone();
        if let Some(m) = dev {
            custom.device_model = Some(m.to_string());
            custom.duo_posture = None;
        }
        custom
    };

    if let Some(w) = width_opt {
        env.width_pt = w;
    }
    if let Some(h) = height_opt {
        env.height_pt = h;
    }
    Ok(Some(env))
}

pub(super) fn apply_or_toggle_node_duo_posture(
    ws: &mut CanvasWorkspace,
    node_id: &str,
    explicit_posture: Option<&str>,
) -> Result<xcloom_canvas::FrameNode> {
    let Some(raw_posture) = explicit_posture.map(str::trim).filter(|s| !s.is_empty()) else {
        return ws.toggle_node_duo_fold(node_id);
    };
    let canon = canonical_duo_posture(raw_posture)?;
    let snapshot = {
        let node = ws
            .get_node_mut(node_id)
            .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
        node.env = duo_preset_for_posture(&node.env, canon);
        node.clone()
    };
    ws.save()?;
    Ok(snapshot)
}

fn resolve_canvas_agent_token(repo_root: &Path, port: u16) -> Option<String> {
    xcloom_canvas::resolve_hot_agent_token(port)
        .or_else(|| crate::hot_reload_cli::load_hot_session_token(repo_root))
}

fn agent_http_exchange(
    port: u16,
    method: &str,
    path: &str,
    json_body: Option<&[u8]>,
    runner_token: Option<&str>,
) -> Option<(u16, Vec<u8>)> {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(200)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let mut req_head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    if let Some(tok) = runner_token.map(str::trim).filter(|s| !s.is_empty()) {
        req_head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(body) = json_body {
        req_head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    req_head.push_str("Connection: close\r\n\r\n");
    let mut req = req_head.into_bytes();
    if let Some(body) = json_body {
        req.extend_from_slice(body);
    }
    stream.write_all(&req).ok()?;
    let mut raw = Vec::new();
    stream.take(16 * 1024 * 1024).read_to_end(&mut raw).ok()?;
    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..sep]).ok()?;
    let code = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    Some((code, raw[sep + 4..].to_vec()))
}

fn agent_http_request(
    port: u16,
    method: &str,
    path: &str,
    json_body: Option<&[u8]>,
    runner_token: Option<&str>,
) -> Option<Vec<u8>> {
    let (code, body) = agent_http_exchange(port, method, path, json_body, runner_token)?;
    (code == 200).then_some(body)
}

fn write_regular_artifact_if_safe(dest: &Path, bytes: &[u8]) {
    if let Ok(meta) = fs::symlink_metadata(dest)
        && meta.file_type().is_symlink()
    {
        return;
    }
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(dest, bytes);
}

pub(super) struct CanvasActOutcome {
    pub(super) node: xcloom_canvas::FrameNode,
    pub(super) motion: Option<Vec<MotionFrameMeta>>,
    pub(super) live_dispatched: bool,
    pub(super) agent_response: Option<Value>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn execute_canvas_act_with_optional_live_port(
    ws: &mut CanvasWorkspace,
    node_id: &str,
    action_val: Value,
    branch_flow: bool,
    label: Option<&str>,
    capture_motion: bool,
    motion_frames: usize,
    explicit_port: Option<u16>,
) -> Result<CanvasActOutcome> {
    let burst_target = motion_frames.clamp(2, 24);
    let source = ws
        .get_node(node_id)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?;
    let effective_port = explicit_port
        .filter(|&p| p > 0)
        .or(source.control_port.filter(|&p| p > 0));
    if capture_motion && effective_port.is_none() {
        #[cfg(feature = "studio-ui")]
        bail!(
            "motion capture unavailable: node '{node_id}' has no live preview host (boot one from Canvas Studio or pass --control-port)"
        );
        #[cfg(not(feature = "studio-ui"))]
        bail!(
            "motion capture unavailable: node '{node_id}' has no live preview host (boot one via POST /api/canvas/nodes/{node_id}/host/boot or pass --control-port)"
        );
    }

    let mut live_png: Option<Vec<u8>> = None;
    let mut live_tree: Option<Vec<u8>> = None;
    let mut live_rss: Option<u64> = None;
    let mut live_burst: Vec<(MotionFrameMeta, Vec<u8>)> = Vec::new();
    let mut agent_response: Option<Value> = None;

    if let Some(port) = effective_port {
        let runner_token = resolve_canvas_agent_token(ws.repo_root(), port);
        let tok_ref = runner_token.as_deref();
        let body_bytes = serde_json::to_vec(&action_val)?;
        let (code, body) = agent_http_exchange(port, "POST", "/act", Some(&body_bytes), tok_ref)
            .ok_or_else(|| {
                anyhow::anyhow!("live preview host on 127.0.0.1:{port} did not answer POST /act")
            })?;
        let resp: Value = serde_json::from_slice(&body).unwrap_or_else(|_| json!({}));
        if !(200..300).contains(&code) || resp.get("ok").and_then(Value::as_bool) == Some(false) {
            bail!(
                "action rejected by the live preview host (HTTP {code}): {}",
                resp.get("error")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| String::from_utf8_lossy(&body).into_owned())
            );
        }
        agent_response = Some(resp);

        if capture_motion {
            let t_start = std::time::Instant::now();
            let mut prev_ms = 0.0f64;
            while live_burst.len() < burst_target {
                let Some(png_b) = agent_http_request(port, "GET", "/frame", None, tok_ref)
                    .filter(|b| b.starts_with(b"\x89PNG\r\n\x1a\n"))
                else {
                    break;
                };
                let now_ms = t_start.elapsed().as_secs_f64() * 1000.0;
                let interval = if live_burst.is_empty() {
                    0.0
                } else {
                    now_ms - prev_ms
                };
                prev_ms = now_ms;
                let idx = live_burst.len();
                live_burst.push((
                    MotionFrameMeta {
                        index: idx,
                        elapsed_ms: (now_ms * 10.0).round() / 10.0,
                        capture_interval_ms: (interval * 10.0).round() / 10.0,
                    },
                    png_b,
                ));
            }
            if live_burst.len() < 2 {
                bail!("motion capture failed: preview host on 127.0.0.1:{port} returned fewer than 2 PNG frames");
            }
            live_png = live_burst.last().map(|(_, p)| p.clone());
        } else {
            live_png = agent_http_request(port, "GET", "/frame", None, tok_ref)
                .filter(|b| b.starts_with(b"\x89PNG\r\n\x1a\n"));
        }
        live_tree = agent_http_request(port, "GET", "/tree", None, tok_ref)
            .filter(|b| serde_json::from_slice::<Value>(b).is_ok());
        if let Some(st_raw) = agent_http_request(port, "GET", "/status", None, tok_ref)
            && let Ok(st_val) = serde_json::from_slice::<Value>(&st_raw)
        {
            live_rss = st_val.get("rss_bytes").and_then(|v| v.as_u64());
        }
    }

    let mut out_node = ws.record_node_action(node_id, action_val, branch_flow, label)?;
    if let Some(ref png_b) = live_png {
        ws.store_captured_frame(node_id, png_b, "live_host", MACOS_PREVIEW_HOST_KIND)?;
    }
    if let (Some(tree_b), Some(tree_p)) = (&live_tree, &source.tree_json_path) {
        write_regular_artifact_if_safe(tree_p, tree_b);
    }
    if let Some(new_rss) = live_rss {
        if let Some(n_mut) = ws.get_node_mut(node_id) {
            let prev_rss = n_mut.telemetry.rss_bytes.unwrap_or(new_rss);
            n_mut.telemetry.rss_delta_bytes = Some(new_rss as i64 - prev_rss as i64);
            n_mut.telemetry.rss_bytes = Some(new_rss);
            n_mut.telemetry.recompute_health();
        }
        ws.save()?;
    }

    let motion = if capture_motion {
        Some(ws.save_node_motion_burst(node_id, &live_burst)?)
    } else {
        None
    };
    out_node = ws.get_node(&out_node.id).cloned().unwrap_or(out_node);
    Ok(CanvasActOutcome {
        node: out_node,
        motion,
        live_dispatched: effective_port.is_some(),
        agent_response,
    })
}

pub(super) fn act_outcome_json(out: &CanvasActOutcome) -> Result<Value> {
    Ok(json!({
        "node": out.node,
        "live_dispatched": out.live_dispatched,
        "agent_response": out.agent_response,
        "note": (!out.live_dispatched)
            .then_some("no live preview host: the action was only recorded for replay"),
        "motion_frames": out.motion,
    }))
}

pub(super) fn execute_modifier_rewrite(
    ws: &mut CanvasWorkspace,
    node_id: &str,
    target_file: &str,
    req: &ModifierRewriteRequest,
    auto_compile: bool,
    module_name: Option<&str>,
) -> Result<Value> {
    if auto_compile {
        let current = ws.read_node_file(node_id, target_file)?;
        let (next_src, updated_mod) = rewrite_swiftui_modifier(&current, req)?;
        let res = ws.apply_and_compile_hot_patch(
            node_id,
            target_file,
            &next_src,
            module_name,
            Vec::new(),
        )?;
        let diff = if res.succeeded {
            ws.refresh_node_diff_stat(node_id)?
        } else {
            ws.get_node(node_id)
                .ok_or_else(|| anyhow::anyhow!("node '{node_id}' not found"))?
                .diff_stat
                .clone()
        };
        let (_, all_mods) = ws.inspect_node_modifiers(node_id, Some(target_file))?;
        let patch_gen = ws.get_node(node_id).map(|n| n.patch_gen).unwrap_or(0);
        return Ok(json!({
            "node_id": node_id,
            "file": target_file,
            "patch_gen": patch_gen,
            "updated_modifier": updated_mod,
            "modifiers": all_mods,
            "compiled": res.succeeded,
            "compile_ms": res.compile_ms,
            "reloaded": res.reloaded,
            "rebound_symbols": res.rebound_symbols,
            "dylib_path": res.dylib_path,
            "diagnostics": res.diagnostics,
            "diff_stat": diff,
        }));
    }

    let (_, updated_mod, all_mods) = ws.apply_node_modifier_rewrite(node_id, target_file, req)?;
    let diff = ws.refresh_node_diff_stat(node_id)?;
    let patch_gen = if let Some(n_mut) = ws.get_node_mut(node_id) {
        n_mut.patch_gen += 1;
        n_mut.last_diagnostics.clear();
        n_mut.patch_gen
    } else {
        0
    };
    ws.save()?;
    let ckpt = ws.save_node_version_checkpoint(node_id, None)?;
    Ok(json!({
        "node_id": node_id,
        "file": target_file,
        "patch_gen": patch_gen,
        "updated_modifier": updated_mod,
        "modifiers": all_mods,
        "compiled": false,
        "diff_stat": diff,
        "checkpoint": ckpt,
    }))
}

pub(crate) async fn run_canvas_sub(sub: CanvasSub, out: crate::output::Output) -> Result<()> {
    match sub {
        CanvasSub::Serve {
            repo,
            host,
            port,
            label,
        } => {
            let addr: SocketAddr = if host.trim() == "127.0.0.1" || host.trim().is_empty() {
                default_canvas_bind_addr(port)
            } else {
                let ip: IpAddr = host
                    .trim()
                    .parse()
                    .with_context(|| format!("invalid --host IP '{host}'"))?;
                if !ip.is_loopback() {
                    #[cfg(feature = "studio-ui")]
                    eprintln!(
                        "warning: binding XCLoom Canvas Studio to non-loopback address {ip}:{port}: every request (reads included) now requires the session token below; anyone holding the URL can edit worktrees and compile Swift on this Mac"
                    );
                    #[cfg(not(feature = "studio-ui"))]
                    eprintln!(
                        "warning: binding XCLoom Canvas HTTP/SSE server to non-loopback address {ip}:{port}: every request (reads included) now requires the session token below; anyone holding the URL can edit worktrees and compile Swift on this Mac"
                    );
                }
                SocketAddr::new(ip, port)
            };
            let state = CanvasServerState::from_repo(&repo, label.as_deref())?.with_bind_addr(addr);
            let repo_disp = state
                .workspace()
                .lock()
                .await
                .repo_root()
                .display()
                .to_string();
            let launch_url = state.launch_url(addr);
            if out.is_json() {
                out.emit_json(&json!({
                    "ok": true,
                    "status": "serving",
                    "launch_url": launch_url,
                    "bind_addr": addr.to_string(),
                    "repo": repo_disp,
                }))?;
            } else {
                #[cfg(feature = "studio-ui")]
                println!("XCLoom Canvas Studio listening on {launch_url} (repo: {repo_disp})");
                #[cfg(not(feature = "studio-ui"))]
                println!(
                    "XCLoom Canvas HTTP/SSE server listening on {launch_url} (repo: {repo_disp})"
                );
                println!(
                    "Open the URL above (it carries this launch's session token; state-changing requests without it are rejected)."
                );
            }
            serve_canvas_with_state(state, addr).await?;
        }
        CanvasSub::Init {
            repo,
            label,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, label.as_deref())?;
            let root_node = ws.rescan_root(label.as_deref())?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&ws.graph())?);
            } else {
                println!(
                    "xcloom canvas init: root={} ({}) at {}",
                    root_node.id,
                    root_node.label,
                    ws.canvas_dir().display()
                );
            }
        }
        CanvasSub::Graph {
            repo,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let ws = CanvasWorkspace::init_or_load(&repo, None)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(ws.graph())?);
            } else {
                println!(
                    "XCLoom Canvas Graph ({} node(s), root={}):",
                    ws.graph().nodes.len(),
                    ws.graph().root_node_id
                );
                for n in &ws.graph().nodes {
                    println!(
                        "  [{}] {:<24} axis={:<8} parent={:<10} pos=({:.0},{:.0}) diff={}",
                        n.id,
                        n.label,
                        n.axis.label(),
                        n.parent_id.as_deref().unwrap_or("-"),
                        n.pos.0,
                        n.pos.1,
                        n.diff_stat.summary
                    );
                }
            }
        }
        CanvasSub::Populate {
            repo,
            discover_only,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            if discover_only {
                let screens = ws.discover_app_screens()?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&screens_doc(&screens))?);
                } else {
                    println!("Discovered {} app screen(s):", screens.len());
                    for s in screens {
                        println!("  {:<28} ({:<8}) {}:{}", s.name, s.kind, s.rel_path, s.line);
                    }
                }
            } else {
                let (added, skipped) =
                    ws.populate_screen_gallery_limited(xcloom_canvas::POPULATE_SCREEN_LIMIT)?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&populate_doc(
                        &added, skipped,
                    ))?);
                } else {
                    println!(
                        "xcloom canvas populate: created {} screen node(s), one worktree each ({} total nodes)",
                        added.len(),
                        ws.graph().nodes.len()
                    );
                }
                if added.is_empty() && skipped == 0 {
                    eprintln!(
                        "note: no new screens found (looks for #Preview, PreviewProvider, and *Screen/*Page/*View.swift views)"
                    );
                }
                if skipped > 0 {
                    eprintln!(
                        "note: {skipped} more screen(s) skipped (limit {} per run); run populate again to add them",
                        xcloom_canvas::POPULATE_SCREEN_LIMIT
                    );
                }
            }
        }
        CanvasSub::Fork {
            repo,
            node,
            label,
            axis,
            device,
            posture,
            width,
            height,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let base_env = ws
                .get_node(&node)
                .map(|n| n.env.clone())
                .unwrap_or_default();
            let env_override = resolve_fork_duo_env(
                &base_env,
                device.as_deref(),
                posture.as_deref(),
                width,
                height,
            )?;
            let created = ws.fork_node(
                &node,
                label.as_deref(),
                parse_branch_axis(&axis),
                env_override,
                None,
            )?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&created)?);
            } else {
                println!(
                    "xcloom canvas fork: {} -> {} ({}, {}x{}pt) at {}",
                    node,
                    created.id,
                    created.label,
                    created.env.width_pt,
                    created.env.height_pt,
                    created.worktree_dir.display()
                );
            }
        }
        CanvasSub::Fanout {
            repo,
            node,
            include_pseudo_2x,
            include_duo,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let nodes = ws.fanout_node_with_options(&node, include_pseudo_2x, include_duo)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&fanout_doc(&nodes))?);
            } else {
                println!(
                    "xcloom canvas fanout: spawned {} stress-test frame(s) from {}",
                    nodes.len(),
                    node
                );
                for n in &nodes {
                    println!("  [{}] {}", n.id, n.label);
                }
            }
        }
        CanvasSub::DuoPair {
            repo,
            node,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let pair = ws.spawn_duo_continuity_pair(&node)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&pair)?);
            } else {
                println!(
                    "xcloom canvas duo-pair: spawned {} iPhone Duo continuity frame(s) under {}",
                    pair.len(),
                    node
                );
                for n in &pair {
                    println!(
                        "  [{}] {} ({}x{}pt, posture={})",
                        n.id,
                        n.label,
                        n.env.width_pt,
                        n.env.height_pt,
                        n.env.duo_posture.as_deref().unwrap_or("unknown")
                    );
                }
            }
        }
        CanvasSub::FoldToggle {
            repo,
            node,
            posture,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let updated = apply_or_toggle_node_duo_posture(&mut ws, &node, posture.as_deref())?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&updated)?);
            } else {
                println!(
                    "xcloom canvas fold-toggle: {} -> {}x{}pt (posture={})",
                    updated.id,
                    updated.env.width_pt,
                    updated.env.height_pt,
                    updated.env.duo_posture.as_deref().unwrap_or("unknown")
                );
            }
        }
        CanvasSub::Variants {
            repo,
            node,
            count,
            prompt,
            agent_cmd,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let cmd_env = agent_cmd.or_else(|| {
                env_var_compat("XCLOOM_CANVAS_AGENT_CMD", "VELOX_CANVAS_AGENT_CMD")
                    .filter(|s| !s.trim().is_empty())
            });
            let spawned = ws.spawn_prompt_variants(&node, &prompt, count, cmd_env.as_deref())?;
            if cmd_env.is_none() {
                eprintln!("note: {NO_AGENT_HINT}");
            }
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&spawned)?);
            } else {
                println!(
                    "xcloom canvas variants: spawned {} variant node(s) from {}",
                    spawned.len(),
                    node
                );
                for v in &spawned {
                    println!(
                        "  [{}] {} (agent_status={}) worktree={}",
                        v.id,
                        v.label,
                        v.agent_status.as_deref().unwrap_or("-"),
                        v.worktree_dir.display()
                    );
                }
            }
            let failed = spawned
                .iter()
                .filter(|v| v.agent_status.as_deref() == Some("failed"))
                .count();
            if failed > 0 {
                bail!("{failed} variant agent run(s) failed; see last_diagnostics on those nodes");
            }
        }
        CanvasSub::Patch(p) => {
            let CanvasPatchArgs {
                repo,
                node,
                path,
                content,
                from_file,
                module_name,
                auto_compile,
                json: as_json,
            } = *p;
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let body = if let Some(c) = content {
                c
            } else if let Some(fp) = from_file {
                fs::read_to_string(&fp)
                    .with_context(|| format!("reading --from-file {}", fp.display()))?
            } else {
                bail!("pass either `--content <swift_code>` or `--from-file <path>`");
            };
            if auto_compile {
                let res = ws.apply_and_compile_hot_patch(
                    &node,
                    &path,
                    &body,
                    module_name.as_deref(),
                    Vec::new(),
                )?;
                let diff = if res.succeeded {
                    ws.refresh_node_diff_stat(&node)?
                } else {
                    ws.get_node(&node)
                        .ok_or_else(|| anyhow::anyhow!("node '{node}' not found"))?
                        .diff_stat
                        .clone()
                };
                let payload = json!({
                    "node_id": node, "path": path, "succeeded": res.succeeded,
                    "compile_ms": res.compile_ms, "reloaded": res.reloaded,
                    "dylib_path": res.dylib_path, "diagnostics": res.diagnostics, "diff_stat": diff,
                });
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&payload)?);
                } else if res.succeeded {
                    println!(
                        "xcloom canvas patch: hot-compiled {} on {} in {:.1} ms ({})",
                        path, node, res.compile_ms, diff.summary
                    );
                } else {
                    println!("xcloom canvas patch: compile diagnostics ({}) on {} — previous frame preserved", res.diagnostics.len(), node);
                }
            } else {
                ws.write_node_file(&node, &path, &body)?;
                let diff = ws.refresh_node_diff_stat(&node)?;
                if let Some(n_mut) = ws.get_node_mut(&node) {
                    n_mut.patch_gen += 1;
                }
                ws.save()?;
                let ckpt = ws.save_node_version_checkpoint(&node, None)?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&json!({
                        "node_id": node, "path": path, "diff_stat": diff, "checkpoint": ckpt,
                    }))?);
                } else {
                    println!(
                        "xcloom canvas patch: updated {} in {} ({})",
                        path, node, diff.summary
                    );
                }
            }
        }
        CanvasSub::Act(a) => {
            let CanvasActArgs {
                repo,
                node,
                op,
                target,
                text,
                direction,
                branch_flow,
                capture_motion,
                motion_frames,
                control_port,
                label,
                json: as_json,
            } = *a;
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let mut action_val = json!({ "op": op, "target": target, "text": text });
            if let Some(dir) = direction
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                action_val["direction"] = json!(dir);
            }
            let act_out = execute_canvas_act_with_optional_live_port(
                &mut ws,
                &node,
                action_val,
                branch_flow,
                label.as_deref(),
                capture_motion,
                motion_frames,
                control_port,
            )?;
            let payload = act_outcome_json(&act_out)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&payload)?);
            } else {
                println!(
                    "xcloom canvas act: node={} ({} replay action(s), live_dispatched={}, capture_frames={})",
                    act_out.node.id, act_out.node.replay_actions.len(), act_out.live_dispatched, act_out.motion.as_ref().map(|m| m.len()).unwrap_or(0)
                );
                if !act_out.live_dispatched {
                    println!(
                        "  note: no live preview host; the action was only recorded for replay"
                    );
                }
            }
        }
        CanvasSub::MatrixAct(m) => {
            let mut opts = CanvasMatrixActOptions::from(m.as_ref());
            opts.json = out.json_with(opts.json);
            let rep = execute_canvas_matrix_act(&opts).await?;
            if opts.json {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "xcloom canvas matrix-act: node={} composite={} ({}x{}px, {} cell(s))",
                    rep["node_id"].as_str().unwrap_or(""),
                    rep["composite_png_path"].as_str().unwrap_or(""),
                    rep["composite_width_px"].as_u64().unwrap_or(0),
                    rep["composite_height_px"].as_u64().unwrap_or(0),
                    rep["cells"].as_array().map(Vec::len).unwrap_or(0),
                );
            }
        }
        CanvasSub::Broadcast(b) => {
            let mut opts = CanvasBroadcastOptions::from(b.as_ref());
            opts.json = out.json_with(opts.json);
            let rep = execute_canvas_broadcast(&opts).await?;
            if opts.json {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "xcloom canvas broadcast: {} node(s), hit_mismatch={}, strip={}",
                    rep["nodes"].as_array().map(Vec::len).unwrap_or(0),
                    rep["hit_mismatch"].as_bool().unwrap_or(false),
                    rep["strip_png_path"].as_str().unwrap_or("none"),
                );
            }
        }
        CanvasSub::Audit {
            repo,
            node,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let rep = ws.audit_node_report(&node)?;
            if !rep.has_evidence() {
                let msg = format!("no layout evidence for node '{}': capture a view tree from a live preview host first", rep.node_id);
                if as_json {
                    crate::output::emit_json_report(&rep, Some(("runtime_error", &msg)))?;
                } else {
                    println!(
                        "xcloom canvas audit [NO EVIDENCE] on {}: {}",
                        rep.node_id,
                        rep.limitations.join("; ")
                    );
                }
                bail!("{msg}");
            }
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "xcloom canvas audit [{}]: score={}/100 ({}) on {} ({:.0}x{:.0}pt)",
                    if rep.passed { "PASS" } else { "ISSUES" },
                    rep.score,
                    rep.issues.len(),
                    rep.node_id,
                    rep.viewport_width_pt,
                    rep.viewport_height_pt
                );
                for iss in &rep.issues {
                    println!(
                        "  [{}] {} ({}): {} — {}",
                        iss.severity.to_ascii_uppercase(),
                        iss.code,
                        iss.element_id.as_deref().unwrap_or("-"),
                        iss.message,
                        iss.suggestion
                    );
                }
                println!("  evidence={} source={}", rep.evidence, rep.source);
                for lim in &rep.limitations {
                    println!("  limitation: {lim}");
                }
            }
        }
        CanvasSub::Modifiers(m) => {
            let CanvasModifiersArgs {
                repo,
                node,
                file,
                rewrite_index,
                byte_start,
                byte_end,
                value,
                secondary_value,
                preset,
                module_name,
                auto_compile,
                json: as_json,
            } = *m;
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            if rewrite_index.is_some() || (byte_start.is_some() && byte_end.is_some()) {
                let target_file = match file.as_deref().filter(|s| !s.trim().is_empty()) {
                    Some(f) => f.to_string(),
                    None => {
                        let (inferred, _) = ws.inspect_node_modifiers(&node, None)?;
                        if inferred.is_empty() {
                            bail!(
                                "no Swift source file found in node '{node}' for modifier rewrite"
                            );
                        }
                        inferred
                    }
                };
                let req = ModifierRewriteRequest {
                    index: rewrite_index,
                    byte_start,
                    byte_end,
                    numeric_value: value,
                    secondary_value,
                    edge_or_preset: preset,
                };
                let payload = execute_modifier_rewrite(
                    &mut ws,
                    &node,
                    &target_file,
                    &req,
                    auto_compile,
                    module_name.as_deref(),
                )?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&payload)?);
                } else {
                    let umod = &payload["updated_modifier"];
                    println!(
                        "xcloom canvas modifiers: rewrote {}:{}:{} -> {} (patch_gen={}, compiled={})",
                        target_file, umod["line"].as_u64().unwrap_or(0), umod["column"].as_u64().unwrap_or(0),
                        umod["raw_text"].as_str().unwrap_or(""), payload["patch_gen"].as_u64().unwrap_or(0), payload["compiled"].as_bool().unwrap_or(false),
                    );
                }
            } else {
                let (resolved_file, mods) = ws.inspect_node_modifiers(&node, file.as_deref())?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(
                        &json!({ "node_id": node, "file": resolved_file, "modifiers": mods }),
                    )?);
                } else {
                    println!(
                        "xcloom canvas modifiers: {} modifier(s) in {} ({})",
                        mods.len(),
                        resolved_file,
                        node
                    );
                    for m in &mods {
                        println!(
                            "  [{}] {}:{} [{:?}] {}",
                            m.index, m.line, m.column, m.kind, m.raw_text
                        );
                    }
                }
            }
        }
        CanvasSub::Motion {
            repo,
            node,
            capture,
            export_frame,
            out: out_path,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let frames = if let Some(n_frames) = capture {
                ws.capture_motion_burst_from_host(&node, n_frames, None)?
            } else {
                ws.list_node_motion_frames(&node)?
            };
            if let (Some(idx), Some(out_p)) = (export_frame, &out_path) {
                let png = ws.read_node_motion_png(&node, idx)?;
                if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(out_p, png)?;
            }
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&json!({
                    "node_id": node, "frames": frames, "exported_frame": export_frame, "out": out_path,
                }))?);
            } else {
                println!(
                    "xcloom canvas motion: {} captured frame(s) on {} (capture interval = HTTP poll of the preview host, not render frame time)",
                    frames.len(), node
                );
                for f in &frames {
                    println!(
                        "  frame #{:<2}  t={:>6.1}ms  capture_interval={:>5.1}ms",
                        f.index, f.elapsed_ms, f.capture_interval_ms
                    );
                }
            }
        }
        CanvasSub::Compare {
            repo,
            a,
            b,
            out_png,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let cmp = ws.compare_nodes(&a, &b)?;
            let mut heatmap_path = cmp.diff_heatmap_path.clone();
            if let Some(ref out_p) = out_png {
                if cmp.visual_diff.is_none() {
                    bail!(
                        "--out-png requested but no visual diff is available: {}",
                        cmp.visual_unavailable_reason
                            .as_deref()
                            .unwrap_or("unknown reason")
                    );
                }
                if let Some(parent) = out_p.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                fs::write(out_p, &cmp.diff_heatmap_png)?;
                heatmap_path = Some(out_p.clone());
            }
            let payload = json!({
                "node_a_id": cmp.node_a_id, "node_b_id": cmp.node_b_id, "changed_ratio": cmp.changed_ratio,
                "changed_bbox": cmp.changed_bbox, "diff_heatmap_path": heatmap_path,
                "visual_unavailable_reason": cmp.visual_unavailable_reason, "diff_stat": cmp.diff_stat, "unified_diff": cmp.unified_diff,
            });
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&payload)?);
            } else {
                let visual = match cmp.changed_ratio {
                    Some(r) => format!("{:.2}% pixels changed", r * 100.0),
                    None => format!(
                        "no visual diff ({})",
                        cmp.visual_unavailable_reason
                            .as_deref()
                            .unwrap_or("unavailable")
                    ),
                };
                println!(
                    "xcloom canvas compare ({} -> {}): {visual}, code diff={}",
                    a, b, cmp.diff_stat.summary
                );
            }
        }
        CanvasSub::Versions {
            repo,
            node,
            restore,
            fork_instead,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            if let Some(ver) = restore {
                let restored = ws.restore_node_version(&node, ver, fork_instead)?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&restored)?);
                } else {
                    println!(
                        "xcloom canvas versions: restored v{} -> node {}",
                        ver, restored.id
                    );
                }
            } else {
                let list = ws.list_node_versions(&node)?;
                if as_json {
                    crate::emit_json_line(serde_json::to_string_pretty(&versions_doc(
                        &node, &list,
                    ))?);
                } else {
                    println!("Versions for {node} ({} checkpoint(s)):", list.len());
                    for v in &list {
                        println!(
                            "  v{:<3} {:<24} compile={:?}ms  {}",
                            v.version, v.label, v.compile_ms, v.diff_stat.summary
                        );
                    }
                }
            }
        }
        CanvasSub::Promote {
            repo,
            node,
            branch,
            apply_to_root,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let res = ws.promote_node(&node, branch.as_deref(), apply_to_root)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "xcloom canvas promote: {} -> branch={:?} applied_to_root={} ({})",
                    res.node_id, res.branch_name, res.applied_to_root, res.diff_stat.summary
                );
                for p in &res.applied_paths {
                    println!("  applied {p}");
                }
            }
        }
        CanvasSub::PrBundle {
            repo,
            node,
            out_dir,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let bundle = ws.export_pr_bundle(&node, out_dir.as_deref())?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&bundle)?);
            } else {
                println!(
                    "xcloom canvas pr-bundle: wrote {}",
                    bundle.markdown_path.display()
                );
            }
        }
        CanvasSub::HotFlags { json: as_json } => {
            let as_json = out.json_with(as_json);
            let flags = hot_reload_host_flags();
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(
                    &json!({ "swiftc_flags": flags }),
                )?);
            } else {
                println!("{}", flags.join(" "));
            }
        }
        CanvasSub::AttachClip {
            repo,
            node,
            video,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
            let meta = ws.attach_motion_video_file(&node, &video)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&json!({
                    "ok": true, "node_id": node, "motion_video": meta,
                }))?);
            } else {
                let dur = meta
                    .duration_ms
                    .map(|ms| format!("{:.1}s", ms as f64 / 1000.0))
                    .unwrap_or_else(|| "duration unknown".to_string());
                println!(
                    "xcloom canvas attach-clip: attached {} ({} bytes, {}, codec={}) to {}",
                    meta.path_rel, meta.bytes, dur, meta.codec, node
                );
            }
        }
        CanvasSub::RecordClip {
            repo,
            udid,
            node,
            duration_secs,
            out: out_path,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let canonical_udid =
                validate_explicit_simulator_udid(&udid).map_err(anyhow::Error::new)?;
            let duration_secs =
                validate_record_duration_secs(duration_secs).map_err(anyhow::Error::new)?;
            let node_for_task = node.clone();
            let udid_for_task = canonical_udid.clone();
            let out_for_task = out_path.clone();
            let meta = run_record_clip_with_signal_guard(move |cancel| {
                let mut ws = CanvasWorkspace::init_or_load(&repo, None)?;
                record_sim_motion_clip_with_cancel(
                    &mut ws,
                    &node_for_task,
                    &udid_for_task,
                    duration_secs,
                    out_for_task.as_deref(),
                    &cancel,
                )
            })
            .await?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&json!({
                    "ok": true, "node_id": node, "udid": canonical_udid, "motion_video": meta, "out": out_path,
                }))?);
            } else {
                let dur = if meta.is_static_frame {
                    "static (1 frame)".to_string()
                } else {
                    meta.duration_ms
                        .map(|ms| format!("{:.1}s", ms as f64 / 1000.0))
                        .unwrap_or_else(|| "duration unknown".to_string())
                };
                println!(
                    "xcloom canvas record-clip: recorded {} ({} bytes, {}, codec={}) from {} -> {}",
                    meta.path_rel, meta.bytes, dur, meta.codec, canonical_udid, node
                );
            }
        }
    }
    Ok(())
}

pub(super) async fn run_record_clip_with_signal_guard<T, F>(work: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(MotionRecordCancel) -> Result<T> + Send + 'static,
{
    let cancel = MotionRecordCancel::new();
    let mut cancel_guard = CancelOnDrop::new(cancel.clone());

    #[cfg(unix)]
    let (sig_guard, caught_sig, sig_task) = {
        use std::sync::atomic::{AtomicI32, Ordering};
        use std::sync::Arc;
        use std::time::Duration;
        use xcloom_core::process_guard::TerminationSignalGuard;

        let guard = Arc::new(TerminationSignalGuard::install());
        let caught = Arc::new(AtomicI32::new(0));
        let guard_poll = Arc::clone(&guard);
        let caught_poll = Arc::clone(&caught);
        let cancel_poll = cancel.clone();
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(15));
            loop {
                ticker.tick().await;
                if let Some(sig) = guard_poll.caught_signal() {
                    caught_poll.store(sig, Ordering::SeqCst);
                    cancel_poll.cancel();
                    break;
                }
            }
        });
        (guard, caught, handle)
    };

    #[cfg(not(unix))]
    let sig_task = {
        let cancel_poll = cancel.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                cancel_poll.cancel();
            }
        })
    };

    let cancel_for_task = cancel.clone();
    let join_res = tokio::task::spawn_blocking(move || work(cancel_for_task)).await;

    sig_task.abort();
    let _ = sig_task.await;
    cancel_guard.disarm();

    #[cfg(unix)]
    {
        let mut sig = caught_sig.load(std::sync::atomic::Ordering::SeqCst);
        if sig == 0
            && let Some(late_sig) = sig_guard.caught_signal()
        {
            sig = late_sig;
        }
        if sig != 0 {
            if let Ok(Err(ref err)) = join_res {
                use std::io::Write;
                let mut stderr = std::io::stderr();
                let _ = writeln!(stderr, "xcloom canvas record-clip: {err:#}");
                let _ = stderr.flush();
            }
            match std::sync::Arc::try_unwrap(sig_guard) {
                Ok(guard) => guard.restore_and_reraise(sig),
                Err(arc) => {
                    drop(arc);
                    xcloom_core::process_guard::reraise_signal(sig);
                }
            }
        }
    }

    join_res.context("record-clip worker panicked")?
}

/// `canvas populate --discover-only` (CLI) and `xcloom_canvas` `screens` (MCP) result.
pub(crate) fn screens_doc<T: serde::Serialize>(screens: &[T]) -> Value {
    crate::output::json_status_document(json!({"count": screens.len(), "screens": screens}), None)
}

/// `canvas populate` (CLI) and `xcloom_canvas` `populate` (MCP) result.
pub(crate) fn populate_doc<T: serde::Serialize>(spawned: &[T], skipped: usize) -> Value {
    crate::output::json_status_document(
        json!({
            "count": spawned.len(),
            "spawned": spawned,
            "skipped_over_limit": skipped,
            "populate_limit": xcloom_canvas::POPULATE_SCREEN_LIMIT,
        }),
        None,
    )
}

/// `canvas fanout` (CLI) and `xcloom_canvas` `fanout` (MCP) result.
pub(crate) fn fanout_doc<T: serde::Serialize>(spawned: &[T]) -> Value {
    crate::output::json_status_document(json!({"count": spawned.len(), "spawned": spawned}), None)
}

/// `canvas versions` (CLI) and `xcloom_canvas` `versions` (MCP) result.
pub(crate) fn versions_doc<T: serde::Serialize>(node_id: &str, versions: &[T]) -> Value {
    crate::output::json_status_document(
        json!({"node_id": node_id, "count": versions.len(), "versions": versions}),
        None,
    )
}
