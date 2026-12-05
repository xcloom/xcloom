//! Simulator video recording orchestration (`xcrun simctl io recordVideo` + optional FFmpeg CFR transcode).
//!
//! Stages raw and transcoded files inside the local capture staging directory (off `/Volumes/*` to
//! avoid macOS TCC `NSCocoaErrorDomain 513`), applies a clean `9:41` discharging-100% status bar
//! when requested, synchronizes on `simctl`'s `"Recording started"` stderr marker, sends `SIGINT`
//! to finalize the MP4 moov atom cleanly, and atomically copies the final file to the requested
//! destination.

use crate::boot::{
    clear_status_bar, override_status_bar_941, resolve_target_udid, SimDisplayTarget,
};
use crate::capture::{resolve_simctl_binary, sim_capture_staging_dir};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const DEFAULT_RECORD_CODEC: &str = "h264";
const RECORD_START_TIMEOUT: Duration = Duration::from_secs(10);
const RECORD_STOP_TIMEOUT: Duration = Duration::from_secs(12);

/// Options controlling [`SimVideoRecorder`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimVideoRecordOptions {
    /// Final output path for the recorded `.mp4` / `.mov`.
    pub out_path: PathBuf,
    /// Target constant frame rate via FFmpeg (`-fps_mode cfr`). Pass `0` to keep the raw
    /// `simctl io recordVideo` recording without transcoding.
    #[serde(default = "default_record_fps")]
    pub fps: u32,
    /// `simctl io recordVideo --codec` value (`h264` or `hevc`).
    #[serde(default = "default_record_codec")]
    pub codec: String,
    /// Optional CoreSimulator display (`primary`/`cover` or `primary-1`/`inner`).
    #[serde(default)]
    pub display: Option<SimDisplayTarget>,
    /// Apply the fixed `9:41` full-signal, discharging-100% (no green bolt) status bar while recording.
    #[serde(default = "default_true")]
    pub status_bar: bool,
    /// Brief settle delay (ms) after `"Recording started"` before returning to the caller.
    #[serde(default = "default_lead_in_ms")]
    pub lead_in_ms: u64,
    /// Brief trailing delay (ms) before sending `SIGINT` so final animations complete cleanly.
    #[serde(default = "default_lead_out_ms")]
    pub lead_out_ms: u64,
}

fn default_record_fps() -> u32 {
    60
}

fn default_record_codec() -> String {
    DEFAULT_RECORD_CODEC.to_string()
}

fn default_true() -> bool {
    true
}

fn default_lead_in_ms() -> u64 {
    250
}

fn default_lead_out_ms() -> u64 {
    450
}

impl SimVideoRecordOptions {
    pub fn new(out_path: PathBuf) -> Self {
        Self {
            out_path,
            fps: default_record_fps(),
            codec: default_record_codec(),
            display: None,
            status_bar: true,
            lead_in_ms: default_lead_in_ms(),
            lead_out_ms: default_lead_out_ms(),
        }
    }
}

/// Summary returned after [`SimVideoRecorder::finish`] writes the final video file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimVideoRecordReport {
    pub udid: String,
    pub path: PathBuf,
    pub bytes: u64,
    pub fps: Option<u32>,
    pub cfr: bool,
    pub codec: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<SimDisplayTarget>,
    pub duration_ms: u64,
    pub status_bar_overridden: bool,
}

/// Validate recording options before touching any simulator or spawning processes.
pub fn validate_record_options(opts: &SimVideoRecordOptions) -> Result<()> {
    if opts.out_path.as_os_str().is_empty() {
        bail!("--record output path must not be empty");
    }
    let codec = opts.codec.trim().to_ascii_lowercase();
    if codec != "h264" && codec != "hevc" {
        bail!(
            "invalid recording codec '{}'; expected 'h264' or 'hevc'",
            opts.codec
        );
    }
    if opts.fps > 120 {
        bail!("invalid --fps {}; expected 0 (raw) or 1..=120", opts.fps);
    }
    if opts.lead_in_ms > 10_000 {
        bail!("--lead-in-ms {} exceeds 10000 ms limit", opts.lead_in_ms);
    }
    if opts.lead_out_ms > 10_000 {
        bail!("--lead-out-ms {} exceeds 10000 ms limit", opts.lead_out_ms);
    }
    Ok(())
}

/// Build the `simctl` argument list for `xcrun simctl io <udid> recordVideo ...`.
pub fn build_simctl_record_video_args(
    udid: &str,
    display: Option<SimDisplayTarget>,
    codec: &str,
    raw_out: &Path,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        OsString::from("simctl"),
        OsString::from("io"),
        OsString::from(udid),
        OsString::from("recordVideo"),
        OsString::from(format!("--codec={}", codec.trim().to_ascii_lowercase())),
    ];
    if let Some(target) = display {
        args.push(OsString::from(format!("--display={}", target.simctl_arg())));
    }
    args.push(OsString::from("--force"));
    args.push(raw_out.as_os_str().to_os_string());
    args
}

/// Build the FFmpeg 9+ CFR transcoding argument list (`-fps_mode cfr`, never legacy `-vsync`).
pub fn build_ffmpeg_cfr_args(raw_in: &Path, cfr_out: &Path, fps: u32) -> Vec<OsString> {
    vec![
        OsString::from("-y"),
        OsString::from("-hide_banner"),
        OsString::from("-loglevel"),
        OsString::from("error"),
        OsString::from("-i"),
        raw_in.as_os_str().to_os_string(),
        OsString::from("-r"),
        OsString::from(fps.to_string()),
        OsString::from("-fps_mode"),
        OsString::from("cfr"),
        OsString::from("-c:v"),
        OsString::from("libx264"),
        OsString::from("-preset"),
        OsString::from("fast"),
        OsString::from("-crf"),
        OsString::from("18"),
        OsString::from("-pix_fmt"),
        OsString::from("yuv420p"),
        OsString::from("-movflags"),
        OsString::from("+faststart"),
        cfr_out.as_os_str().to_os_string(),
    ]
}

/// Locate an executable `ffmpeg` binary in `PATH` or standard Homebrew locations.
pub fn discover_ffmpeg_binary() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("XCLOOM_FFMPEG_BIN") {
        let p = PathBuf::from(explicit.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join("ffmpeg");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    for fallback in ["/opt/homebrew/bin/ffmpeg", "/usr/local/bin/ffmpeg"] {
        let p = PathBuf::from(fallback);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Copy a finalized recording from local staging to `dst` safely across filesystems (including
/// `/Volumes/*` removable drives).
fn copy_staged_video_to_destination(src: &Path, dst: &Path) -> Result<u64> {
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }
    // Stage next to destination and rename when possible so readers never observe partial MP4s.
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("recording.mp4");
    let tmp_dst = parent.join(format!(".{file_name}.xcloom-tmp-{}", std::process::id()));
    let copy_res = fs::copy(src, &tmp_dst);
    match copy_res {
        Ok(bytes) => {
            if let Err(err) = fs::rename(&tmp_dst, dst) {
                let _ = fs::remove_file(&tmp_dst);
                bail!(
                    "moving staged recording {} -> {}: {err}",
                    tmp_dst.display(),
                    dst.display()
                );
            }
            Ok(bytes)
        }
        Err(err) => {
            let _ = fs::remove_file(&tmp_dst);
            bail!(
                "copying staged recording {} -> {}: {err}",
                src.display(),
                dst.display()
            );
        }
    }
}

/// Active simulator screen recording guarded by RAII cleanup on drop.
pub struct SimVideoRecorder {
    udid: String,
    opts: SimVideoRecordOptions,
    ffmpeg_bin: Option<PathBuf>,
    _staging_dir: tempfile::TempDir,
    raw_path: PathBuf,
    cfr_path: PathBuf,
    child: Option<Child>,
    stderr_lines: Option<mpsc::Receiver<String>>,
    started_at: Instant,
    status_bar_overridden: bool,
    display_norm: Option<SimDisplayTarget>,
}

impl SimVideoRecorder {
    /// Start recording `udid_or_name` and wait until `simctl` confirms `"Recording started"`.
    pub fn start(udid_or_name: &str, opts: SimVideoRecordOptions) -> Result<Self> {
        if !cfg!(target_os = "macos") {
            bail!("simulator video recording (`xcrun simctl io recordVideo`) requires macOS");
        }
        validate_record_options(&opts)?;
        let ffmpeg_bin = if opts.fps > 0 {
            Some(discover_ffmpeg_binary().ok_or_else(|| {
                anyhow::anyhow!(
                    "ffmpeg not found on PATH (needed for --fps {} CFR transcoding); install ffmpeg (`brew install ffmpeg`) or pass `--fps 0` to keep the raw simctl recording",
                    opts.fps
                )
            })?)
        } else {
            None
        };

        let udid = resolve_target_udid(udid_or_name, true)?;
        let staging_root = sim_capture_staging_dir()?;
        fs::create_dir_all(&staging_root).with_context(|| {
            format!(
                "creating simulator video staging root {}",
                staging_root.display()
            )
        })?;
        let staging_dir = tempfile::Builder::new()
            .prefix("xcloom-rec-")
            .tempdir_in(&staging_root)
            .context("creating temporary directory for simulator video recording")?;
        let raw_path = staging_dir.path().join("raw.mp4");
        let cfr_path = staging_dir.path().join("cfr.mp4");

        let status_bar_overridden = if opts.status_bar {
            override_status_bar_941(&udid).is_ok()
        } else {
            false
        };

        let display_norm = opts.display;

        let mut rec_args =
            build_simctl_record_video_args(&udid, display_norm, &opts.codec, &raw_path);
        let (bin, args) = if let Some(simctl_bin) = resolve_simctl_binary() {
            if !rec_args.is_empty() {
                rec_args.remove(0);
            }
            (simctl_bin, rec_args)
        } else {
            (PathBuf::from("xcrun"), rec_args)
        };

        let mut child = Command::new(&bin)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("spawning {} io recordVideo", bin.display()))?;

        let (tx, rx) = mpsc::channel::<String>();
        if let Some(stderr) = child.stderr.take() {
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    let _ = tx.send(line);
                }
            });
        }

        let mut recorder = Self {
            udid,
            opts,
            ffmpeg_bin,
            _staging_dir: staging_dir,
            raw_path,
            cfr_path,
            child: Some(child),
            stderr_lines: Some(rx),
            started_at: Instant::now(),
            status_bar_overridden,
            display_norm,
        };

        // Wait for `simctl` to emit `"Recording started"` on stderr so frame 0 is live.
        let start_deadline = Instant::now() + RECORD_START_TIMEOUT;
        let mut collected_stderr = Vec::new();
        let mut started = false;
        while Instant::now() < start_deadline {
            if let Some(ref rx) = recorder.stderr_lines {
                while let Ok(line) = rx.try_recv() {
                    if line.contains("Recording started") {
                        started = true;
                    }
                    collected_stderr.push(line);
                }
            }
            if started {
                break;
            }
            if let Some(ref mut ch) = recorder.child
                && let Some(status) = ch.try_wait()?
            {
                let tail = collected_stderr.join(" | ");
                bail!(
                    "simctl io recordVideo exited prematurely ({status}): {}",
                    if tail.is_empty() {
                        "no stderr output".to_string()
                    } else {
                        tail
                    }
                );
            }
            thread::sleep(Duration::from_millis(25));
        }

        if !started {
            let tail = collected_stderr.join(" | ");
            bail!(
                "timed out waiting {}s for simctl io recordVideo to start ({})",
                RECORD_START_TIMEOUT.as_secs(),
                if tail.is_empty() {
                    "no stderr output".to_string()
                } else {
                    tail
                }
            );
        }

        recorder.started_at = Instant::now();
        if recorder.opts.lead_in_ms > 0 {
            thread::sleep(Duration::from_millis(recorder.opts.lead_in_ms));
        }
        Ok(recorder)
    }

    /// Stop recording cleanly (`SIGINT` -> moov flush), optionally transcode to CFR, and copy to `out_path`.
    pub fn finish(mut self) -> Result<SimVideoRecordReport> {
        if self.opts.lead_out_ms > 0 {
            thread::sleep(Duration::from_millis(self.opts.lead_out_ms));
        }
        let duration_ms = self.started_at.elapsed().as_millis() as u64;
        // Report whether the override actually applied (it can fail, for example with
        // `NSPOSIXErrorDomain code 22` on some iPhone Duo devices), not whether it was requested.
        let status_bar_overridden = self.status_bar_overridden;
        self.stop_child_gracefully()?;
        self.restore_status_bar_if_needed();

        let raw_meta = fs::metadata(&self.raw_path).with_context(|| {
            format!(
                "simctl io recordVideo did not produce {}",
                self.raw_path.display()
            )
        })?;
        if raw_meta.len() == 0 {
            bail!(
                "simctl io recordVideo wrote an empty file ({})",
                self.raw_path.display()
            );
        }

        let (final_src, cfr, fps) = if let (Some(ffmpeg), true) =
            (&self.ffmpeg_bin, self.opts.fps > 0)
        {
            let args = build_ffmpeg_cfr_args(&self.raw_path, &self.cfr_path, self.opts.fps);
            let out = Command::new(ffmpeg)
                .args(&args)
                .stdin(Stdio::null())
                .output()
                .with_context(|| format!("running ffmpeg CFR transcode ({})", ffmpeg.display()))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                bail!(
                    "ffmpeg CFR transcode failed ({}): {}",
                    out.status,
                    if stderr.is_empty() {
                        "no stderr".to_string()
                    } else {
                        stderr
                    }
                );
            }
            let cfr_meta = fs::metadata(&self.cfr_path).with_context(|| {
                format!(
                    "ffmpeg CFR transcode did not produce {}",
                    self.cfr_path.display()
                )
            })?;
            if cfr_meta.len() == 0 {
                bail!("ffmpeg CFR transcode produced an empty output file");
            }
            (self.cfr_path.as_path(), true, Some(self.opts.fps))
        } else {
            (self.raw_path.as_path(), false, None)
        };

        let bytes = copy_staged_video_to_destination(final_src, &self.opts.out_path)?;
        Ok(SimVideoRecordReport {
            udid: self.udid.clone(),
            path: self.opts.out_path.clone(),
            bytes,
            fps,
            cfr,
            codec: self.opts.codec.to_ascii_lowercase(),
            display: self.display_norm,
            duration_ms,
            status_bar_overridden,
        })
    }

    fn stop_child_gracefully(&mut self) -> Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let pid = child.id() as libc::pid_t;
        if pid > 0 {
            // `simctl io recordVideo` flushes and writes the MP4 moov atom on SIGINT.
            unsafe {
                let _ = libc::kill(pid, libc::SIGINT);
            }
        }
        let deadline = Instant::now() + RECORD_STOP_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(_status) = child.try_wait()? {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(25));
        }
        if pid > 0 {
            unsafe {
                let _ = libc::kill(pid, libc::SIGTERM);
            }
        }
        let term_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < term_deadline {
            if let Some(_status) = child.try_wait()? {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(25));
        }
        let _ = child.kill();
        let _ = child.wait();
        bail!(
            "timed out waiting {}s for simctl io recordVideo to finalize output",
            RECORD_STOP_TIMEOUT.as_secs()
        );
    }

    fn restore_status_bar_if_needed(&mut self) {
        if self.status_bar_overridden {
            let _ = clear_status_bar(&self.udid);
            self.status_bar_overridden = false;
        }
    }
}

impl Drop for SimVideoRecorder {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let pid = child.id() as libc::pid_t;
            if pid > 0 {
                unsafe {
                    let _ = libc::kill(pid, libc::SIGINT);
                }
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
        self.restore_status_bar_if_needed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_video_args_include_normalized_display_and_codec() {
        let args = build_simctl_record_video_args(
            "11111111-2222-4333-8444-555555555555",
            Some(SimDisplayTarget::Primary1),
            "H264",
            Path::new("/tmp/raw.mp4"),
        );
        assert_eq!(
            args,
            vec![
                OsString::from("simctl"),
                OsString::from("io"),
                OsString::from("11111111-2222-4333-8444-555555555555"),
                OsString::from("recordVideo"),
                OsString::from("--codec=h264"),
                OsString::from("--display=primary-1"),
                OsString::from("--force"),
                OsString::from("/tmp/raw.mp4"),
            ]
        );
    }

    #[test]
    fn record_video_args_omit_display_when_none() {
        let args = build_simctl_record_video_args(
            "11111111-2222-4333-8444-555555555555",
            None,
            "hevc",
            Path::new("/tmp/raw.mp4"),
        );
        assert!(!args
            .iter()
            .any(|a| a.to_string_lossy().starts_with("--display")));
        assert!(args.contains(&OsString::from("--codec=hevc")));
    }

    #[test]
    fn ffmpeg_cfr_args_use_fps_mode_not_legacy_vsync() {
        let args = build_ffmpeg_cfr_args(Path::new("/tmp/in.mp4"), Path::new("/tmp/out.mp4"), 60);
        let strs: Vec<String> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(strs.contains(&"-fps_mode".to_string()));
        assert!(strs.contains(&"cfr".to_string()));
        assert!(!strs.contains(&"-vsync".to_string()));
        assert!(strs.contains(&"60".to_string()));
        assert!(strs.contains(&"+faststart".to_string()));
    }

    #[test]
    fn validate_record_options_rejects_bad_codec_and_fps() {
        let mut opts = SimVideoRecordOptions::new(PathBuf::from("/tmp/out.mp4"));
        assert!(validate_record_options(&opts).is_ok());

        opts.fps = 0;
        assert!(validate_record_options(&opts).is_ok());

        opts.fps = 240;
        assert!(validate_record_options(&opts).is_err());

        opts.fps = 60;
        opts.codec = "vp9".to_string();
        assert!(validate_record_options(&opts).is_err());

        opts.codec = "h264".to_string();
        opts.out_path = PathBuf::new();
        assert!(validate_record_options(&opts).is_err());
    }

    #[test]
    fn copy_staged_video_creates_parent_dirs_and_replaces_existing_file() {
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("raw.mp4");
        fs::write(&src, b"ftypmp42-payload").unwrap();
        let dst = td.path().join("nested").join("demo.mp4");
        let bytes = copy_staged_video_to_destination(&src, &dst).unwrap();
        assert_eq!(bytes, 16);
        assert_eq!(fs::read(&dst).unwrap(), b"ftypmp42-payload");
    }
}
