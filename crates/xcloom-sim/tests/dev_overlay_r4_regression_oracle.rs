//! Real booted iOS Simulator automated screenshot & geometry/contrast regression suite for the
//! R4 `.dev` overlay (`libXCLoomDevOverlay.dylib` + `libXCLoomHotKernel.dylib`).
//!
//! Compiles the real split `iphonesimulator` `libXCLoomHotKernel.dylib` and
//! `libXCLoomDevOverlay.dylib` (`-swift-version 6 -DDEBUG -DXCLOOM_SEPARATE_OVERLAY_MODULE`),
//! embeds both into a minimal SwiftUI + UIKit harness `.app`, verifies `otool -L` linkage,
//! acquires ONE `Shutdown` simulator named by `XCLOOM_SIM_UDID` via `SimLeaseGuard` (guaranteed
//! `xcrun simctl shutdown` on `Drop`), and drives every R4 overlay scenario live:
//! 1. Pairing confirmation sheet (`xcloom.dev.pairing.sheet`).
//! 2. Dev Hub Bento sheet (`xcloom.dev.sheet`).
//! 3. Branch-switch failure toast/banner, disabled invalid branch row, and honest active branch.
//! 4. 15 s Trace Ready capsule (`xcloom.dev.trace_pill`) in Portrait + real Landscape rotation,
//!    verifying safe-area containment, handle clearance, `>= 44 pt` height, and exact WCAG 2.1 AA
//!    `>= 4.5:1` Send button contrast across Light, Dark, Light High Contrast, and Dark High Contrast.
//! 5. Before/After Compare Curtain (`xcloom.dev.compare.divider`) in Portrait + real Landscape
//!    rotation across After/Split/Before positions, verifying `>= 44x44 pt` hit target, safe-area
//!    containment, chip/control-bar clearance, and VoiceOver `.adjustable` traits.
//! 6. AX3 (`accessibilityExtraExtraExtraLarge`) + Increase Contrast + Reduce Transparency cycles,
//!    verifying opaque sheet surface (`alpha == 1.0`, `isOpaque == true`) and zero backing-layer
//!    duplication (`xcloom.dev.sheet.backing` count == 1).
//! 7. Compact / iPad-width regular-trait layout verification (plus an optional native iPad
//!    simulator pass when `XCLOOM_SIM_IPAD_UDID` is set, strictly one simulator booted at a time).
//!
//! For every state, the Rust harness receives an event-driven TCP handshake from the live app
//! (zero polling sleeps), captures a real `xcrun simctl io <udid> screenshot` PNG, and validates
//! dimensions and non-uniform pixel content.
#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};
use xcloom_core::process_guard::output_within;
use xcloom_sim::device_agent_sources::{
    XCLOOM_CRASH_RECORDER_C, XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C, XCLOOM_DEV_OVERLAY_BOOTSTRAP_C,
    XCLOOM_DEV_OVERLAY_DYLIB_NAME, XCLOOM_DEV_OVERLAY_SWIFT, XCLOOM_HOT_KERNEL_DYLIB_NAME,
    XCLOOM_HOT_KERNEL_SWIFT,
};
use xcloom_sim::{host_simulator_arch, SimLeaseGuard};

const TOOL_TIMEOUT: Duration = Duration::from_secs(180);
const SHOT_TIMEOUT: Duration = Duration::from_secs(30);
/// Outer deadline strictly larger than the sum of up to 9 screenshots + socket reads
/// (`9 * (30s + 30s) = 540s`) plus harness startup/layout time so an unresponsive simulator app
/// never hangs `SimLeaseGuard`.
const OUTER_HARNESS_DEADLINE: Duration = Duration::from_secs(600);

fn run_checked_with_timeout(cmd: Command, timeout: Duration, label: &str) -> Output {
    let out = output_within(cmd, timeout, true, label)
        .unwrap_or_else(|e| panic!("{label}: failed to execute: {e:#}"));
    assert!(
        out.status.success(),
        "{label} failed ({}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn run_checked(cmd: Command, label: &str) -> Output {
    run_checked_with_timeout(cmd, TOOL_TIMEOUT, label)
}

fn adhoc_sign(path: &Path) {
    let mut cmd = Command::new("/usr/bin/codesign");
    cmd.args(["--force", "--sign", "-"]).arg(path);
    let _ = run_checked(cmd, &format!("codesign {}", path.display()));
}

fn otool_linked_dylibs(path: &Path) -> Vec<String> {
    let mut cmd = Command::new("/usr/bin/otool");
    cmd.arg("-L").arg(path);
    let out = run_checked(cmd, &format!("otool -L {}", path.display()));
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next().map(str::to_string))
        .collect()
}

fn compile_sim_c_object(
    work: &Path,
    name: &str,
    src: &str,
    target: &str,
    with_blocks: bool,
) -> PathBuf {
    let c_path = work.join(format!("{name}.c"));
    let o_path = work.join(format!("{name}.o"));
    fs::write(&c_path, src.as_bytes()).expect("write simulator C source");
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args([
        "--sdk",
        "iphonesimulator",
        "clang",
        "-target",
        target,
        "-O2",
    ]);
    if with_blocks {
        cmd.arg("-fblocks");
    }
    cmd.args(["-Wall", "-Wextra", "-Werror", "-c"])
        .arg(&c_path)
        .arg("-o")
        .arg(&o_path);
    let _ = run_checked(cmd, &format!("clang iphonesimulator {name}.c"));
    o_path
}

struct BuiltSimOverlayApp {
    app_bundle: PathBuf,
    bundle_id: String,
}

fn build_dev_overlay_r4_harness_app(work: &Path, bundle_id: &str) -> BuiltSimOverlayApp {
    let arch = host_simulator_arch().expect("host simulator arch");
    let target = format!("{arch}-apple-ios17.0-simulator");

    let app_dir = work.join("DevOverlayR4Oracle.app");
    let frameworks_dir = app_dir.join("Frameworks");
    let mod_dir = work.join("swiftmodules");
    fs::create_dir_all(&frameworks_dir).expect("create Frameworks dir");
    fs::create_dir_all(&mod_dir).expect("create swiftmodules dir");

    // 1. Compile real iphonesimulator libXCLoomHotKernel.dylib + swiftmodule.
    let boot_o = compile_sim_c_object(
        work,
        "xcloom_device_hot_agent_bootstrap",
        XCLOOM_DEVICE_HOT_AGENT_BOOTSTRAP_C,
        &target,
        true,
    );
    let crash_o = compile_sim_c_object(
        work,
        "xcloom_crash_recorder",
        XCLOOM_CRASH_RECORDER_C,
        &target,
        true,
    );
    let kernel_swift = work.join("XCLoomHotKernel.swift");
    fs::write(&kernel_swift, XCLOOM_HOT_KERNEL_SWIFT.as_bytes()).expect("write kernel swift");
    let kernel_dylib = frameworks_dir.join(XCLOOM_HOT_KERNEL_DYLIB_NAME);
    let kernel_install_name = format!("@executable_path/Frameworks/{XCLOOM_HOT_KERNEL_DYLIB_NAME}");
    let mut kcmd = Command::new("/usr/bin/xcrun");
    kcmd.args([
        "--sdk",
        "iphonesimulator",
        "swiftc",
        "-swift-version",
        "6",
        "-target",
        &target,
        "-DDEBUG",
        "-emit-library",
        "-emit-module",
        "-emit-module-path",
    ])
    .arg(mod_dir.join("XCLoomHotKernel.swiftmodule"))
    .args([
        "-parse-as-library",
        "-module-name",
        "XCLoomHotKernel",
        "-Onone",
        "-Xlinker",
        "-install_name",
        "-Xlinker",
        &kernel_install_name,
        "-Xlinker",
        "-headerpad_max_install_names",
        "-lobjc",
        "-framework",
        "CoreFoundation",
        "-framework",
        "Foundation",
    ])
    .arg(&kernel_swift)
    .arg(&boot_o)
    .arg(&crash_o)
    .arg("-o")
    .arg(&kernel_dylib);
    let _ = run_checked(kcmd, "swiftc iphonesimulator libXCLoomHotKernel.dylib");
    adhoc_sign(&kernel_dylib);

    // 2. Compile real iphonesimulator libXCLoomDevOverlay.dylib + swiftmodule linked to HotKernel.
    let ov_boot_o = compile_sim_c_object(
        work,
        "xcloom_dev_overlay_bootstrap",
        XCLOOM_DEV_OVERLAY_BOOTSTRAP_C,
        &target,
        true,
    );
    let ov_swift = work.join("XCLoomDevOverlay.swift");
    fs::write(&ov_swift, XCLOOM_DEV_OVERLAY_SWIFT.as_bytes()).expect("write overlay swift");
    let ov_dylib = frameworks_dir.join(XCLOOM_DEV_OVERLAY_DYLIB_NAME);
    let ov_install_name = format!("@executable_path/Frameworks/{XCLOOM_DEV_OVERLAY_DYLIB_NAME}");
    let mut ocmd = Command::new("/usr/bin/xcrun");
    ocmd.args([
        "--sdk",
        "iphonesimulator",
        "swiftc",
        "-swift-version",
        "6",
        "-target",
        &target,
        "-DDEBUG",
        "-DXCLOOM_SEPARATE_OVERLAY_MODULE",
        "-emit-library",
        "-emit-module",
        "-emit-module-path",
    ])
    .arg(mod_dir.join("XCLoomDevOverlay.swiftmodule"))
    .args([
        "-parse-as-library",
        "-module-name",
        "XCLoomDevOverlay",
        "-Onone",
        "-I",
    ])
    .arg(&mod_dir)
    .args([
        "-Xlinker",
        "-install_name",
        "-Xlinker",
        &ov_install_name,
        "-Xlinker",
        "-headerpad_max_install_names",
        "-lobjc",
        "-framework",
        "CoreFoundation",
        "-framework",
        "Foundation",
    ])
    .arg(&ov_swift)
    .arg(&kernel_dylib)
    .arg(&ov_boot_o)
    .arg("-o")
    .arg(&ov_dylib);
    let _ = run_checked(ocmd, "swiftc iphonesimulator libXCLoomDevOverlay.dylib");
    adhoc_sign(&ov_dylib);

    // 3. Write Info.plist supporting full native iPhone + iPad screens and portrait/landscape.
    let info_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>DevOverlayR4Oracle</string>
    <key>CFBundleIdentifier</key>
    <string>{bundle_id}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>DevOverlayR4Oracle</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSRequiresIPhoneOS</key>
    <true/>
    <key>MinimumOSVersion</key>
    <string>17.0</string>
    <key>UIDeviceFamily</key>
    <array>
        <integer>1</integer>
        <integer>2</integer>
    </array>
    <key>UILaunchScreen</key>
    <dict/>
    <key>UISupportedInterfaceOrientations</key>
    <array>
        <string>UIInterfaceOrientationPortrait</string>
        <string>UIInterfaceOrientationLandscapeLeft</string>
        <string>UIInterfaceOrientationLandscapeRight</string>
    </array>
    <key>UISupportedInterfaceOrientations~ipad</key>
    <array>
        <string>UIInterfaceOrientationPortrait</string>
        <string>UIInterfaceOrientationPortraitUpsideDown</string>
        <string>UIInterfaceOrientationLandscapeLeft</string>
        <string>UIInterfaceOrientationLandscapeRight</string>
    </array>
    <key>UIApplicationSceneManifest</key>
    <dict>
        <key>UIApplicationSupportsMultipleScenes</key>
        <false/>
        <key>UISceneConfigurations</key>
        <dict>
            <key>UIWindowSceneSessionRoleApplication</key>
            <array>
                <dict>
                    <key>UISceneConfigurationName</key>
                    <string>Default Configuration</string>
                    <key>UISceneDelegateClassName</key>
                    <string>$(PRODUCT_MODULE_NAME).R4OracleSceneDelegate</string>
                </dict>
            </array>
        </dict>
    </dict>
</dict>
</plist>
"#
    );
    fs::write(app_dir.join("Info.plist"), info_plist).expect("write Info.plist");

    // 4. Compile minimal SwiftUI + UIKit harness app linking both split runtime dylibs.
    let app_swift = work.join("HarnessApp.swift");
    fs::write(&app_swift, HARNESS_APP_SWIFT.as_bytes()).expect("write HarnessApp.swift");
    let app_bin = app_dir.join("DevOverlayR4Oracle");
    let mut acmd = Command::new("/usr/bin/xcrun");
    acmd.args([
        "--sdk",
        "iphonesimulator",
        "swiftc",
        "-swift-version",
        "6",
        "-target",
        &target,
        "-DDEBUG",
        "-parse-as-library",
        "-module-name",
        "DevOverlayR4Oracle",
        "-Onone",
        "-I",
    ])
    .arg(&mod_dir)
    .args([
        "-framework",
        "UIKit",
        "-framework",
        "SwiftUI",
        "-framework",
        "Foundation",
        "-framework",
        "CryptoKit",
    ])
    .arg(&app_swift)
    .arg(&kernel_dylib)
    .arg(&ov_dylib)
    .arg("-o")
    .arg(&app_bin);
    let _ = run_checked(acmd, "swiftc iphonesimulator DevOverlayR4Oracle.app");
    adhoc_sign(&app_dir);

    let linked = otool_linked_dylibs(&app_bin);
    assert!(
        linked.iter().any(|l| l == &kernel_install_name),
        "app binary must link {kernel_install_name}; otool -L: {linked:?}"
    );
    assert!(
        linked.iter().any(|l| l == &ov_install_name),
        "app binary must link {ov_install_name}; otool -L: {linked:?}"
    );

    BuiltSimOverlayApp {
        app_bundle: app_dir,
        bundle_id: bundle_id.to_string(),
    }
}

struct AppUninstallGuard {
    udid: String,
    bundle_id: String,
}

impl Drop for AppUninstallGuard {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "terminate", &self.udid, &self.bundle_id])
            .output();
        let _ = Command::new("/usr/bin/xcrun")
            .args(["simctl", "uninstall", &self.udid, &self.bundle_id])
            .output();
    }
}

struct ChildReapGuard {
    child: Option<Child>,
}

impl ChildReapGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn as_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child already taken")
    }

    fn kill_and_collect_output(&mut self) -> String {
        let Some(mut child) = self.child.take() else {
            return String::new();
        };
        let _ = child.kill();
        match child.wait_with_output() {
            Ok(o) => format!(
                "{}\n{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => format!("<failed to wait child: {e}>"),
        }
    }

    fn wait_cleanly(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

impl Drop for ChildReapGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct DecodedPng {
    width: u32,
    height: u32,
    bpp: usize,
    pixels: Vec<u8>,
}

impl DecodedPng {
    fn load(path: &Path) -> Self {
        let file = fs::File::open(path)
            .unwrap_or_else(|e| panic!("opening captured screenshot {}: {e}", path.display()));
        let decoder = png::Decoder::new(std::io::BufReader::new(file));
        let mut reader = decoder
            .read_info()
            .unwrap_or_else(|e| panic!("decoding PNG {}: {e}", path.display()));
        let mut buf = vec![0u8; reader.output_buffer_size().expect("PNG output buffer size")];
        let info = reader
            .next_frame(&mut buf)
            .unwrap_or_else(|e| panic!("reading PNG frame {}: {e}", path.display()));
        buf.truncate(info.buffer_size());
        let bpp = match info.color_type {
            png::ColorType::Rgba => 4usize,
            png::ColorType::Rgb => 3usize,
            png::ColorType::GrayscaleAlpha => 2usize,
            png::ColorType::Grayscale | png::ColorType::Indexed => 1usize,
        };
        Self {
            width: info.width,
            height: info.height,
            bpp,
            pixels: buf,
        }
    }

    fn rgb_at(&self, x: u32, y: u32) -> (u8, u8, u8) {
        let idx = ((y as usize) * (self.width as usize) + (x as usize)) * self.bpp;
        if self.bpp >= 3 {
            (self.pixels[idx], self.pixels[idx + 1], self.pixels[idx + 2])
        } else {
            let g = self.pixels[idx];
            (g, g, g)
        }
    }
}

fn srgb_luminance(rgb: (u8, u8, u8)) -> f64 {
    let lin = |u: u8| {
        let c = f64::from(u) / 255.0;
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(rgb.0) + 0.7152 * lin(rgb.1) + 0.0722 * lin(rgb.2)
}

fn assert_send_badge_rendered_pixel_contrast(png_path: &Path, telemetry: &Value, label: &str) {
    let png = DecodedPng::load(png_path);
    let win_w = telemetry["window_width"].as_f64().unwrap_or(0.0);
    let win_h = telemetry["window_height"].as_f64().unwrap_or(0.0);
    let frame = telemetry["send_badge_frame"]
        .as_array()
        .unwrap_or_else(|| panic!("{label}: missing send_badge_frame: {telemetry}"));
    assert!(
        win_w > 0.0 && win_h > 0.0 && frame.len() == 4,
        "{telemetry}"
    );
    let sx = f64::from(png.width) / win_w;
    let sy = f64::from(png.height) / win_h;
    // Inset slightly inside the pill corners so rounded anti-aliased edges don't skew sampling.
    let x0 = ((frame[0].as_f64().unwrap() + 4.0) * sx)
        .round()
        .clamp(0.0, f64::from(png.width - 1)) as u32;
    let y0 = ((frame[1].as_f64().unwrap() + 4.0) * sy)
        .round()
        .clamp(0.0, f64::from(png.height - 1)) as u32;
    let x1 = (((frame[0].as_f64().unwrap() + frame[2].as_f64().unwrap() - 4.0) * sx)
        .round()
        .clamp(f64::from(x0 + 1), f64::from(png.width))) as u32;
    let y1 = (((frame[1].as_f64().unwrap() + frame[3].as_f64().unwrap() - 4.0) * sy)
        .round()
        .clamp(f64::from(y0 + 1), f64::from(png.height))) as u32;

    let mut lums: Vec<f64> = Vec::with_capacity(((x1 - x0) * (y1 - y0)) as usize);
    for y in y0..y1 {
        for x in x0..x1 {
            lums.push(srgb_luminance(png.rgb_at(x, y)));
        }
    }
    assert!(
        lums.len() >= 100,
        "{label}: send_badge pixel box too small ({} px) in {}",
        lums.len(),
        png_path.display()
    );
    lums.sort_by(|a, b| a.total_cmp(b));
    let bg_lum = lums[lums.len() / 5];
    let fg_lum = lums[(lums.len() * 98) / 100];
    let ratio = (fg_lum.max(bg_lum) + 0.05) / (fg_lum.min(bg_lum) + 0.05);
    assert!(
        ratio >= 4.5,
        "{label}: rendered Send badge pixel WCAG contrast ratio {ratio:.2} < 4.5 (bg_lum={bg_lum:.4}, fg_lum={fg_lum:.4}) in {}",
        png_path.display()
    );
}

fn assert_ax3_sheet_opaque_pixels(png_path: &Path, ax_telemetry: &Value) {
    let png = DecodedPng::load(png_path);
    let win_w = ax_telemetry["window_width"].as_f64().unwrap_or(0.0);
    let win_h = ax_telemetry["window_height"].as_f64().unwrap_or(0.0);
    let frame = ax_telemetry["sheet_frame"]
        .as_array()
        .unwrap_or_else(|| panic!("ax3_high_contrast missing sheet_frame: {ax_telemetry}"));
    assert!(
        win_w > 0.0 && win_h > 0.0 && frame.len() == 4,
        "{ax_telemetry}"
    );
    let sx = f64::from(png.width) / win_w;
    let sy = f64::from(png.height) / win_h;
    // Sample left gutter margin inside the sheet (6 pt from sheet left edge, vertically across
    // the middle third of the sheet) where opaque systemGroupedBackground renders without cards.
    let gx = ((frame[0].as_f64().unwrap() + 6.0) * sx)
        .round()
        .clamp(0.0, f64::from(png.width - 1)) as u32;
    let y_start = ((frame[1].as_f64().unwrap() + frame[3].as_f64().unwrap() * 0.35) * sy)
        .round()
        .clamp(0.0, f64::from(png.height - 2)) as u32;
    let y_end = ((frame[1].as_f64().unwrap() + frame[3].as_f64().unwrap() * 0.75) * sy)
        .round()
        .clamp(f64::from(y_start + 1), f64::from(png.height)) as u32;

    let mut neutral_count = 0usize;
    let mut total = 0usize;
    let mut max_blue_tint = 0i32;
    for y in (y_start..y_end).step_by(4) {
        let (r, g, b) = png.rgb_at(gx, y);
        let spread = r.max(g).max(b).saturating_sub(r.min(g).min(b));
        if spread <= 14 {
            neutral_count += 1;
        }
        max_blue_tint = max_blue_tint.max(i32::from(b) - i32::from(r));
        total += 1;
    }
    assert!(total >= 20, "too few AX3 sheet gutter samples: {total}");
    assert!(
        neutral_count * 100 / total >= 90 && max_blue_tint <= 16,
        "AX3 sheet pixels show translucent blue storefront ghosting (neutral={neutral_count}/{total}, max_blue_minus_red={max_blue_tint}) in {}",
        png_path.display()
    );
}

fn accept_with_child_guard(
    listener: &TcpListener,
    child: &mut ChildReapGuard,
    outer_deadline: Instant,
) -> TcpStream {
    listener
        .set_nonblocking(true)
        .expect("set nonblocking on R4 coordinator listener");
    let fd = listener.as_raw_fd();
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .expect("set blocking on accepted stream");
                return stream;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => {
                let logs = child.kill_and_collect_output();
                panic!("accept failed from R4 simulator harness: {e}\napp stdout/stderr:\n{logs}");
            }
        }
        if let Ok(Some(status)) = child.as_mut().try_wait() {
            let logs = child.kill_and_collect_output();
            panic!(
                "R4 simulator harness exited early ({status}) before completing protocol\napp stdout/stderr:\n{logs}"
            );
        }
        let now = Instant::now();
        if now >= outer_deadline {
            let logs = child.kill_and_collect_output();
            panic!(
                "timed out after {:?} waiting for R4 simulator harness\napp stdout/stderr:\n{logs}",
                OUTER_HARNESS_DEADLINE
            );
        }
        let wait_ms = outer_deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(200))
            .as_millis() as libc::c_int;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `libc::pollfd` for the live listener fd.
        let _ = unsafe { libc::poll(&mut pfd, 1, wait_ms.max(1)) };
    }
}

fn capture_and_verify_sim_screenshot(udid: &str, dest: &Path) -> (u32, u32, usize) {
    let mut cmd = Command::new("/usr/bin/xcrun");
    cmd.args(["simctl", "io", udid, "screenshot", "--type=png"])
        .arg(dest);
    let _ = run_checked_with_timeout(
        cmd,
        SHOT_TIMEOUT,
        &format!("simctl io screenshot {}", dest.display()),
    );

    let png = DecodedPng::load(dest);
    assert!(
        png.width >= 300 && png.height >= 300,
        "screenshot {} too small: {}x{}",
        dest.display(),
        png.width,
        png.height
    );
    let mut distinct: HashSet<(u8, u8, u8)> = HashSet::new();
    let step_y = ((png.height as usize) / 48).max(1);
    let step_x = ((png.width as usize) / 48).max(1);
    for y in (0..png.height as usize).step_by(step_y) {
        for x in (0..png.width as usize).step_by(step_x) {
            distinct.insert(png.rgb_at(x as u32, y as u32));
        }
    }
    assert!(
        distinct.len() >= 4,
        "screenshot {} appears blank/uniform (only {} distinct colors)",
        dest.display(),
        distinct.len()
    );
    (png.width, png.height, distinct.len())
}

fn run_harness_on_simulator(
    udid: &str,
    app: &BuiltSimOverlayApp,
    mode: &str,
    shots_dir: &Path,
    expected_shots: &[&str],
) -> Value {
    let mut install = Command::new("/usr/bin/xcrun");
    install
        .args(["simctl", "install", udid])
        .arg(&app.app_bundle);
    let _ = run_checked(install, &format!("simctl install on {udid}"));
    let _uninstall = AppUninstallGuard {
        udid: udid.to_string(),
        bundle_id: app.bundle_id.clone(),
    };

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local R4 coordinator port");
    let port = listener.local_addr().unwrap().port();
    let outer_deadline = Instant::now() + OUTER_HARNESS_DEADLINE;

    let mut child = ChildReapGuard::new(
        Command::new("/usr/bin/xcrun")
            .args(["simctl", "launch", "--console-pty", udid, &app.bundle_id])
            .env("SIMCTL_CHILD_XCLOOM_R4_PORT", port.to_string())
            .env("SIMCTL_CHILD_XCLOOM_R4_MODE", mode)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn simctl launch"),
    );

    let mut captured_shots: HashSet<String> = HashSet::new();
    let mut shot_dims: Vec<(String, u32, u32, usize)> = Vec::new();

    // Event-driven handshake loop: each connection carries `SHOT <name>`, `DONE <json>`, or `FAIL`.
    let mut report: Value = loop {
        let mut stream = accept_with_child_guard(&listener, &mut child, outer_deadline);
        stream
            .set_read_timeout(Some(SHOT_TIMEOUT))
            .expect("set read timeout");
        let mut reader = BufReader::new(stream.try_clone().expect("clone tcp stream"));
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read handshake line");
        assert!(n > 0, "unexpected EOF from simulator harness");
        let trimmed = line.trim();
        if let Some(name) = trimmed.strip_prefix("SHOT ") {
            let png_path = shots_dir.join(format!("{mode}_{name}.png"));
            let (w, h, colors) = capture_and_verify_sim_screenshot(udid, &png_path);
            eprintln!("[r4-oracle] captured {mode}_{name}.png ({w}x{h}, {colors} sampled colors)");
            captured_shots.insert(name.to_string());
            shot_dims.push((name.to_string(), w, h, colors));
            stream.write_all(b"OK\n").expect("ack SHOT");
            stream.flush().ok();
        } else if let Some(json_str) = trimmed.strip_prefix("DONE ") {
            let parsed: Value = serde_json::from_str(json_str)
                .unwrap_or_else(|e| panic!("invalid JSON telemetry from harness: {e}: {json_str}"));
            stream.write_all(b"OK\n").expect("ack DONE");
            stream.flush().ok();
            break parsed;
        } else if let Some(err) = trimmed.strip_prefix("FAIL ") {
            stream.write_all(b"OK\n").ok();
            let logs = child.kill_and_collect_output();
            panic!("simulator harness reported failure: {err}\napp stdout/stderr:\n{logs}");
        } else {
            let logs = child.kill_and_collect_output();
            panic!("unexpected harness protocol line: {trimmed:?}\napp stdout/stderr:\n{logs}");
        }
    };

    child.wait_cleanly();
    for expected in expected_shots {
        assert!(
            captured_shots.contains(*expected),
            "missing expected simulator screenshot '{expected}'; captured: {captured_shots:?}"
        );
    }

    if let Some(obj) = report.as_object_mut() {
        let mut dims_map = serde_json::Map::new();
        for (name, w, h, colors) in shot_dims {
            dims_map.insert(
                name,
                serde_json::json!({ "width": w, "height": h, "sampled_colors": colors }),
            );
        }
        obj.insert("screenshots".to_string(), Value::Object(dims_map));
    }
    report
}

#[test]
fn real_simulator_dev_overlay_r4_screenshot_and_geometry_regression_suite() {
    let named = std::env::var("XCLOOM_SIM_UDID").unwrap_or_default();
    assert!(
        !named.trim().is_empty(),
        "dev_overlay_r4_regression_oracle boots a simulator: set XCLOOM_SIM_UDID to a Shutdown iPhone simulator created for it"
    );

    let work = tempfile::tempdir().expect("tempdir for R4 overlay oracle");
    let shots_dir = std::env::var("XCLOOM_R4_SCREENSHOT_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| work.path().join("screenshots"));
    fs::create_dir_all(&shots_dir).expect("create screenshots dir");

    let bundle_id = "dev.xcloom.sim.devoverlay.r4.oracle";
    let app = build_dev_overlay_r4_harness_app(work.path(), bundle_id);

    // Phase 1: Real booted iPhone Simulator (full 8-state R4 regression suite).
    let iphone_report = {
        let guard = SimLeaseGuard::acquire_from_env()
            .unwrap_or_else(|e| panic!("SimLeaseGuard failed to acquire Shutdown iPhone: {e:#}"));
        run_harness_on_simulator(
            guard.udid(),
            &app,
            "iphone",
            &shots_dir,
            &[
                "pairing",
                "dev_hub",
                "branch_switch_failure",
                "trace_ready_portrait",
                "trace_ready_landscape",
                "compare_curtain_portrait",
                "compare_curtain_landscape",
                "ax3_high_contrast",
                "ipad_wide_layout",
            ],
        )
    };
    eprintln!(
        "[r4-oracle] iPhone telemetry:\n{}",
        serde_json::to_string_pretty(&iphone_report).unwrap()
    );

    assert_eq!(iphone_report["ok"].as_bool(), Some(true), "{iphone_report}");
    assert_eq!(
        iphone_report["pairing"]["visible"].as_bool(),
        Some(true),
        "pairing sheet must be visible: {iphone_report}"
    );
    assert_eq!(
        iphone_report["dev_hub"]["visible"].as_bool(),
        Some(true),
        "dev hub sheet must be visible: {iphone_report}"
    );

    // Branch switch failure honesty assertions (including redacted UI text & disabled Return to Baseline).
    let bf = &iphone_report["branch_switch_failure"];
    assert_eq!(bf["banner_visible"].as_bool(), Some(true), "{bf}");
    assert_eq!(bf["toast_visible"].as_bool(), Some(true), "{bf}");
    assert_eq!(bf["corrupt_row_disabled"].as_bool(), Some(true), "{bf}");
    assert_eq!(bf["return_baseline_disabled"].as_bool(), Some(true), "{bf}");
    assert_eq!(bf["baseline_row_disabled"].as_bool(), Some(true), "{bf}");
    assert_eq!(
        bf["current_branch_after"].as_str(),
        Some("baseline"),
        "{bf}"
    );
    assert_eq!(
        bf["reversible_runtime_available"].as_bool(),
        Some(false),
        "{bf}"
    );
    for text_key in ["banner_text", "toast_text", "corrupt_row_text"] {
        let text = bf[text_key].as_str().unwrap_or("").trim();
        assert!(!text.is_empty(), "empty {text_key} in {bf}");
        for forbidden in [
            "/Users/",
            "/var/",
            "/private/",
            "/Library/",
            "CoreSimulator",
            "dlopen(",
        ] {
            assert!(
                !text.contains(forbidden),
                "{text_key} leaked '{forbidden}': {text}"
            );
        }
    }

    // Trace Ready Portrait + Landscape layout, UIKit trait contrast, AND real PNG pixel contrast.
    let tp = &iphone_report["trace_ready_portrait"];
    assert_eq!(tp["in_safe_area"].as_bool(), Some(true), "{tp}");
    assert_eq!(tp["overlaps_handle"].as_bool(), Some(false), "{tp}");
    assert!(tp["height"].as_f64().unwrap_or(0.0) >= 44.0, "{tp}");
    for key in [
        "contrast_light",
        "contrast_dark",
        "contrast_light_hc",
        "contrast_dark_hc",
    ] {
        let ratio = tp[key].as_f64().unwrap_or(0.0);
        let min_req = if key.ends_with("_hc") { 7.0 } else { 4.5 };
        assert!(
            ratio >= min_req,
            "Send button {key} ratio {ratio:.2} < {min_req}: {tp}"
        );
    }
    assert_send_badge_rendered_pixel_contrast(
        &shots_dir.join("iphone_trace_ready_portrait.png"),
        tp,
        "iphone_trace_ready_portrait",
    );

    let tl = &iphone_report["trace_ready_landscape"];
    assert_eq!(tl["is_landscape"].as_bool(), Some(true), "{tl}");
    assert_eq!(tl["in_safe_area"].as_bool(), Some(true), "{tl}");
    assert_eq!(tl["overlaps_handle"].as_bool(), Some(false), "{tl}");
    assert!(tl["height"].as_f64().unwrap_or(0.0) >= 44.0, "{tl}");
    assert!(
        tl["contrast_landscape"].as_f64().unwrap_or(0.0) >= 4.5,
        "{tl}"
    );
    assert_send_badge_rendered_pixel_contrast(
        &shots_dir.join("iphone_trace_ready_landscape.png"),
        tl,
        "iphone_trace_ready_landscape",
    );

    // Compare Curtain Portrait + Landscape safe-area, >= 44x44 hit target, VoiceOver assertions.
    for state_key in ["compare_curtain_portrait", "compare_curtain_landscape"] {
        let cc = &iphone_report[state_key];
        assert_eq!(cc["divider_in_safe_area"].as_bool(), Some(true), "{cc}");
        assert!(cc["divider_width"].as_f64().unwrap_or(0.0) >= 44.0, "{cc}");
        assert!(cc["divider_height"].as_f64().unwrap_or(0.0) >= 44.0, "{cc}");
        assert_eq!(cc["clears_chips_and_bar"].as_bool(), Some(true), "{cc}");
        assert_eq!(cc["has_adjustable_trait"].as_bool(), Some(true), "{cc}");
        assert!(
            !cc["accessibility_value"]
                .as_str()
                .unwrap_or("")
                .trim()
                .is_empty(),
            "{cc}"
        );
        assert_eq!(cc["extremes_in_safe_area"].as_bool(), Some(true), "{cc}");
    }
    assert_eq!(
        iphone_report["compare_curtain_landscape"]["is_landscape"].as_bool(),
        Some(true)
    );

    // Verify the real simctl landscape screenshot actually rotated to width > height.
    let land_shot = &iphone_report["screenshots"]["trace_ready_landscape"];
    assert!(
        land_shot["width"].as_u64().unwrap_or(0) > land_shot["height"].as_u64().unwrap_or(0),
        "landscape simctl screenshot must have width > height: {land_shot}"
    );

    // AX3 + High Contrast + Reduce Transparency zero-ghosting & bidirectional transition assertions.
    let ax = &iphone_report["ax3_high_contrast"];
    assert_eq!(ax["backing_count_when_normal"].as_u64(), Some(0), "{ax}");
    assert_eq!(ax["backing_count"].as_u64(), Some(1), "{ax}");
    assert_eq!(ax["sheet_is_opaque"].as_bool(), Some(true), "{ax}");
    assert!(
        ax["sheet_bg_alpha"].as_f64().unwrap_or(0.0) >= 0.999,
        "{ax}"
    );
    assert!(ax["backing_alpha"].as_f64().unwrap_or(0.0) >= 0.999, "{ax}");
    assert_ax3_sheet_opaque_pixels(&shots_dir.join("iphone_ax3_high_contrast.png"), ax);

    // Wide / iPad layout verification.
    let wide = &iphone_report["ipad_wide_layout"];
    assert_eq!(wide["sheet_visible"].as_bool(), Some(true), "{wide}");
    assert_eq!(wide["fits_within_canvas"].as_bool(), Some(true), "{wide}");
    let wide_w = wide["sheet_width"].as_f64().unwrap_or(0.0);
    assert!(
        (300.0..=640.0).contains(&wide_w),
        "wide/iPad sheet width should remain card/popover width (300..=640 pt), got {wide_w}: {wide}"
    );

    // Phase 2 (optional): native stock iPad simulator verification when XCLOOM_SIM_IPAD_UDID is set.
    // Runs strictly AFTER the iPhone SimLeaseGuard has dropped and shut down.
    if let Ok(ipad_udid) = std::env::var("XCLOOM_SIM_IPAD_UDID")
        && !ipad_udid.trim().is_empty()
    {
        let ipad_report = {
            let guard = SimLeaseGuard::acquire(Some(ipad_udid.trim())).unwrap_or_else(|e| {
                panic!("SimLeaseGuard failed to acquire iPad simulator: {e:#}")
            });
            run_harness_on_simulator(
                guard.udid(),
                &app,
                "ipad",
                &shots_dir,
                &[
                    "dev_hub",
                    "trace_ready_portrait",
                    "compare_curtain_portrait",
                ],
            )
        };
        eprintln!(
            "[r4-oracle] native iPad telemetry:\n{}",
            serde_json::to_string_pretty(&ipad_report).unwrap()
        );
        assert_eq!(ipad_report["ok"].as_bool(), Some(true), "{ipad_report}");
        assert_eq!(
            ipad_report["dev_hub"]["visible"].as_bool(),
            Some(true),
            "{ipad_report}"
        );
        assert_eq!(
            ipad_report["trace_ready_portrait"]["in_safe_area"].as_bool(),
            Some(true),
            "{ipad_report}"
        );
        assert_send_badge_rendered_pixel_contrast(
            &shots_dir.join("ipad_trace_ready_portrait.png"),
            &ipad_report["trace_ready_portrait"],
            "ipad_trace_ready_portrait",
        );
        assert_eq!(
            ipad_report["compare_curtain_portrait"]["divider_in_safe_area"].as_bool(),
            Some(true),
            "{ipad_report}"
        );
    }

    fs::write(
        shots_dir.join("r4_telemetry.json"),
        serde_json::to_string_pretty(&iphone_report).unwrap(),
    )
    .expect("write r4_telemetry.json");
}

const HARNESS_APP_SWIFT: &str = r#"
import CryptoKit
import Darwin
import Foundation
import QuartzCore
import SwiftUI
import UIKit
import XCLoomDevOverlay
import XCLoomHotKernel

struct R4StorefrontView: View {
    var body: some View {
        ZStack {
            LinearGradient(
                colors: [Color(red: 0.08, green: 0.14, blue: 0.24), Color(red: 0.17, green: 0.28, blue: 0.42)],
                startPoint: .topLeading,
                endPoint: .bottomTrailing
            )
            .ignoresSafeArea()

            VStack(spacing: 18) {
                Text("Skyline Storefront")
                    .font(.largeTitle.bold())
                    .foregroundStyle(.white)
                Text("R4 Dev Overlay Regression Harness")
                    .font(.headline)
                    .foregroundStyle(.white.opacity(0.85))
                HStack(spacing: 14) {
                    RoundedRectangle(cornerRadius: 16)
                        .fill(Color.orange)
                        .frame(width: 120, height: 84)
                        .overlay(Text("Order #42").bold().foregroundStyle(.white))
                    RoundedRectangle(cornerRadius: 16)
                        .fill(Color.teal)
                        .frame(width: 120, height: 84)
                        .overlay(Text("Express").bold().foregroundStyle(.white))
                }
            }
            .padding(24)
        }
    }
}

@MainActor
final class R4HostRootController: UIHostingController<R4StorefrontView> {
    var allowedMask: UIInterfaceOrientationMask = .all

    override var supportedInterfaceOrientations: UIInterfaceOrientationMask {
        allowedMask
    }
}

nonisolated func r4SendAndWaitAck(port: UInt16, line: String) -> Bool {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return false }
    defer { Darwin.close(fd) }

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))

    let connected = withUnsafePointer(to: &addr) { ptr -> Int32 in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard connected == 0 else { return false }

    let payload = Array((line + "\n").utf8)
    var sent = 0
    while sent < payload.count {
        let n = payload.withUnsafeBytes { buf in
            Darwin.send(fd, buf.baseAddress!.advanced(by: sent), payload.count - sent, 0)
        }
        if n <= 0 { return false }
        sent += n
    }

    var reply = [UInt8](repeating: 0, count: 64)
    let r = Darwin.recv(fd, &reply, reply.count, 0)
    return r > 0
}

@MainActor
enum R4Inspector {
    static func findView(id: String, in roots: [UIView]) -> UIView? {
        for root in roots {
            if let hit = findView(id: id, in: root) {
                return hit
            }
        }
        return nil
    }

    static func findView(id: String, in root: UIView) -> UIView? {
        if root.accessibilityIdentifier == id {
            return root
        }
        for sub in root.subviews {
            if let hit = findView(id: id, in: sub) {
                return hit
            }
        }
        return nil
    }

    static func countViews(id: String, in root: UIView) -> Int {
        var total = root.accessibilityIdentifier == id ? 1 : 0
        for sub in root.subviews {
            total += countViews(id: id, in: sub)
        }
        return total
    }

    static func overlayRoots(_ overlay: XCLoomDevEdgeHandleController) -> [UIView] {
        var out: [UIView] = []
        if let win = overlay.overlayWindow {
            out.append(win)
            var cur = win.rootViewController?.presentedViewController
            var guardCount = 0
            while let vc = cur, guardCount < 8 {
                guardCount += 1
                if let v = vc.view {
                    out.append(v)
                }
                cur = vc.presentedViewController
            }
        }
        return out
    }

    static func linearize(_ channel: Double) -> Double {
        let c = min(1.0, max(0.0, channel))
        return c <= 0.04045 ? (c / 12.92) : pow((c + 0.055) / 1.055, 2.4)
    }

    static func rgba(_ color: UIColor?, traits: UITraitCollection) -> (r: Double, g: Double, b: Double, a: Double)? {
        guard let color else { return nil }
        let resolved = color.resolvedColor(with: traits)
        var r: CGFloat = 0
        var g: CGFloat = 0
        var b: CGFloat = 0
        var a: CGFloat = 0
        if resolved.getRed(&r, green: &g, blue: &b, alpha: &a) {
            return (Double(r), Double(g), Double(b), Double(a))
        }
        var w: CGFloat = 0
        if resolved.getWhite(&w, alpha: &a) {
            return (Double(w), Double(w), Double(w), Double(a))
        }
        return nil
    }

    static func contrastRatio(fg: UIColor?, bg: UIColor?, traits: UITraitCollection) -> Double {
        guard let f = rgba(fg, traits: traits), let b = rgba(bg, traits: traits) else {
            return 0
        }
        let lf = 0.2126 * linearize(f.r) + 0.7152 * linearize(f.g) + 0.0722 * linearize(f.b)
        let lb = 0.2126 * linearize(b.r) + 0.7152 * linearize(b.g) + 0.0722 * linearize(b.b)
        return (max(lf, lb) + 0.05) / (min(lf, lb) + 0.05)
    }

    static func firstLabel(in view: UIView) -> UILabel? {
        if let lbl = view as? UILabel {
            return lbl
        }
        for sub in view.subviews {
            if let hit = firstLabel(in: sub) {
                return hit
            }
        }
        return nil
    }

    static func collectTexts(in view: UIView?) -> String {
        guard let view else { return "" }
        var parts: [String] = []
        if let lbl = view as? UILabel, let t = lbl.text, !t.isEmpty {
            parts.append(t)
        }
        for sub in view.subviews {
            let child = collectTexts(in: sub)
            if !child.isEmpty {
                parts.append(child)
            }
        }
        return parts.joined(separator: " | ")
    }

    static func seedCorruptBranches() {
        let root = XCLoomBranchesPaths.branchesStateDir
        try? FileManager.default.removeItem(at: root)
        let specs: [(id: String, name: String, commit: String, bytes: Data)] = [
            ("corrupt-branch", "Broken Mach-O Branch", "deadbeef01", Data("NOT_A_VALID_MACHO_IMAGE".utf8)),
            ("feature-checkout", "Express Checkout", "a1b2c3d4e5", Data("NOT_A_VALID_MACHO_IMAGE_2".utf8)),
        ]
        for spec in specs {
            let dir = root.appendingPathComponent(spec.id, isDirectory: true)
            try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let dylibURL = dir.appendingPathComponent("patch.dylib")
            try? spec.bytes.write(to: dylibURL)
            let digest = SHA256.hash(data: spec.bytes).map { String(format: "%02x", $0) }.joined()
            let meta: [String: Any] = [
                "branch_id": spec.id,
                "display_name": spec.name,
                "commit": spec.commit,
                "saved_at": "2026-12-09T12:00:00Z",
                "dylib_sha256": digest,
            ]
            if let data = try? JSONSerialization.data(withJSONObject: meta) {
                try? data.write(to: dir.appendingPathComponent("meta.json"))
            }
        }
        NotificationCenter.default.post(name: .xcloomBranchesChanged, object: nil)
    }
}

@MainActor
final class R4DisplayFrameWaiter: NSObject {
    private var remainingFrames: Int
    private var continuation: CheckedContinuation<Void, Never>?
    private var displayLink: CADisplayLink?

    init(frames: Int) {
        self.remainingFrames = max(1, frames)
        super.init()
    }

    func wait() async {
        CATransaction.flush()
        await withCheckedContinuation { cont in
            self.continuation = cont
            let link = CADisplayLink(target: self, selector: #selector(onFrame))
            link.add(to: .main, forMode: .common)
            self.displayLink = link
        }
        CATransaction.flush()
    }

    @objc private func onFrame() {
        remainingFrames -= 1
        if remainingFrames <= 0 {
            displayLink?.invalidate()
            displayLink = nil
            let cont = continuation
            continuation = nil
            cont?.resume()
        }
    }
}

@MainActor
final class R4OracleRunner {
    let port: UInt16
    let mode: String
    let windowScene: UIWindowScene
    let hostWindow: UIWindow
    let hostVC: R4HostRootController

    init(port: UInt16, mode: String, windowScene: UIWindowScene, hostWindow: UIWindow, hostVC: R4HostRootController) {
        self.port = port
        self.mode = mode
        self.windowScene = windowScene
        self.hostWindow = hostWindow
        self.hostVC = hostVC
    }

    /// Wait for `frames` real CoreAnimation display-link commits (at 60Hz, 24 frames ≈ 400ms).
    func settleFrames(_ frames: Int = 24) async {
        let waiter = R4DisplayFrameWaiter(frames: frames)
        await waiter.wait()
    }

    func signalShot(_ name: String) async {
        let port = self.port
        _ = await Task.detached {
            r4SendAndWaitAck(port: port, line: "SHOT \(name)")
        }.value
    }

    func fail(_ message: String) async -> Never {
        let port = self.port
        _ = await Task.detached {
            r4SendAndWaitAck(port: port, line: "FAIL \(message)")
        }.value
        Darwin.exit(2)
    }

    func rotate(to mask: UIInterfaceOrientationMask, expectLandscape: Bool) async -> Bool {
        hostVC.allowedMask = mask
        hostVC.setNeedsUpdateOfSupportedInterfaceOrientations()
        XCLoomDevEdgeHandleController.shared.overlayWindow?.rootViewController?.setNeedsUpdateOfSupportedInterfaceOrientations()
        let prefs = UIWindowScene.GeometryPreferences.iOS(interfaceOrientations: mask)
        windowScene.requestGeometryUpdate(prefs) { _ in }
        for _ in 0..<25 {
            await settleFrames(6)
            let b = XCLoomDevEdgeHandleController.shared.overlayWindow?.bounds ?? hostWindow.bounds
            let isLand = b.width > b.height
            if isLand == expectLandscape {
                XCLoomDevEdgeHandleController.shared.overlayWindow?.layoutIfNeeded()
                return true
            }
        }
        let b = XCLoomDevEdgeHandleController.shared.overlayWindow?.bounds ?? hostWindow.bounds
        return (b.width > b.height) == expectLandscape
    }

    func measureTracePill(overlay: XCLoomDevEdgeHandleController) -> [String: Any] {
        guard let win = overlay.overlayWindow,
              let root = win.rootViewController?.view,
              let pill = R4Inspector.findView(id: "xcloom.dev.trace_pill", in: R4Inspector.overlayRoots(overlay)),
              let sendBadge = R4Inspector.findView(id: "xcloom.dev.trace_pill.send", in: pill),
              let sendLabel = R4Inspector.firstLabel(in: sendBadge) else {
            return ["found": false]
        }
        root.layoutIfNeeded()
        let pillFrame = pill.convert(pill.bounds, to: win)
        let sendBadgeFrame = sendBadge.convert(sendBadge.bounds, to: win)
        let safeRect = root.bounds.inset(by: root.safeAreaInsets)
        let tol: CGFloat = 1.5
        let inSafe = pillFrame.minX >= safeRect.minX - tol
            && pillFrame.maxX <= safeRect.maxX + tol
            && pillFrame.minY >= safeRect.minY - tol
            && pillFrame.maxY <= safeRect.maxY + tol
        let handleFrame = overlay.pillFrameInWindow
        let overlapsHandle = !handleFrame.isEmpty && pillFrame.intersects(handleFrame)

        let tLight = UITraitCollection(mutations: { $0.userInterfaceStyle = .light; $0.accessibilityContrast = .normal })
        let tDark = UITraitCollection(mutations: { $0.userInterfaceStyle = .dark; $0.accessibilityContrast = .normal })
        let tLightHC = UITraitCollection(mutations: { $0.userInterfaceStyle = .light; $0.accessibilityContrast = .high })
        let tDarkHC = UITraitCollection(mutations: { $0.userInterfaceStyle = .dark; $0.accessibilityContrast = .high })

        let cLight = R4Inspector.contrastRatio(fg: sendLabel.textColor, bg: sendBadge.backgroundColor, traits: tLight)
        let cDark = R4Inspector.contrastRatio(fg: sendLabel.textColor, bg: sendBadge.backgroundColor, traits: tDark)
        let cLightHC = R4Inspector.contrastRatio(fg: sendLabel.textColor, bg: sendBadge.backgroundColor, traits: tLightHC)
        let cDarkHC = R4Inspector.contrastRatio(fg: sendLabel.textColor, bg: sendBadge.backgroundColor, traits: tDarkHC)
        let cCur = R4Inspector.contrastRatio(fg: sendLabel.textColor, bg: sendBadge.backgroundColor, traits: sendBadge.traitCollection)

        return [
            "found": true,
            "is_landscape": win.bounds.width > win.bounds.height,
            "window_width": Double(win.bounds.width),
            "window_height": Double(win.bounds.height),
            "in_safe_area": inSafe,
            "overlaps_handle": overlapsHandle,
            "height": Double(pillFrame.height),
            "pill_frame": [Double(pillFrame.minX), Double(pillFrame.minY), Double(pillFrame.width), Double(pillFrame.height)],
            "send_badge_frame": [Double(sendBadgeFrame.minX), Double(sendBadgeFrame.minY), Double(sendBadgeFrame.width), Double(sendBadgeFrame.height)],
            "safe_rect": [Double(safeRect.minX), Double(safeRect.minY), Double(safeRect.width), Double(safeRect.height)],
            "contrast_light": cLight,
            "contrast_dark": cDark,
            "contrast_light_hc": cLightHC,
            "contrast_dark_hc": cDarkHC,
            "contrast_landscape": cCur,
        ]
    }

    func measureCompareCurtain(overlay: XCLoomDevEdgeHandleController) async -> [String: Any] {
        guard let win = overlay.overlayWindow,
              let root = win.rootViewController?.view,
              let compare = R4Inspector.findView(id: "xcloom.dev.compare", in: R4Inspector.overlayRoots(overlay)),
              let divider = R4Inspector.findView(id: "xcloom.dev.compare.divider", in: compare) else {
            return ["found": false]
        }
        compare.layoutIfNeeded()
        let safeRect = root.bounds.inset(by: root.safeAreaInsets)
        let tol: CGFloat = 1.5
        let divFrame = divider.convert(divider.bounds, to: win)
        let inSafe = divFrame.minX >= safeRect.minX - tol
            && divFrame.maxX <= safeRect.maxX + tol
            && divFrame.minY >= safeRect.minY - tol
            && divFrame.maxY <= safeRect.maxY + tol

        var clearsChipsAndBar = true
        for chipId in ["xcloom.dev.compare.badge", "xcloom.dev.compare.after_badge", "xcloom.dev.compare.done"] {
            if let v = R4Inspector.findView(id: chipId, in: compare), !v.isHidden, v.alpha > 0.01 {
                let vf = v.convert(v.bounds, to: win)
                if divFrame.intersects(vf) {
                    clearsChipsAndBar = false
                }
            }
        }

        // Verify extremes (After = 0.0, Before = 1.0, Split = 0.5) stay strictly inside safe area.
        var extremesInSafe = true
        for modeId in ["xcloom.dev.compare.mode.after", "xcloom.dev.compare.mode.before", "xcloom.dev.compare.mode.split"] {
            if let btn = R4Inspector.findView(id: modeId, in: compare) as? UIControl {
                btn.sendActions(for: .touchUpInside)
                await settleFrames(10)
                compare.layoutIfNeeded()
                let f = divider.convert(divider.bounds, to: win)
                let ok = f.minX >= safeRect.minX - tol
                    && f.maxX <= safeRect.maxX + tol
                    && f.minY >= safeRect.minY - tol
                    && f.maxY <= safeRect.maxY + tol
                    && f.width >= 44 && f.height >= 44
                if !ok {
                    extremesInSafe = false
                }
            } else {
                extremesInSafe = false
            }
        }

        return [
            "found": true,
            "is_landscape": win.bounds.width > win.bounds.height,
            "divider_in_safe_area": inSafe,
            "divider_width": Double(divFrame.width),
            "divider_height": Double(divFrame.height),
            "clears_chips_and_bar": clearsChipsAndBar,
            "has_adjustable_trait": divider.accessibilityTraits.contains(.adjustable),
            "accessibility_value": divider.accessibilityValue ?? "",
            "extremes_in_safe_area": extremesInSafe,
        ]
    }

    func run() async {
        let overlay = XCLoomDevEdgeHandleController.shared
        overlay.attachIfNeeded(in: windowScene)
        await settleFrames(30)
        guard overlay.overlayWindow != nil else {
            await fail("overlayWindow did not attach")
        }

        var report: [String: Any] = ["ok": true, "mode": mode]

        // 1. Seed stored branches and verify Dev Hub (plus Pairing on iPhone pass).
        R4Inspector.seedCorruptBranches()

        if mode == "iphone" {
            // Pairing card / sheet.
            let hostKey = P256.KeyAgreement.PrivateKey().publicKey.x963Representation.base64EncodedString()
            var comps = URLComponents()
            comps.scheme = "xcloom"
            comps.host = "edge-pair"
            comps.queryItems = [
                URLQueryItem(name: "relay", value: "https://relay.example.com"),
                URLQueryItem(name: "room", value: "rm-r4oracle"),
                URLQueryItem(name: "token", value: UUID().uuidString),
                URLQueryItem(name: "secret", value: "R4-" + UUID().uuidString.replacingOccurrences(of: "-", with: "")),
                URLQueryItem(name: "host_pub", value: hostKey),
            ]
            guard let pairURL = comps.url, XCLoomHotAgent.shared.handlePairingURL(pairURL) else {
                await fail("failed to offer pairing URL")
            }
            overlay.presentPairingConfirmationIfNeeded()
            await settleFrames(30)
            let pairingSheet = R4Inspector.findView(id: "xcloom.dev.pairing.sheet", in: R4Inspector.overlayRoots(overlay))
            report["pairing"] = [
                "visible": pairingSheet != nil && (pairingSheet?.bounds.width ?? 0) > 200,
                "width": Double(pairingSheet?.bounds.width ?? 0),
                "height": Double(pairingSheet?.bounds.height ?? 0),
            ]
            await signalShot("pairing")
            XCLoomHotAgent.shared.declinePendingPairing()
            overlay.dismissInteractiveOverlay()
            await settleFrames(24)
        }

        // 2. Dev Hub Bento sheet.
        overlay.presentSheet()
        await settleFrames(32)
        let hubSheet = R4Inspector.findView(id: "xcloom.dev.sheet", in: R4Inspector.overlayRoots(overlay))
        report["dev_hub"] = [
            "visible": hubSheet != nil && (hubSheet?.bounds.width ?? 0) > 200,
            "width": Double(hubSheet?.bounds.width ?? 0),
            "height": Double(hubSheet?.bounds.height ?? 0),
        ]
        await signalShot("dev_hub")

        if mode == "iphone" {
            // 3. Branch-switch failure toast/banner & disabling invalid fallback.
            guard let corruptRow = R4Inspector.findView(
                id: "xcloom.dev.sheet.version.corrupt-branch",
                in: R4Inspector.overlayRoots(overlay)
            ) as? UIControl else {
                await fail("corrupt-branch row missing in Dev Hub")
            }
            corruptRow.sendActions(for: .touchUpInside)
            await settleFrames(42)
            let rootsAfter = R4Inspector.overlayRoots(overlay)
            let banner = R4Inspector.findView(id: "xcloom.dev.sheet.switch_banner", in: rootsAfter)
            let toast = R4Inspector.findView(id: "xcloom.dev.toast", in: rootsAfter)
            let corruptAfter = R4Inspector.findView(
                id: "xcloom.dev.sheet.version.corrupt-branch",
                in: rootsAfter
            ) as? UIControl
            let disabled = (corruptAfter?.isEnabled == false)
                && (corruptAfter?.accessibilityTraits.contains(.notEnabled) == true)
            let bannerText = R4Inspector.collectTexts(in: banner)
            let toastText = R4Inspector.collectTexts(in: toast)
            let corruptRowText = R4Inspector.collectTexts(in: corruptAfter)
            let branchAfterFailure = XCLoomHotAgent.shared.currentBranchId
            await signalShot("branch_switch_failure")

            // Verify Return to Baseline + Baseline row are disabled when on a non-baseline branch
            // and no reversible branch runtime is present.
            XCLoomHotAgent.shared.setDebugCurrentBranchForTesting("feature-checkout")
            await settleFrames(14)
            let rootsNonBase = R4Inspector.overlayRoots(overlay)
            let returnRow = R4Inspector.findView(
                id: "xcloom.dev.sheet.return_baseline",
                in: rootsNonBase
            ) as? UIControl
            let baselineRow = R4Inspector.findView(
                id: "xcloom.dev.sheet.version.baseline",
                in: rootsNonBase
            ) as? UIControl
            let returnBaselineDisabled = (returnRow?.isEnabled == false)
                && (returnRow?.accessibilityTraits.contains(.notEnabled) == true)
            let baselineRowDisabled = (baselineRow?.isEnabled == false)
                && (baselineRow?.accessibilityTraits.contains(.notEnabled) == true)
            XCLoomHotAgent.shared.setDebugCurrentBranchForTesting("baseline")
            await settleFrames(10)

            report["branch_switch_failure"] = [
                "banner_visible": banner != nil && !(banner?.isHidden ?? true),
                "toast_visible": toast != nil && !(toast?.isHidden ?? true),
                "corrupt_row_disabled": disabled,
                "return_baseline_disabled": returnBaselineDisabled,
                "baseline_row_disabled": baselineRowDisabled,
                "banner_text": bannerText,
                "toast_text": toastText,
                "corrupt_row_text": corruptRowText,
                "current_branch_after": branchAfterFailure,
                "reversible_runtime_available": XCLoomHotAgent.shared.supportsReversibleBranchSwitch,
            ]
        }

        overlay.dismissInteractiveOverlay()
        await settleFrames(28)

        // 4. 15s Trace Ready capsule (Portrait + real Landscape rotation on iPhone).
        XCLoomDeviceFlightRecorder.shared.isRecordingEnabled = true
        XCLoomDeviceFlightRecorder.shared.recordBreadcrumb(kind: "tap", target: "Order #42")
        NotificationCenter.default.post(name: UIApplication.userDidTakeScreenshotNotification, object: UIApplication.shared)
        await settleFrames(28)
        report["trace_ready_portrait"] = measureTracePill(overlay: overlay)
        await signalShot("trace_ready_portrait")

        if mode == "iphone" {
            _ = await rotate(to: .landscapeRight, expectLandscape: true)
            await settleFrames(28)
            report["trace_ready_landscape"] = measureTracePill(overlay: overlay)
            await signalShot("trace_ready_landscape")
            _ = await rotate(to: .portrait, expectLandscape: false)
            await settleFrames(24)
        }

        // 5. Before/After Compare Curtain (Portrait + real Landscape rotation on iPhone).
        overlay.captureBeforeSwitchSnapshot(routeKey: "/R4Harness", previousBranchId: "baseline", explicitWindow: hostWindow)
        guard overlay.beginCompare(routeKey: "/R4Harness") else {
            await fail("beginCompare returned false")
        }
        await settleFrames(24)
        report["compare_curtain_portrait"] = await measureCompareCurtain(overlay: overlay)
        await signalShot("compare_curtain_portrait")

        if mode == "iphone" {
            _ = await rotate(to: .landscapeRight, expectLandscape: true)
            await settleFrames(28)
            report["compare_curtain_landscape"] = await measureCompareCurtain(overlay: overlay)
            await signalShot("compare_curtain_landscape")
            overlay.endHoldToCompare()
            _ = await rotate(to: .portrait, expectLandscape: false)
            await settleFrames(24)

            // 6. AX3 + Increase Contrast + real Reduce Transparency bidirectional zero-ghosting cycle.
            if let win = overlay.overlayWindow {
                win.traitOverrides.preferredContentSizeCategory = .accessibilityExtraExtraExtraLarge
                win.traitOverrides.accessibilityContrast = .high
            }
            overlay.setDebugReduceTransparencyOverride(true)
            overlay.presentSheet()
            await settleFrames(32)
            var backingCountWhenNormal = -1
            if let win = overlay.overlayWindow {
                // Return to standard Liquid Glass (.large + .normal + Reduce Transparency off):
                // opaque backing must be removed cleanly (count == 0).
                win.traitOverrides.preferredContentSizeCategory = .large
                win.traitOverrides.accessibilityContrast = .normal
                overlay.setDebugReduceTransparencyOverride(false)
                await settleFrames(18)
                let normalSheet = R4Inspector.findView(id: "xcloom.dev.sheet", in: R4Inspector.overlayRoots(overlay))
                backingCountWhenNormal = normalSheet.map { R4Inspector.countViews(id: "xcloom.dev.sheet.backing", in: $0) } ?? -1
                // Re-enable AX3 + High Contrast + real Reduce Transparency: exactly 1 opaque backing.
                win.traitOverrides.preferredContentSizeCategory = .accessibilityExtraExtraExtraLarge
                win.traitOverrides.accessibilityContrast = .high
                overlay.setDebugReduceTransparencyOverride(true)
                await settleFrames(24)
            }
            let axSheet = R4Inspector.findView(id: "xcloom.dev.sheet", in: R4Inspector.overlayRoots(overlay))
            let backingCount = axSheet.map { R4Inspector.countViews(id: "xcloom.dev.sheet.backing", in: $0) } ?? 0
            let backingView = axSheet.flatMap { R4Inspector.findView(id: "xcloom.dev.sheet.backing", in: $0) }
            let sheetRGBA = axSheet.flatMap { R4Inspector.rgba($0.backgroundColor, traits: $0.traitCollection) }
            let backingRGBA = backingView.flatMap { R4Inspector.rgba($0.backgroundColor, traits: $0.traitCollection) }
            let axWin = overlay.overlayWindow
            let axSheetFrame = (axSheet != nil && axWin != nil)
                ? axSheet!.convert(axSheet!.bounds, to: axWin!)
                : .zero
            report["ax3_high_contrast"] = [
                "backing_count_when_normal": backingCountWhenNormal,
                "backing_count": backingCount,
                "sheet_is_opaque": axSheet?.isOpaque ?? false,
                "sheet_bg_alpha": sheetRGBA?.a ?? 0.0,
                "backing_alpha": backingRGBA?.a ?? 0.0,
                "window_width": Double(axWin?.bounds.width ?? 0),
                "window_height": Double(axWin?.bounds.height ?? 0),
                "sheet_frame": [Double(axSheetFrame.minX), Double(axSheetFrame.minY), Double(axSheetFrame.width), Double(axSheetFrame.height)],
            ]
            await signalShot("ax3_high_contrast")
            overlay.setDebugReduceTransparencyOverride(nil)
            overlay.dismissInteractiveOverlay()
            if let win = overlay.overlayWindow {
                win.traitOverrides.remove(UITraitPreferredContentSizeCategory.self)
                win.traitOverrides.remove(UITraitAccessibilityContrast.self)
            }
            await settleFrames(24)

            // 7. iPad / regular-width layout verification on the real overlay controller.
            if let win = overlay.overlayWindow {
                let savedBounds = win.bounds
                win.bounds = CGRect(x: 0, y: 0, width: 1024, height: 768)
                win.traitOverrides.horizontalSizeClass = .regular
                win.traitOverrides.verticalSizeClass = .regular
                win.traitOverrides.userInterfaceIdiom = .pad
                win.layoutIfNeeded()
                overlay.presentSheet()
                await settleFrames(32)
                let wideSheet = R4Inspector.findView(id: "xcloom.dev.sheet", in: R4Inspector.overlayRoots(overlay))
                let wideW = wideSheet?.bounds.width ?? 0
                let wideH = wideSheet?.bounds.height ?? 0
                let fits = wideSheet != nil && wideW > 0 && wideW <= 1024 && wideH > 0 && wideH <= 768
                report["ipad_wide_layout"] = [
                    "sheet_visible": wideSheet != nil,
                    "sheet_width": Double(wideW),
                    "sheet_height": Double(wideH),
                    "fits_within_canvas": fits,
                ]
                await signalShot("ipad_wide_layout")
                overlay.dismissInteractiveOverlay()
                await settleFrames(18)
                win.bounds = savedBounds
                win.traitOverrides.remove(UITraitHorizontalSizeClass.self)
                win.traitOverrides.remove(UITraitVerticalSizeClass.self)
                win.traitOverrides.remove(UITraitUserInterfaceIdiom.self)
            }
        } else {
            overlay.endHoldToCompare()
        }

        let jsonData = (try? JSONSerialization.data(withJSONObject: report, options: [.sortedKeys])) ?? Data("{}".utf8)
        let jsonText = String(data: jsonData, encoding: .utf8) ?? "{}"
        let port = self.port
        _ = await Task.detached {
            r4SendAndWaitAck(port: port, line: "DONE \(jsonText)")
        }.value
        Darwin.exit(0)
    }
}

@MainActor
final class R4OracleSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    private var runner: R4OracleRunner?

    func scene(
        _ scene: UIScene,
        willConnectTo session: UISceneSession,
        options connectionOptions: UIScene.ConnectionOptions
    ) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let win = UIWindow(windowScene: windowScene)
        let hostVC = R4HostRootController(rootView: R4StorefrontView())
        win.rootViewController = hostVC
        win.makeKeyAndVisible()
        self.window = win

        let portStr = ProcessInfo.processInfo.environment["XCLOOM_R4_PORT"] ?? ""
        let mode = ProcessInfo.processInfo.environment["XCLOOM_R4_MODE"] ?? "iphone"
        guard let port = UInt16(portStr), port > 0 else { return }

        let r = R4OracleRunner(port: port, mode: mode, windowScene: windowScene, hostWindow: win, hostVC: hostVC)
        self.runner = r
        Task { @MainActor in
            await r.run()
        }
    }
}

@main
final class R4OracleAppDelegate: UIResponder, UIApplicationDelegate {
    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        true
    }

    func application(
        _ application: UIApplication,
        configurationForConnecting connectingSceneSession: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let cfg = UISceneConfiguration(name: "Default Configuration", sessionRole: connectingSceneSession.role)
        cfg.delegateClass = R4OracleSceneDelegate.self
        return cfg
    }
}
"#;
