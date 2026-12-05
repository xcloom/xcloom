//! Apple oracle parity tests for macOS PDF & SVG vector asset compilation (`actool --platform macosx`).
//!
//! Compiles macOS `.xcassets` fixtures with BOTH real `/usr/bin/xcrun actool --platform macosx`
//! and `xcloom-car`, then verifies:
//! 1. `/usr/bin/xcrun assetutil --info` parity (header `Key Format`, `Appearances`, rendition keys,
//!    scales, `Template Mode`, `Preserved Vector Representation`, pixel dimensions, and macOS SF
//!    Symbol `Reference Point Size = 13` / `Available Sizes = [11, 13, 17]`).
//! 2. Real macOS `CUICatalog` (`tests/differential/tools/coreui_dump.m`) lookup + pixel equivalence
//!    at 1x and 2x (`PIXEL_TOLERANCE = 2` per 8-bit channel).
//! 3. Real macOS `AppKit` (`NSImage` + `NSColor` via a `xcrun swiftc`-compiled helper cached in
//!    `OnceLock`) offscreen rendering at 1x and 2x with pixel equivalence (`PIXEL_TOLERANCE = 2`).
//!
//! macOS only (`required-features = ["oracle-tests"]`). Missing Apple oracle tools fail rather
//! than skip.
#![cfg(target_os = "macos")]

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;
use xcloom_car::{compile_xcassets, CompileXcassetsOptions};

/// Per-channel tolerance matching the differential suite (`car-pixel-tolerance`).
const PIXEL_TOLERANCE: u8 = 2;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run(cmd: &mut Command, what: &str) -> std::process::Output {
    let out = cmd.output().unwrap_or_else(|e| {
        panic!("{what}: cannot run ({e}); the Apple oracle is required on macOS")
    });
    assert!(
        out.status.success(),
        "{what} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// `coreui_dump`, compiled once per test binary.
fn coreui_dump_bin() -> &'static Path {
    static BIN: OnceLock<(TempDir, PathBuf)> = OnceLock::new();
    let (_, bin) = BIN.get_or_init(|| {
        let td = tempfile::tempdir().unwrap();
        let bin = td.path().join("coreui_dump");
        let src = repo_root().join("tests/differential/tools/coreui_dump.m");
        run(
            Command::new("/usr/bin/xcrun")
                .args([
                    "clang",
                    "-fobjc-arc",
                    "-O1",
                    "-framework",
                    "Foundation",
                    "-framework",
                    "CoreGraphics",
                    "-framework",
                    "ImageIO",
                ])
                .arg(&src)
                .arg("-o")
                .arg(&bin),
            "xcrun clang coreui_dump.m",
        );
        (td, bin)
    });
    bin
}

/// Swift AppKit offscreen renderer, compiled once with `xcrun swiftc` and cached in `OnceLock`.
/// Loads an `Assets.car` inside a headless `.bundle` via `Bundle(path:)` + `NSImage` and draws
/// each requested asset at 1x and 2x into 8-bit premultiplied sRGB RGBA buffers.
fn appkit_render_bin() -> &'static Path {
    static BIN: OnceLock<(TempDir, PathBuf)> = OnceLock::new();
    let (_, bin) = BIN.get_or_init(|| {
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("appkit_render.swift");
        let bin = td.path().join("appkit_render");
        let mod_cache = td.path().join("swift_mod_cache");
        fs::create_dir_all(&mod_cache).unwrap();
        fs::write(
            &src,
            r#"
import AppKit
import CoreGraphics
import Foundation

func fail(_ msg: String) -> Never {
    fputs("APPKIT_RENDER_FAIL: \(msg)\n", stderr)
    exit(1)
}

let args = CommandLine.arguments
if args.count < 4 {
    fail("usage: appkit_render <bundle-dir> <out-dir> <name> [name ...]")
}
let bundlePath = args[1]
let outDir = args[2]
let names = Array(args[3...])

guard let bundle = Bundle(path: bundlePath) else {
    fail("cannot open bundle at \(bundlePath)")
}
try FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)

var meta: [String: Any] = [:]
let srgb = CGColorSpace(name: CGColorSpace.sRGB)!

for name in names {
    guard let img = bundle.image(forResource: NSImage.Name(name)) else {
        fail("Bundle.image(forResource: \"\(name)\") returned nil")
    }
    let ptW = img.size.width
    let ptH = img.size.height
    var perScale: [String: Any] = ["pt_width": ptW, "pt_height": ptH, "is_template": img.isTemplate]
    for scale in [1, 2] {
        let pxW = max(1, Int((ptW * CGFloat(scale)).rounded()))
        let pxH = max(1, Int((ptH * CGFloat(scale)).rounded()))
        var rect = NSRect(x: 0, y: 0, width: ptW, height: ptH)
        let hints: [NSImageRep.HintKey: Any] = [.ctm: AffineTransform(scale: CGFloat(scale))]
        guard let cg = img.cgImage(forProposedRect: &rect, context: nil, hints: hints) else {
            fail("cgImage(forProposedRect:) returned nil for \(name) @\(scale)x")
        }
        var buf = [UInt8](repeating: 0, count: pxW * pxH * 4)
        let bitmapInfo = CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
        guard let ctx = CGContext(
            data: &buf,
            width: pxW,
            height: pxH,
            bitsPerComponent: 8,
            bytesPerRow: pxW * 4,
            space: srgb,
            bitmapInfo: bitmapInfo
        ) else {
            fail("CGContext creation failed for \(name) @\(scale)x")
        }
        ctx.setBlendMode(.copy)
        ctx.draw(cg, in: CGRect(x: 0, y: 0, width: pxW, height: pxH))
        let safe = name.replacingOccurrences(of: "/", with: "_")
        let rel = "\(safe)_\(scale)x.rgba"
        let dst = URL(fileURLWithPath: outDir).appendingPathComponent(rel)
        try Data(buf).write(to: dst)
        perScale["\(scale)x"] = [
            "width": pxW,
            "height": pxH,
            "cg_width": cg.width,
            "cg_height": cg.height,
            "file": rel,
        ]
    }
    meta[name] = perScale
}

let jsonData = try JSONSerialization.data(withJSONObject: meta, options: [.sortedKeys, .prettyPrinted])
try jsonData.write(to: URL(fileURLWithPath: outDir).appendingPathComponent("appkit.json"))
"#,
        )
        .unwrap();
        run(
            Command::new("/usr/bin/xcrun")
                .args(["swiftc", "-O", "-module-cache-path"])
                .arg(&mod_cache)
                .arg(&src)
                .arg("-o")
                .arg(&bin),
            "xcrun swiftc appkit_render.swift",
        );
        (td, bin)
    });
    bin
}

fn make_headless_bundle(root: &Path, name: &str, car_path: &Path) -> PathBuf {
    let bdir = root.join(format!("{name}.bundle"));
    let res = bdir.join("Contents/Resources");
    fs::create_dir_all(&res).unwrap();
    fs::write(
        bdir.join("Contents/Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.example.xcloom.{name}</string>
<key>CFBundleName</key><string>{name}</string>
</dict></plist>"#
        ),
    )
    .unwrap();
    fs::copy(car_path, res.join("Assets.car")).unwrap();
    bdir
}

fn assetutil(car: &Path) -> Vec<Value> {
    let out = run(
        Command::new("/usr/bin/xcrun")
            .args(["assetutil", "--info"])
            .arg(car),
        "xcrun assetutil --info",
    );
    match serde_json::from_slice::<Value>(&out.stdout).expect("assetutil JSON") {
        Value::Array(a) => a,
        other => panic!("assetutil output is not an array: {other}"),
    }
}

fn write_png(path: &Path, w: u32, h: u32, f: impl Fn(u32, u32) -> [u8; 4]) {
    let file = fs::File::create(path).unwrap();
    let mut enc = png::Encoder::new(BufWriter::new(file), w, h);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut wr = enc.write_header().unwrap();
    let mut px = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            px.extend_from_slice(&f(x, y));
        }
    }
    wr.write_image_data(&px).unwrap();
}

fn pdf(content: &str, media: &str) -> Vec<u8> {
    let objs = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [{media}] /Contents 4 0 R /Resources << >> >>"
        ),
        format!(
            "<< /Length {} >>\nstream\n{content}\nendstream",
            content.len()
        ),
    ];
    let mut out = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, o) in objs.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{o}\nendobj\n", i + 1).as_bytes());
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for o in offsets {
        out.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );
    out
}

fn assert_rgba_buffers_match(label: &str, a: &[u8], x: &[u8]) {
    assert_eq!(
        a.len(),
        x.len(),
        "{label}: buffer length mismatch ({} vs {})",
        a.len(),
        x.len()
    );
    let mut max_delta = 0u8;
    let mut bad = 0usize;
    for (pa, px) in a.as_chunks::<4>().0.iter().zip(x.as_chunks::<4>().0) {
        let d = (0..4).map(|i| pa[i].abs_diff(px[i])).max().unwrap_or(0);
        max_delta = max_delta.max(d);
        if d > PIXEL_TOLERANCE {
            bad += 1;
        }
    }
    assert_eq!(
        bad,
        0,
        "{label}: {bad}/{} pixels differ by > {PIXEL_TOLERANCE} (max channel delta {max_delta})",
        a.len() / 4
    );
}

const KEY_FIELDS: [&str; 11] = [
    "AssetType",
    "Name",
    "Idiom",
    "Scale",
    "Appearance",
    "Localization",
    "PixelWidth",
    "PixelHeight",
    "Glyph Size",
    "Glyph Weight",
    "Sizes",
];

const VALUE_FIELDS: [&str; 18] = [
    "Encoding",
    "Colorspace",
    "ColorModel",
    "Opaque",
    "EdgeInsets",
    "Template Mode",
    "Color components",
    "Data Length",
    "UTI",
    "Preserved Vector Representation",
    "Baseline",
    "Capline",
    "Reference Point Size",
    "Available Sizes",
    "Glyph RenderingMode",
    "Template Version",
    "BitsPerComponent",
    "Icon Index",
];

fn norm_field(field: &str, v: Option<&Value>) -> String {
    match v {
        None => "null".into(),
        Some(Value::Array(a)) if field == "Color components" => format!(
            "{:?}",
            a.iter()
                .map(|x| (x.as_f64().unwrap_or(f64::NAN) * 1e5).round() / 1e5)
                .collect::<Vec<_>>()
        ),
        Some(Value::Array(a)) if field == "Available Sizes" => {
            let mut s: Vec<String> = a.iter().map(|x| x.to_string()).collect();
            s.sort();
            s.join(",")
        }
        Some(Value::Number(n)) if n.is_f64() => format!("{:.4}", n.as_f64().unwrap()),
        Some(other) => other.to_string(),
    }
}

fn assetutil_rendition_map(info: &[Value]) -> BTreeMap<String, Vec<Value>> {
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for r in info.iter().skip(1) {
        let name = r.get("Name").and_then(Value::as_str).unwrap_or("");
        if name.starts_with("ZZZZPackedAsset") {
            continue;
        }
        let key = KEY_FIELDS
            .iter()
            .filter_map(|f| {
                r.get(*f).map(|v| {
                    format!(
                        "{f}={}",
                        v.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| v.to_string())
                    )
                })
            })
            .collect::<Vec<_>>()
            .join("|");
        out.entry(key).or_default().push(r.clone());
    }
    out
}

fn collect_assetutil_header_diffs(apple_info: &[Value], xcloom_info: &[Value]) -> Vec<String> {
    let ha = &apple_info[0];
    let hx = &xcloom_info[0];
    let mut diffs = Vec::new();
    for f in [
        "Platform",
        "PlatformVersion",
        "SchemaVersion",
        "StorageVersion",
        "Appearances",
    ] {
        if hx.get(f) != ha.get(f) {
            diffs.push(format!(
                "header.{f}: apple={:?} xcloom={:?}",
                ha.get(f),
                hx.get(f)
            ));
        }
    }
    let sorted_keys = |h: &Value, f: &str| -> Option<Vec<String>> {
        h.get(f).and_then(Value::as_object).map(|m| {
            let mut ks: Vec<String> = m.keys().cloned().collect();
            ks.sort();
            ks
        })
    };
    let la = sorted_keys(ha, "Localizations");
    let lx = sorted_keys(hx, "Localizations");
    if la != lx {
        diffs.push(format!("header.Localizations: apple={la:?} xcloom={lx:?}"));
    }

    // `actool` adds `kCRThemeDimension1Name` solely when its ZZZZPackedAsset atlas splitter
    // spills across multiple atlases; if any non-packed rendition uses Dimension1, require it.
    let user_uses_dim1 = apple_info.iter().skip(1).any(|r| {
        let name = r.get("Name").and_then(Value::as_str).unwrap_or("");
        !name.starts_with("ZZZZPackedAsset") && r.get("Dimension1").is_some_and(|v| v != 0)
    });
    let norm_kf = |h: &Value| -> Option<Vec<String>> {
        h.get("Key Format").and_then(Value::as_array).map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter(|k| user_uses_dim1 || *k != "kCRThemeDimension1Name")
                .map(str::to_string)
                .collect()
        })
    };
    let kfa = norm_kf(ha);
    let kfx = norm_kf(hx);
    if kfa != kfx {
        diffs.push(format!("header.Key Format: apple={kfa:?} xcloom={kfx:?}"));
    }
    diffs
}

fn assert_assetutil_header_matches(apple_info: &[Value], xcloom_info: &[Value]) {
    let diffs = collect_assetutil_header_diffs(apple_info, xcloom_info);
    assert!(
        diffs.is_empty(),
        "assetutil header differences vs Apple actool:\n{}",
        diffs.join("\n")
    );
}

fn rendition_sort_signature(r: &Value) -> Vec<String> {
    let mut sig: Vec<String> = VALUE_FIELDS
        .iter()
        .map(|f| norm_field(f, r.get(*f)))
        .collect();
    if r.get("AssetType").and_then(Value::as_str) == Some("Data") {
        sig.push(norm_field("SHA1Digest", r.get("SHA1Digest")));
    }
    sig
}

fn collect_assetutil_rendition_diffs(apple_info: &[Value], xcloom_info: &[Value]) -> Vec<String> {
    let ra = assetutil_rendition_map(apple_info);
    let rx = assetutil_rendition_map(xcloom_info);
    let mut diffs = Vec::new();
    for k in ra.keys().chain(rx.keys()).cloned().collect::<BTreeSet<_>>() {
        match (ra.get(&k), rx.get(&k)) {
            (Some(_), None) => diffs.push(format!("{k}: missing in xcloom")),
            (None, Some(_)) => diffs.push(format!("{k}: extra in xcloom")),
            (Some(va), Some(vx)) => {
                if va.len() != vx.len() {
                    diffs.push(format!("{k}: count apple={} xcloom={}", va.len(), vx.len()));
                }
                let mut sa = va.clone();
                let mut sx = vx.clone();
                sa.sort_by_key(rendition_sort_signature);
                sx.sort_by_key(rendition_sort_signature);
                for (idx, (ea, ex)) in sa.iter().zip(sx.iter()).enumerate() {
                    let suffix = if sa.len() > 1 || sx.len() > 1 {
                        format!("[{idx}]")
                    } else {
                        String::new()
                    };
                    for f in VALUE_FIELDS {
                        let na = norm_field(f, ea.get(f));
                        let nx = norm_field(f, ex.get(f));
                        if na != nx {
                            diffs.push(format!("{k}{suffix}.{f}: apple={na} xcloom={nx}"));
                        }
                    }
                    if ea.get("AssetType").and_then(Value::as_str) == Some("Data") {
                        let da = norm_field("SHA1Digest", ea.get("SHA1Digest"));
                        let dx = norm_field("SHA1Digest", ex.get("SHA1Digest"));
                        if da != dx {
                            diffs.push(format!("{k}{suffix}.SHA1Digest: apple={da} xcloom={dx}"));
                        }
                    }
                }
            }
            (None, None) => {}
        }
    }
    diffs
}

fn assert_assetutil_renditions_match(apple_info: &[Value], xcloom_info: &[Value]) {
    let diffs = collect_assetutil_rendition_diffs(apple_info, xcloom_info);
    assert!(
        diffs.is_empty(),
        "assetutil rendition differences vs Apple actool:\n{}",
        diffs.join("\n")
    );
}

fn collect_coreui_dump_diffs(apple_dump: &Path, xcloom_dump: &Path) -> Vec<String> {
    let da: Value =
        serde_json::from_slice(&fs::read(apple_dump.join("coreui.json")).unwrap()).unwrap();
    let dx: Value =
        serde_json::from_slice(&fs::read(xcloom_dump.join("coreui.json")).unwrap()).unwrap();
    let mut diffs = Vec::new();
    if da.get("load_error").is_some() || dx.get("load_error").is_some() {
        diffs.push(format!(
            "catalog.load_error: apple={:?} xcloom={:?}",
            da.get("load_error"),
            dx.get("load_error")
        ));
        return diffs;
    }

    if let (Some(ea), Some(ex)) = (
        da.get("enumerated").and_then(Value::as_object),
        dx.get("enumerated").and_then(Value::as_object),
    ) {
        let keys: BTreeSet<String> = ea
            .keys()
            .filter(|k| !k.starts_with("ZZZZPackedAsset"))
            .chain(ex.keys())
            .cloned()
            .collect();
        for k in keys {
            if ea.get(&k) != ex.get(&k) {
                diffs.push(format!(
                    "enumerated.{k}: apple={:?} xcloom={:?}",
                    ea.get(&k),
                    ex.get(&k)
                ));
            }
        }
    }

    let pa = da["probes"].as_object().unwrap();
    let px = dx["probes"].as_object().unwrap();
    for k in pa.keys().chain(px.keys()).cloned().collect::<BTreeSet<_>>() {
        let (Some(a), Some(x)) = (pa.get(&k), px.get(&k)) else {
            diffs.push(format!(
                "{k}: presence mismatch (apple={}, xcloom={})",
                pa.contains_key(&k),
                px.contains_key(&k)
            ));
            continue;
        };
        if a.get("render_error").is_some() || x.get("render_error").is_some() {
            diffs.push(format!(
                "{k}: render_error apple={:?} xcloom={:?}",
                a.get("render_error"),
                x.get("render_error")
            ));
            continue;
        }
        match a.get("kind").and_then(Value::as_str) {
            Some(kind @ ("image" | "vector" | "glyph" | "icon")) => {
                for f in [
                    "class",
                    "resizing_mode",
                    "image_type",
                    "edge_insets",
                    "vector_based",
                    "scale",
                    "pdf_media_box",
                    "width",
                    "height",
                ] {
                    if a.get(f) != x.get(f) {
                        diffs.push(format!(
                            "{k}.{f}: apple={:?} xcloom={:?}",
                            a.get(f),
                            x.get(f)
                        ));
                    }
                }
                let expect_pixels = matches!(kind, "image" | "icon")
                    || a.get("pixel_sha256").is_some()
                    || x.get("pixel_sha256").is_some()
                    || a.get("pixels").is_some()
                    || x.get("pixels").is_some();
                if expect_pixels {
                    match (
                        a.get("pixels").and_then(Value::as_str),
                        x.get("pixels").and_then(Value::as_str),
                    ) {
                        (Some(fa), Some(fx)) => {
                            if a.get("pixel_sha256") != x.get("pixel_sha256") {
                                let ba = fs::read(apple_dump.join(fa)).unwrap();
                                let bx = fs::read(xcloom_dump.join(fx)).unwrap();
                                if ba.len() != bx.len() {
                                    diffs.push(format!(
                                        "{k}: pixel buffer len {} vs {}",
                                        ba.len(),
                                        bx.len()
                                    ));
                                } else {
                                    let bad = ba
                                        .as_chunks::<4>()
                                        .0
                                        .iter()
                                        .zip(bx.as_chunks::<4>().0)
                                        .filter(|(p1, p2)| {
                                            (0..4).any(|i| p1[i].abs_diff(p2[i]) > PIXEL_TOLERANCE)
                                        })
                                        .count();
                                    if bad > 0 {
                                        diffs.push(format!(
                                            "{k}: {bad}/{} pixels differ > {PIXEL_TOLERANCE}",
                                            ba.len() / 4
                                        ));
                                    }
                                }
                            }
                        }
                        (fa, fx) => {
                            diffs.push(format!(
                                "{k}: raw pixel buffer missing (apple={fa:?}, xcloom={fx:?})"
                            ));
                        }
                    }
                }
            }
            Some("color") => {
                for f in ["colorspace", "extended_srgb"] {
                    if a.get(f) != x.get(f) {
                        diffs.push(format!(
                            "{k}.{f}: apple={:?} xcloom={:?}",
                            a.get(f),
                            x.get(f)
                        ));
                    }
                }
            }
            Some("data") if a.get("sha256") != x.get("sha256") => {
                diffs.push(format!(
                    "{k}.sha256: apple={:?} xcloom={:?}",
                    a.get("sha256"),
                    x.get("sha256")
                ));
            }
            _ => {}
        }
    }
    diffs
}

fn assert_coreui_dumps_match(apple_dump: &Path, xcloom_dump: &Path) {
    let diffs = collect_coreui_dump_diffs(apple_dump, xcloom_dump);
    assert!(
        diffs.is_empty(),
        "CoreUI probe differences vs Apple actool:\n{}",
        diffs.join("\n")
    );
}

#[test]
fn macos_13_pdf_svg_and_mixed_png_match_actool_assetutil_coreui_and_appkit() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("MacVectors.xcassets");
    let info = r#""info":{"author":"xcode","version":1}"#;
    let set = |name: &str, json: String| -> PathBuf {
        let d = xc.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("Contents.json"), json).unwrap();
        d
    };
    fs::create_dir_all(&xc).unwrap();
    fs::write(xc.join("Contents.json"), format!("{{{info}}}")).unwrap();

    let vec_pdf = pdf(
        "1 0 0 rg 0 0 20 30 re f\n0 0 1 rg 20 0 20 15 re f\n0 0.6 0 rg 20 15 20 15 re f",
        "0 0 40 30",
    );
    let frac_pdf = pdf(
        "0.2 0.6 0.9 rg 1 1 m 18.5 1 l 18.5 9.3 l 1 9.3 l h f",
        "0 0 20.5 10.3",
    );
    let vec_svg = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="48" height="32" viewBox="0 0 48 32">
  <rect x="0" y="0" width="24" height="32" fill="#ff8000"/>
  <rect x="24" y="0" width="24" height="16" fill="#0080ff"/>
  <circle cx="36" cy="24" r="8" fill="#20c040"/>
</svg>"##;
    let frac_svg = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="20.5" height="10.3">
  <rect x="1" y="1" width="10" height="5" fill="#d02030"/>
</svg>"##;

    // PDF variants: preserve=true/false, universal/mac, template/original/automatic, fractional
    let d = set(
        "PdfPreservedUniv.imageset",
        format!(
            r#"{{{info},"images":[{{"idiom":"universal","filename":"v.pdf"}}],"properties":{{"preserves-vector-representation":true}}}}"#
        ),
    );
    fs::write(d.join("v.pdf"), &vec_pdf).unwrap();

    let d = set(
        "PdfFlatUniv.imageset",
        format!(
            r#"{{{info},"images":[{{"idiom":"universal","filename":"v.pdf"}}],"properties":{{"preserves-vector-representation":false}}}}"#
        ),
    );
    fs::write(d.join("v.pdf"), &vec_pdf).unwrap();

    let d = set(
        "PdfPreservedMacTmpl.imageset",
        format!(
            r#"{{{info},"images":[{{"idiom":"mac","filename":"v.pdf"}}],"properties":{{"preserves-vector-representation":true,"template-rendering-intent":"template"}}}}"#
        ),
    );
    fs::write(d.join("v.pdf"), &vec_pdf).unwrap();

    let d = set(
        "PdfFlatMacOrig.imageset",
        format!(
            r#"{{{info},"images":[{{"idiom":"mac","filename":"v.pdf"}}],"properties":{{"preserves-vector-representation":false,"template-rendering-intent":"original"}}}}"#
        ),
    );
    fs::write(d.join("v.pdf"), &vec_pdf).unwrap();

    let d = set(
        "FracPdfMac.imageset",
        format!(r#"{{{info},"images":[{{"idiom":"universal","filename":"f.pdf"}}]}}"#),
    );
    fs::write(d.join("f.pdf"), &frac_pdf).unwrap();

    // SVG variants: preserve=true/false, universal/mac, template/original/automatic, fractional
    let d = set(
        "SvgPreservedUniv.imageset",
        format!(
            r#"{{{info},"images":[{{"idiom":"universal","filename":"v.svg"}}],"properties":{{"preserves-vector-representation":true}}}}"#
        ),
    );
    fs::write(d.join("v.svg"), vec_svg).unwrap();

    let d = set(
        "SvgFlatUniv.imageset",
        format!(
            r#"{{{info},"images":[{{"idiom":"universal","filename":"v.svg"}}],"properties":{{"preserves-vector-representation":false}}}}"#
        ),
    );
    fs::write(d.join("v.svg"), vec_svg).unwrap();

    let d = set(
        "SvgPreservedMacTmpl.imageset",
        format!(
            r#"{{{info},"images":[{{"idiom":"mac","filename":"v.svg"}}],"properties":{{"preserves-vector-representation":true,"template-rendering-intent":"template"}}}}"#
        ),
    );
    fs::write(d.join("v.svg"), vec_svg).unwrap();

    let d = set(
        "SvgFlatMacOrig.imageset",
        format!(
            r#"{{{info},"images":[{{"idiom":"mac","filename":"v.svg"}}],"properties":{{"preserves-vector-representation":false,"template-rendering-intent":"original"}}}}"#
        ),
    );
    fs::write(d.join("v.svg"), vec_svg).unwrap();

    let d = set(
        "FracSvgMac.imageset",
        format!(r#"{{{info},"images":[{{"idiom":"universal","filename":"f.svg"}}]}}"#),
    );
    fs::write(d.join("f.svg"), frac_svg).unwrap();

    // Mixed PNG (1x/2x/3x universal + mac override + iphone ignored)
    let d = set(
        "MixedPng.imageset",
        format!(
            r#"{{{info},"images":[
            {{"idiom":"universal","scale":"1x","filename":"m1.png"}},
            {{"idiom":"mac","scale":"2x","filename":"m2_mac.png"}},
            {{"idiom":"universal","scale":"2x","filename":"m2_univ.png"}},
            {{"idiom":"universal","scale":"3x","filename":"m3.png"}},
            {{"idiom":"iphone","scale":"2x","filename":"m2_ios.png"}}
        ]}}"#
        ),
    );
    write_png(&d.join("m1.png"), 160, 140, |x, y| {
        [(x % 256) as u8, (y % 256) as u8, 60, 255]
    });
    write_png(&d.join("m2_mac.png"), 320, 280, |x, y| {
        [20, (x % 256) as u8, (y % 256) as u8, 255]
    });
    write_png(&d.join("m2_univ.png"), 320, 280, |_, _| [255, 0, 0, 255]);
    write_png(&d.join("m3.png"), 480, 420, |_, _| [0, 0, 255, 255]);
    write_png(&d.join("m2_ios.png"), 320, 280, |_, _| [255, 255, 0, 255]);

    // 06-1: Universal 1x/2x explicit-scale PNGs + mac-specific PDF (both flat & preserved-vector)
    let d = set(
        "UnivPngMacPdfFlat.imageset",
        format!(
            r#"{{{info},"images":[
            {{"idiom":"universal","scale":"1x","filename":"u1.png"}},
            {{"idiom":"universal","scale":"2x","filename":"u2.png"}},
            {{"idiom":"mac","filename":"v.pdf"}}
        ],"properties":{{"preserves-vector-representation":false}}}}"#
        ),
    );
    write_png(&d.join("u1.png"), 140, 140, |x, y| {
        [30, (x % 256) as u8, (y % 256) as u8, 255]
    });
    write_png(&d.join("u2.png"), 280, 280, |x, y| {
        [(x % 256) as u8, 40, (y % 256) as u8, 255]
    });
    fs::write(d.join("v.pdf"), &vec_pdf).unwrap();

    // 06-1 + 06-2: Universal 1x/2x PNGs + mac PDF with preserves-vector-representation=true (0x110 on PNGs)
    let d = set(
        "UnivPngMacPdfPres.imageset",
        format!(
            r#"{{{info},"images":[
            {{"idiom":"universal","scale":"1x","filename":"u1.png"}},
            {{"idiom":"universal","scale":"2x","filename":"u2.png"}},
            {{"idiom":"mac","filename":"v.pdf"}}
        ],"properties":{{"preserves-vector-representation":true}}}}"#
        ),
    );
    write_png(&d.join("u1.png"), 140, 140, |x, _y| {
        [40, (x % 256) as u8, 180, 255]
    });
    write_png(&d.join("u2.png"), 280, 280, |_x, y| {
        [180, (y % 256) as u8, 40, 255]
    });
    fs::write(d.join("v.pdf"), &vec_pdf).unwrap();

    // 06-1 + 06-2: Universal 1x PNG only + mac PDF (1x uses PNG, 2x uses PDF pre-render)
    let d = set(
        "Univ1xPngMacPdfPres.imageset",
        format!(
            r#"{{{info},"images":[
            {{"idiom":"universal","scale":"1x","filename":"u1.png"}},
            {{"idiom":"mac","filename":"v.pdf"}}
        ],"properties":{{"preserves-vector-representation":true}}}}"#
        ),
    );
    write_png(&d.join("u1.png"), 140, 140, |x, _y| {
        [10, 200, (x % 256) as u8, 255]
    });
    fs::write(d.join("v.pdf"), &vec_pdf).unwrap();

    // 06-2: Explicit-scale PNGs only with preserves-vector-representation=true
    let d = set(
        "PngOnlyPres.imageset",
        format!(
            r#"{{{info},"images":[
            {{"idiom":"universal","scale":"1x","filename":"p1.png"}},
            {{"idiom":"universal","scale":"2x","filename":"p2.png"}}
        ],"properties":{{"preserves-vector-representation":true}}}}"#
        ),
    );
    write_png(&d.join("p1.png"), 140, 140, |x, y| {
        [120, (x % 256) as u8, (y % 256) as u8, 255]
    });
    write_png(&d.join("p2.png"), 280, 280, |x, y| {
        [(y % 256) as u8, 120, (x % 256) as u8, 255]
    });

    // 06-8: Mixed mac + vision + car idioms (vision/car silently ignored on macOS matching actool)
    let d = set(
        "CrossPlatVisionMac.imageset",
        format!(
            r#"{{{info},"images":[
            {{"idiom":"mac","scale":"2x","filename":"mac2.png"}},
            {{"idiom":"vision","scale":"2x","filename":"vis2.png"}},
            {{"idiom":"car","scale":"2x","filename":"car2.png"}}
        ]}}"#
        ),
    );
    write_png(&d.join("mac2.png"), 160, 160, |x, _y| {
        [50, 90, (x % 256) as u8, 255]
    });
    write_png(&d.join("vis2.png"), 160, 160, |_, _| [255, 0, 255, 255]);
    write_png(&d.join("car2.png"), 160, 160, |_, _| [0, 255, 255, 255]);

    // Compile with real Apple actool --platform macosx --minimum-deployment-target 13.0
    let apple_out = tmp.path().join("apple");
    fs::create_dir_all(&apple_out).unwrap();
    run(
        Command::new("/usr/bin/xcrun")
            .args([
                "actool",
                "--platform",
                "macosx",
                "--target-device",
                "mac",
                "--minimum-deployment-target",
                "13.0",
                "--errors",
                "--warnings",
                "--output-format",
                "human-readable-text",
                "--compile",
            ])
            .arg(&apple_out)
            .arg("--output-partial-info-plist")
            .arg(apple_out.join("partial.plist"))
            .arg(&xc),
        "xcrun actool --platform macosx --minimum-deployment-target 13.0",
    );

    // Compile with pure-Rust xcloom-car
    let xcloom_out = tmp.path().join("xcloom");
    compile_xcassets(&xc, &xcloom_out, &CompileXcassetsOptions::macos("13.0"))
        .expect("xcloom-car macOS 13.0 compile must succeed");

    // 1. assetutil --info header (incl. Key Format & Localizations) + rendition parity
    let apple_car = apple_out.join("Assets.car");
    let xcloom_car = xcloom_out.join("Assets.car");
    let apple_info = assetutil(&apple_car);
    let xcloom_info = assetutil(&xcloom_car);
    assert_assetutil_header_matches(&apple_info, &xcloom_info);
    assert_assetutil_renditions_match(&apple_info, &xcloom_info);

    // 2. Real CoreUI CUICatalog dump + pixel comparison
    let names = [
        "PdfPreservedUniv",
        "PdfFlatUniv",
        "PdfPreservedMacTmpl",
        "PdfFlatMacOrig",
        "FracPdfMac",
        "SvgPreservedUniv",
        "SvgFlatUniv",
        "SvgPreservedMacTmpl",
        "SvgFlatMacOrig",
        "FracSvgMac",
        "MixedPng",
        "UnivPngMacPdfFlat",
        "UnivPngMacPdfPres",
        "Univ1xPngMacPdfPres",
        "PngOnlyPres",
        "CrossPlatVisionMac",
    ];
    let apple_cui = tmp.path().join("cui_apple");
    let xcloom_cui = tmp.path().join("cui_xcloom");
    run(
        Command::new(coreui_dump_bin())
            .arg(&apple_car)
            .arg(&apple_cui)
            .args(names),
        "coreui_dump apple macOS",
    );
    run(
        Command::new(coreui_dump_bin())
            .arg(&xcloom_car)
            .arg(&xcloom_cui)
            .args(names),
        "coreui_dump xcloom macOS",
    );
    assert_coreui_dumps_match(&apple_cui, &xcloom_cui);

    // 3. Real macOS AppKit (NSImage via swiftc helper) rendering at 1x and 2x
    let apple_bundle = make_headless_bundle(tmp.path(), "AppleMacVec", &apple_car);
    let xcloom_bundle = make_headless_bundle(tmp.path(), "XcloomMacVec", &xcloom_car);
    let apple_ak = tmp.path().join("appkit_apple");
    let xcloom_ak = tmp.path().join("appkit_xcloom");
    run(
        Command::new(appkit_render_bin())
            .arg(&apple_bundle)
            .arg(&apple_ak)
            .args(names),
        "appkit_render apple macOS",
    );
    run(
        Command::new(appkit_render_bin())
            .arg(&xcloom_bundle)
            .arg(&xcloom_ak)
            .args(names),
        "appkit_render xcloom macOS",
    );
    let ak_a: Value =
        serde_json::from_slice(&fs::read(apple_ak.join("appkit.json")).unwrap()).unwrap();
    let ak_x: Value =
        serde_json::from_slice(&fs::read(xcloom_ak.join("appkit.json")).unwrap()).unwrap();
    for name in names {
        assert_eq!(
            ak_a[name]["pt_width"], ak_x[name]["pt_width"],
            "{name} AppKit pt_width"
        );
        assert_eq!(
            ak_a[name]["pt_height"], ak_x[name]["pt_height"],
            "{name} AppKit pt_height"
        );
        assert_eq!(
            ak_a[name]["is_template"], ak_x[name]["is_template"],
            "{name} AppKit is_template"
        );
        for sc in ["1x", "2x"] {
            assert_eq!(
                ak_a[name][sc]["width"], ak_x[name][sc]["width"],
                "{name}@{sc} width"
            );
            assert_eq!(
                ak_a[name][sc]["height"], ak_x[name][sc]["height"],
                "{name}@{sc} height"
            );
            let fa = ak_a[name][sc]["file"].as_str().unwrap();
            let fx = ak_x[name][sc]["file"].as_str().unwrap();
            let ba = fs::read(apple_ak.join(fa)).unwrap();
            let bx = fs::read(xcloom_ak.join(fx)).unwrap();
            assert_rgba_buffers_match(&format!("AppKit {name}@{sc}"), &ba, &bx);
        }
    }
}

#[test]
fn macos_14_differential_matrix_matches_actool_assetutil_and_coreui() {
    let tmp = tempfile::tempdir().unwrap();
    run(
        Command::new("python3")
            .arg("-I")
            .arg(repo_root().join("tests/differential/fixtures/gen_xcassets.py"))
            .arg(tmp.path())
            .arg("--mac-icon"),
        "gen_xcassets.py --mac-icon",
    );
    let xc = tmp.path().join("Assets.xcassets");
    let apple_out = tmp.path().join("apple");
    fs::create_dir_all(&apple_out).unwrap();
    run(
        Command::new("/usr/bin/xcrun")
            .args([
                "actool",
                "--platform",
                "macosx",
                "--target-device",
                "mac",
                "--minimum-deployment-target",
                "14.0",
                "--app-icon",
                "AppIcon",
                "--errors",
                "--warnings",
                "--output-format",
                "human-readable-text",
                "--compile",
            ])
            .arg(&apple_out)
            .arg("--output-partial-info-plist")
            .arg(apple_out.join("partial.plist"))
            .arg(&xc),
        "xcrun actool macOS 14.0 differential matrix",
    );
    let xcloom_out = tmp.path().join("xcloom");
    let opts = CompileXcassetsOptions {
        app_icon_name: Some("AppIcon".to_string()),
        ..CompileXcassetsOptions::macos("14.0")
    };
    compile_xcassets(&xc, &xcloom_out, &opts)
        .expect("xcloom-car macOS 14.0 differential matrix must succeed");

    let apple_car = apple_out.join("Assets.car");
    let xcloom_car = xcloom_out.join("Assets.car");
    let apple_info = assetutil(&apple_car);
    let xcloom_info = assetutil(&xcloom_car);

    assert_assetutil_header_matches(&apple_info, &xcloom_info);
    assert_assetutil_renditions_match(&apple_info, &xcloom_info);

    let all_names: Vec<String> = apple_info
        .iter()
        .skip(1)
        .filter_map(|r| r.get("Name").and_then(Value::as_str))
        .filter(|n| !n.starts_with("ZZZZPackedAsset"))
        .map(str::to_string)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let apple_cui = tmp.path().join("cui_apple");
    let xcloom_cui = tmp.path().join("cui_xcloom");
    run(
        Command::new(coreui_dump_bin())
            .arg(&apple_car)
            .arg(&apple_cui)
            .args(&all_names),
        "coreui_dump apple macOS matrix",
    );
    run(
        Command::new(coreui_dump_bin())
            .arg(&xcloom_car)
            .arg(&xcloom_cui)
            .args(&all_names),
        "coreui_dump xcloom macOS matrix",
    );
    assert_coreui_dumps_match(&apple_cui, &xcloom_cui);
}

#[test]
fn oracle_comparators_enforce_key_format_localizations_all_renditions_pixels_and_render_errors() {
    use serde_json::json;

    // 1. Key Format mismatch must fail
    let base_hdr = json!({
        "Platform": "macosx",
        "PlatformVersion": "14.0",
        "SchemaVersion": 2,
        "StorageVersion": 17,
        "Appearances": {"NSAppearanceNameSystem": 0},
        "Localizations": {"en": 1, "zh-Hans": 2},
        "Key Format": ["kCRThemeAppearanceName", "kCRThemeScaleName"]
    });
    let mut bad_kf = base_hdr.clone();
    bad_kf["Key Format"] = json!(["kCRThemeAppearanceName"]);
    let kf_diffs = collect_assetutil_header_diffs(std::slice::from_ref(&base_hdr), &[bad_kf]);
    assert!(
        kf_diffs.iter().any(|d| d.contains("Key Format")),
        "{kf_diffs:?}"
    );

    // 2. Localizations mismatch must fail
    let mut bad_loc = base_hdr.clone();
    bad_loc["Localizations"] = json!({"en": 1});
    let loc_diffs = collect_assetutil_header_diffs(std::slice::from_ref(&base_hdr), &[bad_loc]);
    assert!(
        loc_diffs.iter().any(|d| d.contains("Localizations")),
        "{loc_diffs:?}"
    );

    // 3. Second rendition under identical key must be compared (not only index 0)
    let r_match = json!({"AssetType": "Image", "Name": "Dup", "Scale": 1, "Encoding": "ARGB", "Template Mode": "automatic"});
    let r_a2 = json!({"AssetType": "Image", "Name": "Dup", "Scale": 1, "Encoding": "ARGB", "Template Mode": "template"});
    let r_x2 = json!({"AssetType": "Image", "Name": "Dup", "Scale": 1, "Encoding": "ARGB", "Template Mode": "original"});
    let multi_diffs = collect_assetutil_rendition_diffs(
        &[base_hdr.clone(), r_match.clone(), r_a2],
        &[base_hdr, r_match, r_x2],
    );
    assert!(
        multi_diffs.iter().any(|d| d.contains("Template Mode")),
        "second rendition under same key must be compared: {multi_diffs:?}"
    );

    // 4. Missing pixel buffer on one side AND render_error on BOTH sides must fail
    let td = tempfile::tempdir().unwrap();
    let da_dir = td.path().join("a");
    let dx_dir = td.path().join("x");
    fs::create_dir_all(&da_dir).unwrap();
    fs::create_dir_all(&dx_dir).unwrap();
    fs::write(da_dir.join("p.rgba"), [0u8; 16]).unwrap();

    fs::write(
        da_dir.join("coreui.json"),
        serde_json::to_vec(&json!({
            "enumerated": {"Img": ["CUINamedImage"], "Broken": ["CUINamedImage"]},
            "probes": {
                "image.Img.1x": {
                    "kind": "image",
                    "class": "CUINamedImage",
                    "scale": 1,
                    "width": 2,
                    "height": 2,
                    "pixel_sha256": "aaaa",
                    "pixels": "p.rgba"
                },
                "image.Broken.1x": {
                    "kind": "image",
                    "render_error": "CGContext failed"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        dx_dir.join("coreui.json"),
        serde_json::to_vec(&json!({
            "enumerated": {"Img": ["CUINamedImage"], "Broken": ["CUINamedImage"]},
            "probes": {
                "image.Img.1x": {
                    "kind": "image",
                    "class": "CUINamedImage",
                    "scale": 1,
                    "width": 2,
                    "height": 2,
                    "pixel_sha256": "bbbb"
                },
                "image.Broken.1x": {
                    "kind": "image",
                    "render_error": "CGContext failed"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let cui_diffs = collect_coreui_dump_diffs(&da_dir, &dx_dir);
    assert!(
        cui_diffs
            .iter()
            .any(|d| d.contains("image.Img.1x") && d.contains("pixel buffer missing")),
        "missing pixel buffer must fail: {cui_diffs:?}"
    );
    assert!(
        cui_diffs
            .iter()
            .any(|d| d.contains("image.Broken.1x") && d.contains("render_error")),
        "both-sided render_error must fail: {cui_diffs:?}"
    );
}
