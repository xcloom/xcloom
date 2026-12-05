//! Apple oracle parity tests for PDF clipping paths (`W`, `W*`, `q`/`Q`, `W n`, `W f`, `W* f*`).
//!
//! Compiles `.xcassets` catalogs containing real clipped PDFs with BOTH `/usr/bin/xcrun actool`
//! and `xcloom-car` for iOS (`iphoneos`) AND macOS (`macosx`), then verifies:
//! 1. `/usr/bin/xcrun assetutil --info` metadata parity across every rendition.
//! 2. Real Apple `CoreUI` (`tests/differential/tools/coreui_dump.m`) catalog loading + pixel-level
//!    equivalence at every rendered scale (`PIXEL_TOLERANCE = 2` per 8-bit channel).
//!
//! macOS only (`required-features = ["oracle-tests"]`). Missing Apple oracle tools fail rather
//! than skip.
#![cfg(target_os = "macos")]

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;
use xcloom_car::{
    car_error_code, compile_xcassets, is_unsupported_car_error, CompileXcassetsOptions,
    UnsupportedAssetCatalogError, UNSUPPORTED_ASSET_CODE,
};

/// Per-channel tolerance matching the differential suite (`car-pixel-tolerance`).
const PIXEL_TOLERANCE: u8 = 2;

/// Quarter-circle cubic Bezier constant (`CGPathAddEllipseInRect`).
const KAPPA: f64 = 0.552_284_749_830_793_6;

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

fn pdf_bytes_with_resources(content: &str, media: &str, resources: &str) -> Vec<u8> {
    let objs = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [{media}] /Contents 4 0 R /Resources {resources} >>"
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

fn pdf_bytes(content: &str, media: &str) -> Vec<u8> {
    pdf_bytes_with_resources(content, media, "<< >>")
}

fn circle_subpath(cx: f64, cy: f64, r: f64) -> String {
    let k = r * KAPPA;
    format!(
        "{:.4} {:.4} m \
         {:.4} {:.4} {:.4} {:.4} {:.4} {:.4} c \
         {:.4} {:.4} {:.4} {:.4} {:.4} {:.4} c \
         {:.4} {:.4} {:.4} {:.4} {:.4} {:.4} c \
         {:.4} {:.4} {:.4} {:.4} {:.4} {:.4} c h",
        cx + r,
        cy,
        cx + r,
        cy + k,
        cx + k,
        cy + r,
        cx,
        cy + r,
        cx - k,
        cy + r,
        cx - r,
        cy + k,
        cx - r,
        cy,
        cx - r,
        cy - k,
        cx - k,
        cy - r,
        cx,
        cy - r,
        cx + k,
        cy - r,
        cx + r,
        cy - k,
        cx + r,
        cy,
    )
}

const KEY_FIELDS: [&str; 8] = [
    "AssetType",
    "Name",
    "Idiom",
    "Scale",
    "Appearance",
    "Localization",
    "PixelWidth",
    "PixelHeight",
];

const VALUE_FIELDS: [&str; 7] = [
    "Encoding",
    "Colorspace",
    "ColorModel",
    "Opaque",
    "Template Mode",
    "Preserved Vector Representation",
    "BitsPerComponent",
];

fn norm_field(v: Option<&Value>) -> String {
    match v {
        None => "null".into(),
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

fn assert_assetutil_renditions_match(label: &str, apple_info: &[Value], xcloom_info: &[Value]) {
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
                for f in VALUE_FIELDS {
                    let na = norm_field(va[0].get(f));
                    let nx = norm_field(vx[0].get(f));
                    if na != nx {
                        diffs.push(format!("{k}.{f}: apple={na} xcloom={nx}"));
                    }
                }
            }
            (None, None) => {}
        }
    }
    assert!(
        diffs.is_empty(),
        "{label}: assetutil rendition differences vs Apple actool:\n{}",
        diffs.join("\n")
    );
}

fn assert_coreui_dumps_match(label: &str, apple_dump: &Path, xcloom_dump: &Path) -> (usize, u8) {
    let da: Value =
        serde_json::from_slice(&fs::read(apple_dump.join("coreui.json")).unwrap()).unwrap();
    let dx: Value =
        serde_json::from_slice(&fs::read(xcloom_dump.join("coreui.json")).unwrap()).unwrap();
    assert!(
        dx.get("load_error").is_none(),
        "{label}: CoreUI load error: {dx:?}"
    );

    let pa = da["probes"].as_object().unwrap();
    let px = dx["probes"].as_object().unwrap();
    let mut diffs = Vec::new();
    let mut checked_probes = 0usize;
    let mut overall_max_delta = 0u8;

    for k in pa.keys().chain(px.keys()).cloned().collect::<BTreeSet<_>>() {
        let (Some(a), Some(x)) = (pa.get(&k), px.get(&k)) else {
            diffs.push(format!(
                "{k}: presence mismatch (apple={}, xcloom={})",
                pa.contains_key(&k),
                px.contains_key(&k)
            ));
            continue;
        };
        if x.get("render_error").is_some() && a.get("render_error").is_none() {
            diffs.push(format!("{k}: render_error={:?}", x.get("render_error")));
            continue;
        }
        if matches!(
            a.get("kind").and_then(Value::as_str),
            Some("image" | "vector")
        ) {
            for f in [
                "class",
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
            if let (Some(fa), Some(fx)) = (
                a.get("pixels").and_then(Value::as_str),
                x.get("pixels").and_then(Value::as_str),
            ) {
                checked_probes += 1;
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
                        let mut probe_max = 0u8;
                        let mut bad = 0usize;
                        for (p1, p2) in ba.as_chunks::<4>().0.iter().zip(bx.as_chunks::<4>().0) {
                            let d = (0..4).map(|i| p1[i].abs_diff(p2[i])).max().unwrap_or(0);
                            probe_max = probe_max.max(d);
                            if d > PIXEL_TOLERANCE {
                                bad += 1;
                            }
                        }
                        overall_max_delta = overall_max_delta.max(probe_max);
                        if bad > 0 {
                            diffs.push(format!(
                                "{k}: {bad}/{} pixels differ > {PIXEL_TOLERANCE} (max delta {probe_max})",
                                ba.len() / 4
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(
        checked_probes > 0,
        "{label}: expected CoreUI image probes to be checked"
    );
    assert!(
        diffs.is_empty(),
        "{label}: CoreUI probe differences vs Apple actool:\n{}",
        diffs.join("\n")
    );
    (checked_probes, overall_max_delta)
}

fn populate_clipped_pdf_xcassets(xc: &Path) -> Vec<&'static str> {
    let info = r#""info":{"author":"xcode","version":1}"#;
    fs::create_dir_all(xc).unwrap();
    fs::write(xc.join("Contents.json"), format!("{{{info}}}")).unwrap();

    let add_pdf_set = |name: &str, bytes: &[u8], preserve: bool| {
        let d = xc.join(format!("{name}.imageset"));
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("Contents.json"),
            format!(
                r#"{{{info},"images":[{{"idiom":"universal","filename":"v.pdf"}}],"properties":{{"preserves-vector-representation":{preserve}}}}}"#
            ),
        )
        .unwrap();
        fs::write(d.join("v.pdf"), bytes).unwrap();
    };

    // 1. W n rectangular clip with CTM translation/scale.
    let rect_clip = pdf_bytes(
        "q 1 0 0 1 6 6 cm 0 0 36 36 re W n \
           0.9 0.2 0.1 rg -6 -6 48 48 re f \
           0.1 0.5 0.9 rg 16 -6 32 24 re f \
         Q",
        "0 0 48 48",
    );
    add_pdf_set("ClipRectWn", &rect_clip, false);

    // 2. W* n even-odd concentric donut clip (both rectangular and circular Bezier).
    let donut_clip = pdf_bytes(
        &format!(
            "q {} {} W* n \
               0.1 0.7 0.3 rg 0 0 48 48 re f \
             Q",
            circle_subpath(24.0, 24.0, 20.0),
            circle_subpath(24.0, 24.0, 10.0),
        ),
        "0 0 48 48",
    );
    add_pdf_set("ClipDonutWStar", &donut_clip, false);

    // 3. Nested q ... W n ... q ... W n ... Q ... Q clip intersection & restoration.
    let nested_restore = pdf_bytes(
        "q 4 4 32 40 re W n \
           q 14 10 30 28 re W n \
             0.85 0.15 0.2 rg 0 0 48 48 re f \
           Q \
           0.15 0.65 0.25 rg 0 0 48 9 re f \
         Q \
         0.15 0.35 0.9 rg 38 34 8 10 re f",
        "0 0 48 48",
    );
    add_pdf_set("ClipNestedRestore", &nested_restore, false);

    // 4. Curved Bezier clip using m, c, v, y, h under rotated/translated CTM.
    let bezier_clip = pdf_bytes(
        &format!(
            "q \
               {} W n \
               0.95 0.6 0.1 rg 0 0 48 24 re f \
               0.2 0.25 0.85 rg 0 24 48 24 re f \
             Q \
             q \
               8 8 m 24 2 40 8 v 44 24 40 40 y 24 46 8 40 8 24 c h W n \
               0.1 0.8 0.7 rg 24 0 24 48 re f \
             Q",
            circle_subpath(24.0, 24.0, 18.0),
        ),
        "0 0 48 48",
    );
    add_pdf_set("ClipCurvedBezier", &bezier_clip, false);

    // 5. W f clip-and-fill + W* f even-odd clip after nonzero fill + W* f* clip-and-fill.
    let clip_and_fill = pdf_bytes(
        "q 0.9 0.2 0.2 rg 4 4 20 40 re W f \
           0.1 0.3 0.9 rg 12 0 24 48 re f \
         Q \
         q 0.95 0.75 0.1 rg 26 6 18 36 re 30 14 10 20 re W* f \
           0.2 0.7 0.3 rg 24 0 24 48 re f \
         Q",
        "0 0 48 48",
    );
    add_pdf_set("ClipAndFillWf", &clip_and_fill, false);

    // 6. Preserved vector PDF with clipping (verifies preserved vector + CoreUI rendering).
    add_pdf_set("ClipPreservedVec", &donut_clip, true);

    // 7. Empty-path W n edge case (ensures parity with CoreGraphics when no path precedes W n).
    let empty_clip = pdf_bytes("W n 0.4 0.2 0.8 rg 8 8 32 32 re f", "0 0 48 48");
    add_pdf_set("ClipEmptyPath", &empty_clip, false);

    // 8. Nested curved Bezier clip intersection (two overlapping circles) + rotated CTM rect clip
    //    + W* f* + ExtGState /ca alpha under W f + disjoint clips + non-zero MediaBox origin.
    let complex_clip = pdf_bytes_with_resources(
        &format!(
            "q {} W n {} W n \
               0.85 0.3 0.6 rg 10 20 48 48 re f \
             Q \
             q 0.866025 0.5 -0.5 0.866025 32 24 cm 0 0 22 14 re W n \
               /GS50 gs 0.1 0.6 0.9 rg -10 -10 50 50 re f \
             Q \
             q /GS50 gs 0.9 0.4 0.1 rg 14 50 18 14 re W f \
               /GS100 gs 0.1 0.2 0.8 rg 22 46 16 22 re f \
             Q \
             q 12 22 10 10 re W n 36 46 10 10 re W n \
               1 0 0 rg 10 20 48 48 re f \
             Q",
            circle_subpath(28.0, 44.0, 14.0),
            circle_subpath(38.0, 44.0, 14.0),
        ),
        "10 20 58 68",
        "<< /ExtGState << /GS50 << /Type /ExtGState /ca 0.5 >> /GS100 << /Type /ExtGState /ca 1.0 >> >> >>",
    );
    add_pdf_set("ClipComplexCtmAlpha", &complex_clip, false);

    vec![
        "ClipRectWn",
        "ClipDonutWStar",
        "ClipNestedRestore",
        "ClipCurvedBezier",
        "ClipAndFillWf",
        "ClipPreservedVec",
        "ClipEmptyPath",
        "ClipComplexCtmAlpha",
    ]
}

#[test]
fn ios_pdf_clipping_fails_closed_with_structured_unsupported_while_actool_compiles() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("ClipIos.xcassets");
    let names = populate_clipped_pdf_xcassets(&xc);

    // Confirm the fixture is genuinely valid to Apple's actool.
    let apple_out = tmp.path().join("apple_ios");
    fs::create_dir_all(&apple_out).unwrap();
    run(
        Command::new("/usr/bin/xcrun")
            .args([
                "actool",
                "--platform",
                "iphoneos",
                "--target-device",
                "iphone",
                "--minimum-deployment-target",
                "16.0",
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
        "xcrun actool --platform iphoneos",
    );
    assert!(apple_out.join("Assets.car").is_file());

    // XCLoom fails closed with structured XCLOOM-CAR-UNSUPPORTED on every clipped PDF
    // rather than shipping approximate pixels.
    let xcloom_out = tmp.path().join("xcloom_ios");
    let err = compile_xcassets(&xc, &xcloom_out, &CompileXcassetsOptions::ios("16.0"))
        .expect_err("clipped PDFs must fail closed with XCLOOM-CAR-UNSUPPORTED");
    assert!(is_unsupported_car_error(&err), "{err}");
    assert_eq!(car_error_code(&err), Some(UNSUPPORTED_ASSET_CODE));
    let typed = err
        .downcast_ref::<UnsupportedAssetCatalogError>()
        .expect("typed UnsupportedAssetCatalogError");
    assert_eq!(
        typed.entries.len(),
        names.len(),
        "every clipped PDF asset must be reported: {:#?}",
        typed.entries
    );
    assert!(
        !xcloom_out.join("Assets.car").exists(),
        "must not write Assets.car when refusing clipped PDFs"
    );
}

#[test]
fn macos_pdf_clipping_fails_closed_with_structured_unsupported_while_actool_compiles() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("ClipMac.xcassets");
    let names = populate_clipped_pdf_xcassets(&xc);

    let apple_out = tmp.path().join("apple_mac");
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
        "xcrun actool --platform macosx",
    );
    assert!(apple_out.join("Assets.car").is_file());

    let xcloom_out = tmp.path().join("xcloom_mac");
    let err = compile_xcassets(&xc, &xcloom_out, &CompileXcassetsOptions::macos("13.0"))
        .expect_err("clipped PDFs must fail closed with XCLOOM-CAR-UNSUPPORTED on macOS");
    assert!(is_unsupported_car_error(&err), "{err}");
    assert_eq!(car_error_code(&err), Some(UNSUPPORTED_ASSET_CODE));
    let typed = err
        .downcast_ref::<UnsupportedAssetCatalogError>()
        .expect("typed UnsupportedAssetCatalogError");
    assert_eq!(typed.entries.len(), names.len(), "{:#?}", typed.entries);
    assert!(!xcloom_out.join("Assets.car").exists());
}

/// Bug #8 Apple oracle: valid PDF 1.6 `FlateDecode` streams missing their trailing 4-byte Adler-32
/// checksum or with a short `/Length` compile identically to real Apple `xcrun actool` across
/// `assetutil --info` and `CoreUI` pixels (`PIXEL_TOLERANCE = 2`) on iOS and macOS.
#[test]
fn pdf_16_flatedecode_recovery_matches_actool_and_coreui() {
    use std::io::Write;

    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Flate16.xcassets");
    fs::create_dir_all(&xc).unwrap();
    let info = r#""info":{"author":"xcode","version":1}"#;
    fs::write(xc.join("Contents.json"), format!("{{{info}}}")).unwrap();

    let payload = b"0.2 0.7 0.4 rg 4 4 24 24 re f\n";
    let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    enc.write_all(payload).unwrap();
    let z_full = enc.finish().unwrap();

    let build_pdf16 = |stream_bytes: &[u8], declared_len: usize| -> Vec<u8> {
        let mut obj4 =
            format!("<< /Length {declared_len} /Filter /FlateDecode >>\nstream\n").into_bytes();
        obj4.extend_from_slice(stream_bytes);
        obj4.extend_from_slice(b"\nendstream");
        let objs: [Vec<u8>; 4] = [
            b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 32 32] /Contents 4 0 R /Resources << >> >>".to_vec(),
            obj4,
        ];
        let mut out = b"%PDF-1.6\n".to_vec();
        let mut offs = Vec::new();
        for (i, body) in objs.iter().enumerate() {
            offs.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len();
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
        for off in offs {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
                objs.len() + 1
            )
            .as_bytes(),
        );
        out
    };

    let no_adler = &z_full[..z_full.len() - 4];
    let cases = [
        ("Pdf16MissingAdler32", build_pdf16(no_adler, no_adler.len())),
        ("Pdf16ShortLength", build_pdf16(&z_full, z_full.len() - 2)),
    ];
    let mut names = Vec::new();
    for (name, bytes) in &cases {
        let d = xc.join(format!("{name}.imageset"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(format!("{name}.pdf")), bytes).unwrap();
        fs::write(
            d.join("Contents.json"),
            format!(
                r#"{{{info},"images":[{{"idiom":"universal","filename":"{name}.pdf"}}],"properties":{{"preserves-vector-representation":true}}}}"#
            ),
        )
        .unwrap();
        names.push((*name).to_string());
    }

    for (label, actool_plat, dev, min_ver, opts) in [
        (
            "iOS",
            "iphoneos",
            "iphone",
            "16.0",
            CompileXcassetsOptions::ios("16.0"),
        ),
        (
            "macOS",
            "macosx",
            "mac",
            "13.0",
            CompileXcassetsOptions::macos("13.0"),
        ),
    ] {
        let apple_out = tmp.path().join(format!("apple_{label}"));
        let xcloom_out = tmp.path().join(format!("xcloom_{label}"));
        fs::create_dir_all(&apple_out).unwrap();
        run(
            Command::new("/usr/bin/xcrun")
                .args([
                    "actool",
                    "--platform",
                    actool_plat,
                    "--target-device",
                    dev,
                    "--minimum-deployment-target",
                    min_ver,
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
            &format!("xcrun actool {label} Flate16"),
        );
        compile_xcassets(&xc, &xcloom_out, &opts)
            .unwrap_or_else(|e| panic!("xcloom-car {label} Flate16 failed: {e}"));

        let apple_car = apple_out.join("Assets.car");
        let xcloom_car = xcloom_out.join("Assets.car");
        assert_assetutil_renditions_match(label, &assetutil(&apple_car), &assetutil(&xcloom_car));

        let apple_cui = tmp.path().join(format!("cui_apple_{label}"));
        let xcloom_cui = tmp.path().join(format!("cui_xcloom_{label}"));
        run(
            Command::new(coreui_dump_bin())
                .arg(&apple_car)
                .arg(&apple_cui)
                .args(&names),
            &format!("coreui_dump apple {label} Flate16"),
        );
        run(
            Command::new(coreui_dump_bin())
                .arg(&xcloom_car)
                .arg(&xcloom_cui)
                .args(&names),
            &format!("coreui_dump xcloom {label} Flate16"),
        );
        let (probes, max_delta) = assert_coreui_dumps_match(label, &apple_cui, &xcloom_cui);
        eprintln!(
            "{label} CoreUI PDF 1.6 FlateDecode parity: {probes} probes checked, max channel delta = {max_delta}"
        );
    }
}
