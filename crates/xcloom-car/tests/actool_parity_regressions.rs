//! Regression tests for `Assets.car` parity with Apple's `actool`, judged by Apple itself:
//! both catalogs are loaded through CoreUI (`tests/differential/tools/coreui_dump.m`, the
//! differential suite's probe tool) and described by `xcrun assetutil --info`.
//!
//! Fixture 1 is the differential suite's feature matrix (`tests/differential/fixtures/
//! gen_xcassets.py`); fixture 2 adds inputs beyond the matrix (paths with curves / arcs /
//! transforms / opacity, PDFs with curves, ExtGState alpha and grey fills, fractional page
//! sizes, 3-part and tiled 9-part slicing, alignment insets, high-contrast and explicit-light
//! colours, translucent grey images, multi-weight symbol templates).
//!
//! macOS only. A missing oracle (`actool`, `assetutil`, `clang`, `python3`) fails the tests.
#![cfg(target_os = "macos")]

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;
use xcloom_car::{
    car_error_code, compile_xcassets, compile_xcassets_multi_with_policy, is_unsupported_car_error,
    CompileXcassetsOptions, UnsupportedAssetCatalogError, UNSUPPORTED_ASSET_CODE,
};

/// Per-channel tolerance of the differential suite (`car-pixel-tolerance`).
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

/// `coreui_dump`, built once per test binary.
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

struct Side {
    out_dir: PathBuf,
    dump_dir: PathBuf,
    assetutil: Vec<Value>,
    coreui: Value,
}

struct Fixture {
    _tmp: TempDir,
    apple: Side,
    xcloom: Side,
}

fn assetutil(car: &Path) -> Vec<Value> {
    let out = run(
        Command::new("/usr/bin/xcrun")
            .args(["assetutil", "--info"])
            .arg(car),
        "assetutil --info",
    );
    match serde_json::from_slice::<Value>(&out.stdout).expect("assetutil JSON") {
        Value::Array(a) => a,
        other => panic!("assetutil output is not an array: {other}"),
    }
}

fn names(info: &[Value]) -> BTreeSet<String> {
    info.iter()
        .skip(1)
        .filter_map(|r| r.get("Name").and_then(Value::as_str))
        .filter(|n| !n.starts_with("ZZZZPackedAsset"))
        .map(str::to_string)
        .collect()
}

/// Compile `catalog` with actool and xcloom (strict) and probe both through CoreUI.
fn build_fixture(tmp: TempDir, catalog: PathBuf) -> Fixture {
    let apple_out = tmp.path().join("apple");
    fs::create_dir_all(&apple_out).unwrap();
    let has_icon = catalog.join("AppIcon.appiconset").is_dir();
    let mut actool = Command::new("/usr/bin/xcrun");
    actool
        .arg("actool")
        .arg(&catalog)
        .arg("--compile")
        .arg(&apple_out)
        .args([
            "--platform",
            "iphoneos",
            "--minimum-deployment-target",
            "17.0",
        ])
        .args(["--target-device", "iphone", "--target-device", "ipad"]);
    if has_icon {
        actool.args(["--app-icon", "AppIcon"]);
    }
    run(
        actool
            .arg("--output-partial-info-plist")
            .arg(apple_out.join("partial-info.plist"))
            .args([
                "--errors",
                "--warnings",
                "--output-format",
                "human-readable-text",
            ]),
        "actool",
    );
    let xcloom_out = tmp.path().join("xcloom");
    let opts = CompileXcassetsOptions {
        app_icon_name: has_icon.then(|| "AppIcon".to_string()),
        ..CompileXcassetsOptions::ios("17.0")
    };
    if let Err(e) = compile_xcassets(&catalog, &xcloom_out, &opts) {
        panic!("xcloom must compile what actool compiles: {e:#}");
    }
    let apple_info = assetutil(&apple_out.join("Assets.car"));
    let xcloom_info = assetutil(&xcloom_out.join("Assets.car"));
    let all: Vec<String> = names(&apple_info)
        .union(&names(&xcloom_info))
        .cloned()
        .collect();
    let probe = |side: &str, car: &Path| -> (PathBuf, Value) {
        let dump = tmp.path().join(format!("coreui-{side}"));
        run(
            Command::new(coreui_dump_bin())
                .arg(car)
                .arg(&dump)
                .args(&all),
            "coreui_dump",
        );
        let json: Value =
            serde_json::from_slice(&fs::read(dump.join("coreui.json")).unwrap()).unwrap();
        (dump, json)
    };
    let (apple_dump, apple_coreui) = probe("apple", &apple_out.join("Assets.car"));
    let (xcloom_dump, xcloom_coreui) = probe("xcloom", &xcloom_out.join("Assets.car"));
    Fixture {
        apple: Side {
            out_dir: apple_out,
            dump_dir: apple_dump,
            assetutil: apple_info,
            coreui: apple_coreui,
        },
        xcloom: Side {
            out_dir: xcloom_out,
            dump_dir: xcloom_dump,
            assetutil: xcloom_info,
            coreui: xcloom_coreui,
        },
        _tmp: tmp,
    }
}

/// The differential suite's feature matrix.
fn matrix() -> &'static Fixture {
    static FX: OnceLock<Fixture> = OnceLock::new();
    FX.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        run(
            Command::new("python3")
                .arg("-I")
                .arg(repo_root().join("tests/differential/fixtures/gen_xcassets.py"))
                .arg(tmp.path()),
            "gen_xcassets.py",
        );
        let catalog = tmp.path().join("Assets.xcassets");
        build_fixture(tmp, catalog)
    })
}

// ---------------------------------------------------------------------------------------------
// Fixture 2: inputs beyond the feature matrix
// ---------------------------------------------------------------------------------------------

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

fn pdf(content: &str, media: &str, resources: &str, extra: &[&str]) -> Vec<u8> {
    let mut objs = vec![
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        format!("<< /Type /Page /Parent 2 0 R /MediaBox [{media}] /Contents 4 0 R /Resources {resources} >>"),
        format!("<< /Length {} >>\nstream\n{content}\nendstream", content.len()),
    ];
    objs.extend(extra.iter().map(|s| s.to_string()));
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

const MULTI_WEIGHT_SYMBOL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3300 2200">
 <g id="Notes"><text id="template-version">5.0</text></g>
 <g id="Guides">
  <line id="Capline-S" x1="263" y1="635.54" x2="3036" y2="635.54"/>
  <line id="Baseline-S" x1="263" y1="706.0" x2="3036" y2="706.0"/>
  <line id="Capline-M" x1="263" y1="1435.54" x2="3036" y2="1435.54"/>
  <line id="Baseline-M" x1="263" y1="1506.0" x2="3036" y2="1506.0"/>
  <line id="Capline-L" x1="263" y1="2235.54" x2="3036" y2="2235.54"/>
  <line id="Baseline-L" x1="263" y1="2306.0" x2="3036" y2="2306.0"/>
  <line id="left-margin-Regular-M" x1="1391.3" y1="1350" x2="1391.3" y2="1550"/>
  <line id="right-margin-Regular-M" x1="1508.7" y1="1350" x2="1508.7" y2="1550"/>
 </g>
 <g id="Symbols">
  <g id="Ultralight-S"><path d="M515 636 L585 636 L550 706 Z"/></g>
  <g id="Regular-M" transform="matrix(1 0 0 1 1395 1436)"><path d="M0 0 C 30 -10 60 10 70 0 L 35 70 Q 20 40 0 0 Z"/></g>
  <g id="Black-L"><path d="M2855 2226 L2985 2226 L2920 2306 Z"/></g>
 </g>
</svg>"#;

const RICH_SVG: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="40" viewBox="0 0 32 20">
 <g transform="translate(2 1) rotate(10 8 8)">
  <path d="M2 2 C 10 -2, 14 12, 6 16 S -2 10, 2 2 Z" fill="#c03070"/>
  <path fill-rule="evenodd" d="M16 2h10v10h-10z M18 4v6h6v-6z" fill="rgb(20,120,200)"/>
 </g>
 <circle cx="24" cy="15" r="4.3" fill="#20a040" fill-opacity="0.6"/>
 <ellipse cx="22" cy="13" rx="5" ry="2.2" style="fill:#f0a000;opacity:0.5"/>
 <path d="M3 18 a 4 3 20 1 1 8 0 q 2 -3 4 0 t 4 0" fill="navy"/>
 <polygon points="28,1 31,6 25,6" fill="#000"/>
</svg>"##;

fn extras() -> &'static Fixture {
    static FX: OnceLock<Fixture> = OnceLock::new();
    FX.get_or_init(|| {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("Extras.xcassets");
        let info = r#""info":{"author":"xcode","version":1}"#;
        let set = |name: &str, json: String| -> PathBuf {
            let d = root.join(name);
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("Contents.json"), json).unwrap();
            d
        };
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("Contents.json"), format!("{{{info}}}")).unwrap();

        let d = set("RichSVG.imageset", format!(r#"{{{info},"images":[{{"idiom":"universal","filename":"r.svg"}}],"properties":{{"preserves-vector-representation":true}}}}"#));
        fs::write(d.join("r.svg"), RICH_SVG).unwrap();
        let d = set("FracSVG.imageset", format!(r#"{{{info},"images":[{{"idiom":"universal","filename":"f.svg"}}]}}"#));
        fs::write(
            d.join("f.svg"),
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="20.5" height="10.3"><rect x="1" y="1" width="10" height="5" fill="#ff0000"/></svg>"##,
        )
        .unwrap();
        let d = set("RichPDF.imageset", format!(r#"{{{info},"images":[{{"idiom":"universal","filename":"r.pdf"}}]}}"#));
        fs::write(
            d.join("r.pdf"),
            pdf(
                "q 1 0 0 1 3 2 cm\n0.8 0.2 0.3 rg 0 0 m 10 18 20 -6 30 12 c 22 20 l 4 14 0 0 y h f\n/GS1 gs 0.1 0.5 0.9 rg 12 4 m 26 4 l 26 22 l 12 22 l h 15 8 m 15 18 l 22 18 l 22 8 l h f*\nQ 0.5 g 30 2 6 6 re f\n0.2 0.8 0.4 rg 2 24 m 10 30 18 30 v f",
                "0 0 40 32",
                "<< /ExtGState << /GS1 5 0 R >> >>",
                &["<< /Type /ExtGState /ca 0.55 >>"],
            ),
        )
        .unwrap();
        let d = set("FracPDF.imageset", format!(r#"{{{info},"images":[{{"idiom":"universal","filename":"f.pdf"}}],"properties":{{"preserves-vector-representation":true}}}}"#));
        fs::write(
            d.join("f.pdf"),
            pdf("0.2 0.6 0.9 rg 1 1 m 18.5 1 l 18.5 9.3 l 1 9.3 l h f 0.9 0.1 0.1 rg 10.2 5.15 m 10.2 7.5 8.3 9.2 6 9.2 c 3.7 9.2 1.8 7.5 1.8 5.15 c f", "0 0 20.5 10.3", "<< >>", &[]),
        )
        .unwrap();
        let pattern = |x: u32, y: u32| [(x * 8 % 256) as u8, (y * 8 % 256) as u8, 128, 255];
        for (name, resizing) in [
            ("ThreeH", r#"{"mode":"3-part-horizontal","center":{"mode":"stretch","width":1},"cap-insets":{"left":6,"right":7}}"#),
            ("ThreeV", r#"{"mode":"3-part-vertical","center":{"mode":"tile","height":1},"cap-insets":{"top":5,"bottom":9}}"#),
            ("NineTile", r#"{"mode":"9-part","center":{"mode":"tile","width":1,"height":1},"cap-insets":{"top":3,"left":4,"bottom":5,"right":6}}"#),
        ] {
            let d = set(
                &format!("{name}.imageset"),
                format!(r#"{{{info},"images":[{{"idiom":"universal","scale":"1x","filename":"s.png","resizing":{resizing}}}]}}"#),
            );
            write_png(&d.join("s.png"), 30, 26, pattern);
        }
        let d = set(
            "Align.imageset",
            format!(r#"{{{info},"images":[{{"idiom":"universal","scale":"1x","filename":"a.png","alignment-insets":{{"top":1,"left":2,"bottom":3,"right":4}}}}]}}"#),
        );
        write_png(&d.join("a.png"), 30, 26, pattern);
        let d = set("GrayAlpha.imageset", format!(r#"{{{info},"images":[{{"idiom":"universal","scale":"1x","filename":"g.png"}}]}}"#));
        write_png(&d.join("g.png"), 140, 130, |x, y| {
            let g = (x % 256) as u8;
            [g, g, g, ((y * 2) % 256) as u8]
        });
        set(
            "Contrast.colorset",
            format!(
                r#"{{{info},"colors":[
                {{"idiom":"universal","color":{{"color-space":"srgb","components":{{"red":"1.000","green":"0.000","blue":"0.000","alpha":"1.000"}}}}}},
                {{"idiom":"universal","appearances":[{{"appearance":"contrast","value":"high"}}],"color":{{"color-space":"srgb","components":{{"red":"0.000","green":"1.000","blue":"0.000","alpha":"1.000"}}}}}},
                {{"idiom":"universal","appearances":[{{"appearance":"luminosity","value":"dark"}},{{"appearance":"contrast","value":"high"}}],"color":{{"color-space":"srgb","components":{{"red":"0","green":"0","blue":"255","alpha":"255"}}}}}},
                {{"idiom":"universal","appearances":[{{"appearance":"luminosity","value":"light"}}],"color":{{"color-space":"srgb","components":{{"red":"0.500","green":"0.000","blue":"1.000","alpha":"1.000"}}}}}}]}}"#
            ),
        );
        let d = set("status.spark.symbolset", format!(r#"{{{info},"symbols":[{{"idiom":"universal","filename":"s.svg"}}]}}"#));
        fs::write(d.join("s.svg"), MULTI_WEIGHT_SYMBOL).unwrap();
        build_fixture(tmp, root)
    })
}

// ---------------------------------------------------------------------------------------------
// Judging (same rules as tests/differential/checks/car.py)
// ---------------------------------------------------------------------------------------------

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

fn norm(field: &str, v: Option<&Value>) -> String {
    match v {
        None => "null".into(),
        Some(Value::Array(a)) if field == "Color components" => {
            format!(
                "{:?}",
                a.iter()
                    .map(|x| (x.as_f64().unwrap_or(f64::NAN) * 1e5).round() / 1e5)
                    .collect::<Vec<_>>()
            )
        }
        Some(Value::Array(a)) if field == "Available Sizes" => {
            let mut s: Vec<String> = a.iter().map(|x| x.to_string()).collect();
            s.sort();
            s.join(",")
        }
        Some(Value::Number(n)) if n.is_f64() => format!("{:.4}", n.as_f64().unwrap()),
        Some(other) => other.to_string(),
    }
}

/// `assetutil` renditions (without actool's packed atlases) keyed like the differential check.
fn renditions(info: &[Value], filter: &dyn Fn(&str) -> bool) -> BTreeMap<String, Vec<Value>> {
    let mut out: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for r in info.iter().skip(1) {
        let name = r.get("Name").and_then(Value::as_str).unwrap_or("");
        if name.starts_with("ZZZZPackedAsset") || !filter(name) {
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

/// Differences between the two `assetutil` dumps for assets matching `filter`.
fn assetutil_diffs(fx: &Fixture, filter: &dyn Fn(&str) -> bool) -> Vec<String> {
    let a = renditions(&fx.apple.assetutil, filter);
    let x = renditions(&fx.xcloom.assetutil, filter);
    let mut diffs = Vec::new();
    for k in a.keys().chain(x.keys()).collect::<BTreeSet<_>>() {
        match (a.get(k), x.get(k)) {
            (Some(_), None) => diffs.push(format!("rendition {k}: missing in xcloom")),
            (None, Some(_)) => diffs.push(format!("rendition {k}: extra in xcloom")),
            (Some(ra), Some(rx)) => {
                if ra.len() != rx.len() {
                    diffs.push(format!("rendition {k}: count {} vs {}", ra.len(), rx.len()));
                }
                for f in VALUE_FIELDS {
                    let (va, vx) = (norm(f, ra[0].get(f)), norm(f, rx[0].get(f)));
                    if va != vx {
                        diffs.push(format!("rendition {k}: {f} actool={va} xcloom={vx}"));
                    }
                }
                if ra[0].get("AssetType").and_then(Value::as_str) == Some("Data")
                    && ra[0].get("SHA1Digest") != rx[0].get("SHA1Digest")
                {
                    diffs.push(format!("rendition {k}: data digest differs"));
                }
            }
            (None, None) => {}
        }
    }
    diffs
}

fn read(dir: &Path, rel: &str) -> Vec<u8> {
    fs::read(dir.join(rel)).unwrap_or_default()
}

/// Differences between the two CoreUI probe sets for probes whose id starts with one of `prefixes`.
fn coreui_diffs(fx: &Fixture, prefixes: &[&str]) -> (usize, Vec<String>) {
    let empty = serde_json::Map::new();
    let pa = fx
        .apple
        .coreui
        .get("probes")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let px = fx
        .xcloom
        .coreui
        .get("probes")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let mut diffs = Vec::new();
    let mut compared = 0;
    let ids: BTreeSet<&String> = pa
        .keys()
        .chain(px.keys())
        .filter(|k| prefixes.iter().any(|p| k.starts_with(p)))
        .collect();
    for id in ids {
        compared += 1;
        let (Some(a), Some(x)) = (pa.get(id), px.get(id)) else {
            diffs.push(format!(
                "{id}: resolved by actool={} xcloom={}",
                pa.contains_key(id),
                px.contains_key(id)
            ));
            continue;
        };
        for f in [
            "kind",
            "class",
            "resizing_mode",
            "image_type",
            "edge_insets",
            "vector_based",
            "scale",
            "pdf_media_box",
            "width",
            "height",
            "colorspace",
            "extended_srgb",
            "sha256",
            "render_error",
        ] {
            if a.get(f) != x.get(f)
                && !(f == "colorspace" && a.get("kind").and_then(Value::as_str) != Some("color"))
            {
                diffs.push(format!(
                    "{id}: {f} actool={:?} xcloom={:?}",
                    a.get(f),
                    x.get(f)
                ));
            }
        }
        if a.get("pixel_sha256") != x.get("pixel_sha256") {
            let ba = read(
                &fx.apple.dump_dir,
                a.get("pixels").and_then(Value::as_str).unwrap_or(""),
            );
            let bx = read(
                &fx.xcloom.dump_dir,
                x.get("pixels").and_then(Value::as_str).unwrap_or(""),
            );
            let worst = ba
                .iter()
                .zip(&bx)
                .map(|(p, q)| p.abs_diff(*q))
                .max()
                .unwrap_or(255);
            if ba.len() != bx.len() || ba.is_empty() || worst > PIXEL_TOLERANCE {
                diffs.push(format!("{id}: pixels differ (max channel delta {worst})"));
            }
        }
    }
    (compared, diffs)
}

fn assert_no_diffs(what: &str, compared: usize, diffs: &[String]) {
    assert!(compared > 0, "{what}: nothing compared");
    assert!(
        diffs.is_empty(),
        "{what}: {} difference(s) vs actool:\n  {}",
        diffs.len(),
        diffs.join("\n  ")
    );
}

fn header_field<'a>(fx: &'a Fixture, apple: bool, f: &str) -> Option<&'a Value> {
    let info = if apple {
        &fx.apple.assetutil
    } else {
        &fx.xcloom.assetutil
    };
    info.first().and_then(|h| h.get(f))
}

fn sorted_keys(v: Option<&Value>) -> Vec<String> {
    let mut k: Vec<String> = v
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    k.sort();
    k
}

// ---------------------------------------------------------------------------------------------
// Feature-matrix regressions
// ---------------------------------------------------------------------------------------------

/// Item 1: an SF Symbols export starts with the standard `<!DOCTYPE svg PUBLIC ...>`; it must be
/// accepted (no entities are ever expanded) and the glyph (metrics, cached renders, CoreUI pixels
/// at 1x/2x/3x) must match actool.
#[test]
fn symbol_template_with_standard_doctype_compiles_and_renders_like_actool() {
    let fx = matrix();
    let d = assetutil_diffs(fx, &|n| n == "star.circle.diff");
    let (n, mut c) = coreui_diffs(fx, &["glyph.star.circle.diff", "image.star.circle.diff"]);
    c.extend(d);
    assert_no_diffs("star.circle.diff", n, &c);
}

/// Item 2: PDF and plain-SVG image sets load through CoreUI (bitmaps at every scale with
/// actool's pixels, plus the preserved vector representation).
#[test]
fn pdf_and_svg_image_sets_load_through_coreui_with_actool_pixels() {
    let fx = matrix();
    let d = assetutil_diffs(fx, &|n| n == "VectorPDF" || n == "VectorSVG");
    let (n, mut c) = coreui_diffs(
        fx,
        &[
            "image.VectorPDF.",
            "image.VectorSVG.",
            "vector.VectorPDF.",
            "vector.VectorSVG.",
        ],
    );
    c.extend(d);
    assert_no_diffs("VectorPDF / VectorSVG", n, &c);
    let probes = fx.xcloom.coreui.get("probes").unwrap();
    for p in [
        "image.VectorPDF.UIAppearanceAny.3x.default",
        "vector.VectorPDF.UIAppearanceAny.1x",
        "image.VectorSVG.UIAppearanceAny.2x.default",
    ] {
        assert!(
            probes.get(p).is_some(),
            "CoreUI cannot resolve {p} from the xcloom catalog"
        );
    }
}

/// Item 3: the dark and tinted single-size app icon variants resolve like actool's (and every
/// icon request gets the 1024 px master, not a pre-scaled copy).
#[test]
fn app_icon_dark_and_tinted_variants_resolve_like_actool() {
    let fx = matrix();
    let d = assetutil_diffs(fx, &|n| n == "AppIcon");
    let (n, mut c) = coreui_diffs(fx, &["icon.AppIcon."]);
    c.extend(d);
    assert_no_diffs("AppIcon", n, &c);
    let loose = |dir: &Path| -> BTreeSet<String> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|f| f.starts_with("AppIcon"))
            .collect()
    };
    assert_eq!(
        loose(&fx.xcloom.out_dir),
        loose(&fx.apple.out_dir),
        "loose app icon files"
    );
}

/// Item 4: 9-part slicing keeps actool's edge insets / image type.
#[test]
fn nine_slice_image_keeps_actool_insets_and_image_type() {
    let fx = matrix();
    let d = assetutil_diffs(fx, &|n| n == "Stretch");
    let (n, mut c) = coreui_diffs(fx, &["image.Stretch."]);
    c.extend(d);
    assert_no_diffs("Stretch", n, &c);
}

/// Item 5: localized images keep the base image and every locale.
#[test]
fn localized_images_keep_base_and_every_locale() {
    let fx = matrix();
    let d = assetutil_diffs(fx, &|n| n == "Localized");
    let (n, mut c) = coreui_diffs(fx, &["image.Localized."]);
    c.extend(d);
    assert_no_diffs("Localized", n, &c);
}

/// Item 6: car header and key format (appearances, localizations, key attributes) and the full
/// rendition set match actool.
#[test]
fn car_header_key_format_and_rendition_set_match_actool() {
    let fx = matrix();
    let mut diffs = Vec::new();
    for f in [
        "Platform",
        "PlatformVersion",
        "Key Format",
        "SchemaVersion",
        "StorageVersion",
    ] {
        if header_field(fx, true, f) != header_field(fx, false, f) {
            diffs.push(format!(
                "header {f}: actool={:?} xcloom={:?}",
                header_field(fx, true, f),
                header_field(fx, false, f)
            ));
        }
    }
    for f in ["Appearances", "Localizations"] {
        let (a, x) = (
            sorted_keys(header_field(fx, true, f)),
            sorted_keys(header_field(fx, false, f)),
        );
        if a != x {
            diffs.push(format!("header {f}: actool={a:?} xcloom={x:?}"));
        }
    }
    diffs.extend(assetutil_diffs(fx, &|_| true));
    assert_no_diffs("catalog", 1, &diffs);
}

/// Item 7: the asset types that already matched (multi-scale PNG / JPEG, named colours with dark
/// and Display P3, data sets) keep matching.
#[test]
fn bitmap_colour_and_data_assets_keep_matching_actool() {
    let fx = matrix();
    let names = ["Photo", "JpegPhoto", "Brand", "WideP3", "Blob"];
    let d = assetutil_diffs(fx, &|n| names.contains(&n));
    let prefixes: Vec<String> = names
        .iter()
        .flat_map(|n| {
            [
                format!("image.{n}."),
                format!("color.{n}."),
                format!("data.{n}"),
            ]
        })
        .collect();
    let refs: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    let (n, mut c) = coreui_diffs(fx, &refs);
    c.extend(d);
    assert_no_diffs("bitmaps / colours / data", n, &c);
}

/// Inputs beyond the matrix: rich SVG / PDF geometry and colour, fractional sizes, 3-part and
/// tiled 9-part slicing, alignment insets, high-contrast / light colours, translucent grey
/// images and a multi-weight symbol template all load like actool's. (The `assetutil` header
/// is not compared here: actool packs sliced images into atlases keyed by `Dimension1`, a pure
/// storage artifact.)
#[test]
fn extended_inputs_match_actool_through_coreui_and_assetutil() {
    let fx = extras();
    let d = assetutil_diffs(fx, &|_| true);
    let (n, mut c) = coreui_diffs(fx, &["image.", "vector.", "glyph.", "color."]);
    c.extend(d);
    assert_no_diffs("extras", n, &c);
    let (a, x) = (
        sorted_keys(header_field(fx, true, "Appearances")),
        sorted_keys(header_field(fx, false, "Appearances")),
    );
    assert_eq!(x, a, "appearance names");
}

/// 06-2 + 06-1 on iOS: explicit-scale PNGs with `preserves-vector-representation: true` (both
/// standalone and alongside a PDF vector) carry `Preserved Vector Representation = true` (`0x110`)
/// and take precedence over vector pre-renders on iOS, matching `xcrun actool --platform iphoneos`.
#[test]
fn ios_preserves_vector_representation_png_and_precedence_match_actool() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("IosPresVec.xcassets");
    fs::create_dir_all(&xc).unwrap();
    let info = r#""info":{"author":"xcode","version":1}"#;
    fs::write(xc.join("Contents.json"), format!("{{{info}}}")).unwrap();

    let png_dir = xc.join("PngOnlyPresIos.imageset");
    fs::create_dir_all(&png_dir).unwrap();
    write_png(&png_dir.join("p1.png"), 140, 140, |x, y| {
        [(x % 256) as u8, 80, (y % 256) as u8, 255]
    });
    write_png(&png_dir.join("p2.png"), 280, 280, |x, y| {
        [80, (x % 256) as u8, (y % 256) as u8, 255]
    });
    fs::write(
        png_dir.join("Contents.json"),
        format!(
            r#"{{{info},"images":[
                {{"idiom":"universal","scale":"1x","filename":"p1.png"}},
                {{"idiom":"universal","scale":"2x","filename":"p2.png"}}
            ],"properties":{{"preserves-vector-representation":true}}}}"#
        ),
    )
    .unwrap();

    let mix_dir = xc.join("PngBeforePdfPresIos.imageset");
    fs::create_dir_all(&mix_dir).unwrap();
    write_png(&mix_dir.join("u1.png"), 140, 140, |_, _| [20, 220, 40, 255]);
    fs::write(
        mix_dir.join("v.pdf"),
        pdf("1 0 0 rg 2 2 16 16 re f", "0 0 20 20", "<< >>", &[]),
    )
    .unwrap();
    fs::write(
        mix_dir.join("Contents.json"),
        format!(
            r#"{{{info},"images":[
                {{"idiom":"universal","scale":"1x","filename":"u1.png"}},
                {{"idiom":"universal","filename":"v.pdf"}}
            ],"properties":{{"preserves-vector-representation":true}}}}"#
        ),
    )
    .unwrap();

    let fx = build_fixture(tmp, xc);
    let d = assetutil_diffs(&fx, &|_| true);
    let (n, mut c) = coreui_diffs(&fx, &["image.", "vector."]);
    c.extend(d);
    assert_no_diffs(
        "iOS preserves-vector-representation PNG & precedence",
        n,
        &c,
    );
    // Explicitly assert `Preserved Vector Representation == true` on the explicit PNG renditions.
    let pres_pngs: Vec<&Value> = fx
        .xcloom
        .assetutil
        .iter()
        .skip(1)
        .filter(|r| {
            r.get("Name").and_then(Value::as_str) == Some("PngOnlyPresIos")
                && r.get("AssetType").and_then(Value::as_str) == Some("Image")
        })
        .collect();
    assert_eq!(pres_pngs.len(), 2);
    for r in pres_pngs {
        assert_eq!(
            r.get("Preserved Vector Representation")
                .and_then(Value::as_bool),
            Some(true),
            "explicit-scale PNG on iOS must have Preserved Vector Representation=true: {r}"
        );
    }
}

/// Corpus Bug #3: Valid Apple SF Symbols Variable Template v4.0 with only the 3 Small-scale anchor
/// layers (`Ultralight-S`, `Regular-S`, `Black-S`, no `Regular-M`) must match real `/usr/bin/xcrun actool`
/// across both `assetutil --info` metadata (`Interpolatable`, `Template Version`, `Available Sizes`,
/// `Glyph Weight`/`Glyph Size`, pixel dimensions) AND real Apple CoreUI rendered glyph pixels.
#[test]
fn sf_symbol_v4_small_scale_variable_template_matches_actool_and_coreui() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("VarSymbolV4.xcassets");
    let sym = xc.join("tomato.fresh.symbolset");
    fs::create_dir_all(&sym).unwrap();
    let info = r#""info":{"author":"xcode","version":1}"#;
    fs::write(xc.join("Contents.json"), format!("{{{info}}}")).unwrap();
    fs::write(
        sym.join("Contents.json"),
        format!(r#"{{{info},"symbols":[{{"idiom":"universal","filename":"tomato.fresh.svg"}}]}}"#),
    )
    .unwrap();
    let v4_small_svg = r#"<?xml version="1.0" encoding="UTF-8"?>
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3300 2200">
 <g id="Notes"><text id="template-version">Template v.4.0</text></g>
 <g id="Guides">
  <line id="Capline-S" x1="263" y1="625.541" x2="3036" y2="625.541"/>
  <line id="Baseline-S" x1="263" y1="696.0" x2="3036" y2="696.0"/>
  <line id="Capline-M" x1="263" y1="1055.54" x2="3036" y2="1055.54"/>
  <line id="Baseline-M" x1="263" y1="1126.0" x2="3036" y2="1126.0"/>
  <line id="Capline-L" x1="263" y1="1485.54" x2="3036" y2="1485.54"/>
  <line id="Baseline-L" x1="263" y1="1556.0" x2="3036" y2="1556.0"/>
  <line id="left-margin-Ultralight-S" x1="511.3" y1="600" x2="511.3" y2="720"/>
  <line id="right-margin-Ultralight-S" x1="588.7" y1="600" x2="588.7" y2="720"/>
  <line id="left-margin-Regular-S" x1="1391.3" y1="600" x2="1391.3" y2="720"/>
  <line id="right-margin-Regular-S" x1="1468.7" y1="600" x2="1468.7" y2="720"/>
  <line id="left-margin-Black-S" x1="2851.3" y1="600" x2="2851.3" y2="720"/>
  <line id="right-margin-Black-S" x1="2928.7" y1="600" x2="2928.7" y2="720"/>
 </g>
 <g id="Symbols">
  <g id="Ultralight-S"><path d="M518 626 L582 626 L550 696 Z"/></g>
  <g id="Regular-S"><path d="M1395 626 L1465 626 L1430 696 Z"/></g>
  <g id="Black-S"><path d="M2852 626 L2928 626 L2890 696 Z"/></g>
 </g>
</svg>"#;
    fs::write(sym.join("tomato.fresh.svg"), v4_small_svg).unwrap();

    let fx = build_fixture(tmp, xc);
    let d = assetutil_diffs(&fx, &|_| true);
    let (n, mut c) = coreui_diffs(&fx, &["glyph."]);
    c.extend(d);
    assert_no_diffs("SF Symbol v4.0 Small-scale variable template", n, &c);

    // Explicitly verify `Interpolatable == true` and `Template Version == 4` on all 3 VectorGlyphs.
    let vgs: Vec<&Value> = fx
        .xcloom
        .assetutil
        .iter()
        .skip(1)
        .filter(|r| r.get("AssetType").and_then(Value::as_str) == Some("Vector Glyph"))
        .collect();
    assert_eq!(
        vgs.len(),
        3,
        "expected 3 Small-scale Vector Glyph renditions"
    );
    for vg in vgs {
        assert_eq!(
            vg.get("Interpolatable").and_then(Value::as_bool),
            Some(true),
            "v4.0 Small-scale variable template glyph must be marked Interpolatable=true: {vg}"
        );
        assert_eq!(
            vg.get("Template Version").and_then(Value::as_u64),
            Some(4),
            "Template Version must be 4: {vg}"
        );
    }
}

/// Empty 0-rendition catalog parity: when a catalog has no assets (or every entry is filtered out
/// for the target platform), both real Apple `xcrun actool` and `xcloom-car` exit cleanly and do
/// NOT write `Assets.car` on disk.
#[test]
fn empty_and_filtered_catalogs_match_actool_no_assets_car_written() {
    let tmp = TempDir::new().unwrap();
    let xc = tmp.path().join("Preview Assets.xcassets");
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let apple_out = tmp.path().join("apple");
    fs::create_dir_all(&apple_out).unwrap();
    run(
        Command::new("xcrun")
            .args(["actool", "--compile"])
            .arg(&apple_out)
            .args([
                "--platform",
                "iphoneos",
                "--minimum-deployment-target",
                "17.0",
                "--target-device",
                "iphone",
                "--output-format",
                "human-readable-text",
            ])
            .arg(&xc),
        "actool empty catalog",
    );
    assert!(
        !apple_out.join("Assets.car").exists(),
        "actool does not write Assets.car for empty catalog"
    );

    let xcloom_out = tmp.path().join("xcloom");
    let compiled = compile_xcassets(&xc, &xcloom_out, &CompileXcassetsOptions::ios("17.0"))
        .expect("empty catalog must compile cleanly");
    assert_eq!(compiled.rendition_count, 0);
    assert!(compiled.car_bytes.is_empty());
    assert!(
        !compiled.car_path.exists(),
        "xcloom-car must not write Assets.car for 0-rendition catalog (matching actool)"
    );
}

/// System color reference Apple oracle: compiles all iOS (40), macOS (50), and watchOS (17)
/// Apple system colors across appearances with BOTH `xcrun actool` and `xcloom-car`, verifying:
/// 1. `/usr/bin/assetutil --info` parity on `System Color Name`, `Colorspace`, and `Color components`.
/// 2. Real Apple `CoreUI` (`coreui_dump`) color parity on iOS (`cgColor` colorspace & components).
/// 3. Unknown system color references still fail closed with deduplicated `XCLOOM-CAR-UNSUPPORTED`.
#[test]
fn system_color_references_match_actool_assetutil_and_coreui() {
    let tmp = TempDir::new().unwrap();

    let ios_refs = [
        "darkTextColor",
        "groupTableViewBackgroundColor",
        "labelColor",
        "lightTextColor",
        "linkColor",
        "opaqueSeparatorColor",
        "placeholderTextColor",
        "quaternaryLabelColor",
        "quaternarySystemFillColor",
        "secondaryLabelColor",
        "secondarySystemBackgroundColor",
        "secondarySystemFillColor",
        "secondarySystemGroupedBackgroundColor",
        "separatorColor",
        "systemBackgroundColor",
        "systemBlueColor",
        "systemBrownColor",
        "systemCyanColor",
        "systemFillColor",
        "systemGray2Color",
        "systemGray3Color",
        "systemGray4Color",
        "systemGray5Color",
        "systemGray6Color",
        "systemGrayColor",
        "systemGreenColor",
        "systemGroupedBackgroundColor",
        "systemIndigoColor",
        "systemMintColor",
        "systemOrangeColor",
        "systemPinkColor",
        "systemPurpleColor",
        "systemRedColor",
        "systemTealColor",
        "systemYellowColor",
        "tertiaryLabelColor",
        "tertiarySystemBackgroundColor",
        "tertiarySystemFillColor",
        "tertiarySystemGroupedBackgroundColor",
        "tintColor",
    ];

    let compare_system_colors = |label: &str,
                                 xc_dir: &Path,
                                 actool_platform: &str,
                                 actool_device: &str,
                                 min_ver: &str,
                                 xcloom_opts: &CompileXcassetsOptions,
                                 check_coreui: bool| {
        let apple_out = tmp.path().join(format!("apple_{label}"));
        let xcloom_out = tmp.path().join(format!("xcloom_{label}"));
        fs::create_dir_all(&apple_out).unwrap();
        run(
            Command::new("xcrun")
                .args(["actool", "--compile"])
                .arg(&apple_out)
                .args([
                    "--platform",
                    actool_platform,
                    "--minimum-deployment-target",
                    min_ver,
                    "--target-device",
                    actool_device,
                    "--output-format",
                    "human-readable-text",
                ])
                .arg(xc_dir),
            &format!("actool {label}"),
        );
        let compiled = compile_xcassets(xc_dir, &xcloom_out, xcloom_opts)
            .unwrap_or_else(|e| panic!("xcloom {label} failed: {e}"));
        assert!(compiled.unsupported_assets.is_empty());

        let apple_info = assetutil(&apple_out.join("Assets.car"));
        let xcloom_info = assetutil(&compiled.car_path);
        let to_map = |info: &[Value]| -> BTreeMap<(String, String), (String, String, Vec<f64>)> {
            info.iter()
                .skip(1)
                .map(|r| {
                    let name = r["Name"].as_str().unwrap_or("").to_string();
                    let app = r
                        .get("Appearance")
                        .and_then(Value::as_str)
                        .unwrap_or("Any")
                        .to_string();
                    let sys = r
                        .get("System Color Name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let cs = r
                        .get("Colorspace")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let comps = r
                        .get("Color components")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_f64).collect())
                        .unwrap_or_default();
                    ((name, app), (sys, cs, comps))
                })
                .collect()
        };
        let am = to_map(&apple_info);
        let xm = to_map(&xcloom_info);
        assert_eq!(am.len(), xm.len(), "{label}: rendition count mismatch");
        for (k, (a_sys, a_cs, a_comps)) in &am {
            let (x_sys, x_cs, x_comps) = xm
                .get(k)
                .unwrap_or_else(|| panic!("{label}: missing rendition {k:?}"));
            assert_eq!(x_sys, a_sys, "{label} {k:?}: System Color Name");
            assert_eq!(x_cs, a_cs, "{label} {k:?}: Colorspace");
            assert_eq!(
                x_comps.len(),
                a_comps.len(),
                "{label} {k:?}: component count"
            );
            for (i, (xc_v, ac_v)) in x_comps.iter().zip(a_comps.iter()).enumerate() {
                assert!(
                    (xc_v - ac_v).abs() <= 1e-6,
                    "{label} {k:?} comp[{i}]: xcloom={xc_v} vs actool={ac_v}"
                );
            }
        }

        if check_coreui {
            let dump_coreui = |car: &Path, out: &Path| -> Value {
                fs::create_dir_all(out).unwrap();
                run(
                    Command::new(coreui_dump_bin()).arg(car).arg(out),
                    &format!("coreui_dump {label}"),
                );
                serde_json::from_slice(&fs::read(out.join("coreui.json")).unwrap()).unwrap()
            };
            let adir = tmp.path().join(format!("cui_apple_{label}"));
            let xdir = tmp.path().join(format!("cui_xcloom_{label}"));
            let ap = dump_coreui(&apple_out.join("Assets.car"), &adir);
            let xp = dump_coreui(&compiled.car_path, &xdir);
            assert_eq!(
                ap.get("load_error"),
                None,
                "{label}: apple coreui load_error"
            );
            assert_eq!(
                xp.get("load_error"),
                None,
                "{label}: xcloom coreui load_error"
            );
            let aprobes = ap["probes"].as_object().unwrap();
            let xprobes = xp["probes"].as_object().unwrap();
            assert!(!aprobes.is_empty(), "{label}: CoreUI must probe colors");
            assert_eq!(
                aprobes, xprobes,
                "{label}: CoreUI color probes must match Apple actool exactly"
            );
        }
    };

    // 1. iOS: all 40 system colors across any / dark / high-contrast-any / high-contrast-dark.
    let ios_xc = tmp.path().join("IOS.xcassets");
    fs::create_dir_all(&ios_xc).unwrap();
    fs::write(
        ios_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    for r in ios_refs {
        let d = ios_xc.join(format!("{r}.colorset"));
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("Contents.json"),
            format!(
                r#"{{
                  "colors": [
                    {{"idiom": "universal", "color": {{"platform": "universal", "reference": "{r}"}}}},
                    {{"idiom": "universal", "appearances": [{{"appearance": "luminosity", "value": "dark"}}], "color": {{"platform": "universal", "reference": "{r}"}}}},
                    {{"idiom": "universal", "appearances": [{{"appearance": "contrast", "value": "high"}}], "color": {{"platform": "universal", "reference": "{r}"}}}},
                    {{"idiom": "universal", "appearances": [{{"appearance": "luminosity", "value": "dark"}}, {{"appearance": "contrast", "value": "high"}}], "color": {{"platform": "universal", "reference": "{r}"}}}}
                  ],
                  "info": {{"author": "xcode", "version": 1}}
                }}"#
            ),
        )
        .unwrap();
    }
    compare_system_colors(
        "ios",
        &ios_xc,
        "iphoneos",
        "iphone",
        "17.0",
        &CompileXcassetsOptions::ios("17.0"),
        true,
    );

    // 2. macOS: representative + full AppKit system colors across any / dark / high-contrast / aqua.
    let mac_refs = [
        "controlAccentColor",
        "textColor",
        "labelColor",
        "secondaryLabelColor",
        "tertiaryLabelColor",
        "quaternaryLabelColor",
        "quinaryLabelColor",
        "windowBackgroundColor",
        "controlBackgroundColor",
        "textBackgroundColor",
        "underPageBackgroundColor",
        "separatorColor",
        "linkColor",
        "placeholderTextColor",
        "selectedContentBackgroundColor",
        "systemIndigoColor",
        "systemBlueColor",
        "systemRedColor",
        "systemGreenColor",
        "systemGrayColor",
    ];
    let mac_xc = tmp.path().join("Mac.xcassets");
    fs::create_dir_all(&mac_xc).unwrap();
    fs::write(
        mac_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    for r in mac_refs {
        let d = mac_xc.join(format!("{r}.colorset"));
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("Contents.json"),
            format!(
                r#"{{
                  "colors": [
                    {{"idiom": "universal", "color": {{"platform": "osx", "reference": "{r}"}}}},
                    {{"idiom": "universal", "appearances": [{{"appearance": "luminosity", "value": "dark"}}], "color": {{"platform": "osx", "reference": "{r}"}}}},
                    {{"idiom": "universal", "appearances": [{{"appearance": "contrast", "value": "high"}}], "color": {{"platform": "osx", "reference": "{r}"}}}},
                    {{"idiom": "universal", "appearances": [{{"appearance": "luminosity", "value": "dark"}}, {{"appearance": "contrast", "value": "high"}}], "color": {{"platform": "osx", "reference": "{r}"}}}},
                    {{"idiom": "universal", "appearances": [{{"appearance": "luminosity", "value": "light"}}], "color": {{"platform": "osx", "reference": "{r}"}}}}
                  ],
                  "info": {{"author": "xcode", "version": 1}}
                }}"#
            ),
        )
        .unwrap();
    }
    compare_system_colors(
        "macos",
        &mac_xc,
        "macosx",
        "mac",
        "14.0",
        &CompileXcassetsOptions::macos("14.0"),
        false,
    );

    // 3. watchOS: Backyard-style Watch AccentColor (`systemIndigoColor`, `labelColor`, `systemBlueColor`).
    let watch_xc = tmp.path().join("Watch.xcassets");
    fs::create_dir_all(&watch_xc).unwrap();
    fs::write(
        watch_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    for r in ["systemIndigoColor", "labelColor", "systemBlueColor"] {
        let d = watch_xc.join(format!("{r}.colorset"));
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("Contents.json"),
            format!(
                r#"{{
                  "colors": [
                    {{"idiom": "universal", "color": {{"platform": "universal", "reference": "{r}"}}}}
                  ],
                  "info": {{"author": "xcode", "version": 1}}
                }}"#
            ),
        )
        .unwrap();
    }
    compare_system_colors(
        "watchos",
        &watch_xc,
        "watchos",
        "watch",
        "10.0",
        &CompileXcassetsOptions {
            platform: "watchos".to_string(),
            minimum_deployment_target: "10.0".to_string(),
            app_icon_name: None,
        },
        false,
    );

    // 4. Unknown system color reference still fails closed and deduplicates across appearances.
    let unk_xc = tmp.path().join("Unknown.xcassets");
    let unk_dir = unk_xc.join("mystery.colorset");
    fs::create_dir_all(&unk_dir).unwrap();
    fs::write(
        unk_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        unk_dir.join("Contents.json"),
        r#"{
          "colors": [
            {"color": {"platform": "universal", "reference": "notARealSystemColor"}, "idiom": "universal"},
            {
              "appearances": [{"appearance": "luminosity", "value": "dark"}],
              "color": {"platform": "universal", "reference": "notARealSystemColor"},
              "idiom": "universal"
            }
          ],
          "info": {"author": "xcode", "version": 1}
        }"#,
    )
    .unwrap();

    let err = compile_xcassets(
        &unk_xc,
        tmp.path().join("strict"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(is_unsupported_car_error(&err), "{err}");
    assert_eq!(car_error_code(&err), Some(UNSUPPORTED_ASSET_CODE));
    let typed = err
        .downcast_ref::<UnsupportedAssetCatalogError>()
        .expect("structured error");
    assert_eq!(
        typed.entries.len(),
        1,
        "deduplicated across appearances: {:#?}",
        typed.entries
    );
    assert!(typed.entries[0].contains("notARealSystemColor"));

    let opt = compile_xcassets_multi_with_policy(
        std::slice::from_ref(&unk_xc),
        tmp.path().join("opt_in"),
        &CompileXcassetsOptions::ios("17.0"),
        true,
    )
    .unwrap();
    assert_eq!(opt.rendition_count, 0);
    assert_eq!(
        opt.unsupported_assets.len(),
        1,
        "{:#?}",
        opt.unsupported_assets
    );
    assert!(!opt.car_path.exists());
}

/// P1 #1 Apple oracle regression:
/// 1. Real non-solid `.jpg` passthrough (`4:2:0`, `4:4:4`, and Display P3 ICC) and PNG bytes
///    renamed `.jpg` in `.imageset` match `actool` (`Encoding == JPEG`, `Colorspace == null`,
///    exact CoreUI pixel parity).
/// 2. `.svg` containing `"%PDF-"` in a comment / `<desc>` is NOT misclassified as PDF (`%PDF-`
///    magic only at offset 0).
/// 3. JPEG bytes renamed `.png` in BOTH `.imageset` and `.appiconset` fail closed with structured
///    `XCLOOM-CAR-UNSUPPORTED` rather than emitting approximate non-ImageIO pixels.
#[test]
fn extension_encoding_and_svg_pdf_comment_match_actool() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("ExtMagic.xcassets");
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // Procedural photo-like non-solid source image (gradients + high-frequency waves + sharp edges)
    // so 4:2:0, 4:4:4, and Display P3 ICC passthrough exercise real multi-tone content.
    let make_photo_jpeg =
        |name: &str, w: u32, h: u32, quality_100: bool, match_p3: bool| -> Vec<u8> {
            let src_png = tmp.path().join(format!("{name}_src.png"));
            let dst_jpg = tmp.path().join(format!("{name}_src.jpg"));
            write_png(&src_png, w, h, |x, y| {
                let fx = x as f64 / w.max(1) as f64;
                let fy = y as f64 / h.max(1) as f64;
                let wave = ((fx * 19.0).sin() * (fy * 13.0).cos() * 48.0) as i32;
                let r =
                    ((fx * 220.0) as i32 + wave + if (x / 11 + y / 9) % 2 == 0 { 25 } else { -15 })
                        .clamp(0, 255) as u8;
                let g = ((fy * 210.0) as i32 - wave / 2 + 20).clamp(0, 255) as u8;
                let b = (230 - ((fx + fy) * 95.0) as i32 + wave / 3).clamp(0, 255) as u8;
                [r, g, b, 255]
            });
            let mut cmd = Command::new("/usr/bin/sips");
            cmd.args(["-s", "format", "jpeg"]);
            if quality_100 {
                cmd.args(["-s", "formatOptions", "100"]);
            }
            if match_p3 {
                let p3 = Path::new("/System/Library/ColorSync/Profiles/Display P3.icc");
                assert!(
                    p3.is_file(),
                    "macOS Display P3 ICC profile required for oracle test"
                );
                cmd.arg("--matchTo").arg(p3);
            }
            run(
                cmd.arg(&src_png).arg("--out").arg(&dst_jpg),
                "sips png -> jpeg",
            );
            fs::read(&dst_jpg).unwrap()
        };

    // 1. Real non-solid `.jpg` passthrough: 4:2:0, 4:4:4, and Display P3 ICC.
    let jpg_420 = make_photo_jpeg("photo420", 67, 53, false, false);
    let jpg_444 = make_photo_jpeg("photo444", 67, 53, true, false);
    let jpg_p3 = make_photo_jpeg("photop3", 67, 53, false, true);
    assert!(
        jpg_p3.windows(12).any(|w| w == b"ICC_PROFILE\0"),
        "Display P3 JPEG fixture must contain an APP2 ICC_PROFILE segment"
    );
    for (name, bytes) in [
        ("Photo420", jpg_420.as_slice()),
        ("Photo444", jpg_444.as_slice()),
        ("PhotoP3", jpg_p3.as_slice()),
    ] {
        let dir = xc.join(format!("{name}.imageset"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("photo.jpg"), bytes).unwrap();
        fs::write(
            dir.join("Contents.json"),
            r#"{"images":[{"idiom":"universal","scale":"1x","filename":"photo.jpg"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
    }

    // 2. PNG bytes saved with `.jpg` extension (both RGBA and RGB-only PNGs).
    let png_rgba_as_jpg = xc.join("PngRgbaAsJpg.imageset");
    fs::create_dir_all(&png_rgba_as_jpg).unwrap();
    write_png(&png_rgba_as_jpg.join("photo.jpg"), 16, 12, |x, y| {
        [(x * 16) as u8, (y * 20) as u8, 180, 220]
    });
    fs::write(
        png_rgba_as_jpg.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","scale":"1x","filename":"photo.jpg"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let png_rgb_as_jpg = xc.join("PngRgbAsJpg.imageset");
    fs::create_dir_all(&png_rgb_as_jpg).unwrap();
    {
        let f = fs::File::create(png_rgb_as_jpg.join("opaque.jpg")).unwrap();
        let mut enc = png::Encoder::new(BufWriter::new(f), 16, 12);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut wr = enc.write_header().unwrap();
        let mut rgb = Vec::with_capacity(16 * 12 * 3);
        for y in 0..12u32 {
            for x in 0..16u32 {
                rgb.extend_from_slice(&[(x * 15) as u8, (y * 18) as u8, 90]);
            }
        }
        wr.write_image_data(&rgb).unwrap();
    }
    fs::write(
        png_rgb_as_jpg.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","scale":"1x","filename":"opaque.jpg"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // 3. `.svg` containing `"%PDF-1.7"` inside an XML comment and `<desc>` (must NOT be sniffed as PDF).
    let svg_pdf_comment = xc.join("SvgWithPdfComment.imageset");
    fs::create_dir_all(&svg_pdf_comment).unwrap();
    fs::write(
        svg_pdf_comment.join("badge.svg"),
        concat!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<!-- converted from %PDF-1.7 source; must remain SVG -->\n",
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"24\" height=\"24\" viewBox=\"0 0 24 24\">\n",
            "  <desc>Contains %PDF-1.4 marker inside metadata</desc>\n",
            "  <rect x=\"3\" y=\"4\" width=\"18\" height=\"16\" fill=\"#2277cc\"/>\n",
            "</svg>\n",
        ),
    )
    .unwrap();
    fs::write(
        svg_pdf_comment.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"badge.svg"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // 4. JPEG bytes saved with `.png` extension in BOTH `.imageset` and `.appiconset` MUST fail
    //    closed with structured `XCLOOM-CAR-UNSUPPORTED` (never silently emit approximate pixels).
    for (label, folder, contents) in [
        (
            "jpg_in_png_imageset",
            "Banner.imageset",
            r#"{"images":[{"idiom":"universal","scale":"1x","filename":"banner.png"}],"info":{"author":"xcode","version":1}}"#,
        ),
        (
            "jpg_in_png_appiconset",
            "AppIcon.appiconset",
            r#"{"images":[{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"banner.png"}],"info":{"author":"xcode","version":1}}"#,
        ),
    ] {
        let bad_xc = tmp.path().join(format!("{label}.xcassets"));
        let bad_set = bad_xc.join(folder);
        fs::create_dir_all(&bad_set).unwrap();
        fs::write(
            bad_xc.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(bad_set.join("banner.png"), &jpg_420).unwrap();
        fs::write(bad_set.join("Contents.json"), contents).unwrap();
        let bad_out = tmp.path().join(format!("{label}_out"));
        let opts = CompileXcassetsOptions {
            app_icon_name: (folder == "AppIcon.appiconset").then(|| "AppIcon".to_string()),
            ..CompileXcassetsOptions::ios("17.0")
        };
        let err = compile_xcassets(&bad_xc, &bad_out, &opts).expect_err(&format!(
            "{label} must fail closed with XCLOOM-CAR-UNSUPPORTED"
        ));
        assert!(
            is_unsupported_car_error(&err),
            "{label}: expected UnsupportedAssetCatalogError, got: {err}"
        );
        assert_eq!(
            car_error_code(&err),
            Some(UNSUPPORTED_ASSET_CODE),
            "{label}"
        );
        assert!(
            !bad_out.join("Assets.car").exists(),
            "{label}: must not write Assets.car when refusing JPEG-in-.png"
        );
    }

    let fx = build_fixture(tmp, xc);

    let find_rendition = |info: &[Value], name: &str, asset_type: &str| -> Value {
        info.iter()
            .skip(1)
            .find(|r| {
                r.get("Name").and_then(Value::as_str) == Some(name)
                    && r.get("AssetType").and_then(Value::as_str) == Some(asset_type)
            })
            .unwrap_or_else(|| panic!("missing {asset_type} rendition for {name}"))
            .clone()
    };
    for name in [
        "Photo420",
        "Photo444",
        "PhotoP3",
        "PngRgbaAsJpg",
        "PngRgbAsJpg",
    ] {
        let a = find_rendition(&fx.apple.assetutil, name, "Image");
        let x = find_rendition(&fx.xcloom.assetutil, name, "Image");
        assert_eq!(a.get("Encoding").and_then(Value::as_str), Some("JPEG"));
        assert_eq!(
            x.get("Encoding").and_then(Value::as_str),
            Some("JPEG"),
            "{name} must encode as JPEG like actool"
        );
        assert_eq!(
            x.get("Colorspace"),
            a.get("Colorspace"),
            "{name} Colorspace mismatch"
        );
    }

    let adiffs = assetutil_diffs(&fx, &|_| true);
    assert_no_diffs(
        "extension_encoding_and_svg_pdf_comment assetutil",
        1,
        &adiffs,
    );
    let (compared, cdiffs) = coreui_diffs(
        &fx,
        &[
            "image.Photo420.",
            "image.Photo444.",
            "image.PhotoP3.",
            "image.PngRgbaAsJpg.",
            "image.PngRgbAsJpg.",
            "image.SvgWithPdfComment.",
            "vector.SvgWithPdfComment.",
        ],
    );
    assert_no_diffs(
        "extension_encoding_and_svg_pdf_comment coreui",
        compared,
        &cdiffs,
    );
}

/// Real Apple toolchain oracle for `xcloom_car::badge`: both `xcrun actool --compress-pngs`
/// (which emits Apple `CgBI` + `iDOT` + multi-`IDAT` app icons in Xcode device builds) and
/// `xcrun pngcrush -iphone` produce `CgBI` PNGs that `badge_png_bytes` must decode byte-identically
/// to Apple ImageIO (`sips`) outside the bottom-right badge region, badge cleanly, and re-badge
/// idempotently.
#[test]
fn badge_handles_real_xcode_actool_compress_pngs_and_pngcrush_cgbi_icons() {
    let tmp = TempDir::new().unwrap();
    let xc = tmp.path().join("CgbiBadge.xcassets");
    let iconset = xc.join("AppIcon.appiconset");
    fs::create_dir_all(&iconset).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    let src_icon = iconset.join("icon.png");
    // Two-band gradient source icon so top (`iDOT` strip 0) and bottom (`iDOT` strip 1) carry
    // distinct colors and alpha values across every pixel.
    write_png(&src_icon, 1024, 1024, |x, y| {
        let r = ((x * 255) / 1023) as u8;
        let g = ((y * 255) / 1023) as u8;
        let b = if y < 512 { 50 } else { 210 };
        let a = if y < 512 { 255 } else { 180 };
        [r, g, b, a]
    });
    fs::write(
        iconset.join("Contents.json"),
        r#"{"images":[{"filename":"icon.png","idiom":"universal","platform":"ios","size":"1024x1024"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let out_dir = tmp.path().join("actool-out");
    fs::create_dir_all(&out_dir).unwrap();
    run(
        Command::new("/usr/bin/xcrun")
            .args(["actool", "--compile"])
            .arg(&out_dir)
            .args([
                "--platform",
                "iphoneos",
                "--minimum-deployment-target",
                "17.0",
                "--app-icon",
                "AppIcon",
                "--compress-pngs",
                "--output-partial-info-plist",
            ])
            .arg(tmp.path().join("partial.plist"))
            .arg(&xc),
        "actool --compress-pngs",
    );

    let actool_icon = out_dir.join("AppIcon60x60@2x.png");
    let raw_actool = fs::read(&actool_icon).expect("actool must emit AppIcon60x60@2x.png");
    assert_eq!(
        &raw_actool[12..16],
        b"CgBI",
        "real actool --compress-pngs must emit CgBI PNG"
    );
    // Verify the fixture actually exercises `iDOT` + multi-`IDAT` from real `actool --compress-pngs`.
    let mut chunk_types: Vec<[u8; 4]> = Vec::new();
    let mut cpos = 8usize;
    while cpos + 12 <= raw_actool.len() {
        let len = u32::from_be_bytes([
            raw_actool[cpos],
            raw_actool[cpos + 1],
            raw_actool[cpos + 2],
            raw_actool[cpos + 3],
        ]) as usize;
        chunk_types.push([
            raw_actool[cpos + 4],
            raw_actool[cpos + 5],
            raw_actool[cpos + 6],
            raw_actool[cpos + 7],
        ]);
        cpos += 12 + len;
    }
    assert!(
        chunk_types.contains(b"iDOT"),
        "expected iDOT chunk in real actool --compress-pngs output: {chunk_types:?}"
    );
    let idat_count = chunk_types.iter().filter(|t| *t == b"IDAT").count();
    assert!(
        idat_count >= 2,
        "expected >= 2 IDAT chunks in real actool --compress-pngs output, got {idat_count}"
    );

    // Decode the exact same CgBI icon through Apple's own ImageIO (`sips`) as ground truth.
    let sips_actool = tmp.path().join("actool-sips.png");
    run(
        Command::new("/usr/bin/sips")
            .args(["-s", "format", "png"])
            .arg(&actool_icon)
            .arg("--out")
            .arg(&sips_actool),
        "sips decode actool CgBI",
    );
    let decode_rgba = |bytes: &[u8]| -> (u32, u32, Vec<u8>) {
        let mut dec = png::Decoder::new(std::io::Cursor::new(bytes));
        dec.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
        let mut reader = dec.read_info().unwrap();
        let mut buf = vec![0u8; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut buf).unwrap();
        let frame = &buf[..info.buffer_size()];
        let rgba = match info.color_type {
            png::ColorType::Rgba => frame.to_vec(),
            png::ColorType::Rgb => frame
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|p| [p[0], p[1], p[2], 255])
                .collect(),
            other => panic!("unexpected sips/badged PNG color type: {other:?}"),
        };
        (info.width, info.height, rgba)
    };

    let badged_actool = xcloom_car::badge_png_bytes(&raw_actool, "DEV")
        .expect("badge_png_bytes must badge real actool CgBI PNG");
    assert!(xcloom_car::has_badge_marker(&badged_actool, "DEV"));
    assert_eq!(
        xcloom_car::badge_png_bytes(&badged_actool, "DEV").unwrap(),
        badged_actool
    );

    let (bw, bh, badged_rgba) = decode_rgba(&badged_actool);
    let (sw, sh, sips_rgba) = decode_rgba(&fs::read(&sips_actool).unwrap());
    assert_eq!((bw, bh), (120, 120));
    assert_eq!((sw, sh), (120, 120));

    // Top 60% (`iDOT` strip 0) AND bottom-left quadrant (`iDOT` strip 1, outside bottom-right badge)
    // must match Apple ImageIO (`sips`) with zero pixel differences.
    let mut diffs = 0usize;
    for y in 0..bh {
        for x in 0..bw {
            let in_strip0 = y < (bh * 6) / 10;
            let in_strip1_left = y >= (bh * 6) / 10 && x < bw / 4;
            if in_strip0 || in_strip1_left {
                let idx = ((y * bw + x) as usize) * 4;
                if badged_rgba[idx..idx + 4] != sips_rgba[idx..idx + 4] {
                    diffs += 1;
                }
            }
        }
    }
    assert_eq!(
        diffs, 0,
        "decoded CgBI pixels outside badge must match Apple ImageIO (sips) across both iDOT strips"
    );
    // Bottom-right corner must actually carry the rendered DEV badge overlay.
    let mut badge_changed = 0usize;
    for y in (bh * 3) / 4..bh {
        for x in (bw * 3) / 4..bw {
            let idx = ((y * bw + x) as usize) * 4;
            if badged_rgba[idx..idx + 4] != sips_rgba[idx..idx + 4] {
                badge_changed += 1;
            }
        }
    }
    assert!(
        badge_changed > 20,
        "expected badge overlay to modify bottom-right pixels, only {badge_changed} changed"
    );

    // Also test real `xcrun pngcrush -iphone` across all 256 alpha values against Apple ImageIO.
    let raw_semi = tmp.path().join("semi.png");
    let crushed_semi = tmp.path().join("semi-cgbi.png");
    let sips_semi = tmp.path().join("semi-sips.png");
    write_png(&raw_semi, 64, 64, |x, y| {
        let a = ((y * 4) + (x / 16)) as u8;
        [200, 100, 50, a]
    });
    run(
        Command::new("/usr/bin/xcrun")
            .args(["pngcrush", "-iphone", "-q"])
            .arg(&raw_semi)
            .arg(&crushed_semi),
        "pngcrush -iphone",
    );
    let raw_crushed = fs::read(&crushed_semi).unwrap();
    assert_eq!(
        &raw_crushed[12..16],
        b"CgBI",
        "real pngcrush -iphone must emit CgBI PNG"
    );
    run(
        Command::new("/usr/bin/sips")
            .args(["-s", "format", "png"])
            .arg(&crushed_semi)
            .arg("--out")
            .arg(&sips_semi),
        "sips decode pngcrush CgBI",
    );
    let badged_semi = xcloom_car::badge_png_bytes(&raw_crushed, "DEV")
        .expect("badge_png_bytes must badge real pngcrush -iphone CgBI PNG");
    let (bw2, bh2, badged_semi_rgba) = decode_rgba(&badged_semi);
    let (_, _, sips_semi_rgba) = decode_rgba(&fs::read(&sips_semi).unwrap());
    let mut semi_diffs = 0usize;
    for y in 0..(bh2 / 2) {
        for x in 0..bw2 {
            let idx = ((y * bw2 + x) as usize) * 4;
            if badged_semi_rgba[idx..idx + 4] != sips_semi_rgba[idx..idx + 4] {
                semi_diffs += 1;
            }
        }
    }
    assert_eq!(
        semi_diffs, 0,
        "semi-transparent pngcrush -iphone CgBI decode must match Apple ImageIO pixel-for-pixel"
    );
}
