use std::fs;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_car::{compile_xcassets, inspect_car_path, CompileXcassetsOptions};
#[cfg(target_os = "macos")]
use {
    std::collections::BTreeSet,
    std::sync::OnceLock,
    tempfile::TempDir,
    xcloom_car::{AssetKind, CarInspectionReport},
};

#[cfg(target_os = "macos")]
struct DifferentialCarFixture {
    _tempdir: TempDir,
    actool_car_path: PathBuf,
    xcloom_car_path: PathBuf,
    actool_out_dir: PathBuf,
    xcloom_out_dir: PathBuf,
    actool_report: CarInspectionReport,
    xcloom_report: CarInspectionReport,
    assetutil_path: Option<PathBuf>,
}

fn write_solid_rgba_png(path: &Path, width: u32, height: u32, rgba: [u8; 4]) {
    let f = fs::File::create(path).expect("create fixture PNG");
    let mut enc = png::Encoder::new(BufWriter::new(f), width, height);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::Fast);
    let mut writer = enc.write_header().expect("write PNG header");
    let pixels = rgba.repeat((width * height) as usize);
    writer.write_image_data(&pixels).expect("write PNG pixels");
}

fn find_xcrun_tool(sdk: Option<&str>, tool: &str) -> Option<PathBuf> {
    if !cfg!(target_os = "macos") || !Path::new("/usr/bin/xcrun").is_file() {
        return None;
    }
    let mut cmd = Command::new("/usr/bin/xcrun");
    if let Some(s) = sdk {
        cmd.args(["--sdk", s]);
    }
    let out = cmd.args(["--find", tool]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let resolved = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    resolved.is_file().then_some(resolved)
}

/// Non-uniform RGBA pattern (gradient with partial alpha) so pixel comparisons catch
/// channel-order, premultiplication, and orientation errors that solid fills hide.
#[cfg(target_os = "macos")]
fn write_pattern_rgba_png(path: &Path, width: u32, height: u32) {
    let f = fs::File::create(path).expect("create pattern PNG");
    let mut enc = png::Encoder::new(BufWriter::new(f), width, height);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().expect("write PNG header");
    let mut pixels = Vec::with_capacity((width * height * 4) as usize);
    for y in 0..height {
        for x in 0..width {
            let a = if (x / 8 + y / 8) % 2 == 0 { 255 } else { 128 };
            pixels.extend_from_slice(&[
                (x * 255 / width.max(1)) as u8,
                (y * 255 / height.max(1)) as u8,
                ((x + y) % 256) as u8,
                a,
            ]);
        }
    }
    writer.write_image_data(&pixels).expect("write PNG pixels");
}

#[cfg(target_os = "macos")]
fn populate_xcassets_fixture(xcassets_dir: &Path) {
    fs::create_dir_all(xcassets_dir).unwrap();
    fs::write(
        xcassets_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // 1. Named Color Sets (universal Light sRGB + Dark Display-P3, plus iphone/ipad idiom colors)
    let brand_dir = xcassets_dir.join("BrandPrimary.colorset");
    fs::create_dir_all(&brand_dir).unwrap();
    fs::write(
        brand_dir.join("Contents.json"),
        r#"{
            "info": {"author": "xcode", "version": 1},
            "colors": [
                {
                    "idiom": "universal",
                    "color": {
                        "color-space": "srgb",
                        "components": {"red": "0.200", "green": "0.450", "blue": "0.850", "alpha": "1.000"}
                    }
                },
                {
                    "idiom": "universal",
                    "appearances": [{"appearance": "luminosity", "value": "dark"}],
                    "color": {
                        "color-space": "display-p3",
                        "components": {"red": "0x80", "green": "0xFF", "blue": "0x40", "alpha": "0.850"}
                    }
                }
            ]
        }"#,
    )
    .unwrap();

    let status_color_dir = xcassets_dir.join("AccentStatus.colorset");
    fs::create_dir_all(&status_color_dir).unwrap();
    fs::write(
        status_color_dir.join("Contents.json"),
        r#"{
            "info": {"author": "xcode", "version": 1},
            "colors": [
                {
                    "idiom": "iphone",
                    "color": {
                        "color-space": "srgb",
                        "components": {"red": "0.900", "green": "0.250", "blue": "0.200", "alpha": "1.000"}
                    }
                },
                {
                    "idiom": "ipad",
                    "color": {
                        "color-space": "srgb",
                        "components": {"red": "0.150", "green": "0.750", "blue": "0.450", "alpha": "1.000"}
                    }
                }
            ]
        }"#,
    )
    .unwrap();

    // 2. AppIcon (@2x/@3x iPhone, @2x iPad, 1024x1024 marketing)
    let appicon_dir = xcassets_dir.join("AppIcon.appiconset");
    fs::create_dir_all(&appicon_dir).unwrap();
    write_solid_rgba_png(
        &appicon_dir.join("icon_60@2x.png"),
        120,
        120,
        [28, 124, 218, 255],
    );
    write_solid_rgba_png(
        &appicon_dir.join("icon_60@3x.png"),
        180,
        180,
        [28, 124, 218, 255],
    );
    write_solid_rgba_png(
        &appicon_dir.join("icon_76@2x.png"),
        152,
        152,
        [28, 124, 218, 255],
    );
    write_solid_rgba_png(
        &appicon_dir.join("icon_1024.png"),
        1024,
        1024,
        [28, 124, 218, 255],
    );
    fs::write(
        appicon_dir.join("Contents.json"),
        r#"{
            "info": {"author": "xcode", "version": 1},
            "images": [
                {"idiom": "iphone", "size": "60x60", "scale": "2x", "filename": "icon_60@2x.png"},
                {"idiom": "iphone", "size": "60x60", "scale": "3x", "filename": "icon_60@3x.png"},
                {"idiom": "ipad", "size": "76x76", "scale": "2x", "filename": "icon_76@2x.png"},
                {"idiom": "ios-marketing", "size": "1024x1024", "scale": "1x", "filename": "icon_1024.png"}
            ]
        }"#,
    )
    .unwrap();

    // 3. Large @2x / @3x ImageSet (>128px on each axis so actool keeps standalone Image renditions without atlas packing)
    let hero_dir = xcassets_dir.join("HeroCard.imageset");
    fs::create_dir_all(&hero_dir).unwrap();
    write_solid_rgba_png(&hero_dir.join("hero@2x.png"), 260, 150, [44, 62, 80, 255]);
    write_solid_rgba_png(&hero_dir.join("hero@3x.png"), 390, 225, [44, 62, 80, 255]);
    fs::write(
        hero_dir.join("Contents.json"),
        r#"{
            "info": {"author": "xcode", "version": 1},
            "images": [
                {"idiom": "iphone", "scale": "2x", "filename": "hero@2x.png"},
                {"idiom": "iphone", "scale": "3x", "filename": "hero@3x.png"}
            ],
            "properties": {"template-rendering-intent": "original"}
        }"#,
    )
    .unwrap();

    // 4. iPhone Duo Size-Class ImageSet (`phone` idiom switching from 466x678 `.compact` cover to 951x669 `.regular` inner display)
    let duo_dir = xcassets_dir.join("DuoAdaptiveHeader.imageset");
    fs::create_dir_all(&duo_dir).unwrap();
    write_solid_rgba_png(
        &duo_dir.join("duo_cover@3x.png"),
        280,
        180,
        [30, 58, 138, 255],
    );
    write_solid_rgba_png(
        &duo_dir.join("duo_inner@3x.png"),
        440,
        180,
        [15, 118, 110, 255],
    );
    write_solid_rgba_png(
        &duo_dir.join("duo_tent@3x.png"),
        320,
        220,
        [124, 58, 237, 255],
    );
    fs::write(
        duo_dir.join("Contents.json"),
        r#"{
            "info": {"author": "xcode", "version": 1},
            "images": [
                {"idiom": "iphone", "scale": "3x", "width-class": "compact", "filename": "duo_cover@3x.png"},
                {"idiom": "iphone", "scale": "3x", "width-class": "regular", "filename": "duo_inner@3x.png"},
                {"idiom": "iphone", "scale": "3x", "width-class": "regular", "height-class": "compact", "filename": "duo_tent@3x.png"}
            ],
            "properties": {"template-rendering-intent": "original"}
        }"#,
    )
    .unwrap();

    // 4b. Universal non-uniform pattern image (@1x/@2x, >128px so actool does not atlas-pack it)
    let pattern_dir = xcassets_dir.join("PixelPattern.imageset");
    fs::create_dir_all(&pattern_dir).unwrap();
    write_pattern_rgba_png(&pattern_dir.join("pattern.png"), 160, 136);
    write_pattern_rgba_png(&pattern_dir.join("pattern@2x.png"), 320, 272);
    fs::write(
        pattern_dir.join("Contents.json"),
        r#"{
            "info": {"author": "xcode", "version": 1},
            "images": [
                {"idiom": "universal", "scale": "1x", "filename": "pattern.png"},
                {"idiom": "universal", "scale": "2x", "filename": "pattern@2x.png"}
            ]
        }"#,
    )
    .unwrap();

    // 5. Vector Glyph `.symbolset` (SF Symbol template v5.0 with Ultralight-S, Regular-M, Black-L)
    let sym_dir = xcassets_dir.join("status.spark.symbolset");
    fs::create_dir_all(&sym_dir).unwrap();
    fs::write(
        sym_dir.join("status.spark.svg"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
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
  <g id="Regular-M"><path d="M1395 1436 L1465 1436 L1430 1506 Z"/></g>
  <g id="Black-L"><path d="M2855 2226 L2985 2226 L2920 2306 Z"/></g>
 </g>
</svg>"#,
    )
    .unwrap();
    fs::write(
        sym_dir.join("Contents.json"),
        r#"{
            "info": {"author": "xcode", "version": 1},
            "symbols": [{"idiom": "universal", "filename": "status.spark.svg"}]
        }"#,
    )
    .unwrap();
}

#[cfg(target_os = "macos")]
fn shared_oracle_fixture() -> Option<&'static DifferentialCarFixture> {
    static FIXTURE: OnceLock<Option<DifferentialCarFixture>> = OnceLock::new();
    FIXTURE
        .get_or_init(|| {
            let actool_bin = find_xcrun_tool(None, "actool")?;
            let assetutil_path = find_xcrun_tool(Some("iphoneos"), "assetutil")
                .or_else(|| find_xcrun_tool(None, "assetutil"));

            let tmp = tempfile::tempdir().expect("create differential tempdir");
            let xcassets_dir = tmp.path().join("Oracle.xcassets");
            populate_xcassets_fixture(&xcassets_dir);

            let actool_out_dir = tmp.path().join("actool_out");
            let xcloom_out_dir = tmp.path().join("xcloom_out");
            fs::create_dir_all(&actool_out_dir).unwrap();

            let actool_res = Command::new(&actool_bin)
                .args([
                    "--compile",
                    actool_out_dir.to_str().unwrap(),
                    "--platform",
                    "iphoneos",
                    "--minimum-deployment-target",
                    "17.0",
                    "--target-device",
                    "iphone",
                    "--target-device",
                    "ipad",
                    "--app-icon",
                    "AppIcon",
                    "--output-partial-info-plist",
                    actool_out_dir.join("partial.plist").to_str().unwrap(),
                ])
                .arg(&xcassets_dir)
                .output()
                .ok()?;
            assert!(
                actool_res.status.success(),
                "Apple actool failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&actool_res.stdout),
                String::from_utf8_lossy(&actool_res.stderr)
            );

            let actool_car_path = actool_out_dir.join("Assets.car");
            let compiled = compile_xcassets(
                &xcassets_dir,
                &xcloom_out_dir,
                &CompileXcassetsOptions::ios("17.0"),
            )
            .expect("xcloom_car::compile_xcassets must succeed");
            let xcloom_car_path = compiled.car_path;

            let actool_report =
                inspect_car_path(&actool_car_path).expect("inspect_car_path on actool Assets.car");
            let xcloom_report =
                inspect_car_path(&xcloom_car_path).expect("inspect_car_path on xcloom Assets.car");

            Some(DifferentialCarFixture {
                _tempdir: tmp,
                actool_car_path,
                xcloom_car_path,
                actool_out_dir,
                xcloom_out_dir,
                actool_report,
                xcloom_report,
                assetutil_path,
            })
        })
        .as_ref()
}

#[cfg(target_os = "macos")]
#[test]
fn differential_named_colors_and_facets_match_apple_actool_oracle() {
    let fx =
        shared_oracle_fixture().expect("Apple actool is required for differential tests on macOS");

    // 1. Logical facet names match 1:1
    let actool_facets: BTreeSet<&str> = fx
        .actool_report
        .facet_names
        .iter()
        .map(String::as_str)
        .collect();
    let xcloom_facets: BTreeSet<&str> = fx
        .xcloom_report
        .facet_names
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(
        xcloom_facets, actool_facets,
        "facet names must match Apple actool"
    );

    // 2. Named Color renditions match exact count, idioms, scales, appearances, color spaces, and RGBA floats
    let mut actool_colors: Vec<_> = fx
        .actool_report
        .renditions
        .iter()
        .filter(|r| r.kind == AssetKind::Color)
        .collect();
    let mut xcloom_colors: Vec<_> = fx
        .xcloom_report
        .renditions
        .iter()
        .filter(|r| r.kind == AssetKind::Color)
        .collect();

    actool_colors.sort_by(|a, b| {
        (&a.name, &a.idiom, &a.appearance, a.scale).cmp(&(
            &b.name,
            &b.idiom,
            &b.appearance,
            b.scale,
        ))
    });
    xcloom_colors.sort_by(|a, b| {
        (&a.name, &a.idiom, &a.appearance, a.scale).cmp(&(
            &b.name,
            &b.idiom,
            &b.appearance,
            b.scale,
        ))
    });

    assert_eq!(
        xcloom_colors.len(),
        actool_colors.len(),
        "Color rendition count must match actool (expected 4)"
    );
    assert_eq!(xcloom_colors.len(), 4);

    for (xc, ac) in xcloom_colors.iter().zip(actool_colors.iter()) {
        assert_eq!(xc.name, ac.name);
        assert_eq!(xc.idiom, ac.idiom);
        assert_eq!(xc.scale, ac.scale);
        assert_eq!(xc.appearance, ac.appearance);
        assert_eq!(xc.color_space, ac.color_space);
        let xc_rgba = xc.color_components.expect("xcloom color components");
        let ac_rgba = ac.color_components.expect("actool color components");
        for chan in 0..4 {
            assert!(
                (xc_rgba[chan] - ac_rgba[chan]).abs() < 1e-4,
                "color {} ({}/{}) channel {} mismatch: xcloom={} vs actool={}",
                xc.name,
                xc.idiom,
                xc.appearance,
                chan,
                xc_rgba[chan],
                ac_rgba[chan]
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn differential_app_icons_images_vector_glyphs_and_assetutil_match_apple_oracle() {
    let fx =
        shared_oracle_fixture().expect("Apple actool is required for differential tests on macOS");

    // 1. Vector Glyph (.symbolset) rendition count, idiom, and scale match Apple actool 1:1
    let actool_glyphs: Vec<_> = fx
        .actool_report
        .renditions
        .iter()
        .filter(|r| r.kind == AssetKind::VectorGlyph && r.name == "status.spark")
        .collect();
    let xcloom_glyphs: Vec<_> = fx
        .xcloom_report
        .renditions
        .iter()
        .filter(|r| r.kind == AssetKind::VectorGlyph && r.name == "status.spark")
        .collect();
    assert_eq!(xcloom_glyphs.len(), actool_glyphs.len());
    assert_eq!(
        xcloom_glyphs.len(),
        3,
        "Ultralight-S + Regular-M + Black-L = 3 VectorGlyphs"
    );
    for (xg, ag) in xcloom_glyphs.iter().zip(actool_glyphs.iter()) {
        assert_eq!(xg.idiom, ag.idiom);
        assert_eq!(xg.scale, ag.scale);
    }

    // 2. HeroCard @2x / @3x bitmap renditions match exact count, idiom, scales, and pixel dimensions
    let mut actool_hero: Vec<_> = fx
        .actool_report
        .renditions
        .iter()
        .filter(|r| r.name == "HeroCard" && r.kind == AssetKind::Image)
        .map(|r| (r.idiom.as_str(), r.scale, r.width, r.height))
        .collect();
    let mut xcloom_hero: Vec<_> = fx
        .xcloom_report
        .renditions
        .iter()
        .filter(|r| r.name == "HeroCard" && r.kind == AssetKind::Image)
        .map(|r| (r.idiom.as_str(), r.scale, r.width, r.height))
        .collect();
    actool_hero.sort_unstable();
    xcloom_hero.sort_unstable();
    assert_eq!(xcloom_hero, actool_hero);
    assert_eq!(
        xcloom_hero,
        vec![("phone", 2, 260, 150), ("phone", 3, 390, 225)]
    );

    // 3. AppIcon @2x/@3x IconImage & MultiSizedImage SISM renditions + loose AppIcon PNGs
    for (idiom, scale, px) in [("phone", 2u32, 120u32), ("phone", 3, 180), ("pad", 2, 152)] {
        assert!(
            fx.actool_report.renditions.iter().any(|r| {
                r.name == "AppIcon"
                    && r.kind == AssetKind::IconImage
                    && r.idiom == idiom
                    && r.scale == scale
                    && r.width == px
                    && r.height == px
            }),
            "actool missing expected AppIcon ({idiom}, @{scale}x, {px}x{px})"
        );
        assert!(
            fx.xcloom_report.renditions.iter().any(|r| {
                r.name == "AppIcon"
                    && r.kind == AssetKind::IconImage
                    && r.idiom == idiom
                    && r.scale == scale
                    && r.width == px
                    && r.height == px
            }),
            "xcloom missing expected AppIcon ({idiom}, @{scale}x, {px}x{px})"
        );
    }
    // 1024x1024 @1x marketing icon present in both
    assert!(fx.actool_report.renditions.iter().any(|r| {
        r.name == "AppIcon" && r.kind == AssetKind::IconImage && r.scale == 1 && r.width == 1024
    }));
    assert!(fx.xcloom_report.renditions.iter().any(|r| {
        r.name == "AppIcon" && r.kind == AssetKind::IconImage && r.scale == 1 && r.width == 1024
    }));

    // Loose AppIcon PNG files emitted alongside Assets.car
    for fname in ["AppIcon60x60@2x.png", "AppIcon76x76@2x~ipad.png"] {
        assert!(fx.actool_out_dir.join(fname).is_file());
        assert!(fx.xcloom_out_dir.join(fname).is_file());
    }

    // 4. Apple `assetutil --info` oracle cross-check on BOTH Assets.car files
    if let Some(ref assetutil_bin) = fx.assetutil_path {
        for (label, car_path, rust_report) in [
            ("actool", &fx.actool_car_path, &fx.actool_report),
            ("xcloom", &fx.xcloom_car_path, &fx.xcloom_report),
        ] {
            let out = Command::new(assetutil_bin)
                .arg("--info")
                .arg(car_path)
                .output()
                .expect("invoke assetutil --info");
            assert!(
                out.status.success(),
                "assetutil --info rejected {label} Assets.car:\nstderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let parsed: serde_json::Value =
                serde_json::from_slice(&out.stdout).expect("valid assetutil JSON");
            let arr = parsed.as_array().expect("assetutil JSON root array");
            assert!(arr.len() > 1, "assetutil must return header + renditions");

            if let Some(declared_cnt) = arr[0]
                .get("RenditionCount")
                .or_else(|| arr[0].get("Rendition Count"))
                .and_then(|v| v.as_u64())
            {
                assert_eq!(
                    rust_report.header.declared_rendition_count as u64, declared_cnt,
                    "{label} declared_rendition_count mismatch vs assetutil"
                );
            }
            assert_eq!(
                rust_report.renditions.len(),
                arr.len() - 1,
                "{label} inspected rendition count must equal assetutil entry count"
            );
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn differential_iphone_duo_size_classes_match_actool_and_assetutil_oracle() {
    let fx =
        shared_oracle_fixture().expect("Apple actool is required for differential tests on macOS");

    // 1. Both actool and xcloom-car KEYFORMAT headers declare kCRThemeSizeClassHorizontalName (20) & kCRThemeSizeClassVerticalName (21)
    for (label, rep) in [("actool", &fx.actool_report), ("xcloom", &fx.xcloom_report)] {
        assert!(
            rep.header
                .key_format
                .iter()
                .any(|k| k == "kCRThemeSizeClassHorizontalName"),
            "{label} KEYFORMAT missing kCRThemeSizeClassHorizontalName: {:?}",
            rep.header.key_format
        );
        assert!(
            rep.header
                .key_format
                .iter()
                .any(|k| k == "kCRThemeSizeClassVerticalName"),
            "{label} KEYFORMAT missing kCRThemeSizeClassVerticalName: {:?}",
            rep.header.key_format
        );
    }

    // 2. Inspect rendition + size-class tuples for `DuoAdaptiveHeader` across actool vs xcloom-car
    type DuoSlotTuple = (String, u32, u32, u32, Option<String>, Option<String>);
    let extract_duo_slots = |rep: &CarInspectionReport| -> Vec<DuoSlotTuple> {
        let mut slots: Vec<DuoSlotTuple> = rep
            .renditions
            .iter()
            .zip(rep.rendition_size_classes.iter())
            .filter(|(r, _)| r.name == "DuoAdaptiveHeader" && r.kind == AssetKind::Image)
            .map(|(r, sc)| {
                (
                    r.idiom.clone(),
                    r.scale,
                    r.width,
                    r.height,
                    sc.horizontal.clone(),
                    sc.vertical.clone(),
                )
            })
            .collect();
        slots.sort();
        slots
    };

    let actool_duo = extract_duo_slots(&fx.actool_report);
    let xcloom_duo = extract_duo_slots(&fx.xcloom_report);
    assert_eq!(
        xcloom_duo, actool_duo,
        "xcloom_car DuoAdaptiveHeader size-class renditions must match Apple actool 1:1"
    );
    assert_eq!(
        xcloom_duo,
        vec![
            (
                "phone".to_string(),
                3,
                280,
                180,
                Some("compact".to_string()),
                None
            ),
            (
                "phone".to_string(),
                3,
                320,
                220,
                Some("regular".to_string()),
                Some("compact".to_string())
            ),
            (
                "phone".to_string(),
                3,
                440,
                180,
                Some("regular".to_string()),
                None
            ),
        ]
    );

    // 3. Verify Apple `assetutil --info` sees exact `"SizeClass Horizontal"` and `"SizeClass Vertical"` on BOTH archives!
    if let Some(ref assetutil_bin) = fx.assetutil_path {
        type AssetUtilDuoTuple = (String, u64, u64, u64, Option<String>, Option<String>);
        let extract_assetutil_duo = |car_path: &Path| -> Vec<AssetUtilDuoTuple> {
            let out = Command::new(assetutil_bin)
                .arg("--info")
                .arg(car_path)
                .output()
                .expect("invoke assetutil --info");
            assert!(
                out.status.success(),
                "assetutil --info failed on {}: {}",
                car_path.display(),
                String::from_utf8_lossy(&out.stderr)
            );
            let parsed: serde_json::Value =
                serde_json::from_slice(&out.stdout).expect("valid assetutil JSON");
            let arr = parsed.as_array().expect("assetutil JSON root array");
            let mut entries: Vec<AssetUtilDuoTuple> = arr
                .iter()
                .skip(1)
                .filter(|obj| {
                    obj.get("Name").and_then(|v| v.as_str()) == Some("DuoAdaptiveHeader")
                        && obj.get("AssetType").and_then(|v| v.as_str()) == Some("Image")
                })
                .map(|obj| {
                    (
                        obj.get("Idiom")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string(),
                        obj.get("Scale").and_then(|v| v.as_u64()).unwrap_or(0),
                        obj.get("PixelWidth").and_then(|v| v.as_u64()).unwrap_or(0),
                        obj.get("PixelHeight").and_then(|v| v.as_u64()).unwrap_or(0),
                        obj.get("SizeClass Horizontal")
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                        obj.get("SizeClass Vertical")
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                    )
                })
                .collect();
            entries.sort();
            entries
        };

        let au_actool = extract_assetutil_duo(&fx.actool_car_path);
        let au_xcloom = extract_assetutil_duo(&fx.xcloom_car_path);
        assert_eq!(
            au_xcloom, au_actool,
            "assetutil --info size-class traits must match 1:1 between xcloom_car and actool"
        );
        assert_eq!(au_xcloom.len(), 3);
    }
}

#[test]
fn size_class_colorset_and_imageset_without_vector_glyphs_roundtrip_and_pass_assetutil() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let xc_dir = tmp.path().join("DuoPure.xcassets");
    fs::create_dir_all(&xc_dir).unwrap();
    fs::write(
        xc_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // Pure non-symbol catalog exercising 11-slot `KEYFORMAT_SIZE_CLASS_ATTRS` ([7, 13, 12, 15, 16, 9, 20, 21, 17, 1, 2])
    let img_dir = xc_dir.join("SplitHero.imageset");
    fs::create_dir_all(&img_dir).unwrap();
    write_solid_rgba_png(
        &img_dir.join("compact@3x.png"),
        240,
        160,
        [20, 90, 180, 255],
    );
    write_solid_rgba_png(
        &img_dir.join("regular@3x.png"),
        480,
        160,
        [20, 160, 100, 255],
    );
    fs::write(
        img_dir.join("Contents.json"),
        r#"{
            "info": {"author": "xcode", "version": 1},
            "images": [
                {"idiom": "phone", "scale": "3x", "width-class": "compact", "height-class": "regular", "filename": "compact@3x.png"},
                {"idiom": "phone", "scale": "3x", "width-class": "regular", "height-class": "regular", "filename": "regular@3x.png"}
            ]
        }"#,
    )
    .unwrap();

    let col_dir = xc_dir.join("AdaptiveSurface.colorset");
    fs::create_dir_all(&col_dir).unwrap();
    fs::write(
        col_dir.join("Contents.json"),
        r#"{
            "info": {"author": "xcode", "version": 1},
            "colors": [
                {
                    "idiom": "phone",
                    "width-class": "compact",
                    "color": {"color-space": "srgb", "components": {"red": "0.950", "green": "0.950", "blue": "0.970", "alpha": "1.000"}}
                },
                {
                    "idiom": "phone",
                    "width-class": "regular",
                    "color": {"color-space": "srgb", "components": {"red": "1.000", "green": "1.000", "blue": "1.000", "alpha": "1.000"}}
                }
            ]
        }"#,
    )
    .unwrap();

    let out_dir = tmp.path().join("out");
    let compiled = compile_xcassets(&xc_dir, &out_dir, &CompileXcassetsOptions::ios("17.0"))
        .expect("compile DuoPure.xcassets");
    assert_eq!(compiled.rendition_count, 4);

    let report = inspect_car_path(&compiled.car_path).expect("inspect DuoPure Assets.car");
    assert_eq!(report.renditions.len(), 4);
    assert_eq!(report.rendition_size_classes.len(), 4);

    if let Some(assetutil_bin) = find_xcrun_tool(Some("iphoneos"), "assetutil")
        .or_else(|| find_xcrun_tool(None, "assetutil"))
    {
        let out = Command::new(&assetutil_bin)
            .arg("--info")
            .arg(&compiled.car_path)
            .output()
            .expect("assetutil --info on DuoPure");
        assert!(
            out.status.success(),
            "assetutil rejected DuoPure Assets.car: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len() - 1, 4);
        let compact_color = arr.iter().skip(1).any(|o| {
            o.get("Name").and_then(|v| v.as_str()) == Some("AdaptiveSurface")
                && o.get("SizeClass Horizontal").and_then(|v| v.as_str()) == Some("compact")
        });
        let regular_color = arr.iter().skip(1).any(|o| {
            o.get("Name").and_then(|v| v.as_str()) == Some("AdaptiveSurface")
                && o.get("SizeClass Horizontal").and_then(|v| v.as_str()) == Some("regular")
        });
        assert!(
            compact_color && regular_color,
            "assetutil must see compact and regular AdaptiveSurface colors"
        );
    }
}

/// Objective-C helper that loads an `Assets.car` with Apple's CoreUI (`CUICatalog`, the
/// framework UIKit uses at runtime) and dumps each requested image as premultiplied sRGB RGBA.
#[cfg(target_os = "macos")]
const COREUI_READBACK_M: &str = r#"
#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#include <dlfcn.h>
#include <objc/message.h>
// usage: coreui_readback <Assets.car> <out_dir> <name>@<scale>@<idiom> ...
int main(int argc, const char **argv) {
  @autoreleasepool {
    if (argc < 3) return 64;
    dlopen("/System/Library/PrivateFrameworks/CoreUI.framework/CoreUI", RTLD_NOW);
    Class cls = NSClassFromString(@"CUICatalog");
    if (!cls) { fprintf(stderr, "CUICatalog unavailable\n"); return 2; }
    NSError *err = nil;
    NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:argv[1]]];
    id cat = ((id (*)(id, SEL, NSURL *, NSError **))objc_msgSend)(
        [cls alloc], NSSelectorFromString(@"initWithURL:error:"), url, &err);
    if (!cat) { fprintf(stderr, "CUICatalog init failed: %s\n", err.description.UTF8String); return 3; }
    NSString *outDir = [NSString stringWithUTF8String:argv[2]];
    for (int i = 3; i < argc; i++) {
      NSArray *parts = [[NSString stringWithUTF8String:argv[i]] componentsSeparatedByString:@"@"];
      NSString *name = parts[0];
      double scale = [parts[1] doubleValue];
      long long idiom = [parts[2] longLongValue];
      id named = ((id (*)(id, SEL, NSString *, double, long long))objc_msgSend)(
          cat, NSSelectorFromString(@"imageWithName:scaleFactor:deviceIdiom:"), name, scale, idiom);
      if (!named) { printf("%s nil\n", argv[i]); continue; }
      CGImageRef cg = ((CGImageRef (*)(id, SEL))objc_msgSend)(named, NSSelectorFromString(@"image"));
      if (!cg) { printf("%s nocg\n", argv[i]); continue; }
      size_t w = CGImageGetWidth(cg), h = CGImageGetHeight(cg);
      CGColorSpaceRef cs = CGColorSpaceCreateWithName(kCGColorSpaceSRGB);
      NSMutableData *buf = [NSMutableData dataWithLength:w * h * 4];
      CGContextRef ctx = CGBitmapContextCreate(buf.mutableBytes, w, h, 8, w * 4, cs,
                                               kCGImageAlphaPremultipliedLast);
      CGContextDrawImage(ctx, CGRectMake(0, 0, w, h), cg);
      CGContextRelease(ctx);
      CGColorSpaceRelease(cs);
      NSString *file = [outDir stringByAppendingPathComponent:
          [NSString stringWithFormat:@"%@_%g_%lld.rgba", name, scale, idiom]];
      [buf writeToFile:file atomically:NO];
      printf("%s %zux%zu %s\n", argv[i], w, h, file.UTF8String);
    }
  }
  return 0;
}
"#;

#[cfg(target_os = "macos")]
struct CoreUiImage {
    width: usize,
    height: usize,
    rgba: Vec<u8>,
}

/// Compile the CoreUI readback helper once per test binary.
#[cfg(target_os = "macos")]
fn coreui_readback_bin() -> &'static Path {
    static BIN: OnceLock<(TempDir, PathBuf)> = OnceLock::new();
    let (_, bin) = BIN.get_or_init(|| {
        let td = tempfile::tempdir().unwrap();
        let src = td.path().join("coreui_readback.m");
        fs::write(&src, COREUI_READBACK_M).unwrap();
        let bin = td.path().join("coreui_readback");
        let out = Command::new("/usr/bin/xcrun")
            .args([
                "clang",
                "-fobjc-arc",
                "-framework",
                "Foundation",
                "-framework",
                "CoreGraphics",
            ])
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .output()
            .expect("xcrun clang");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        (td, bin)
    });
    bin
}

/// Load `specs` (`name@scale@idiom`) from `car` through CoreUI; `None` = CoreUI found no image.
#[cfg(target_os = "macos")]
fn coreui_load(car: &Path, specs: &[&str]) -> Vec<Option<CoreUiImage>> {
    let out_dir = tempfile::tempdir().unwrap();
    let out = Command::new(coreui_readback_bin())
        .arg(car)
        .arg(out_dir.path())
        .args(specs)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    specs
        .iter()
        .map(|spec| {
            let line = stdout
                .lines()
                .find(|l| l.split_whitespace().next() == Some(*spec))
                .unwrap_or_else(|| panic!("no readback line for {spec}: {stdout}"));
            let mut it = line.split_whitespace().skip(1);
            let dims = it.next().unwrap();
            let (w, h) = dims.split_once('x')?;
            let file = it.next().unwrap();
            Some(CoreUiImage {
                width: w.parse().unwrap(),
                height: h.parse().unwrap(),
                rgba: fs::read(file).unwrap(),
            })
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn assert_pixels_match(label: &str, a: &CoreUiImage, b: &CoreUiImage) {
    assert_eq!(
        (a.width, a.height),
        (b.width, b.height),
        "{label}: dimensions"
    );
    let mut worst = 0u8;
    for (x, y) in a.rgba.iter().zip(b.rgba.iter()) {
        worst = worst.max(x.abs_diff(*y));
    }
    assert!(
        worst <= 1,
        "{label}: max channel difference {worst} (> 1) between actool and xcloom"
    );
}

/// Every supported image the oracle catalog defines must load through CoreUI from the xcloom
/// `Assets.car` and match the actool `Assets.car` pixel-for-pixel (premultiplied sRGB, +/-1).
#[cfg(target_os = "macos")]
#[test]
fn differential_coreui_loads_every_image_with_actool_identical_pixels() {
    let fx =
        shared_oracle_fixture().expect("Apple actool is required for differential tests on macOS");
    let specs = [
        "HeroCard@2@1",
        "HeroCard@3@1",
        "PixelPattern@1@0",
        "PixelPattern@2@0",
        "PixelPattern@2@1",
    ];
    let actool = coreui_load(&fx.actool_car_path, &specs);
    let xcloom = coreui_load(&fx.xcloom_car_path, &specs);
    for ((spec, a), x) in specs.iter().zip(actool.iter()).zip(xcloom.iter()) {
        let a = a
            .as_ref()
            .unwrap_or_else(|| panic!("actool: CoreUI cannot load {spec}"));
        let x = x
            .as_ref()
            .unwrap_or_else(|| panic!("xcloom: CoreUI cannot load {spec}"));
        assert_pixels_match(spec, a, x);
    }
}

/// A localized variant must never replace the default image. Before the first fix, the `ja`
/// entry of `Flag` overwrote the default slot, so every locale got the Japanese image; the next
/// version refused localized images. Now both renditions are compiled (keyed by
/// `kCRThemeLocalizationName`, like actool): CoreUI returns the default (blue) image when no
/// locale is requested and the Japanese (red) one is stored under `ja`.
#[cfg(target_os = "macos")]
#[test]
fn localized_image_variant_never_replaces_the_default_rendition() {
    let td = tempfile::tempdir().unwrap();
    let xc = td.path().join("L.xcassets");
    let flag = xc.join("Flag.imageset");
    fs::create_dir_all(&flag).unwrap();
    write_solid_rgba_png(&flag.join("en.png"), 140, 130, [0, 0, 255, 255]);
    write_solid_rgba_png(&flag.join("ja.png"), 140, 130, [255, 0, 0, 255]);
    fs::write(
        flag.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","scale":"1x","filename":"en.png"},{"idiom":"universal","scale":"1x","filename":"ja.png","locale":"ja"}],"properties":{"localizable":true},"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    let compiled = compile_xcassets(
        &xc,
        td.path().join("out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect("localized image sets compile strictly");
    assert!(compiled.unsupported_assets.is_empty());
    let img = coreui_load(&compiled.car_path, &["Flag@1@0"])
        .remove(0)
        .expect("CoreUI loads Flag");
    let mid = ((img.height / 2) * img.width + img.width / 2) * 4;
    assert_eq!(&img.rgba[mid..mid + 4], &[0, 0, 255, 255]);
    let rep = inspect_car_path(&compiled.car_path).unwrap();
    assert_eq!(
        rep.renditions.iter().filter(|r| r.name == "Flag").count(),
        2,
        "base + ja renditions"
    );
    assert!(rep
        .header
        .key_format
        .iter()
        .any(|k| k == "kCRThemeLocalizationName"));
}
