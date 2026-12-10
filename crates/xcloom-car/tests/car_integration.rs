use plist::Value as PlistValue;
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::BufWriter;
use std::path::Path;
use xcloom_car::{
    car_error_code, compile_xcassets, compile_xcassets_multi, compile_xcassets_multi_with_policy,
    inspect_car, inspect_car_bytes, inspect_car_path, is_unsupported_car_error,
    merge_partial_info_plist, resolve_car_storage_version, AssetKind, BomBuilder, BomReader,
    CompileXcassetsOptions, UnsupportedAssetCatalogError, UNSUPPORTED_ASSET_CODE,
};

fn write_rgba_png(path: &Path, width: u32, height: u32, rgba: &[u8]) {
    let f = fs::File::create(path).expect("create test png");
    let mut enc = png::Encoder::new(BufWriter::new(f), width, height);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    let mut writer = enc.write_header().expect("png header");
    writer.write_image_data(rgba).expect("png data");
}

/// Minimal valid 16x16 solid-red baseline JPEG (`SOF0` 16x16, JFIF, standard Huffman/quantization tables).
/// On macOS tests we can also generate JPEGs or use a self-contained valid 1x1 / 8x8 baseline JPEG so Linux
/// unit tests run 100% offline with zero external binaries.
fn minimal_valid_red_8x8_jpeg() -> Vec<u8> {
    vec![
        0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x48, 0x00, 0x48, 0x00, 0x00, 0xFF, 0xE1, 0x00, 0x40, 0x45, 0x78, 0x69, 0x66, 0x00, 0x00,
        0x4D, 0x4D, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x87, 0x69, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x1A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xA0, 0x02,
        0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0xA0, 0x03, 0x00, 0x04, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xC0, 0x00, 0x11,
        0x08, 0x00, 0x08, 0x00, 0x08, 0x03, 0x01, 0x22, 0x00, 0x02, 0x11, 0x01, 0x03, 0x11, 0x01,
        0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x09, 0x0A, 0x0B, 0xFF, 0xC4, 0x00, 0xB5, 0x10, 0x00, 0x02, 0x01, 0x03, 0x03, 0x02, 0x04,
        0x03, 0x05, 0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7D, 0x01, 0x02, 0x03, 0x00, 0x04, 0x11,
        0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32, 0x81,
        0x91, 0xA1, 0x08, 0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0, 0x24, 0x33, 0x62, 0x72,
        0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x34,
        0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x53,
        0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A,
        0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
        0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6,
        0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3,
        0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9,
        0xDA, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4,
        0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFF, 0xC4, 0x00, 0x1F, 0x01, 0x00, 0x03, 0x01, 0x01,
        0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02,
        0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0xFF, 0xC4, 0x00, 0xB5, 0x11, 0x00,
        0x02, 0x01, 0x02, 0x04, 0x04, 0x03, 0x04, 0x07, 0x05, 0x04, 0x04, 0x00, 0x01, 0x02, 0x77,
        0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61,
        0x71, 0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xA1, 0xB1, 0xC1, 0x09, 0x23, 0x33,
        0x52, 0xF0, 0x15, 0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34, 0xE1, 0x25, 0xF1, 0x17, 0x18,
        0x19, 0x1A, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44,
        0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63,
        0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A,
        0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97,
        0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4,
        0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA,
        0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7,
        0xE8, 0xE9, 0xEA, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFF, 0xDB, 0x00,
        0x43, 0x00, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x03, 0x02, 0x02, 0x03, 0x05, 0x03, 0x03,
        0x03, 0x05, 0x06, 0x05, 0x05, 0x05, 0x05, 0x06, 0x08, 0x06, 0x06, 0x06, 0x06, 0x06, 0x08,
        0x0A, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A,
        0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0F, 0x0F, 0x0F, 0x0F,
        0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0xFF, 0xDB, 0x00, 0x43, 0x01, 0x02, 0x02, 0x02, 0x04,
        0x04, 0x04, 0x07, 0x04, 0x04, 0x07, 0x10, 0x0B, 0x09, 0x0B, 0x10, 0x10, 0x10, 0x10, 0x10,
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
        0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
        0xFF, 0xDD, 0x00, 0x04, 0x00, 0x01, 0xFF, 0xDA, 0x00, 0x0C, 0x03, 0x01, 0x00, 0x02, 0x11,
        0x03, 0x11, 0x00, 0x3F, 0x00, 0xF9, 0x0E, 0x8A, 0x28, 0xAF, 0xE6, 0x33, 0xFD, 0xCC, 0x3F,
        0xFF, 0xD9,
    ]
}

fn build_multi_asset_xcassets(xcassets_dir: &Path) {
    fs::create_dir_all(xcassets_dir).unwrap();
    fs::write(
        xcassets_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // 1. AppIcon 128x128 (quadrant opaque icon; exercises bilinear resample to 120/152/180/1024 in <15ms)
    let icon_dir = xcassets_dir.join("AppIcon.appiconset");
    fs::create_dir_all(&icon_dir).unwrap();
    let mut icon_rgba = vec![0u8; 128 * 128 * 4];
    for y in 0..128usize {
        for x in 0..128usize {
            let off = (y * 128 + x) * 4;
            icon_rgba[off] = if x < 64 { 30 } else { 220 };
            icon_rgba[off + 1] = if y < 64 { 180 } else { 60 };
            icon_rgba[off + 2] = 140;
            icon_rgba[off + 3] = 255;
        }
    }
    write_rgba_png(&icon_dir.join("icon1024.png"), 128, 128, &icon_rgba);
    fs::write(
        icon_dir.join("Contents.json"),
        r#"{
            "images": [{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"icon1024.png"}],
            "info": {"author":"xcode","version":1}
        }"#,
    )
    .unwrap();

    // 2. QuadAlpha.imageset (@2x 64x64 + @3x 96x96 with distinct 4 quadrants + semi-transparent alpha,
    // spanning >32 rows so multi-chunk KCBC LZFSE is exercised!)
    let quad_dir = xcassets_dir.join("QuadAlpha.imageset");
    fs::create_dir_all(&quad_dir).unwrap();
    for (scale_name, dim) in [("@2x", 64usize), ("@3x", 96usize)] {
        let mut px = vec![0u8; dim * dim * 4];
        let half = dim / 2;
        for y in 0..dim {
            for x in 0..dim {
                let off = (y * dim + x) * 4;
                let rgba = match (x >= half, y >= half) {
                    (false, false) => [240u8, 40, 20, 255], // Top-Left: Opaque Red
                    (true, false) => [20u8, 220, 60, 255],  // Top-Right: Opaque Green
                    (false, true) => [30u8, 80, 240, 128],  // Bottom-Left: 50% Alpha Blue
                    (true, true) => [250u8, 200, 40, 200],  // Bottom-Right: ~78% Alpha Gold
                };
                px[off..off + 4].copy_from_slice(&rgba);
            }
        }
        write_rgba_png(
            &quad_dir.join(format!("quad{scale_name}.png")),
            dim as u32,
            dim as u32,
            &px,
        );
    }
    fs::write(
        quad_dir.join("Contents.json"),
        r#"{
            "images": [
                {"idiom":"universal","filename":"quad@2x.png","scale":"2x"},
                {"idiom":"universal","filename":"quad@3x.png","scale":"3x"}
            ],
            "info": {"author":"xcode","version":1},
            "properties": {"template-rendering-intent":"original"}
        }"#,
    )
    .unwrap();

    // 3. OpaqueBanner.imageset (opaque 48x48 PNG, plus DuplicateBanner.imageset sharing identical bytes!)
    let mut banner_px = vec![0u8; 48 * 48 * 4];
    for px in banner_px.as_chunks_mut::<4>().0 {
        px.copy_from_slice(&[64, 128, 224, 255]);
    }
    for set_name in ["OpaqueBanner", "DuplicateBanner"] {
        let d = xcassets_dir.join(format!("{set_name}.imageset"));
        fs::create_dir_all(&d).unwrap();
        write_rgba_png(&d.join("banner@2x.png"), 48, 48, &banner_px);
        fs::write(
            d.join("Contents.json"),
            r#"{"images":[{"idiom":"universal","filename":"banner@2x.png","scale":"2x"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
    }

    // 4. TinyRawFallback.imageset (2x2 high-entropy pixels where LZFSE overhead > raw, exercising MLEC v2 raw fallback!)
    let tiny_dir = xcassets_dir.join("TinyRawFallback.imageset");
    fs::create_dir_all(&tiny_dir).unwrap();
    let tiny_px: [u8; 16] = [
        211, 17, 93, 255, 44, 199, 251, 255, 131, 7, 189, 255, 9, 241, 67, 255,
    ];
    write_rgba_png(&tiny_dir.join("tiny.png"), 2, 2, &tiny_px);
    fs::write(
        tiny_dir.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"tiny.png","scale":"1x"}],"info":{"author":"xcode","version":1},"properties":{"template-rendering-intent":"original"}}"#,
    )
    .unwrap();

    // 5. Photo.imageset (JPEG -> DWAR + GEPJ)
    let photo_dir = xcassets_dir.join("Photo.imageset");
    fs::create_dir_all(&photo_dir).unwrap();
    fs::write(photo_dir.join("photo.jpg"), minimal_valid_red_8x8_jpeg()).unwrap();
    fs::write(
        photo_dir.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"photo.jpg","scale":"1x"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // 6. Brand.colorset (Light sRGB float + Dark Display-P3 hex)
    let brand_dir = xcassets_dir.join("Brand.colorset");
    fs::create_dir_all(&brand_dir).unwrap();
    fs::write(
        brand_dir.join("Contents.json"),
        r#"{
            "colors": [
                {
                    "idiom": "universal",
                    "color": {
                        "color-space": "srgb",
                        "components": {"red": "0.250", "green": "0.500", "blue": "0.750", "alpha": "1.000"}
                    }
                },
                {
                    "idiom": "universal",
                    "appearances": [{"appearance": "luminosity", "value": "dark"}],
                    "color": {
                        "color-space": "display-p3",
                        "components": {"red": "0x80", "green": "0xFF", "blue": "0x40", "alpha": "0.800"}
                    }
                }
            ],
            "info": {"author":"xcode","version":1}
        }"#,
    )
    .unwrap();

    // 7. Payload.dataset (JSON raw dataset -> DWAR + ATAD + UTI 0x03ed)
    let data_dir = xcassets_dir.join("Payload.dataset");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(
        data_dir.join("payload.json"),
        br#"{"engine":"xcloom-car","version":7,"ok":true}"#,
    )
    .unwrap();
    fs::write(
        data_dir.join("Contents.json"),
        r#"{
            "data": [{"idiom":"universal","filename":"payload.json","universal-type-identifier":"public.json"}],
            "info": {"author":"xcode","version":1}
        }"#,
    )
    .unwrap();

    // 8. Namespaced folder (`Scoped/Badge.colorset` with `provides-namespace: true`)
    let ns_dir = xcassets_dir.join("Scoped");
    let badge_dir = ns_dir.join("Badge.colorset");
    fs::create_dir_all(&badge_dir).unwrap();
    fs::write(
        ns_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#,
    )
    .unwrap();
    fs::write(
        badge_dir.join("Contents.json"),
        r#"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"red":"0xFF","green":"0x80","blue":"0x00","alpha":"1.000"}}}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
}

#[test]
fn compile_and_inspect_multi_asset_catalog_pure_rust() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let xc_dir = tmp.path().join("Assets.xcassets");
    let out_dir = tmp.path().join("out");
    build_multi_asset_xcassets(&xc_dir);

    let compiled = compile_xcassets(&xc_dir, &out_dir, &CompileXcassetsOptions::ios("17.0"))
        .expect("compile_xcassets should succeed");

    assert!(compiled.car_path.is_file());
    assert_eq!(
        compiled.car_bytes.len() as u64,
        fs::metadata(&compiled.car_path).unwrap().len()
    );

    // Loose downsampled AppIcon PNGs: exactly the two `actool` writes for a single-size icon
    // (iOS >= 11 deployment): 60x60@2x (120) and 76x76@2x~ipad (152); no 60x60@3x.
    assert!(
        !out_dir.join("AppIcon60x60@3x.png").exists(),
        "actool writes no 60x60@3x loose icon"
    );
    let mut loose: Vec<String> = compiled
        .generated_files
        .iter()
        .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    loose.sort();
    assert_eq!(
        loose,
        vec!["AppIcon60x60@2x.png", "AppIcon76x76@2x~ipad.png"]
    );
    for (fname, expected_dim) in [
        ("AppIcon60x60@2x.png", 120u32),
        ("AppIcon76x76@2x~ipad.png", 152u32),
    ] {
        let p = out_dir.join(fname);
        assert!(p.is_file(), "missing generated icon file {}", p.display());
        let dec = png::Decoder::new(std::io::BufReader::new(fs::File::open(&p).unwrap()));
        let reader = dec.read_info().unwrap();
        assert_eq!(reader.info().width, expected_dim);
        assert_eq!(reader.info().height, expected_dim);
    }

    // Verify partial Info.plist entries & merging helper
    assert!(compiled.partial_info_plist.contains_key("CFBundleIcons"));
    assert!(compiled
        .partial_info_plist
        .contains_key("CFBundleIcons~ipad"));
    let mut app_plist = plist::Dictionary::new();
    app_plist.insert("CFBundleName".into(), PlistValue::String("Demo".into()));
    merge_partial_info_plist(&mut app_plist, &compiled.partial_info_plist);
    assert!(app_plist.contains_key("CFBundleIcons"));

    // Determinism check: compiling again into out_dir2 produces byte-for-byte identical Assets.car!
    let out_dir2 = tmp.path().join("out2");
    let compiled2 = compile_xcassets(&xc_dir, &out_dir2, &CompileXcassetsOptions::ios("17.0"))
        .expect("second compile_xcassets");
    assert_eq!(
        compiled.car_bytes, compiled2.car_bytes,
        "Assets.car output must be 100% deterministic"
    );

    // Inspect via both `&Path` and `&[u8]`
    let rep_from_path = inspect_car(&compiled.car_path).expect("inspect_car path");
    let rep_from_bytes = inspect_car(&compiled.car_bytes).expect("inspect_car bytes");
    assert_eq!(rep_from_path.total_bytes, rep_from_bytes.total_bytes);
    assert_eq!(rep_from_path.header.coreui_version, 1010);
    assert_eq!(rep_from_path.header.storage_version, 17);
    assert_eq!(rep_from_path.header.platform, "ios");
    assert_eq!(rep_from_path.header.platform_version, "17.0");

    for expected_facet in [
        "AppIcon",
        "Brand",
        "DuplicateBanner",
        "OpaqueBanner",
        "Payload",
        "Photo",
        "QuadAlpha",
        "Scoped/Badge",
        "TinyRawFallback",
    ] {
        assert!(
            rep_from_path
                .facet_names
                .contains(&expected_facet.to_string()),
            "missing facet {expected_facet} in {:?}",
            rep_from_path.facet_names
        );
    }

    // Check LZFSE vs Uncompressed MLEC fallback vs JPEG vs Data vs Color renditions
    let quad_2x = rep_from_path
        .renditions
        .iter()
        .find(|r| r.name == "QuadAlpha" && r.scale == 2)
        .expect("QuadAlpha @2x");
    assert_eq!(quad_2x.compression, "lzfse");
    assert_eq!(quad_2x.pixel_format, "BGRA");
    assert_eq!((quad_2x.width, quad_2x.height), (64, 64));
    assert!(!quad_2x.is_opaque);

    let tiny = rep_from_path
        .renditions
        .iter()
        .find(|r| r.name == "TinyRawFallback")
        .expect("TinyRawFallback");
    assert_eq!(tiny.compression, "uncompressed");
    assert!(rep_from_path.uncompressed_bitmap_bytes > 0);

    let photo = rep_from_path
        .renditions
        .iter()
        .find(|r| r.name == "Photo")
        .expect("Photo");
    assert_eq!(photo.pixel_format, "JPEG");
    assert_eq!(photo.compression, "jpeg");
    assert_eq!((photo.width, photo.height), (8, 8));

    let payload = rep_from_path
        .renditions
        .iter()
        .find(|r| r.name == "Payload")
        .expect("Payload");
    assert_eq!(payload.asset_type, "Data");
    assert_eq!(payload.uti.as_deref(), Some("public.json"));

    let dark_brand = rep_from_path
        .renditions
        .iter()
        .find(|r| r.name == "Brand" && r.appearance == "UIAppearanceDark")
        .expect("Dark Brand");
    assert_eq!(dark_brand.asset_type, "Color");
    assert_eq!(dark_brand.color_space, "p3");
    let comps = dark_brand.color_components.expect("color components");
    assert!((comps[0] - (128.0 / 255.0)).abs() < 1e-6);
    assert!((comps[1] - 1.0).abs() < 1e-6);
    assert!((comps[3] - 0.8).abs() < 1e-6);

    // Duplicate detection MUST catch OpaqueBanner == DuplicateBanner!
    assert!(
        rep_from_path.duplicate_groups.iter().any(|g| {
            g.facet_names.contains(&"OpaqueBanner".to_string())
                && g.facet_names.contains(&"DuplicateBanner".to_string())
                && g.wasted_bytes > 0
        }),
        "expected duplicate group for OpaqueBanner/DuplicateBanner, got {:?}",
        rep_from_path.duplicate_groups
    );
}

#[test]
fn multi_level_btree_and_malformed_bom_resilience() {
    // 1. Corrupt / truncated inputs must never panic
    assert!(BomReader::parse(b"").is_err());
    assert!(BomReader::parse(b"BOMStore\x00\x00\x00\x01truncated").is_err());
    let mut bad = vec![0u8; 64];
    bad[0..8].copy_from_slice(b"BOMStore");
    bad[16..20].copy_from_slice(&999_999u32.to_be_bytes());
    assert!(inspect_car(&bad).is_err());

    // 2. 650 colors -> forces multi-level BOM B+Trees (>200 entries per node) in FACETKEYS, RENDITIONS, and BITMAPKEYS!
    let tmp = tempfile::tempdir().expect("tempdir");
    let xc_dir = tmp.path().join("Large.xcassets");
    fs::create_dir_all(&xc_dir).unwrap();
    fs::write(
        xc_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    for i in 0..650u32 {
        let d = xc_dir.join(format!("Color_{i:04}.colorset"));
        fs::create_dir_all(&d).unwrap();
        let r = (i % 256) as f64 / 255.0;
        fs::write(
            d.join("Contents.json"),
            format!(
                r#"{{"colors":[{{"idiom":"universal","color":{{"color-space":"srgb","components":{{"red":"{r:.4}","green":"0.25","blue":"0.50","alpha":"1.0"}}}}}}],"info":{{"author":"xcode","version":1}}}}"#
            ),
        )
        .unwrap();
    }

    let out_dir = tmp.path().join("out_large");
    let compiled = compile_xcassets(&xc_dir, &out_dir, &CompileXcassetsOptions::macos("14.0"))
        .expect("compile 650-asset catalog");
    assert_eq!(compiled.rendition_count, 650);

    let report = inspect_car(&compiled.car_bytes).expect("inspect 650-asset catalog");
    assert_eq!(report.facet_names.len(), 650);
    assert_eq!(report.renditions.len(), 650);
    assert_eq!(
        report.facet_names.first().map(String::as_str),
        Some("Color_0000")
    );
    assert_eq!(
        report.facet_names.last().map(String::as_str),
        Some("Color_0649")
    );
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn macos_assetutil_actool_and_swift_appkit_bundle_verification() {
    use std::process::Command;

    let tmp = tempfile::tempdir().expect("tempdir");
    let xc_dir = tmp.path().join("Assets.xcassets");
    let xcloom_out = tmp.path().join("xcloom_out");
    build_multi_asset_xcassets(&xc_dir);

    // Also include a custom SF Symbol `.symbolset` (with LZFSE-compressible path + multi-weight layers)
    // and a Vector SVG `.imageset` so `/usr/bin/xcrun assetutil --info` validates Vector Glyph (1017) too!
    let sym_dir = xc_dir.join("custom.bolt.symbolset");
    fs::create_dir_all(&sym_dir).unwrap();
    let repeated_seg: String = (0..40)
        .map(|i| format!("L{} {}", 1400 + (i % 25), 1440 + (i % 20)))
        .collect::<Vec<_>>()
        .join(" ");
    let sf_svg = format!(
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
  <g id="Regular-M"><path d="M1395 1436 {repeated_seg} Z"/></g>
  <g id="Black-L"><path d="M2855 2226 L2985 2226 L2920 2306 Z"/></g>
 </g>
</svg>"#
    );
    fs::write(sym_dir.join("custom.bolt.svg"), &sf_svg).unwrap();
    fs::write(
        sym_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"symbols":[{"filename":"custom.bolt.svg","idiom":"universal"}]}"#,
    )
    .unwrap();

    let svg_img_dir = xc_dir.join("SparkleVec.imageset");
    fs::create_dir_all(&svg_img_dir).unwrap();
    fs::write(
        svg_img_dir.join("sparkle.svg"),
        r#"<?xml version="1.0" encoding="UTF-8"?><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10"/></svg>"#,
    )
    .unwrap();
    fs::write(
        svg_img_dir.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"sparkle.svg"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // A. Compile with pure-Rust xcloom-car. The plain-SVG `.imageset` is a vector image (like
    // actool: an SVG vector rendition plus 1x/2x/3x bitmaps), so the strict compile succeeds.
    let compiled = compile_xcassets(&xc_dir, &xcloom_out, &CompileXcassetsOptions::ios("17.0"))
        .expect("xcloom compile_xcassets");
    assert!(compiled.unsupported_assets.is_empty());

    // B. Verify `/usr/bin/xcrun assetutil --info` accepts our Assets.car (including multi-level B+Tree & Vector Glyphs) with exit 0 and valid JSON!
    let assetutil = Command::new("/usr/bin/xcrun")
        .args(["assetutil", "--info"])
        .arg(&compiled.car_path)
        .output()
        .expect("run xcrun assetutil");
    assert!(
        assetutil.status.success(),
        "assetutil --info failed (status {:?}): stderr={}",
        assetutil.status,
        String::from_utf8_lossy(&assetutil.stderr)
    );
    let assetutil_json: serde_json::Value =
        serde_json::from_slice(&assetutil.stdout).expect("assetutil stdout must be valid JSON");
    let arr = assetutil_json.as_array().expect("assetutil JSON array");
    assert!(
        arr.len() >= 12,
        "expected header + all renditions in assetutil JSON"
    );

    for expected_name in [
        "AppIcon",
        "Brand",
        "OpaqueBanner",
        "Payload",
        "Photo",
        "QuadAlpha",
        "Scoped/Badge",
        "TinyRawFallback",
        "custom.bolt",
        "SparkleVec",
    ] {
        assert!(
            arr.iter()
                .any(|obj| obj.get("Name").and_then(|v| v.as_str()) == Some(expected_name)),
            "assetutil JSON missing asset '{expected_name}'"
        );
    }
    assert!(
        arr.iter().any(|obj| {
            obj.get("Name").and_then(|v| v.as_str()) == Some("custom.bolt")
                && obj.get("AssetType").and_then(|v| v.as_str()) == Some("Vector Glyph")
        }),
        "assetutil JSON must report custom.bolt as Vector Glyph"
    );
    assert!(
        arr.iter().any(|obj| {
            obj.get("Name").and_then(|v| v.as_str()) == Some("SparkleVec")
                && obj.get("AssetType").and_then(|v| v.as_str()) == Some("Vector")
        }),
        "assetutil JSON must report the SparkleVec SVG vector rendition"
    );
    let mut sparkle_bitmaps: Vec<(u64, u64)> = arr
        .iter()
        .filter(|obj| {
            obj.get("Name").and_then(|v| v.as_str()) == Some("SparkleVec")
                && obj.get("AssetType").and_then(|v| v.as_str()) == Some("Image")
        })
        .map(|obj| {
            (
                obj.get("Scale").and_then(|v| v.as_u64()).unwrap_or(0),
                obj.get("PixelWidth").and_then(|v| v.as_u64()).unwrap_or(0),
            )
        })
        .collect();
    sparkle_bitmaps.sort();
    assert_eq!(
        sparkle_bitmaps,
        vec![(1, 24), (2, 48), (3, 72)],
        "pre-rendered SparkleVec bitmaps"
    );

    // Optional multi-second external `actool` + `swift` AppKit JIT compiler check (`XCLOOM_SLOW_ORACLE_TESTS=1`).
    if std::env::var_os("XCLOOM_SLOW_ORACLE_TESTS").is_none() {
        return;
    }

    let actool_out = tmp.path().join("actool_out");
    fs::create_dir_all(&actool_out).unwrap();

    // C. Compile the exact same `.xcassets` with real `xcrun actool` and verify `inspect_car` parses actool's binary!
    let actool_status = Command::new("/usr/bin/xcrun")
        .args([
            "actool",
            "--compile",
            actool_out.to_str().unwrap(),
            "--platform",
            "iphoneos",
            "--minimum-deployment-target",
            "17.0",
            "--app-icon",
            "AppIcon",
            "--output-partial-info-plist",
            actool_out.join("partial.plist").to_str().unwrap(),
        ])
        .arg(&xc_dir)
        .output()
        .expect("run xcrun actool");
    assert!(
        actool_status.status.success(),
        "actool failed: {}",
        String::from_utf8_lossy(&actool_status.stderr)
    );
    let actool_report =
        inspect_car(actool_out.join("Assets.car")).expect("inspect_car on Xcode actool output");
    for expected_facet in [
        "AppIcon",
        "Brand",
        "Payload",
        "Photo",
        "QuadAlpha",
        "Scoped/Badge",
    ] {
        assert!(
            actool_report
                .facet_names
                .contains(&expected_facet.to_string()),
            "inspect_car on actool output missed facet {expected_facet}: {:?}",
            actool_report.facet_names
        );
    }

    // Also build a 260-color multi-level B+Tree catalog to test boundary lookups in real CoreUI!
    let big_xc = tmp.path().join("BigTree.xcassets");
    fs::create_dir_all(&big_xc).unwrap();
    fs::write(
        big_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    for i in 0..260u32 {
        let d = big_xc.join(format!("Slot_{i:04}.colorset"));
        fs::create_dir_all(&d).unwrap();
        let g = (i as f64) / 260.0;
        fs::write(
            d.join("Contents.json"),
            format!(
                r#"{{"colors":[{{"idiom":"universal","color":{{"color-space":"srgb","components":{{"red":"0.20","green":"{g:.5}","blue":"0.60","alpha":"1.0"}}}}}}],"info":{{"author":"xcode","version":1}}}}"#
            ),
        )
        .unwrap();
    }
    let big_out = tmp.path().join("big_out");
    let big_compiled = compile_xcassets(&big_xc, &big_out, &CompileXcassetsOptions::macos("14.0"))
        .expect("compile big tree");
    let big_assetutil = Command::new("/usr/bin/xcrun")
        .args(["assetutil", "--info"])
        .arg(&big_compiled.car_path)
        .output()
        .expect("assetutil big tree");
    assert!(
        big_assetutil.status.success(),
        "assetutil failed on multi-level B+Tree car: {}",
        String::from_utf8_lossy(&big_assetutil.stderr)
    );

    // D. Real Swift `AppKit` / `CoreUI` runtime verification via `Bundle(path:)` (100% offscreen, zero windows/focus)!
    let make_bundle = |name: &str, bundle_id: &str, car_src: &Path| -> std::path::PathBuf {
        let bdir = tmp.path().join(format!("{name}.bundle"));
        let res_dir = bdir.join("Contents/Resources");
        fs::create_dir_all(&res_dir).unwrap();
        let plist_xml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{bundle_id}</string>
<key>CFBundleName</key><string>{name}</string>
</dict></plist>"#
        );
        fs::write(bdir.join("Contents/Info.plist"), plist_xml).unwrap();
        fs::copy(car_src, res_dir.join("Assets.car")).unwrap();
        bdir
    };

    let main_bundle_path = make_bundle(
        "XCLoomCarTest",
        "com.example.xcloomcartest",
        &compiled.car_path,
    );
    let big_bundle_path = make_bundle(
        "XCLoomBigTree",
        "com.example.xcloombigtree",
        &big_compiled.car_path,
    );

    let swift_script = tmp.path().join("verify_bundle.swift");
    fs::write(
        &swift_script,
        r#"
import AppKit
import CoreGraphics
import Foundation

func fail(_ msg: String) -> Never {
    fputs("SWIFT_VERIFY_FAIL: \(msg)\n", stderr)
    exit(1)
}

let args = CommandLine.arguments
guard let bundle = Bundle(path: args[1]),
      let bigBundle = Bundle(path: args[2]) else {
    fail("Failed to open test bundles")
}

func sampleRgba(_ image: NSImage, pxWidth: Int, pxHeight: Int) -> [UInt8] {
    var rect = NSRect(x: 0, y: 0, width: image.size.width, height: image.size.height)
    guard let cg = image.cgImage(forProposedRect: &rect, context: nil, hints: nil) else {
        fail("Failed to obtain CGImage for \(image)")
    }
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    var buf = [UInt8](repeating: 0, count: pxWidth * pxHeight * 4)
    let info = CGImageAlphaInfo.premultipliedLast.rawValue
    guard let ctx = CGContext(
        data: &buf,
        width: pxWidth,
        height: pxHeight,
        bitsPerComponent: 8,
        bytesPerRow: pxWidth * 4,
        space: cs,
        bitmapInfo: info
    ) else {
        fail("Failed to create CGContext")
    }
    ctx.draw(cg, in: CGRect(x: 0, y: 0, width: pxWidth, height: pxHeight))
    return buf
}

func assertNear(_ actual: UInt8, _ expected: UInt8, tol: Int = 4, label: String) {
    if abs(Int(actual) - Int(expected)) > tol {
        fail("\(label): actual=\(actual) expected=\(expected)")
    }
}

// 1. Verify QuadAlpha PNG (LZFSE KCBC chunks, row order, channel order, premultiplied alpha)
guard let quadImg = bundle.image(forResource: "QuadAlpha") else {
    fail("Missing QuadAlpha image")
}
let quadBuf = sampleRgba(quadImg, pxWidth: 64, pxHeight: 64)
let pxAt = { (x: Int, y: Int) -> [UInt8] in
    let off = (y * 64 + x) * 4
    return Array(quadBuf[off..<off+4])
}
// Top-Left (10, 10): Opaque Red [240, 40, 20, 255]
let tl = pxAt(10, 10)
assertNear(tl[0], 240, label: "QuadAlpha TL.R")
assertNear(tl[1], 40, label: "QuadAlpha TL.G")
assertNear(tl[2], 20, label: "QuadAlpha TL.B")
assertNear(tl[3], 255, label: "QuadAlpha TL.A")

// Top-Right (50, 10): Opaque Green [20, 220, 60, 255]
let tr = pxAt(50, 10)
assertNear(tr[0], 20, label: "QuadAlpha TR.R")
assertNear(tr[1], 220, label: "QuadAlpha TR.G")
assertNear(tr[2], 60, label: "QuadAlpha TR.B")
assertNear(tr[3], 255, label: "QuadAlpha TR.A")

// Bottom-Left (10, 50): Premultiplied 50% Alpha Blue [30*128/255=15, 80*128/255=40, 240*128/255=120, 128]
let bl = pxAt(10, 50)
assertNear(bl[0], 15, label: "QuadAlpha BL.pR")
assertNear(bl[1], 40, label: "QuadAlpha BL.pG")
assertNear(bl[2], 120, label: "QuadAlpha BL.pB")
assertNear(bl[3], 128, label: "QuadAlpha BL.A")

// 2. Verify TinyRawFallback (MLEC v2 uncompressed fallback) & JPEG Photo & Scoped/Badge
guard bundle.image(forResource: "TinyRawFallback") != nil else {
    fail("Missing TinyRawFallback image")
}
guard let photoImg = bundle.image(forResource: "Photo") else {
    fail("Missing JPEG Photo image")
}
let photoBuf = sampleRgba(photoImg, pxWidth: 8, pxHeight: 8)
if photoBuf[0] < 200 || photoBuf[3] != 255 {
    fail("Unexpected JPEG Photo pixel: \(Array(photoBuf[0..<4]))")
}

// 3. Verify Light + Dark Named Colors (`Brand` & namespaced `Scoped/Badge`)
guard let brandColor = NSColor(named: "Brand", bundle: bundle) else {
    fail("Missing Brand color")
}
let aqua = NSAppearance(named: .aqua)!
aqua.performAsCurrentDrawingAppearance {
    guard let c = brandColor.usingColorSpace(.sRGB) else { fail("Light Brand sRGB conversion") }
    if abs(c.redComponent - 0.25) > 0.01 || abs(c.greenComponent - 0.50) > 0.01 || abs(c.blueComponent - 0.75) > 0.01 || abs(c.alphaComponent - 1.0) > 0.01 {
        fail("Light Brand mismatch: \(c)")
    }
}
let darkAqua = NSAppearance(named: .darkAqua)!
darkAqua.performAsCurrentDrawingAppearance {
    guard let c = brandColor.usingColorSpace(.displayP3) else { fail("Dark Brand P3 conversion") }
    if abs(c.redComponent - (128.0 / 255.0)) > 0.02 || abs(c.greenComponent - 1.0) > 0.02 || abs(c.blueComponent - (64.0 / 255.0)) > 0.02 || abs(c.alphaComponent - 0.8) > 0.02 {
        fail("Dark Brand mismatch: \(c)")
    }
}
guard NSColor(named: "Scoped/Badge", bundle: bundle) != nil else {
    fail("Missing namespaced Scoped/Badge color")
}

// 4. Verify NSDataAsset JSON payload & UTI
guard let dataAsset = NSDataAsset(name: "Payload", bundle: bundle) else {
    fail("Missing Payload NSDataAsset")
}
let jsonStr = String(data: dataAsset.data, encoding: .utf8) ?? ""
if jsonStr != "{\"engine\":\"xcloom-car\",\"version\":7,\"ok\":true}" {
    fail("Payload data mismatch: \(jsonStr)")
}
if dataAsset.typeIdentifier != "public.json" {
    fail("Payload UTI mismatch: \(dataAsset.typeIdentifier)")
}

// 5. Verify Multi-Level B+Tree boundary lookups (`Slot_0000`, `Slot_0199`, `Slot_0200`, `Slot_0201`, `Slot_0259`)
for idx in [0, 129, 130, 199, 200, 201, 259] {
    let name = String(format: "Slot_%04d", idx)
    guard let sc = NSColor(named: name, bundle: bigBundle) else {
        fail("Multi-level B+Tree failed to resolve \(name)")
    }
    aqua.performAsCurrentDrawingAppearance {
        guard let c = sc.usingColorSpace(.sRGB) else { fail("sRGB \(name)") }
        let expectedG = CGFloat(idx) / 260.0
        if abs(c.greenComponent - expectedG) > 0.01 {
            fail("Wrong color value for \(name): got \(c.greenComponent), expected \(expectedG)")
        }
    }
}

print("SWIFT_COREUI_OK")
"#,
    )
    .unwrap();

    let swift_mod_cache = tmp.path().join("swift_mod_cache");
    fs::create_dir_all(&swift_mod_cache).unwrap();
    let swift_out = Command::new("/usr/bin/xcrun")
        .args(["swift", "-module-cache-path"])
        .arg(&swift_mod_cache)
        .arg(&swift_script)
        .arg(&main_bundle_path)
        .arg(&big_bundle_path)
        .env("TMPDIR", tmp.path())
        .output()
        .expect("run swift AppKit verification");
    assert!(
        swift_out.status.success(),
        "Swift CoreUI/AppKit verification failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&swift_out.stdout),
        String::from_utf8_lossy(&swift_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&swift_out.stdout).contains("SWIFT_COREUI_OK"),
        "expected SWIFT_COREUI_OK marker"
    );
}

#[test]
fn adversarial_path_traversal_symlinks_png_bomb_and_namespaced_appicon() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let secret_file = tmp.path().join("host_secret.txt");
    fs::write(&secret_file, b"TOP_SECRET_HOST_CREDENTIAL").unwrap();

    // 1a. Reject `..` / `/` / `\` traversal in dataset, imageset, and appiconset filenames
    for bad_filename in [
        "../../host_secret.txt",
        "../host_secret.txt",
        "sub/file.json",
        r"..\host_secret.txt",
    ] {
        let xc = tmp
            .path()
            .join(format!("Trav_{}.xcassets", bad_filename.len()));
        let ds = xc.join("Evil.dataset");
        fs::create_dir_all(&ds).unwrap();
        fs::write(
            ds.join("Contents.json"),
            serde_json::json!({
                "data": [{"idiom": "universal", "filename": bad_filename}],
                "info": {"author": "xcode", "version": 1}
            })
            .to_string(),
        )
        .unwrap();
        let err = compile_xcassets(
            &xc,
            tmp.path().join("out_trav"),
            &CompileXcassetsOptions::default(),
        )
        .expect_err("path traversal filename must be rejected");
        assert!(
            err.to_string().contains("unsafe asset filename"),
            "unexpected error for {bad_filename}: {err}"
        );
    }

    // 1b. Reject symlinked asset files & skip symlinked directories inside `.xcassets`
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlinked dataset payload file -> MUST fail rather than packing host file into DWAR!
        let xc_sym = tmp.path().join("SymFile.xcassets");
        let ds_sym = xc_sym.join("Leak.dataset");
        fs::create_dir_all(&ds_sym).unwrap();
        symlink(&secret_file, ds_sym.join("leak.txt")).unwrap();
        fs::write(
            ds_sym.join("Contents.json"),
            r#"{"data":[{"idiom":"universal","filename":"leak.txt"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        let err = compile_xcassets(
            &xc_sym,
            tmp.path().join("out_sym"),
            &CompileXcassetsOptions::default(),
        )
        .expect_err("symlinked asset file must be rejected");
        assert!(
            err.to_string().contains("symlink"),
            "expected symlink rejection error, got: {err}"
        );

        // Symlinked directory inside `.xcassets` pointing outside -> MUST be skipped cleanly!
        let outside_group = tmp.path().join("outside_group");
        let outside_ds = outside_group.join("Exfil.dataset");
        fs::create_dir_all(&outside_ds).unwrap();
        fs::write(
            outside_ds.join("secret.json"),
            b"TOP_SECRET_HOST_CREDENTIAL",
        )
        .unwrap();
        fs::write(
            outside_ds.join("Contents.json"),
            r#"{"data":[{"idiom":"universal","filename":"secret.json"}],"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();

        let xc_dir_sym = tmp.path().join("SymDir.xcassets");
        fs::create_dir_all(&xc_dir_sym).unwrap();
        symlink(&outside_group, xc_dir_sym.join("LinkedGroup")).unwrap();
        let res = compile_xcassets(
            &xc_dir_sym,
            tmp.path().join("out_sym_dir"),
            &CompileXcassetsOptions::default(),
        )
        .expect("symlinked group directory should be skipped without error");
        assert!(
            !res.facet_names.contains(&"Exfil".to_string()),
            "symlinked directory must not be traversed"
        );
        assert!(!res
            .car_bytes
            .windows(b"TOP_SECRET_HOST_CREDENTIAL".len())
            .any(|w| w == b"TOP_SECRET_HOST_CREDENTIAL"));

        // Symlinked `.xcassets` root -> MUST be rejected!
        let sym_root = tmp.path().join("RootLink.xcassets");
        symlink(&xc_dir_sym, &sym_root).unwrap();
        assert!(compile_xcassets(
            &sym_root,
            tmp.path().join("out_sym_root"),
            &CompileXcassetsOptions::default()
        )
        .is_err());
    }

    // 2. Forged 65535x65535 PNG IHDR allocation bomb -> MUST fail immediately before allocating buffer!
    let crc32_ieee = |bytes: &[u8]| -> u32 {
        let mut c = 0xffff_ffffu32;
        for &b in bytes {
            c ^= b as u32;
            for _ in 0..8 {
                c = if (c & 1) != 0 {
                    (c >> 1) ^ 0xedb8_8320
                } else {
                    c >> 1
                };
            }
        }
        !c
    };
    let mut png_bomb = Vec::new();
    png_bomb.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr_type_and_body = Vec::new();
    ihdr_type_and_body.extend_from_slice(b"IHDR");
    ihdr_type_and_body.extend_from_slice(&65_535u32.to_be_bytes());
    ihdr_type_and_body.extend_from_slice(&65_535u32.to_be_bytes());
    ihdr_type_and_body.extend_from_slice(&[8, 6, 0, 0, 0]); // RGBA8
    png_bomb.extend_from_slice(&13u32.to_be_bytes());
    png_bomb.extend_from_slice(&ihdr_type_and_body);
    png_bomb.extend_from_slice(&crc32_ieee(&ihdr_type_and_body).to_be_bytes());
    // Minimal IDAT + IEND so PNG header parser reaches frame info cleanly
    let idat = b"IDAT\x78\x9c\x03\x00\x00\x00\x00\x01";
    png_bomb.extend_from_slice(&((idat.len() - 4) as u32).to_be_bytes());
    png_bomb.extend_from_slice(idat);
    png_bomb.extend_from_slice(&crc32_ieee(idat).to_be_bytes());
    png_bomb.extend_from_slice(&0u32.to_be_bytes());
    png_bomb.extend_from_slice(b"IEND");
    png_bomb.extend_from_slice(&crc32_ieee(b"IEND").to_be_bytes());

    let xc_bomb = tmp.path().join("Bomb.xcassets");
    let img_bomb = xc_bomb.join("Huge.imageset");
    fs::create_dir_all(&img_bomb).unwrap();
    fs::write(img_bomb.join("bomb.png"), &png_bomb).unwrap();
    fs::write(
        img_bomb.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"bomb.png","scale":"1x"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    let bomb_err = compile_xcassets(
        &xc_bomb,
        tmp.path().join("out_bomb"),
        &CompileXcassetsOptions::default(),
    )
    .expect_err("65535x65535 PNG header bomb must be rejected before allocation");
    assert!(
        format!("{bomb_err:#}").contains("exceed safety limits"),
        "unexpected bomb error: {bomb_err:#}"
    );

    // 3. Namespaced `Brand/AppIcon.appiconset` (`provides-namespace: true`) -> loose root PNGs + leaf `CFBundleIconFiles`!
    let xc_ns_icon = tmp.path().join("NamespacedIcon.xcassets");
    let brand_group = xc_ns_icon.join("Brand");
    let ns_icon_dir = brand_group.join("AppIcon.appiconset");
    fs::create_dir_all(&ns_icon_dir).unwrap();
    fs::write(
        brand_group.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#,
    )
    .unwrap();
    let icon_16 = vec![120u8; 16 * 16 * 4];
    write_rgba_png(&ns_icon_dir.join("icon.png"), 16, 16, &icon_16);
    fs::write(
        ns_icon_dir.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"icon.png"}],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let out_ns_icon = tmp.path().join("out_ns_icon");
    let compiled_ns = compile_xcassets(
        &xc_ns_icon,
        &out_ns_icon,
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect("namespaced Brand/AppIcon.appiconset must compile cleanly");
    assert!(out_ns_icon.join("AppIcon60x60@2x.png").is_file());
    assert!(
        !out_ns_icon.join("AppIcon60x60@3x.png").exists(),
        "actool writes no 60x60@3x loose icon"
    );
    assert!(out_ns_icon.join("AppIcon76x76@2x~ipad.png").is_file());

    let cf_icons = compiled_ns
        .partial_info_plist
        .get("CFBundleIcons")
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("CFBundlePrimaryIcon"))
        .and_then(|v| v.as_dictionary())
        .and_then(|d| d.get("CFBundleIconFiles"))
        .and_then(|v| v.as_array())
        .expect("CFBundleIconFiles array");
    assert_eq!(cf_icons, &vec![PlistValue::String("AppIcon60x60".into())]);
}

// ============================================================================
// v0.9 Test Pyramid: VectorGlyph (.symbolset & SVG), Adaptive storage_version,
// PNG Color/Depth/Dimension Edge Cases, & Corrupt ISTC/DWAR Fuzzing
// ============================================================================

#[test]
fn symbolset_sf_template_weights_and_sizes_compile_to_1017_gvs() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Symbols.xcassets");
    let sym = xc.join("custom.waveform.symbolset");
    fs::create_dir_all(&sym).unwrap();

    let sf_svg = r#"<?xml version="1.0" encoding="UTF-8"?>
<svg version="1.1" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 3300 2200">
 <defs><linearGradient id="g0"/></defs>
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
  <g id="Ultralight-S"><g><path d="M10 10 L20 20 L10 20 Z"/></g></g>
  <g id="Thin-S"><path d="M10 10 L22 20 L10 20 Z"/></g>
  <g id="Light-S"><path d="M10 10 L24 20 L10 20 Z"/></g>
  <g id="Regular-M"><path d="M1395 1436 L1465 1436 L1430 1506 Z"/></g>
  <g id="Medium-M"><path d="M10 10 L32 30 L10 30 Z"/></g>
  <g id="Semibold-M"><path d="M10 10 L34 30 L10 30 Z"/></g>
  <g id="Bold-L"><path d="M10 10 L40 40 L10 40 Z"/></g>
  <g id="Heavy-L"><path d="M10 10 L42 40 L10 40 Z"/></g>
  <g id="Black-L"><path d="M10 10 L44 40 L10 40 Z"/></g>
 </g>
</svg>"#;
    fs::write(sym.join("waveform.svg"), sf_svg).unwrap();
    fs::write(
        sym.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"symbols":[{"filename":"waveform.svg","idiom":"universal"}]}"#,
    )
    .unwrap();

    let out = tmp.path().join("out");
    let compiled = compile_xcassets(&xc, &out, &CompileXcassetsOptions::ios("17.0")).unwrap();
    // Like actool: one Vector Glyph per weight/size layer, plus 9 pre-rendered caches
    // (15/17/20 pt at 1x/2x/3x) for the Regular-Medium glyph only.
    assert_eq!(compiled.rendition_count, 9 + 9);
    assert_eq!(compiled.facet_names, vec!["custom.waveform".to_string()]);

    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert_eq!(rep.renditions.len(), 18);
    for k in [
        "kCRThemeGlyphWeightName",
        "kCRThemeGlyphSizeName",
        "kCRThemeDeploymentTargetName",
    ] {
        assert!(
            rep.header.key_format.iter().any(|f| f == k),
            "{k} in {:?}",
            rep.header.key_format
        );
    }
    let glyphs: Vec<_> = rep
        .renditions
        .iter()
        .filter(|r| r.kind == AssetKind::VectorGlyph)
        .collect();
    assert_eq!(glyphs.len(), 9);
    for r in &glyphs {
        assert_eq!(r.asset_type, "Vector Glyph");
        assert_eq!(r.pixel_format, "SVG");
        assert_eq!(r.scale, 1);
        assert!(r.width > 0 && r.height > 0);
    }
    let mut caches: Vec<(u32, u32, u32)> = rep
        .renditions
        .iter()
        .filter(|r| r.kind == AssetKind::Image)
        .map(|r| {
            assert_eq!(r.pixel_format, "GA8");
            (r.scale, r.width, r.height)
        })
        .collect();
    caches.sort_unstable();
    // Regular-M is 70 x 70 template units at 17/100 pt per unit: 11.9 pt at 17 pt.
    assert_eq!(
        caches,
        vec![
            (1, 11, 11),
            (1, 12, 12),
            (1, 14, 14),
            (2, 21, 21),
            (2, 24, 24),
            (2, 28, 28),
            (3, 32, 32),
            (3, 36, 36),
            (3, 42, 42)
        ]
    );
    // Multi-weight renditions inside a single symbolset must NOT trigger false cross-facet duplicates
    assert!(rep.duplicate_groups.is_empty());
}

/// actool refuses a `.symbolset` whose SVG is not an SF Symbols template ("must have a glyph for
/// Regular weight Medium size"); the compiler must fail the same way instead of inventing a glyph.
#[test]
fn symbolset_plain_svg_is_rejected_like_actool() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("PlainSym.xcassets");
    let sym = xc.join("plain.star.symbolset");
    fs::create_dir_all(&sym).unwrap();
    let plain_svg = br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 28"><polygon points="16,2 30,26 2,26"/></svg>"#;
    fs::write(sym.join("star.svg"), plain_svg).unwrap();
    fs::write(
        sym.join("Contents.json"),
        r#"{"symbols":[{"filename":"star.svg","idiom":"universal"}]}"#,
    )
    .unwrap();

    for allow in [false, true] {
        let err = compile_xcassets_multi_with_policy(
            std::slice::from_ref(&xc),
            tmp.path().join("out"),
            &CompileXcassetsOptions::ios("17.0"),
            allow,
        )
        .unwrap_err();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("must have a glyph for Regular weight Medium size"),
            "{msg}"
        );
        assert!(msg.contains("plain.star"), "{msg}");
    }

    // A Regular-M layer without the template guides is refused too ("is missing a baseline
    // guide for Baseline-S" in actool).
    fs::write(
        sym.join("star.svg"),
        br#"<svg xmlns="http://www.w3.org/2000/svg" width="3300" height="2200"><g id="Symbols"><g id="Regular-M"><path d="M10,10 L90,10 L90,90 Z"/></g></g></svg>"#,
    )
    .unwrap();
    let err = compile_xcassets(
        &xc,
        tmp.path().join("out2"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("missing a baseline guide for Baseline-S"),
        "{err:#}"
    );
}

/// Corpus Bug #3: Apple SF Symbols Variable Template v4.0 containing only the 3 Small-scale anchor
/// layers (`Ultralight-S`, `Regular-S`, `Black-S`, no `Regular-M`) must compile cleanly on iOS and
/// macOS, while incomplete anchor sets or pre-v3.0 templates without `Regular-M` are still refused.
#[test]
fn symbolset_v4_small_scale_variable_template_compiles_and_validates_anchors() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("VarSym.xcassets");
    let sym = xc.join("tomato.fresh.symbolset");
    fs::create_dir_all(&sym).unwrap();
    fs::write(
        sym.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"symbols":[{"filename":"tomato.fresh.svg","idiom":"universal"}]}"#,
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

    // iOS: 3 VectorGlyphs (Ultralight-S, Regular-S, Black-S) + 9 synthesized Regular-Medium caches (15/17/20pt @ 1x/2x/3x)
    let out_ios = tmp.path().join("out_ios");
    let compiled_ios =
        compile_xcassets(&xc, &out_ios, &CompileXcassetsOptions::ios("17.0")).unwrap();
    let rep_ios = inspect_car(&compiled_ios.car_bytes).unwrap();
    let vgs_ios: Vec<_> = rep_ios
        .renditions
        .iter()
        .filter(|r| r.kind == AssetKind::VectorGlyph)
        .collect();
    assert_eq!(
        vgs_ios.len(),
        3,
        "must emit Ultralight-S, Regular-S, Black-S VectorGlyphs"
    );
    let caches_ios: Vec<_> = rep_ios
        .renditions
        .iter()
        .filter(|r| r.name == "tomato.fresh" && r.kind == AssetKind::Image)
        .collect();
    assert_eq!(
        caches_ios.len(),
        9,
        "iOS interpolatable Small-scale symbol must emit 9 Regular-Medium cached bitmaps"
    );
    assert!(rep_ios.duplicate_groups.is_empty());

    // macOS: 3 VectorGlyphs + 12 synthesized caches (Regular-Medium & Regular-Large at 11/13/17pt @ 1x/2x)
    let out_mac = tmp.path().join("out_mac");
    let compiled_mac =
        compile_xcassets(&xc, &out_mac, &CompileXcassetsOptions::macos("14.0")).unwrap();
    let rep_mac = inspect_car(&compiled_mac.car_bytes).unwrap();
    let vgs_mac: Vec<_> = rep_mac
        .renditions
        .iter()
        .filter(|r| r.kind == AssetKind::VectorGlyph)
        .collect();
    assert_eq!(vgs_mac.len(), 3);
    let caches_mac: Vec<_> = rep_mac
        .renditions
        .iter()
        .filter(|r| r.name == "tomato.fresh" && r.kind == AssetKind::Image)
        .collect();
    assert_eq!(
        caches_mac.len(),
        12,
        "macOS interpolatable Small-scale symbol must emit 6 Medium + 6 Large cached bitmaps"
    );

    // Incomplete Small-scale anchors (missing Black-S) without Regular-M must still fail like actool
    let missing_black = v4_small_svg.replace(
        r#"<g id="Black-S"><path d="M2852 626 L2928 626 L2890 696 Z"/></g>"#,
        "",
    );
    fs::write(sym.join("tomato.fresh.svg"), missing_black).unwrap();
    let err = compile_xcassets(
        &xc,
        tmp.path().join("out_bad1"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("must have a glyph for Regular weight Medium size"),
        "expected Regular-M refusal when Black-S anchor is missing: {err:#}"
    );

    // Pre-v3.0 template (`Template v.2.0`) with Small-scale anchors only must also fail like actool
    let v2_small = v4_small_svg.replace("Template v.4.0", "Template v.2.0");
    fs::write(sym.join("tomato.fresh.svg"), v2_small).unwrap();
    let err = compile_xcassets(
        &xc,
        tmp.path().join("out_bad2"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("must have a glyph for Regular weight Medium size"),
        "expected Regular-M refusal for Template v.2.0 without Regular-M: {err:#}"
    );
}

#[test]
fn imageset_svg_viewbox_and_width_height_render_like_actool() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("SvgImg.xcassets");

    // 1. viewBox comma-separated, template rendering
    let d1 = xc.join("CommaBox.imageset");
    fs::create_dir_all(&d1).unwrap();
    fs::write(
        d1.join("c.svg"),
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0,0,40,30"><rect width="40" height="30"/></svg>"#,
    )
    .unwrap();
    fs::write(
        d1.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"c.svg"}],"properties":{"template-rendering-intent":"template"}}"#,
    )
    .unwrap();

    // 2. width="18px" height="22px" without viewBox
    let d2 = xc.join("ExplicitWH.imageset");
    fs::create_dir_all(&d2).unwrap();
    fs::write(
        d2.join("wh.svg"),
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="18px" height="22px"><circle cx="9" cy="11" r="8"/></svg>"#,
    )
    .unwrap();
    fs::write(
        d2.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"wh.svg"}]}"#,
    )
    .unwrap();

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap();
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    for (name, w, h) in [("CommaBox", 40u32, 30u32), ("ExplicitWH", 18, 22)] {
        let vector: Vec<_> = rep
            .renditions
            .iter()
            .filter(|r| r.name == name && r.kind == AssetKind::Vector)
            .collect();
        assert_eq!(vector.len(), 1, "{name}: one SVG vector rendition");
        assert_eq!(vector[0].pixel_format, "SVG");
        let mut bitmaps: Vec<(u32, u32, u32)> = rep
            .renditions
            .iter()
            .filter(|r| r.name == name && r.kind == AssetKind::Image)
            .map(|r| (r.scale, r.width, r.height))
            .collect();
        bitmaps.sort_unstable();
        assert_eq!(
            bitmaps,
            vec![(1, w, h), (2, 2 * w, 2 * h), (3, 3 * w, 3 * h)],
            "{name}"
        );
    }

    // Units other than px and platforms other than iOS/macOS are refused explicitly, never mis-rendered.
    fs::write(
        d2.join("wh.svg"),
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="18px" height="22pt"><circle cx="9" cy="11" r="8"/></svg>"#,
    )
    .unwrap();
    let err = compile_xcassets(
        &xc,
        tmp.path().join("out2"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains(UNSUPPORTED_ASSET_CODE) && err.contains("ExplicitWH") && err.contains("22pt"),
        "{err}"
    );
    let watch_opts = CompileXcassetsOptions {
        platform: "watchos".to_string(),
        minimum_deployment_target: "10.0".to_string(),
        app_icon_name: None,
    };
    let err = compile_xcassets(&xc, tmp.path().join("out3"), &watch_opts)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains(UNSUPPORTED_ASSET_CODE) && err.contains("CommaBox"),
        "{err}"
    );
}

#[test]
fn svg_lzfse_dwar_compression_and_uncompressed_duplicate_detection() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("DupSvg.xcassets");
    // Build a >900B repetitive SVG that LZFSE compresses significantly smaller than raw
    let mut big_svg = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">"#,
    );
    for i in 0..30 {
        big_svg.push_str(&format!(
            r#"<circle cx="{}" cy="{}" r="12" fill="black"/>"#,
            10 + (i % 10),
            10 + (i % 8)
        ));
    }
    big_svg.push_str("</svg>");
    let expected_sha = hex::encode(Sha256::digest(big_svg.as_bytes()));

    for (set, file) in [("PrimaryGlyph", "g.svg"), ("ClonedGlyph", "g2.svg")] {
        let s = xc.join(format!("{set}.imageset"));
        fs::create_dir_all(&s).unwrap();
        fs::write(s.join(file), &big_svg).unwrap();
        fs::write(
            s.join("Contents.json"),
            format!(r#"{{"images":[{{"filename":"{file}","idiom":"universal"}}],"properties":{{"preserves-vector-representation":true}}}}"#),
        )
        .unwrap();
    }

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap();
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    let vectors: Vec<_> = rep
        .renditions
        .iter()
        .filter(|r| r.kind == AssetKind::Vector)
        .collect();
    assert_eq!(vectors.len(), 2);
    for r in &vectors {
        assert_eq!(
            r.compression, "lzfse",
            "repetitive >900B SVG must use LZFSE DWAR"
        );
        assert_eq!(
            r.payload_bytes,
            big_svg.len() as u64,
            "payload_bytes must reflect uncompressed SVG size"
        );
        assert_eq!(
            r.payload_sha256, expected_sha,
            "inspect_car must hash uncompressed SVG bytes"
        );
        assert!(
            r.size_on_disk < (big_svg.len() as u64) + 184,
            "LZFSE must shrink on-disk ISTC size"
        );
    }
    let svg_group = rep
        .duplicate_groups
        .iter()
        .find(|g| g.payload_sha256 == expected_sha)
        .expect("duplicate SVG payload detected");
    assert_eq!(
        svg_group.facet_names,
        vec!["ClonedGlyph".to_string(), "PrimaryGlyph".to_string()]
    );
    // The identical pre-rendered bitmaps are duplicates too (one group per scale).
    assert_eq!(rep.duplicate_groups.len(), 4, "{:#?}", rep.duplicate_groups);
}

#[test]
fn svg_and_symbolset_enforce_path_confinement_and_reject_symlinks() {
    let tmp = tempfile::tempdir().unwrap();
    let outside_svg = tmp.path().join("outside.svg");
    fs::write(&outside_svg, b"<svg viewBox=\"0 0 10 10\"/>").unwrap();

    for bad_path in [
        "../outside.svg",
        "nested/icon.svg",
        r"..\outside.svg",
        "/etc/hosts",
    ] {
        let xc1 = tmp.path().join("BadSym.xcassets");
        let sym = xc1.join("Evil.symbolset");
        fs::create_dir_all(&sym).unwrap();
        fs::write(
            sym.join("Contents.json"),
            serde_json::json!({ "symbols": [{ "filename": bad_path, "idiom": "universal" }] })
                .to_string(),
        )
        .unwrap();
        let err1 = compile_xcassets(
            &xc1,
            tmp.path().join("o1"),
            &CompileXcassetsOptions::default(),
        )
        .unwrap_err();
        assert!(
            err1.to_string().contains("unsafe asset filename"),
            "got: {err1}"
        );
        let _ = fs::remove_dir_all(&xc1);

        let xc2 = tmp.path().join("BadSvgImg.xcassets");
        let img = xc2.join("Evil.imageset");
        fs::create_dir_all(&img).unwrap();
        fs::write(
            img.join("Contents.json"),
            serde_json::json!({ "images": [{ "filename": bad_path, "idiom": "universal" }] })
                .to_string(),
        )
        .unwrap();
        let err2 = compile_xcassets(
            &xc2,
            tmp.path().join("o2"),
            &CompileXcassetsOptions::default(),
        )
        .unwrap_err();
        assert!(
            err2.to_string().contains("unsafe asset filename"),
            "got: {err2}"
        );
        let _ = fs::remove_dir_all(&xc2);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let xc = tmp.path().join("SymLinkSvg.xcassets");
        let sym = xc.join("Link.symbolset");
        fs::create_dir_all(&sym).unwrap();
        symlink(&outside_svg, sym.join("link.svg")).unwrap();
        fs::write(
            sym.join("Contents.json"),
            r#"{"symbols":[{"filename":"link.svg","idiom":"universal"}]}"#,
        )
        .unwrap();
        let err = compile_xcassets(
            &xc,
            tmp.path().join("out_sl"),
            &CompileXcassetsOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("symlink"), "got: {err}");
    }
}

#[test]
fn symbolset_rejects_non_svg_xml_garbage_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("GarbageSvg.xcassets");
    let sym = xc.join("bad.symbolset");
    fs::create_dir_all(&sym).unwrap();
    fs::write(sym.join("bad.svg"), b"<html><body>not an svg</body></html>").unwrap();
    fs::write(
        sym.join("Contents.json"),
        r#"{"symbols":[{"filename":"bad.svg","idiom":"universal"}]}"#,
    )
    .unwrap();
    let err = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::default(),
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("missing <svg>"));
}

#[test]
fn adaptive_carheader_storage_version_ios_15_vs_17() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Ver.xcassets");
    let cdir = xc.join("Tint.colorset");
    fs::create_dir_all(&cdir).unwrap();
    fs::write(
        cdir.join("Contents.json"),
        r##"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"hex":"#336699"}}}]}"##,
    )
    .unwrap();

    for (min_ios, expected_sv) in [
        ("15.0", 15u32),
        ("16.4", 15u32),
        ("16.9.9", 15u32),
        ("17.0", 17u32),
        ("18.2", 17u32),
        ("26.0", 17u32),
    ] {
        assert_eq!(resolve_car_storage_version("ios", min_ios), expected_sv);
        let out = tmp.path().join(format!("out_{min_ios}"));
        let res = compile_xcassets(&xc, &out, &CompileXcassetsOptions::ios(min_ios)).unwrap();
        let rep = inspect_car(&res.car_bytes).unwrap();
        assert_eq!(
            rep.header.storage_version, expected_sv,
            "unexpected storage_version for iOS {min_ios}"
        );
    }
}

#[test]
fn adaptive_carheader_storage_version_macos_visionos_watchos_tvos() {
    assert_eq!(resolve_car_storage_version("macosx", "12.0"), 17);
    assert_eq!(resolve_car_storage_version("macosx", "13.6"), 17);
    assert_eq!(resolve_car_storage_version("macosx", "14.0"), 17);
    assert_eq!(resolve_car_storage_version("macosx", "15.1"), 17);
    assert_eq!(resolve_car_storage_version("xros", "1.0"), 17);
    assert_eq!(resolve_car_storage_version("visionos", "2.0"), 17);
    assert_eq!(resolve_car_storage_version("watchos", "9.4"), 15);
    assert_eq!(resolve_car_storage_version("watchos", "10.0"), 17);
    assert_eq!(resolve_car_storage_version("tvos", "16.0"), 15);
    assert_eq!(resolve_car_storage_version("tvos", "17.0"), 17);
}

#[test]
fn png_16bit_rgba_and_rgb_strip_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Png16.xcassets");
    for (name, ctype, channels) in [
        ("Rgba16", png::ColorType::Rgba, 4usize),
        ("Rgb16", png::ColorType::Rgb, 3usize),
    ] {
        let d = xc.join(format!("{name}.imageset"));
        fs::create_dir_all(&d).unwrap();
        let f = fs::File::create(d.join("img.png")).unwrap();
        let mut enc = png::Encoder::new(BufWriter::new(f), 5, 3);
        enc.set_color(ctype);
        enc.set_depth(png::BitDepth::Sixteen);
        let mut w = enc.write_header().unwrap();
        let buf = vec![0x80u8; 5 * 3 * channels * 2];
        w.write_image_data(&buf).unwrap();
        drop(w);
        fs::write(
            d.join("Contents.json"),
            r#"{"images":[{"idiom":"universal","filename":"img.png","scale":"1x"}]}"#,
        )
        .unwrap();
    }
    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::default(),
    )
    .unwrap();
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert_eq!(rep.renditions.len(), 2);
    for r in &rep.renditions {
        assert_eq!((r.width, r.height), (5, 3));
        // Every pixel is 0x8080 grey, which actool stores as 8-bit grey + alpha (`GA8`).
        assert_eq!(r.pixel_format, "GA8");
        assert_eq!(r.color_space, "gray-gamma-22");
    }
}

#[test]
fn png_grayscale_and_grayscale_alpha_expand_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("PngGray.xcassets");

    let g_dir = xc.join("Gray8.imageset");
    fs::create_dir_all(&g_dir).unwrap();
    {
        let f = fs::File::create(g_dir.join("g.png")).unwrap();
        let mut enc = png::Encoder::new(BufWriter::new(f), 7, 5);
        enc.set_color(png::ColorType::Grayscale);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        w.write_image_data(&[200u8; 35]).unwrap();
    }
    fs::write(
        g_dir.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"g.png","scale":"1x"}]}"#,
    )
    .unwrap();

    let ga_dir = xc.join("GrayAlpha8.imageset");
    fs::create_dir_all(&ga_dir).unwrap();
    {
        let f = fs::File::create(ga_dir.join("ga.png")).unwrap();
        let mut enc = png::Encoder::new(BufWriter::new(f), 7, 5);
        enc.set_color(png::ColorType::GrayscaleAlpha);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        let mut px = Vec::with_capacity(70);
        for _ in 0..35 {
            px.extend_from_slice(&[180, 128]);
        }
        w.write_image_data(&px).unwrap();
    }
    fs::write(
        ga_dir.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"ga.png","scale":"2x"}]}"#,
    )
    .unwrap();

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::default(),
    )
    .unwrap();
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    let g_r = rep.renditions.iter().find(|r| r.name == "Gray8").unwrap();
    assert!(g_r.is_opaque);
    let ga_r = rep
        .renditions
        .iter()
        .find(|r| r.name == "GrayAlpha8")
        .unwrap();
    assert!(!ga_r.is_opaque);
    assert_eq!(ga_r.scale, 2);
}

#[test]
fn png_indexed_palette_with_trns_alpha_expands_cleanly() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("PngPalette.xcassets");
    let d = xc.join("Indexed.imageset");
    fs::create_dir_all(&d).unwrap();
    {
        let f = fs::File::create(d.join("pal.png")).unwrap();
        let mut enc = png::Encoder::new(BufWriter::new(f), 4, 4);
        enc.set_color(png::ColorType::Indexed);
        enc.set_depth(png::BitDepth::Eight);
        enc.set_palette(vec![255, 0, 0, 0, 255, 0, 0, 0, 255]);
        enc.set_trns(vec![255, 128, 0]);
        let mut w = enc.write_header().unwrap();
        let indices: [u8; 16] = [0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0, 1, 2, 0];
        w.write_image_data(&indices).unwrap();
    }
    fs::write(
        d.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"pal.png","scale":"1x"}]}"#,
    )
    .unwrap();

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::default(),
    )
    .unwrap();
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert_eq!(rep.renditions.len(), 1);
    assert!(!rep.renditions[0].is_opaque);
    assert_eq!((rep.renditions[0].width, rep.renditions[0].height), (4, 4));
}

#[test]
fn png_odd_dimensions_1x1_3x5_17x33_65x3_row_stride_and_kcbc_chunks() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("OddDims.xcassets");
    for (w, h) in [(1u32, 1u32), (3, 5), (17, 33), (65, 3)] {
        let d = xc.join(format!("Dim_{w}x{h}.imageset"));
        fs::create_dir_all(&d).unwrap();
        let rgba: Vec<u8> = (0..(w * h * 4) as usize)
            .map(|i| ((i * 37 + 11) & 0xff) as u8)
            .collect();
        write_rgba_png(&d.join("odd.png"), w, h, &rgba);
        fs::write(
            d.join("Contents.json"),
            r#"{"images":[{"idiom":"universal","filename":"odd.png","scale":"3x"}]}"#,
        )
        .unwrap();
    }
    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::default(),
    )
    .unwrap();
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert_eq!(rep.renditions.len(), 4);
    for (w, h) in [(1u32, 1u32), (3, 5), (17, 33), (65, 3)] {
        let r = rep
            .renditions
            .iter()
            .find(|r| r.name == format!("Dim_{w}x{h}"))
            .unwrap();
        assert_eq!((r.width, r.height, r.scale), (w, h, 3));
    }
}

#[test]
fn png_display_p3_gamut_hint_sets_p3_color_space() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("P3.xcassets");
    let d = xc.join("WideGamut.imageset");
    fs::create_dir_all(&d).unwrap();
    write_rgba_png(&d.join("p3.png"), 4, 4, &[255, 64, 32, 255].repeat(16));
    fs::write(
        d.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"p3.png","display-gamut":"display-p3"}]}"#,
    )
    .unwrap();
    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::default(),
    )
    .unwrap();
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert_eq!(rep.renditions[0].color_space, "p3");
}

#[test]
fn colorset_hex6_hex8_white_extended_srgb_and_int255_variants() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Colors.xcassets");
    let specs = [
        (
            "Hex6",
            r##"{"color-space":"srgb","components":{"hex":"#112233"}}"##,
        ),
        (
            "Hex8",
            r##"{"color-space":"srgb","components":{"hex":"#11223380"}}"##,
        ),
        (
            "WhiteGray",
            r#"{"color-space":"srgb","components":{"white":"0.75","alpha":"0.5"}}"#,
        ),
        (
            "ExtendedHdr",
            r#"{"color-space":"extended-srgb","components":{"red":"1.35","green":"-0.1","blue":"0.5","alpha":"1.0"}}"#,
        ),
        (
            "Int255",
            r#"{"color-space":"srgb","components":{"red":"128","green":"64","blue":"255","alpha":"1.0"}}"#,
        ),
    ];
    for (name, color_json) in specs {
        let d = xc.join(format!("{name}.colorset"));
        fs::create_dir_all(&d).unwrap();
        fs::write(
            d.join("Contents.json"),
            format!(r#"{{"colors":[{{"idiom":"universal","color":{color_json}}}]}}"#),
        )
        .unwrap();
    }
    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::default(),
    )
    .unwrap();
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert_eq!(rep.renditions.len(), 5);
    let hdr = rep
        .renditions
        .iter()
        .find(|r| r.name == "ExtendedHdr")
        .unwrap();
    assert_eq!(hdr.color_space, "extended-srgb");
    assert!((hdr.color_components.unwrap()[0] - 1.35).abs() < 1e-6);
}

#[test]
fn pdf_vector_mediabox_and_dataset_uti_inference() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("PdfData.xcassets");

    let pdf_dir = xc.join("DocVec.imageset");
    fs::create_dir_all(&pdf_dir).unwrap();
    let content = b"0.2 0.4 0.8 rg 0 0 36 48 re f";
    let mut pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 36 48] /Contents 4 0 R >> endobj\n".to_vec();
    pdf.extend_from_slice(format!("4 0 obj << /Length {} >> stream\n", content.len()).as_bytes());
    pdf.extend_from_slice(content);
    pdf.extend_from_slice(b"\nendstream endobj\ntrailer << /Root 1 0 R >>\n%%EOF\n");
    fs::write(pdf_dir.join("vec.pdf"), &pdf).unwrap();
    fs::write(
        pdf_dir.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"vec.pdf"}]}"#,
    )
    .unwrap();

    for (set_name, fname, expected_uti) in [
        ("CfgPlist", "cfg.plist", "com.apple.property-list"),
        ("ReadmeMd", "notes.md", "public.plain-text"),
        ("RawBin", "weights.bin", "public.data"),
    ] {
        let ds = xc.join(format!("{set_name}.dataset"));
        fs::create_dir_all(&ds).unwrap();
        fs::write(ds.join(fname), b"payload-bytes").unwrap();
        fs::write(
            ds.join("Contents.json"),
            serde_json::json!({ "data": [{ "idiom": "universal", "filename": fname }] })
                .to_string(),
        )
        .unwrap();
        let _ = expected_uti;
    }

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::default(),
    )
    .unwrap();
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    // Like actool: the PDF itself (vector rendition) plus 1x/2x/3x bitmaps of the page.
    let pdf_r = rep
        .renditions
        .iter()
        .find(|r| r.name == "DocVec" && r.kind == AssetKind::Vector)
        .unwrap();
    assert_eq!(pdf_r.pixel_format, "PDF");
    assert_eq!(pdf_r.payload_sha256, hex::encode(Sha256::digest(&pdf)));
    let mut bitmaps: Vec<(u32, u32, u32)> = rep
        .renditions
        .iter()
        .filter(|r| r.name == "DocVec" && r.kind == AssetKind::Image)
        .map(|r| (r.scale, r.width, r.height))
        .collect();
    bitmaps.sort_unstable();
    assert_eq!(bitmaps, vec![(1, 36, 48), (2, 72, 96), (3, 108, 144)]);

    let pl_r = rep
        .renditions
        .iter()
        .find(|r| r.name == "CfgPlist")
        .unwrap();
    assert_eq!(pl_r.uti.as_deref(), Some("com.apple.property-list"));

    // A PDF CoreGraphics cannot open (no catalog / page tree) fails the build, like actool's
    // "Unable to get image dimensions" error.
    fs::write(
        pdf_dir.join("vec.pdf"),
        b"%PDF-1.4\n1 0 obj << /Type /Page /MediaBox [0 0 36 48] >> endobj\n%%EOF",
    )
    .unwrap();
    for allow in [false, true] {
        let err = compile_xcassets_multi_with_policy(
            std::slice::from_ref(&xc),
            tmp.path().join("bad"),
            &CompileXcassetsOptions::default(),
            allow,
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("DocVec"), "{err:#}");
    }
}

#[test]
fn macos_appiconset_sism_and_cfbundleiconname() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("MacIcon.xcassets");
    let ic = xc.join("AppIcon.appiconset");
    fs::create_dir_all(&ic).unwrap();
    write_rgba_png(
        &ic.join("mac16.png"),
        16,
        16,
        &[10, 20, 30, 255].repeat(256),
    );
    write_rgba_png(
        &ic.join("mac32.png"),
        32,
        32,
        &[10, 20, 30, 255].repeat(1024),
    );
    fs::write(
        ic.join("Contents.json"),
        r#"{"images":[
            {"idiom":"mac","size":"16x16","scale":"1x","filename":"mac16.png"},
            {"idiom":"mac","size":"16x16","scale":"2x","filename":"mac32.png"}
        ]}"#,
    )
    .unwrap();
    let out = tmp.path().join("out");
    let res = compile_xcassets(&xc, &out, &CompileXcassetsOptions::macos("14.0")).unwrap();
    assert_eq!(
        res.partial_info_plist
            .get("CFBundleIconName")
            .and_then(|v| v.as_string()),
        Some("AppIcon")
    );
    assert!(
        res.generated_files.is_empty(),
        "macOS AppIcon should not emit iOS loose PNGs"
    );
    let rep = inspect_car(&res.car_bytes).unwrap();
    assert!(rep
        .renditions
        .iter()
        .any(|r| r.kind == AssetKind::MultiSizedImage));
    assert!(rep
        .renditions
        .iter()
        .any(|r| r.kind == AssetKind::IconImage));
}

#[test]
fn compile_xcassets_multi_merges_catalogs_and_deduplicates_slots() {
    let tmp = tempfile::tempdir().unwrap();
    assert!(compile_xcassets_multi(
        &[],
        tmp.path().join("empty_out"),
        &CompileXcassetsOptions::default()
    )
    .is_err());

    let xc1 = tmp.path().join("Base.xcassets");
    let xc2 = tmp.path().join("Override.xcassets");
    for (xc, hex_val) in [(&xc1, "#110000"), (&xc2, "#FF0000")] {
        let c = xc.join("SharedTint.colorset");
        fs::create_dir_all(&c).unwrap();
        fs::write(
            c.join("Contents.json"),
            format!(r#"{{"colors":[{{"idiom":"universal","color":{{"color-space":"srgb","components":{{"hex":"{hex_val}"}}}}}}]}}"#),
        )
        .unwrap();
    }
    let only2 = xc2.join("Extra.colorset");
    fs::create_dir_all(&only2).unwrap();
    fs::write(
        only2.join("Contents.json"),
        r##"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"hex":"#00FF00"}}}]}"##,
    )
    .unwrap();

    let res = compile_xcassets_multi(
        &[xc1, xc2],
        tmp.path().join("merged"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap();
    assert_eq!(res.rendition_count, 2);
    let rep = inspect_car(&res.car_bytes).unwrap();
    let shared = rep
        .renditions
        .iter()
        .find(|r| r.name == "SharedTint")
        .unwrap();
    assert!(
        (shared.color_components.unwrap()[0] - 1.0).abs() < 1e-6,
        "later catalog must override identical slot"
    );
}

#[test]
fn corrupt_istc_truncated_tlvs_and_bad_lzfse_dwar_never_panic() {
    let mut bom = BomBuilder::new();
    // Construct RENDITIONS containing:
    // 1) Truncated <184B ISTC (skipped cleanly)
    // 2) ISTC with huge out-of-bounds tlv_len & pay_len + corrupt `flags=1` LZFSE `DWAR` stream
    let mut corrupt_istc = vec![0u8; 184];
    corrupt_istc[0..4].copy_from_slice(b"ISTC");
    corrupt_istc[24..28].copy_from_slice(b" GVS");
    corrupt_istc[36..38].copy_from_slice(&1017u16.to_le_bytes());
    corrupt_istc[168..172].copy_from_slice(&12u32.to_le_bytes()); // tlv_len = 12
    corrupt_istc[180..184].copy_from_slice(&999_999u32.to_le_bytes()); // oversized pay_len
                                                                       // Truncated TLV claiming 5000B length
    corrupt_istc.extend_from_slice(&0x03fau32.to_le_bytes());
    corrupt_istc.extend_from_slice(&5000u32.to_le_bytes());
    corrupt_istc.extend_from_slice(&[0u8; 4]);
    // Corrupt LZFSE DWAR (`flags = 1`, invalid LZFSE bytes)
    corrupt_istc.extend_from_slice(b"DWAR");
    corrupt_istc.extend_from_slice(&1u32.to_le_bytes());
    corrupt_istc.extend_from_slice(&99_999u32.to_le_bytes());
    corrupt_istc.extend_from_slice(b"bvx2_corrupt_not_valid_lzfse!");

    let rend_idx = bom.add_tree(
        vec![
            (vec![0u8; 18], b"ISTC_short".to_vec()),
            (vec![1u8; 22], corrupt_istc),
        ],
        1024,
    );
    bom.add_var("RENDITIONS", rend_idx);
    let raw = bom.finish().unwrap();

    let rep =
        inspect_car_bytes(&raw).expect("corrupt ISTC/DWAR must degrade gracefully without panic");
    assert_eq!(rep.renditions.len(), 1);
    assert_eq!(rep.renditions[0].kind, AssetKind::VectorGlyph);
}

#[test]
fn as_car_source_trait_supports_slices_vecs_paths_and_strings() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Src.xcassets");
    let c = xc.join("One.colorset");
    fs::create_dir_all(&c).unwrap();
    fs::write(
        c.join("Contents.json"),
        r##"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"hex":"#ABCDEF"}}}]}"##,
    )
    .unwrap();
    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::default(),
    )
    .unwrap();

    assert_eq!(
        inspect_car(compiled.car_bytes.as_slice())
            .unwrap()
            .renditions
            .len(),
        1
    );
    assert_eq!(
        inspect_car(&compiled.car_bytes).unwrap().renditions.len(),
        1
    );
    assert_eq!(
        inspect_car(compiled.car_bytes.clone())
            .unwrap()
            .renditions
            .len(),
        1
    );
    assert_eq!(
        inspect_car(compiled.car_path.as_path())
            .unwrap()
            .renditions
            .len(),
        1
    );
    assert_eq!(
        inspect_car(compiled.car_path.clone())
            .unwrap()
            .renditions
            .len(),
        1
    );
    assert_eq!(
        inspect_car_path(&compiled.car_path)
            .unwrap()
            .renditions
            .len(),
        1
    );
    let path_str = compiled.car_path.to_str().unwrap().to_string();
    assert_eq!(inspect_car(path_str.as_str()).unwrap().renditions.len(), 1);
    assert_eq!(inspect_car(&path_str).unwrap().renditions.len(), 1);
    assert_eq!(inspect_car(path_str).unwrap().renditions.len(), 1);
}

#[test]
fn svg_rejects_doctype_entity_xml_bombs_and_extreme_coordinate_overflow() {
    let bad_payloads: &[(&str, &str)] = &[
        (
            "doctype_bomb",
            r#"<!DOCTYPE svg [ <!ENTITY lol "lololol"> ]><svg viewBox="0 0 24 24"><text>&lol;</text></svg>"#,
        ),
        (
            "lowercase_entity",
            r#"<?xml version="1.0"?><!entity xxe SYSTEM "file:///etc/passwd"><svg viewBox="0 0 24 24"/>"#,
        ),
        (
            "negative_viewbox",
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 -10 24"><rect width="10" height="10"/></svg>"#,
        ),
        (
            "extreme_viewbox_overflow",
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="-3e38 0 3e38 3e38"><rect width="1" height="1"/></svg>"#,
        ),
        (
            "extreme_margin_overflow",
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><line id="Capline-M" y1="-3e38" y2="-3e38"/><line id="Baseline-M" y1="3e38" y2="3e38"/><line id="left-margin-Regular-M" x1="-3e38"/><line id="right-margin-Regular-M" x1="3e38"/><g id="Regular-M"><circle cx="10" cy="10" r="5"/></g></svg>"#,
        ),
    ];

    for (label, bad_svg) in bad_payloads {
        let tmp = tempfile::tempdir().unwrap();
        let xc = tmp.path().join("Bad.xcassets");
        let sym = xc.join("evil.symbolset");
        fs::create_dir_all(&sym).unwrap();
        fs::write(sym.join("evil.svg"), bad_svg.as_bytes()).unwrap();
        fs::write(
            sym.join("Contents.json"),
            r#"{"symbols":[{"filename":"evil.svg","idiom":"universal"}]}"#,
        )
        .unwrap();
        let res = compile_xcassets(
            &xc,
            tmp.path().join("out"),
            &CompileXcassetsOptions::default(),
        );
        assert!(
            res.is_err(),
            "malicious SVG case '{label}' must fail compilation cleanly"
        );
    }
}

#[test]
fn inspect_car_memoizes_shared_dwar_bom_block_and_enforces_total_decompression_budget() {
    use sha2::{Digest, Sha256};
    use xcloom_car::inspect_car_bytes_with_budget;

    let uncomp_svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><path d="{}"/></svg>"#,
        "M 1 1 L 30 30 Z ".repeat(260) // ~4.5 KiB uncompressed, compresses < 200 B in LZFSE
    );
    let expected_sha = hex::encode(Sha256::digest(uncomp_svg.as_bytes()));
    let mut compressed = Vec::new();
    lzfse_rust::LzfseRingEncoder::default()
        .encode(
            &mut std::io::Cursor::new(uncomp_svg.as_bytes()),
            &mut compressed,
        )
        .unwrap();

    let make_istc_with_dwar = |comp_bytes: &[u8]| -> Vec<u8> {
        let mut dwar = Vec::with_capacity(12 + comp_bytes.len());
        dwar.extend_from_slice(b"DWAR");
        dwar.extend_from_slice(&1u32.to_le_bytes());
        dwar.extend_from_slice(&(comp_bytes.len() as u32).to_le_bytes());
        dwar.extend_from_slice(comp_bytes);

        let mut istc = vec![0u8; 184];
        istc[0..4].copy_from_slice(b"ISTC");
        istc[12..16].copy_from_slice(&32u32.to_le_bytes());
        istc[16..20].copy_from_slice(&32u32.to_le_bytes());
        istc[24..28].copy_from_slice(b" GVS");
        istc[36..38].copy_from_slice(&1017u16.to_le_bytes());
        istc[180..184].copy_from_slice(&(dwar.len() as u32).to_le_bytes());
        istc.extend_from_slice(&dwar);
        istc
    };

    // 1) Shared-block amplification DoS check: craft a single shared ISTC/DWAR BOM block referenced
    // by 1,000 B+Tree leaf entries (~4.5 MiB logical if un-memoized) under a strict 16 KiB total budget!
    {
        let mut bom = BomBuilder::new();
        let shared_val_idx = bom.add_block(make_istc_with_dwar(&compressed));
        // Build leaf node (is_leaf = 1u16, count = 1000u16, forward = 0u32, backward = 0u32) where all 1,000 keys point to `shared_val_idx`
        let count = 1000u16;
        let mut leaf = Vec::with_capacity(12 + (count as usize) * 8);
        leaf.extend_from_slice(&1u16.to_be_bytes());
        leaf.extend_from_slice(&count.to_be_bytes());
        leaf.extend_from_slice(&0u32.to_be_bytes());
        leaf.extend_from_slice(&0u32.to_be_bytes());
        for i in 0..(count as u32) {
            let mut key = vec![0u8; 22];
            key[0..4].copy_from_slice(&i.to_le_bytes());
            let k_idx = bom.add_block(key);
            leaf.extend_from_slice(&shared_val_idx.to_be_bytes());
            leaf.extend_from_slice(&k_idx.to_be_bytes());
        }
        let root_idx = bom.add_block(leaf);
        let mut hdr = Vec::with_capacity(29);
        hdr.extend_from_slice(b"tree");
        hdr.extend_from_slice(&1u32.to_be_bytes());
        hdr.extend_from_slice(&root_idx.to_be_bytes());
        hdr.extend_from_slice(&8192u32.to_be_bytes());
        hdr.extend_from_slice(&(count as u32).to_be_bytes());
        hdr.push(0);
        hdr.extend_from_slice(&[0u8; 8]);
        let tree_idx = bom.add_block(hdr);
        bom.add_var("RENDITIONS", tree_idx);
        let car_shared = bom.finish().unwrap();

        let rep = inspect_car_bytes_with_budget(&car_shared, 16 * 1024)
            .expect("shared DWAR BOM block must be memoized once within 16 KiB budget");
        assert_eq!(rep.renditions.len(), 1000);
        assert!(rep
            .renditions
            .iter()
            .all(|r| r.payload_sha256 == expected_sha));
    }

    // 2) Distinct-block cumulative budget enforcement: 5 distinct 4.5 KiB LZFSE DWAR blocks (> 16 KiB) MUST fail closed!
    {
        let mut rows = Vec::new();
        for i in 0..5u16 {
            let mut k = vec![0u8; 22];
            k[0..2].copy_from_slice(&i.to_le_bytes());
            rows.push((k, make_istc_with_dwar(&compressed)));
        }
        let mut bom = BomBuilder::new();
        let r_idx = bom.add_tree(rows, 4096);
        bom.add_var("RENDITIONS", r_idx);
        let car_distinct = bom.finish().unwrap();

        let err = inspect_car_bytes_with_budget(&car_distinct, 16 * 1024)
            .expect_err("cumulative distinct DWAR blocks exceeding total budget must fail closed");
        assert!(
            err.to_string().contains("exceeded safety budget"),
            "unexpected error: {err}"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn proptest_inspect_car_arbitrary_istc_and_tlv_mutations_never_panic(
        istc_tail in prop::collection::vec(any::<u8>(), 0..=512),
        key_bytes in prop::collection::vec(any::<u8>(), 2..=24),
    ) {
        let mut val = Vec::with_capacity(4 + istc_tail.len());
        val.extend_from_slice(b"ISTC");
        val.extend_from_slice(&istc_tail);

        let mut bom = BomBuilder::new();
        let r_idx = bom.add_tree(vec![(key_bytes, val)], 512);
        bom.add_var("RENDITIONS", r_idx);
        let car = bom.finish().unwrap();
        let _ = inspect_car_bytes(&car);
    }
}

/// Every entry the compiler cannot reproduce is listed in one strict error (non-zero exit), and
/// the explicit opt-in lists the same entries instead of silently dropping or mis-encoding them.
#[test]
fn strict_compile_lists_every_unsupported_asset_and_opt_in_reports_them() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("U.xcassets");
    let set = |name: &str, json: &str| {
        let d = xc.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("Contents.json"), json).unwrap();
        d
    };
    let d = set(
        "Bubble.imageset",
        r#"{"images":[{"idiom":"universal","filename":"b.png","resizing":{"mode":"9-part","cap-insets":{"top":2,"left":2,"bottom":2,"right":2}}}]}"#,
    );
    write_rgba_png(&d.join("b.png"), 8, 8, &[1, 2, 3, 255].repeat(64));
    let d = set(
        "Kiosk.imageset",
        r#"{"images":[{"idiom":"kiosk","filename":"c.png"}]}"#,
    );
    write_rgba_png(&d.join("c.png"), 8, 8, &[1, 2, 3, 255].repeat(64));
    let d = set(
        "Rtl.imageset",
        r#"{"images":[{"idiom":"universal","filename":"r.png","language-direction":"right-to-left"}]}"#,
    );
    write_rgba_png(&d.join("r.png"), 8, 8, &[1, 2, 3, 255].repeat(64));
    let d = set(
        "AppIcon.appiconset",
        r#"{"images":[{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"any.png"},{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"dark.png","appearances":[{"appearance":"luminosity","value":"dark"}]},{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"tinted.png","appearances":[{"appearance":"luminosity","value":"tinted"}]},{"idiom":"universal","platform":"watchos","size":"1024x1024","filename":"watch.png"}]}"#,
    );
    // Single-size iOS app icons check `"size": "1024x1024"` in Contents.json; a 32x32 PNG exercises
    // the exact same single-size any/dark/tinted compile path without encoding 6M debug pixels.
    static ICON_32: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let icon_bytes = ICON_32.get_or_init(|| {
        let mut buf = Vec::new();
        let mut enc = png::Encoder::new(&mut buf, 32, 32);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut w = enc.write_header().unwrap();
        w.write_image_data(&[9, 9, 9, 255].repeat(32 * 32)).unwrap();
        drop(w);
        buf
    });
    for f in ["any.png", "dark.png", "tinted.png", "watch.png"] {
        fs::write(d.join(f), icon_bytes).unwrap();
    }
    set("Splash.launchimage", r#"{"images":[]}"#);
    set("Game.textureset", r#"{"textures":[]}"#);
    set("Sprites.spriteatlas", r#"{"info":{"version":1}}"#);

    let err = compile_xcassets(
        &xc,
        tmp.path().join("strict"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains(UNSUPPORTED_ASSET_CODE), "{err}");
    for needle in [
        "Kiosk: idiom 'kiosk'",
        "Rtl: r.png: variant language-direction=right-to-left",
        "Splash: `.launchimage`",
        "Game: `.textureset`",
        "Sprites: `.spriteatlas`",
    ] {
        assert!(err.contains(needle), "missing `{needle}` in:\n{err}");
    }
    // 9-slice images and dark / tinted single-size app icons are compiled like actool now.
    for compiled_now in ["Bubble", "dark.png", "tinted.png"] {
        assert!(
            !err.contains(compiled_now),
            "`{compiled_now}` must not be reported:\n{err}"
        );
    }
    // The watchOS-only icon slot is irrelevant for an iOS build and is not reported.
    assert!(!err.contains("watch.png"), "{err}");
    assert!(
        !tmp.path().join("strict/Assets.car").exists(),
        "strict failure must not write Assets.car"
    );

    let compiled = compile_xcassets_multi_with_policy(
        std::slice::from_ref(&xc),
        tmp.path().join("out"),
        &CompileXcassetsOptions::ios("17.0"),
        true,
    )
    .unwrap();
    assert_eq!(
        compiled.unsupported_assets.len(),
        5,
        "{:#?}",
        compiled.unsupported_assets
    );
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert!(
        rep.renditions.iter().any(|r| r.name == "Bubble"),
        "9-slice image emitted"
    );
    for appearance in [
        "UIAppearanceAny",
        "UIAppearanceDark",
        "ISAppearanceTintable",
    ] {
        assert!(
            rep.renditions.iter().any(|r| r.name == "AppIcon"
                && r.kind == AssetKind::IconImage
                && r.appearance == appearance),
            "AppIcon {appearance} variant missing"
        );
    }
    assert!(!rep
        .renditions
        .iter()
        .any(|r| r.name == "Kiosk" || r.name == "Rtl"));
}

#[test]
fn macos_pdf_and_svg_keyformat_rendition_keys_and_inspect_roundtrip() {
    use xcloom_car::{BomReader, KEYFORMAT_MACOS_ATTRS};

    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("MacVectors.xcassets");
    let set = |name: &str, json: &str| {
        let d = xc.join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("Contents.json"), json).unwrap();
        d
    };
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // Minimal valid 40x30 PDF
    let stream = b"1 0 0 rg 0 0 20 30 re f\n0 0 1 rg 20 0 20 30 re f";
    let mut pdf = b"%PDF-1.4\n".to_vec();
    let objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 40 30] /Contents 4 0 R /Resources << >> >>"
            .to_vec(),
        [
            format!("<< /Length {} >>\nstream\n", stream.len()).into_bytes(),
            stream.to_vec(),
            b"\nendstream".to_vec(),
        ]
        .concat(),
    ];
    let mut offs = Vec::new();
    for (i, obj) in objs.iter().enumerate() {
        offs.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        pdf.extend_from_slice(obj);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
    for o in offs {
        pdf.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objs.len() + 1
        )
        .as_bytes(),
    );

    let svg = r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="48" height="32" viewBox="0 0 48 32">
  <rect x="0" y="0" width="24" height="32" fill="#ff8000"/>
  <circle cx="36" cy="16" r="10" fill="#20c040"/>
</svg>"##;

    // 1. Minimal macOS PDF+SVG catalog (no dark appearances, no symbols) -> exact 8-attr KEYFORMAT_MACOS_ATTRS, no APPEARANCEKEYS
    let d = set(
        "PdfPreserved.imageset",
        r#"{"images":[{"idiom":"universal","filename":"v.pdf"}],"properties":{"preserves-vector-representation":true}}"#,
    );
    fs::write(d.join("v.pdf"), &pdf).unwrap();

    let d = set(
        "PdfFlat.imageset",
        r#"{"images":[{"idiom":"mac","filename":"v.pdf"}],"properties":{"preserves-vector-representation":false,"template-rendering-intent":"template"}}"#,
    );
    fs::write(d.join("v.pdf"), &pdf).unwrap();

    let d = set(
        "SvgPreserved.imageset",
        r#"{"images":[{"idiom":"mac","filename":"v.svg"}],"properties":{"preserves-vector-representation":true,"template-rendering-intent":"template"}}"#,
    );
    fs::write(d.join("v.svg"), svg).unwrap();

    let d = set(
        "SvgFlat.imageset",
        r#"{"images":[{"idiom":"universal","filename":"v.svg"}],"properties":{"preserves-vector-representation":false,"template-rendering-intent":"original"}}"#,
    );
    fs::write(d.join("v.svg"), svg).unwrap();

    // Mixed PNG with 1x/2x/3x universal + iphone (3x and iphone must be omitted on macOS) + mac overriding universal
    let d = set(
        "MixedRaster.imageset",
        r#"{"images":[
            {"idiom":"universal","scale":"1x","filename":"r1.png"},
            {"idiom":"mac","scale":"2x","filename":"r2_mac.png"},
            {"idiom":"universal","scale":"2x","filename":"r2_univ.png"},
            {"idiom":"universal","scale":"3x","filename":"r3.png"},
            {"idiom":"iphone","scale":"2x","filename":"r2_ios.png"}
        ]}"#,
    );
    write_rgba_png(
        &d.join("r1.png"),
        16,
        12,
        &[10, 20, 30, 255].repeat(16 * 12),
    );
    write_rgba_png(
        &d.join("r2_mac.png"),
        32,
        24,
        &[0, 200, 0, 255].repeat(32 * 24),
    );
    write_rgba_png(
        &d.join("r2_univ.png"),
        32,
        24,
        &[200, 0, 0, 255].repeat(32 * 24),
    );
    write_rgba_png(&d.join("r3.png"), 48, 36, &[0, 0, 200, 255].repeat(48 * 36));
    write_rgba_png(
        &d.join("r2_ios.png"),
        32,
        24,
        &[200, 200, 0, 255].repeat(32 * 24),
    );

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out_base"),
        &CompileXcassetsOptions::macos("14.0"),
    )
    .expect("macOS PDF/SVG compile must succeed");
    assert!(compiled.unsupported_assets.is_empty());

    // Inspect raw BOMStore header, KEYFORMAT, APPEARANCEKEYS, BITMAPKEYS, and RENDITIONS
    let bom = BomReader::parse(&compiled.car_bytes).unwrap();
    let ch = bom.var_bytes("CARHEADER").expect("CARHEADER");
    let key_semantics = u32::from_le_bytes(ch[432..436].try_into().unwrap());
    assert_eq!(key_semantics, 1, "macOS CARHEADER key_semantics must be 1");
    assert!(
        bom.var_bytes("APPEARANCEKEYS").is_none(),
        "macOS catalog without non-default appearances omits APPEARANCEKEYS"
    );
    let kf = bom.var_bytes("KEYFORMAT").expect("KEYFORMAT");
    let n_attrs = u32::from_le_bytes(kf[8..12].try_into().unwrap()) as usize;
    let attrs: Vec<u32> = (0..n_attrs)
        .map(|i| u32::from_le_bytes(kf[12 + i * 4..16 + i * 4].try_into().unwrap()))
        .collect();
    assert_eq!(
        attrs, KEYFORMAT_MACOS_ATTRS,
        "macOS base KEYFORMAT must omit Idiom(15) & Subtype(16)"
    );

    // Check BITMAPKEYS masks align to macOS attribute positions (7, 1, 2, 17 -> 0xffffffff; 12 -> 0x6 or 0x7)
    let bm_rows = bom.read_tree("BITMAPKEYS").unwrap();
    assert_eq!(bm_rows.len(), 5);
    for (_, val) in &bm_rows {
        let alen = u32::from_le_bytes(val[12..16].try_into().unwrap()) as usize;
        assert_eq!(alen, attrs.len());
        for (i, &attr) in attrs.iter().enumerate() {
            let mask = u32::from_le_bytes(val[16 + i * 4..20 + i * 4].try_into().unwrap());
            if matches!(attr, 7 | 1 | 2 | 17) {
                assert_eq!(mask, 0xffff_ffff, "attr {attr} mask must be all-1s");
            } else if attr == 12 {
                assert!(
                    mask == 0x6 || mask == 0x7,
                    "macOS scale mask must be 1x|2x (0x6) or 0x|1x|2x (0x7), got {mask:#x}"
                );
            }
        }
    }

    // Check inspect_car round-trip: every PDF/SVG has 1 Vector + 1x & 2x Image (never 3x)
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert_eq!(rep.header.platform, "macosx");
    assert_eq!(rep.header.storage_version, 17);
    assert!(!rep
        .header
        .key_format
        .iter()
        .any(|k| k == "kCRThemeIdiomName" || k == "kCRThemeSubtypeName"));

    for (name, pix_fmt, w, h) in [
        ("PdfPreserved", "PDF", 40u32, 30u32),
        ("PdfFlat", "PDF", 40, 30),
        ("SvgPreserved", "SVG", 48, 32),
        ("SvgFlat", "SVG", 48, 32),
    ] {
        let vecs: Vec<_> = rep
            .renditions
            .iter()
            .filter(|r| r.name == name && r.kind == AssetKind::Vector)
            .collect();
        assert_eq!(vecs.len(), 1, "{name}: expected 1 Vector rendition");
        assert_eq!(vecs[0].pixel_format, pix_fmt);
        let mut imgs: Vec<(u32, u32, u32)> = rep
            .renditions
            .iter()
            .filter(|r| r.name == name && r.kind == AssetKind::Image)
            .map(|r| (r.scale, r.width, r.height))
            .collect();
        imgs.sort_unstable();
        assert_eq!(
            imgs,
            vec![(1, w, h), (2, w * 2, h * 2)],
            "{name}: macOS must render 1x & 2x only"
        );
    }

    // MixedRaster: 1x and 2x only, and mac @2x overrode universal @2x
    let mut mixed: Vec<(u32, String)> = rep
        .renditions
        .iter()
        .filter(|r| r.name == "MixedRaster")
        .map(|r| (r.scale, r.rendition_name.clone()))
        .collect();
    mixed.sort();
    assert_eq!(
        mixed,
        vec![(1, "r1.png".to_string()), (2, "r2_mac.png".to_string())],
        "macOS must filter out 3x & iphone and prefer mac over universal"
    );

    // 2. Add Dark color + SF Symbol to verify macOS APPEARANCEKEYS & 13pt/[11,13,17] symbol glyph caches
    set(
        "Brand.colorset",
        r#"{"colors":[
            {"idiom":"universal","color":{"color-space":"srgb","components":{"red":"0.9","green":"0.2","blue":"0.1","alpha":"1.0"}}},
            {"idiom":"universal","appearances":[{"appearance":"luminosity","value":"dark"}],"color":{"color-space":"srgb","components":{"red":"0.1","green":"0.3","blue":"0.9","alpha":"1.0"}}}
        ]}"#,
    );
    let sym = set(
        "mac.spark.symbolset",
        r#"{"symbols":[{"idiom":"universal","filename":"mac.spark.svg"}]}"#,
    );
    fs::write(
        sym.join("mac.spark.svg"),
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
  <g id="Regular-M"><path d="M1395 1436 L1465 1436 L1430 1506 Z"/></g>
 </g>
</svg>"#,
    )
    .unwrap();

    let full = compile_xcassets(
        &xc,
        tmp.path().join("out_full"),
        &CompileXcassetsOptions::macos("13.0"),
    )
    .expect("macOS full catalog with dark color + symbol must succeed");
    let full_rep = inspect_car(&full.car_bytes).unwrap();
    assert_eq!(full_rep.appearances.get("NSAppearanceNameSystem"), Some(&0));
    assert_eq!(
        full_rep.appearances.get("NSAppearanceNameDarkAqua"),
        Some(&1)
    );
    assert!(!full_rep.appearances.contains_key("UIAppearanceAny"));
    let sym_caches: Vec<_> = full_rep
        .renditions
        .iter()
        .filter(|r| r.name == "mac.spark" && r.kind == AssetKind::Image)
        .collect();
    assert_eq!(
        sym_caches.len(),
        6,
        "macOS Regular-M symbol must emit 3 sizes (11/13/17pt) x 2 scales (1x/2x)"
    );
    assert!(sym_caches.iter().all(|r| r.scale == 1 || r.scale == 2));
}

#[test]
fn macos_explicit_scale_png_beats_mac_vector_prerender() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Precedence.xcassets");
    let set_dir = xc.join("Hero.imageset");
    fs::create_dir_all(&set_dir).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // Explicit universal 1x (16x16) and 2x (32x32) PNGs + mac-specific 40x30 PDF.
    write_rgba_png(
        &set_dir.join("u1.png"),
        16,
        16,
        &[0, 255, 0, 255].repeat(16 * 16),
    );
    write_rgba_png(
        &set_dir.join("u2.png"),
        32,
        32,
        &[0, 0, 255, 255].repeat(32 * 32),
    );
    let stream = "1 0 0 rg 0 0 40 30 re f";
    let pdf = format!(
        "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
         2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
         3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 40 30] /Contents 4 0 R /Resources << >> >> endobj\n\
         4 0 obj << /Length {} >>\nstream\n{stream}\nendstream\nendobj\n%%EOF\n",
        stream.len()
    );
    fs::write(set_dir.join("m.pdf"), pdf.as_bytes()).unwrap();
    fs::write(
        set_dir.join("Contents.json"),
        r#"{"images":[
            {"idiom":"universal","scale":"1x","filename":"u1.png"},
            {"idiom":"universal","scale":"2x","filename":"u2.png"},
            {"idiom":"mac","filename":"m.pdf"}
        ],"properties":{"preserves-vector-representation":true}}"#,
    )
    .unwrap();

    let out = tmp.path().join("out");
    let res = compile_xcassets(&xc, &out, &CompileXcassetsOptions::macos("13.0")).unwrap();
    let rep = inspect_car(&res.car_bytes).unwrap();

    let mut imgs: Vec<(u32, u32, u32, String)> = rep
        .renditions
        .iter()
        .filter(|r| r.name == "Hero" && r.kind == AssetKind::Image)
        .map(|r| (r.scale, r.width, r.height, r.rendition_name.clone()))
        .collect();
    imgs.sort();
    assert_eq!(
        imgs,
        vec![
            (1, 16, 16, "u1.png".to_string()),
            (2, 32, 32, "u2.png".to_string()),
        ],
        "explicit-scale universal PNGs must beat mac PDF pre-rendered bitmaps"
    );
    assert!(
        rep.renditions.iter().any(|r| r.name == "Hero"
            && r.kind == AssetKind::Vector
            && r.rendition_name == "m.pdf"),
        "mac PDF vector representation must still be preserved"
    );
}

#[test]
fn preserves_vector_representation_sets_0x110_flag_on_explicit_scale_pngs() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("PresVecPng.xcassets");
    let set_dir = xc.join("Icon.imageset");
    fs::create_dir_all(&set_dir).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    write_rgba_png(
        &set_dir.join("i1.png"),
        16,
        16,
        &[10, 20, 30, 255].repeat(16 * 16),
    );
    write_rgba_png(
        &set_dir.join("i2.png"),
        32,
        32,
        &[40, 50, 60, 255].repeat(32 * 32),
    );
    fs::write(
        set_dir.join("Contents.json"),
        r#"{"images":[
            {"idiom":"universal","scale":"1x","filename":"i1.png"},
            {"idiom":"universal","scale":"2x","filename":"i2.png"}
        ],"properties":{"preserves-vector-representation":true}}"#,
    )
    .unwrap();

    for (label, opts) in [
        ("macos", CompileXcassetsOptions::macos("13.0")),
        ("ios", CompileXcassetsOptions::ios("17.0")),
    ] {
        let out = tmp.path().join(format!("out_{label}"));
        let res = compile_xcassets(&xc, &out, &opts).unwrap();
        let bom = BomReader::parse(&res.car_bytes).unwrap();
        let rows = bom.read_tree("RENDITIONS").unwrap();
        assert_eq!(rows.len(), 2, "{label}: expected 2 PNG renditions");
        for (_k, v) in rows {
            assert_eq!(&v[0..4], b"ISTC");
            let rflags = u32::from_le_bytes([v[8], v[9], v[10], v[11]]);
            assert_eq!(
                rflags, 0x110,
                "{label}: explicit-scale PNG with preserves-vector-representation must have flags 0x110, got 0x{rflags:x}"
            );
        }
    }
}

#[test]
fn macos_strict_compile_ignores_vision_and_other_non_mac_idioms() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("CrossPlatform.xcassets");
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // Mixed mac + vision + car + iphone + ipad + watch + tv imageset (vision entry even has an
    // unencoded language-direction variant and a non-PNG filename that must be ignored on macOS).
    let img_dir = xc.join("CrossImg.imageset");
    fs::create_dir_all(&img_dir).unwrap();
    write_rgba_png(
        &img_dir.join("mac2x.png"),
        32,
        32,
        &[10, 120, 200, 255].repeat(32 * 32),
    );
    fs::write(img_dir.join("vision.heic"), b"not-a-png").unwrap();
    fs::write(
        img_dir.join("Contents.json"),
        r#"{"images":[
            {"idiom":"mac","scale":"2x","filename":"mac2x.png"},
            {"idiom":"vision","scale":"2x","filename":"vision.heic","language-direction":"right-to-left"},
            {"idiom":"car","scale":"2x","filename":"vision.heic"},
            {"idiom":"iphone","scale":"3x","filename":"vision.heic"},
            {"idiom":"ipad","scale":"2x","filename":"vision.heic"},
            {"idiom":"watch","scale":"2x","filename":"vision.heic"},
            {"idiom":"tv","scale":"2x","filename":"vision.heic"}
        ]}"#,
    )
    .unwrap();

    // Mixed mac + vision + car colorset
    let col_dir = xc.join("CrossColor.colorset");
    fs::create_dir_all(&col_dir).unwrap();
    fs::write(
        col_dir.join("Contents.json"),
        r#"{"colors":[
            {"idiom":"mac","color":{"color-space":"srgb","components":{"red":"0.2","green":"0.4","blue":"0.6","alpha":"1.0"}}},
            {"idiom":"vision","color":{"color-space":"srgb","components":{"red":"1.0","green":"0.0","blue":"0.0","alpha":"1.0"}}},
            {"idiom":"car","color":{"color-space":"srgb","components":{"red":"0.0","green":"1.0","blue":"0.0","alpha":"1.0"}}}
        ]}"#,
    )
    .unwrap();

    // Mixed mac + vision dataset
    let data_dir = xc.join("CrossData.dataset");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(data_dir.join("mac.json"), br#"{"target":"mac"}"#).unwrap();
    fs::write(data_dir.join("vision.json"), br#"{"target":"vision"}"#).unwrap();
    fs::write(
        data_dir.join("Contents.json"),
        r#"{"data":[
            {"idiom":"mac","filename":"mac.json","universal-type-identifier":"public.json"},
            {"idiom":"vision","filename":"vision.json","universal-type-identifier":"public.json"}
        ]}"#,
    )
    .unwrap();

    // Mixed mac + vision symbolset
    let sym_dir = xc.join("cross.mark.symbolset");
    fs::create_dir_all(&sym_dir).unwrap();
    fs::write(
        sym_dir.join("mac.svg"),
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
  <g id="Regular-M"><path d="M1395 1436 L1465 1436 L1430 1506 Z"/></g>
 </g>
</svg>"#,
    )
    .unwrap();
    fs::write(sym_dir.join("vision.svg"), b"<not-valid-symbol/>").unwrap();
    fs::write(
        sym_dir.join("Contents.json"),
        r#"{"symbols":[
            {"idiom":"mac","filename":"mac.svg"},
            {"idiom":"vision","filename":"vision.svg"}
        ]}"#,
    )
    .unwrap();

    // Mixed mac + vision appiconset
    let icon_dir = xc.join("AppIcon.appiconset");
    fs::create_dir_all(&icon_dir).unwrap();
    write_rgba_png(
        &icon_dir.join("mac16.png"),
        16,
        16,
        &[1, 2, 3, 255].repeat(16 * 16),
    );
    fs::write(icon_dir.join("vision.png"), b"not-a-png").unwrap();
    fs::write(
        icon_dir.join("Contents.json"),
        r#"{"images":[
            {"idiom":"mac","size":"16x16","scale":"1x","filename":"mac16.png"},
            {"idiom":"vision","size":"1024x1024","scale":"1x","filename":"vision.png"}
        ]}"#,
    )
    .unwrap();

    let out = tmp.path().join("out");
    let res = compile_xcassets(&xc, &out, &CompileXcassetsOptions::macos("14.0"))
        .expect("strict macOS compile must ignore vision/car/watch/tv/iphone/ipad idioms");
    assert!(
        res.unsupported_assets.is_empty(),
        "{:?}",
        res.unsupported_assets
    );
    let rep = inspect_car(&res.car_bytes).unwrap();
    assert_eq!(
        rep.renditions
            .iter()
            .filter(|r| r.name == "CrossImg")
            .count(),
        1
    );
    assert_eq!(
        rep.renditions
            .iter()
            .filter(|r| r.name == "CrossColor")
            .count(),
        1
    );
    assert_eq!(
        rep.renditions
            .iter()
            .filter(|r| r.name == "CrossData")
            .count(),
        1
    );
    assert!(rep
        .renditions
        .iter()
        .any(|r| r.name == "cross.mark" && r.kind == AssetKind::VectorGlyph));
    assert!(rep
        .renditions
        .iter()
        .any(|r| r.name == "AppIcon" && r.kind == AssetKind::IconImage));
}

#[test]
fn empty_bom_trees_emit_valid_non_zero_root_nodes_and_empty_catalog_skips_car_file() {
    // 1. Direct BomBuilder 0-entry tree invariant (root_block_idx != 0, empty leaf block).
    let mut bom = BomBuilder::new();
    for tree_name in ["RENDITIONS", "FACETKEYS", "BITMAPKEYS"] {
        let tid = bom.add_tree(Vec::new(), 4096);
        bom.add_var(tree_name, tid);
    }
    let bom_bytes = bom.finish().unwrap();
    let reader = BomReader::parse(&bom_bytes).unwrap();
    for tree_name in ["RENDITIONS", "FACETKEYS", "BITMAPKEYS"] {
        let hdr = reader.var_bytes(tree_name).expect("tree header present");
        assert_eq!(&hdr[0..4], b"tree");
        let root_bid = u32::from_be_bytes(hdr[8..12].try_into().unwrap());
        assert_ne!(root_bid, 0, "{tree_name} root_block_idx must be non-zero");
        let root_block = reader
            .block_bytes(root_bid)
            .expect("root leaf block present");
        assert_eq!(u16::from_be_bytes(root_block[0..2].try_into().unwrap()), 1);
        assert_eq!(u16::from_be_bytes(root_block[2..4].try_into().unwrap()), 0);
        assert!(reader.read_tree(tree_name).unwrap().is_empty());
    }

    // 2. Empty `.xcassets` catalog exits cleanly with 0 renditions and writes NO `Assets.car`.
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("Preview Assets.xcassets");
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let out_dir = tmp.path().join("out");
    let compiled = compile_xcassets(&xc, &out_dir, &CompileXcassetsOptions::ios("17.0"))
        .expect("empty catalog must compile cleanly");
    assert_eq!(compiled.rendition_count, 0);
    assert!(compiled.car_bytes.is_empty());
    assert!(compiled.facet_names.is_empty());
    assert!(compiled.unsupported_assets.is_empty());
    assert!(
        !compiled.car_path.exists(),
        "0-rendition catalog must not write Assets.car (matching xcrun actool)"
    );
}

#[test]
fn colorset_known_system_colors_compile_and_unknown_deduplicates_with_structured_error() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Known iOS system colors across any / dark / high-contrast compile cleanly.
    let xc = tmp.path().join("Colors.xcassets");
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    for (set_name, ref_name) in [
        ("AccentColor", "systemIndigoColor"),
        ("label", "labelColor"),
        ("bg", "systemBackgroundColor"),
    ] {
        let dir = xc.join(format!("{set_name}.colorset"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("Contents.json"),
            format!(
                r#"{{
                  "colors": [
                    {{"color": {{"platform": "universal", "reference": "{ref_name}"}}, "idiom": "universal"}},
                    {{
                      "appearances": [{{"appearance": "luminosity", "value": "dark"}}],
                      "color": {{"platform": "universal", "reference": "{ref_name}"}},
                      "idiom": "universal"
                    }}
                  ],
                  "info": {{"author": "xcode", "version": 1}}
                }}"#
            ),
        )
        .unwrap();
    }

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("ios_out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect("known iOS system colors must compile cleanly");
    assert_eq!(compiled.rendition_count, 6);
    assert!(compiled.unsupported_assets.is_empty());
    assert!(compiled.car_path.exists());
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert_eq!(rep.renditions.len(), 6);
    assert!(rep.renditions.iter().all(|r| r.kind == AssetKind::Color));
    let label_any = rep
        .renditions
        .iter()
        .find(|r| r.name == "label" && r.appearance == "UIAppearanceAny")
        .expect("label any rendition");
    assert_eq!(label_any.color_space, "gray-gamma-22");
    assert_eq!(label_any.color_components, Some([0.0, 0.0, 0.0, 1.0]));
    let label_dark = rep
        .renditions
        .iter()
        .find(|r| r.name == "label" && r.appearance == "UIAppearanceDark")
        .expect("label dark rendition");
    assert_eq!(label_dark.color_components, Some([1.0, 1.0, 1.0, 1.0]));

    // 2. macOS-idiom (`"idiom": "mac"`) system color entries are filtered out on iOS; `"idiom":
    //    "universal"` with `"color.platform": "osx"` matches real `actool` (compiles when the
    //    system color name exists on the target platform, and fails closed as unsupported when
    //    it is macOS-only like `windowBackgroundColor` rather than silently dropping it).
    let mac_only = tmp.path().join("MacOnly.xcassets");
    let mac_col = mac_only.join("macAccent.colorset");
    fs::create_dir_all(&mac_col).unwrap();
    fs::write(
        mac_only.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        mac_col.join("Contents.json"),
        r#"{
          "colors": [
            {"idiom": "mac", "color": {"platform": "osx", "reference": "controlAccentColor"}}
          ],
          "info": {"author": "xcode", "version": 1}
        }"#,
    )
    .unwrap();
    let filtered = compile_xcassets(
        &mac_only,
        tmp.path().join("mac_filtered"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect("macOS-idiom system color references must be filtered on iOS");
    assert_eq!(filtered.rendition_count, 0);
    assert!(filtered.unsupported_assets.is_empty());
    assert!(
        !filtered.car_path.exists(),
        "idiom-filtered 0-rendition catalog must not write Assets.car"
    );

    let mac_compiled = compile_xcassets(
        &mac_only,
        tmp.path().join("mac_out"),
        &CompileXcassetsOptions::macos("14.0"),
    )
    .expect("macOS system colors must compile on macOS");
    assert_eq!(mac_compiled.rendition_count, 1);
    assert!(mac_compiled.car_path.exists());

    // Universal idiom with `color.platform = "osx"` and a shared system color (`systemBlueColor`,
    // as in Pulse Demo's AccentColor.colorset) compiles on iOS just like `actool`.
    let osx_shared = tmp.path().join("OsxShared.xcassets");
    let osx_shared_col = osx_shared.join("AccentColor.colorset");
    fs::create_dir_all(&osx_shared_col).unwrap();
    fs::write(
        osx_shared.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        osx_shared_col.join("Contents.json"),
        r#"{
          "colors": [
            {"idiom": "universal", "color": {"platform": "osx", "reference": "systemBlueColor"}},
            {
              "idiom": "universal",
              "appearances": [{"appearance": "luminosity", "value": "dark"}],
              "color": {"platform": "osx", "reference": "systemBlueColor"}
            }
          ],
          "info": {"author": "xcode", "version": 1}
        }"#,
    )
    .unwrap();
    let osx_shared_out = compile_xcassets(
        &osx_shared,
        tmp.path().join("osx_shared_ios"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect("universal idiom osx-tagged systemBlueColor must compile on iOS");
    assert_eq!(osx_shared_out.rendition_count, 2);
    assert!(osx_shared_out.unsupported_assets.is_empty());
    assert!(osx_shared_out.car_path.exists());

    // Universal idiom with a macOS-only system color (`windowBackgroundColor`) must fail closed on
    // iOS so the direct engine falls back to `actool` instead of silently dropping the color.
    let osx_only_uni = tmp.path().join("OsxOnlyUni.xcassets");
    let osx_only_uni_col = osx_only_uni.join("WindowBg.colorset");
    fs::create_dir_all(&osx_only_uni_col).unwrap();
    fs::write(
        osx_only_uni.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        osx_only_uni_col.join("Contents.json"),
        r#"{
          "colors": [
            {"idiom": "universal", "color": {"platform": "osx", "reference": "windowBackgroundColor"}}
          ],
          "info": {"author": "xcode", "version": 1}
        }"#,
    )
    .unwrap();
    let osx_only_err = compile_xcassets(
        &osx_only_uni,
        tmp.path().join("osx_only_uni_ios"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect_err("universal idiom macOS-only windowBackgroundColor must fail closed on iOS");
    assert!(
        is_unsupported_car_error(&osx_only_err),
        "expected structured unsupported error, got: {osx_only_err:#}"
    );

    // 3. Genuinely unknown system color reference across multiple appearances MUST:
    //    - fail closed with structured `UnsupportedAssetCatalogError` (`is_unsupported_car_error`, `car_error_code`),
    //    - deduplicate identical error lines across appearances (`any` + `dark` + `high contrast` -> 1 entry).
    let unk_xc = tmp.path().join("Unknown.xcassets");
    let unk_col = unk_xc.join("mystery.colorset");
    fs::create_dir_all(&unk_col).unwrap();
    fs::write(
        unk_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        unk_col.join("Contents.json"),
        r#"{
          "colors": [
            {"idiom": "universal", "color": {"platform": "universal", "reference": "notARealSystemColor"}},
            {
              "idiom": "universal",
              "appearances": [{"appearance": "luminosity", "value": "dark"}],
              "color": {"platform": "universal", "reference": "notARealSystemColor"}
            },
            {
              "idiom": "universal",
              "appearances": [{"appearance": "contrast", "value": "high"}],
              "color": {"platform": "universal", "reference": "notARealSystemColor"}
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
        .expect("must downcast to UnsupportedAssetCatalogError");
    assert_eq!(typed.code, UNSUPPORTED_ASSET_CODE);
    assert_eq!(
        typed.entries.len(),
        1,
        "identical errors across appearances must be deduplicated: {:#?}",
        typed.entries
    );
    assert!(typed.entries[0].contains("notARealSystemColor"));
    assert!(!tmp.path().join("strict/Assets.car").exists());

    // Opt-in policy also deduplicates to 1 entry and skips writing Assets.car when 0 renditions remain.
    let opt_in = compile_xcassets_multi_with_policy(
        std::slice::from_ref(&unk_xc),
        tmp.path().join("opt_in"),
        &CompileXcassetsOptions::ios("17.0"),
        true,
    )
    .unwrap();
    assert_eq!(opt_in.rendition_count, 0);
    assert_eq!(
        opt_in.unsupported_assets.len(),
        1,
        "{:#?}",
        opt_in.unsupported_assets
    );
    assert!(!opt_in.car_path.exists());

    // Non-unsupported errors (e.g. missing directory) must NOT be classified as XCLOOM-CAR-UNSUPPORTED.
    let missing_err = compile_xcassets(
        tmp.path().join("does-not-exist.xcassets"),
        tmp.path().join("missing_out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(!is_unsupported_car_error(&missing_err));
    assert_eq!(car_error_code(&missing_err), None);
}

#[test]
fn ios_filters_non_ios_idioms_before_decoding_and_pdf_pattern_is_unsupported() {
    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("CrossPlatform.xcassets");
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // 1. AppIcon with corrupt non-PNG bytes for mac/vision/watch/tv/car + valid 1024px iOS icon.
    let appicon = xc.join("AppIcon.appiconset");
    fs::create_dir_all(&appicon).unwrap();
    for bad in ["16-mac.png", "vision.png", "watch.png", "tv.png", "car.png"] {
        fs::write(appicon.join(bad), b"NOT-A-PNG-SIGNATURE").unwrap();
    }
    write_rgba_png(
        &appicon.join("ios1024.png"),
        1024,
        1024,
        &[12, 34, 56, 255].repeat(1024 * 1024),
    );
    fs::write(
        appicon.join("Contents.json"),
        r#"{
          "images": [
            {"idiom": "mac", "scale": "1x", "size": "16x16", "filename": "16-mac.png"},
            {"idiom": "vision", "scale": "1x", "size": "1024x1024", "filename": "vision.png"},
            {"idiom": "watch", "scale": "2x", "size": "40x40", "filename": "watch.png"},
            {"idiom": "tv", "scale": "1x", "size": "400x240", "filename": "tv.png"},
            {"idiom": "car", "scale": "2x", "size": "60x60", "filename": "car.png"},
            {"idiom": "universal", "platform": "ios", "size": "1024x1024", "filename": "ios1024.png"}
          ],
          "info": {"author": "xcode", "version": 1}
        }"#,
    )
    .unwrap();

    // 2. ImageSet, ColorSet, DataSet, SymbolSet with non-iOS idioms pointing at garbage/missing payloads.
    let img = xc.join("Banner.imageset");
    fs::create_dir_all(&img).unwrap();
    for bad in ["m.png", "v.png", "c.png", "w.png", "t.png"] {
        fs::write(img.join(bad), b"GARBAGE").unwrap();
    }
    write_rgba_png(&img.join("ok.png"), 8, 8, &[200, 100, 50, 255].repeat(64));
    fs::write(
        img.join("Contents.json"),
        r#"{
          "images": [
            {"idiom": "mac", "scale": "1x", "filename": "m.png"},
            {"idiom": "vision", "scale": "1x", "filename": "v.png"},
            {"idiom": "car", "scale": "1x", "filename": "c.png"},
            {"idiom": "watch", "scale": "1x", "filename": "w.png"},
            {"idiom": "tv", "scale": "1x", "filename": "t.png"},
            {"idiom": "universal", "scale": "1x", "filename": "ok.png"}
          ]
        }"#,
    )
    .unwrap();

    let col = xc.join("Accent.colorset");
    fs::create_dir_all(&col).unwrap();
    fs::write(
        col.join("Contents.json"),
        r#"{
          "colors": [
            {"idiom": "mac", "color": {"platform": "osx", "reference": "controlAccentColor"}},
            {"idiom": "vision", "color": {"color-space": "srgb", "components": {"red": "1.0", "green": "0.0", "blue": "0.0", "alpha": "1.0"}}},
            {"idiom": "car", "color": {"color-space": "srgb", "components": {"red": "0.0", "green": "1.0", "blue": "0.0", "alpha": "1.0"}}},
            {"idiom": "watch", "color": {"color-space": "srgb", "components": {"red": "0.0", "green": "0.0", "blue": "1.0", "alpha": "1.0"}}},
            {"idiom": "tv", "color": {"color-space": "srgb", "components": {"red": "1.0", "green": "1.0", "blue": "0.0", "alpha": "1.0"}}},
            {"idiom": "universal", "color": {"color-space": "srgb", "components": {"red": "0.2", "green": "0.4", "blue": "0.6", "alpha": "1.0"}}}
          ]
        }"#,
    )
    .unwrap();

    let data = xc.join("Config.dataset");
    fs::create_dir_all(&data).unwrap();
    fs::write(data.join("ok.json"), b"{}").unwrap();
    fs::write(
        data.join("Contents.json"),
        r#"{
          "data": [
            {"idiom": "mac", "filename": "missing-mac.bin"},
            {"idiom": "vision", "filename": "missing-vision.bin"},
            {"idiom": "car", "filename": "missing-car.bin"},
            {"idiom": "watch", "filename": "missing-watch.bin"},
            {"idiom": "tv", "filename": "missing-tv.bin"},
            {"idiom": "universal", "filename": "ok.json"}
          ]
        }"#,
    )
    .unwrap();

    let sym = xc.join("custom.glyph.symbolset");
    fs::create_dir_all(&sym).unwrap();
    fs::write(sym.join("bad-mac.svg"), b"NOT-SVG").unwrap();
    fs::write(
        sym.join("Contents.json"),
        r#"{
          "symbols": [
            {"idiom": "mac", "filename": "bad-mac.svg"},
            {"idiom": "vision", "filename": "missing-vision.svg"},
            {"idiom": "car", "filename": "missing-car.svg"},
            {"idiom": "watch", "filename": "missing-watch.svg"},
            {"idiom": "tv", "filename": "missing-tv.svg"}
          ]
        }"#,
    )
    .unwrap();

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect("non-iOS idioms must be filtered before decoding on --platform ios");
    assert!(compiled.unsupported_assets.is_empty());
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    assert!(rep
        .renditions
        .iter()
        .any(|r| r.name == "AppIcon" && r.idiom == "phone"));
    assert!(rep
        .renditions
        .iter()
        .any(|r| r.name == "Banner" && r.idiom == "universal"));
    assert_eq!(
        rep.renditions.iter().filter(|r| r.name == "Accent").count(),
        1
    );
    assert_eq!(
        rep.renditions.iter().filter(|r| r.name == "Config").count(),
        1
    );
    for r in &rep.renditions {
        assert!(
            matches!(r.idiom.as_str(), "universal" | "phone" | "pad"),
            "unexpected non-iOS idiom {} for {}",
            r.idiom,
            r.name
        );
    }

    // 3. PDF with `/Pattern cs` must classify cleanly as XCLOOM-CAR-UNSUPPORTED (never runtime_error).
    let pdf_xc = tmp.path().join("PatternPdf.xcassets");
    let pdf_set = pdf_xc.join("Homescreen.imageset");
    fs::create_dir_all(&pdf_set).unwrap();
    fs::write(
        pdf_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        pdf_set.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"homescreen.pdf"}]}"#,
    )
    .unwrap();
    let stream = b"/Pattern cs /P0 scn 0 0 20 20 re f";
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.4\n");
    let mut offs = vec![0usize];
    let push_obj = |buf: &mut Vec<u8>, offs: &mut Vec<usize>, body: &[u8]| {
        offs.push(buf.len());
        buf.extend_from_slice(body);
        buf.push(b'\n');
    };
    push_obj(
        &mut pdf,
        &mut offs,
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj",
    );
    push_obj(
        &mut pdf,
        &mut offs,
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj",
    );
    push_obj(
        &mut pdf,
        &mut offs,
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 20 20] /Contents 4 0 R >> endobj",
    );
    let mut obj4 = format!("4 0 obj << /Length {} >>\nstream\n", stream.len()).into_bytes();
    obj4.extend_from_slice(stream);
    obj4.extend_from_slice(b"\nendstream\nendobj");
    push_obj(&mut pdf, &mut offs, &obj4);
    let xref = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offs.len()).as_bytes());
    for o in &offs[1..] {
        pdf.extend_from_slice(format!("{o:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer << /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            offs.len()
        )
        .as_bytes(),
    );
    fs::write(pdf_set.join("homescreen.pdf"), &pdf).unwrap();

    let err = compile_xcassets(
        &pdf_xc,
        tmp.path().join("pattern_out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains(UNSUPPORTED_ASSET_CODE),
        "expected {UNSUPPORTED_ASSET_CODE}, got: {err}"
    );
    assert!(err.contains("/Pattern"), "{err}");
}

#[test]
fn magic_byte_sniffing_decodes_mislabeled_jpeg_and_png_and_rejects_webp_cleanly() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Extension decides output encoding (`actool` rule):
    //    - PNG bytes in `.jpg` decode PNG dimensions -> encode as JPEG (`GEPJ`/`DWAR`).
    //    - `.svg` containing `%PDF-` in a comment is NOT misclassified as PDF (`%PDF-` only at offset 0).
    let xc = tmp.path().join("Mislabeled.xcassets");
    let png_in_jpg = xc.join("Icon.imageset");
    let svg_set = xc.join("SvgComment.imageset");
    fs::create_dir_all(&png_in_jpg).unwrap();
    fs::create_dir_all(&svg_set).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    write_rgba_png(
        &png_in_jpg.join("icon.jpg"),
        4,
        4,
        &[20, 120, 220, 255].repeat(16),
    );
    fs::write(
        png_in_jpg.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","scale":"1x","filename":"icon.jpg"}]}"#,
    )
    .unwrap();
    fs::write(
        svg_set.join("mark.svg"),
        "<?xml version=\"1.0\"?>\n<!-- %PDF-1.7 inside comment must stay SVG -->\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"16\" height=\"16\"><rect width=\"16\" height=\"16\" fill=\"#00aa44\"/></svg>\n",
    )
    .unwrap();
    fs::write(
        svg_set.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"mark.svg"}]}"#,
    )
    .unwrap();

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect("PNG-in-JPG and SVG with %PDF- comment must compile");
    let rep = inspect_car(&compiled.car_bytes).unwrap();
    let icon = rep.renditions.iter().find(|r| r.name == "Icon").unwrap();
    assert_eq!(
        icon.pixel_format, "JPEG",
        "PNG bytes in .jpg must encode as JPEG like actool"
    );
    assert_eq!((icon.width, icon.height), (4, 4));
    let svg_vec = rep
        .renditions
        .iter()
        .find(|r| r.name == "SvgComment" && r.kind == AssetKind::Vector)
        .expect("SVG containing %PDF- in comment must remain SVG, not PDF");
    assert_eq!(svg_vec.pixel_format, "SVG");

    // 2. JPEG bytes saved with `.png` extension in BOTH `.imageset` and `.appiconset` fail closed
    //    with structured `XCLOOM-CAR-UNSUPPORTED` (non-ImageIO JPEG decoders diverge from actool).
    for (folder, contents) in [
        (
            "Photo.imageset",
            r#"{"images":[{"idiom":"universal","scale":"1x","filename":"photo.png"}]}"#,
        ),
        (
            "AppIcon.appiconset",
            r#"{"images":[{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"photo.png"}]}"#,
        ),
    ] {
        let j_xc = tmp.path().join(format!("JpgInPng_{folder}.xcassets"));
        let j_set = j_xc.join(folder);
        fs::create_dir_all(&j_set).unwrap();
        fs::write(
            j_xc.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(j_set.join("photo.png"), minimal_valid_red_8x8_jpeg()).unwrap();
        fs::write(j_set.join("Contents.json"), contents).unwrap();
        let opts = CompileXcassetsOptions {
            app_icon_name: (folder == "AppIcon.appiconset").then(|| "AppIcon".to_string()),
            ..CompileXcassetsOptions::ios("17.0")
        };
        let err = compile_xcassets(
            &j_xc,
            tmp.path().join(format!("jpg_in_png_out_{folder}")),
            &opts,
        )
        .unwrap_err();
        assert!(
            is_unsupported_car_error(&err),
            "expected structured unsupported for JPEG-in-.png {folder}, got: {err}"
        );
        assert_eq!(car_error_code(&err), Some(UNSUPPORTED_ASSET_CODE));
        assert!(err.to_string().contains("JPEG"), "{err}");
    }

    // 3. WebP bytes (`RIFF....WEBP`) stored in a `.png` file (kiwix-apple Bug #7) fail closed with
    //    structured `XCLOOM-CAR-UNSUPPORTED` instead of crashing with `Invalid PNG signature`.
    let webp_xc = tmp.path().join("WebpInPng.xcassets");
    let webp_set = webp_xc.join("Logo.imageset");
    fs::create_dir_all(&webp_set).unwrap();
    fs::write(
        webp_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    let webp_hdr = b"RIFF\x14\x00\x00\x00WEBPVP8L\x08\x00\x00\x00\x2f\x00\x00\x00\x00\x00\x00\x00";
    fs::write(webp_set.join("logo.png"), webp_hdr).unwrap();
    fs::write(
        webp_set.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","scale":"1x","filename":"logo.png"}]}"#,
    )
    .unwrap();
    let err = compile_xcassets(
        &webp_xc,
        tmp.path().join("webp_out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(
        is_unsupported_car_error(&err),
        "expected structured unsupported error, got: {err}"
    );
    assert_eq!(car_error_code(&err), Some(UNSUPPORTED_ASSET_CODE));
    assert!(err.to_string().contains("WebP"), "{err}");

    // 4. HEIC / HEIF payloads (e.g. icecubes `avatar.heic`, ISOBMFF `ftypheic`) fail closed with
    //    structured `XCLOOM-CAR-UNSUPPORTED` instead of `Invalid PNG signature` in both `.imageset`
    //    and `.appiconset`.
    let heic_bytes = b"\x00\x00\x00\x24ftypheic\x00\x00\x00\x00mif1MiPrmiafMiHB";
    for (folder, contents) in [
        (
            "Avatar.imageset",
            r#"{"images":[{"idiom":"universal","scale":"1x","filename":"avatar.heic"}]}"#,
        ),
        (
            "AppIcon.appiconset",
            r#"{"images":[{"idiom":"universal","platform":"ios","size":"1024x1024","filename":"avatar.heic"}]}"#,
        ),
    ] {
        let heic_xc = tmp.path().join(format!("Heic_{folder}.xcassets"));
        let heic_set = heic_xc.join(folder);
        fs::create_dir_all(&heic_set).unwrap();
        fs::write(
            heic_xc.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(heic_set.join("avatar.heic"), heic_bytes).unwrap();
        fs::write(heic_set.join("Contents.json"), contents).unwrap();
        let err = compile_xcassets(
            &heic_xc,
            tmp.path().join(format!("heic_out_{folder}")),
            &CompileXcassetsOptions::ios("17.0"),
        )
        .unwrap_err();
        assert!(
            is_unsupported_car_error(&err),
            "expected structured unsupported for {folder}, got: {err}"
        );
        assert_eq!(car_error_code(&err), Some(UNSUPPORTED_ASSET_CODE));
        assert!(err.to_string().contains("HEIC/HEIF"), "{err}");
    }

    // 5. SF Symbol SVGs missing `<line>` Baseline-S guides (e.g. Home Assistant `<path id="Baseline-S">`)
    //    fail closed with structured `XCLOOM-CAR-UNSUPPORTED` instead of an unstructured runtime error.
    let ha_xc = tmp.path().join("HaSymbol.xcassets");
    let ha_sym = ha_xc.join("assist.symbolset");
    fs::create_dir_all(&ha_sym).unwrap();
    fs::write(
        ha_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        ha_sym.join("Contents.json"),
        r#"{"symbols":[{"idiom":"universal","filename":"haassist.symbols.svg"}]}"#,
    )
    .unwrap();
    fs::write(
        ha_sym.join("haassist.symbols.svg"),
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 400">
  <g id="Notes"><text id="template-version">Template v.4.0</text></g>
  <g id="Guides">
    <path id="Capline-S" d="M18,76 l800,0"/>
    <path id="Baseline-S" d="M18,146 l800,0"/>
  </g>
  <g id="Symbols">
    <g id="Ultralight-S"><path d="M10 10 L30 10 L20 30 Z"/></g>
    <g id="Regular-S"><path d="M10 10 L30 10 L20 30 Z"/></g>
    <g id="Black-S"><path d="M10 10 L30 10 L20 30 Z"/></g>
  </g>
</svg>"#,
    )
    .unwrap();
    let err_ha = compile_xcassets(
        &ha_xc,
        tmp.path().join("ha_out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(
        is_unsupported_car_error(&err_ha),
        "expected structured unsupported for HA symbol, got: {err_ha}"
    );
    assert_eq!(car_error_code(&err_ha), Some(UNSUPPORTED_ASSET_CODE));
    assert!(err_ha.to_string().contains("Baseline-S"), "{err_ha}");
}

#[test]
fn corrupt_and_malformed_jpegs_fail_cleanly_without_panic() {
    let tmp = tempfile::tempdir().unwrap();
    let valid_jpg = minimal_valid_red_8x8_jpeg();

    let run_case = |label: &str, filename: &str, bytes: &[u8]| -> anyhow::Error {
        let xc = tmp.path().join(format!("{label}.xcassets"));
        let set = xc.join("Broken.imageset");
        fs::create_dir_all(&set).unwrap();
        fs::write(
            xc.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(set.join(filename), bytes).unwrap();
        fs::write(
            set.join("Contents.json"),
            format!(
                r#"{{"images":[{{"idiom":"universal","scale":"1x","filename":"{filename}"}}]}}"#
            ),
        )
        .unwrap();
        compile_xcassets(
            &xc,
            tmp.path().join(format!("out_{label}")),
            &CompileXcassetsOptions::ios("17.0"),
        )
        .expect_err(&format!(
            "{label} must return a structured error instead of compiling"
        ))
    };

    // 1. Truncated `.jpg` header (cut mid-header before SOS / missing SOF).
    let sof_pos = valid_jpg
        .windows(2)
        .position(|w| w == [0xFF, 0xC0])
        .expect("SOF0 marker in valid fixture");
    let err_trunc = run_case(
        "truncated_jpg_header",
        "photo.jpg",
        &valid_jpg[..sof_pos + 5],
    );
    assert!(
        is_unsupported_car_error(&err_trunc),
        "expected structured error, got: {err_trunc:#}"
    );
    assert_eq!(car_error_code(&err_trunc), Some(UNSUPPORTED_ASSET_CODE));

    // 2. Corrupted `DHT` Huffman table header in `.jpg` (over-subscribed code lengths).
    let mut bad_dht = valid_jpg.clone();
    let dht_pos = bad_dht
        .windows(2)
        .position(|w| w == [0xFF, 0xC4])
        .expect("DHT marker in valid fixture");
    for b in &mut bad_dht[dht_pos + 5..dht_pos + 21] {
        *b = 0xFF;
    }
    let err_dht = run_case("corrupt_dht_jpg", "photo.jpg", &bad_dht);
    assert!(
        is_unsupported_car_error(&err_dht),
        "expected structured error on corrupt DHT, got: {err_dht:#}"
    );
    assert_eq!(car_error_code(&err_dht), Some(UNSUPPORTED_ASSET_CODE));
    assert!(err_dht.to_string().contains("DHT"), "{err_dht:#}");

    // 3. `.jpg` extension whose file content is NOT a JPEG (and not PNG/PDF/SVG).
    let err_not_jpg = run_case("non_jpeg_in_jpg", "photo.jpg", b"not a jpeg");
    assert!(
        is_unsupported_car_error(&err_not_jpg),
        "expected structured error, got: {err_not_jpg:#}"
    );
    assert_eq!(car_error_code(&err_not_jpg), Some(UNSUPPORTED_ASSET_CODE));
    assert!(
        err_not_jpg.to_string().contains("invalid JPEG signature"),
        "expected invalid JPEG signature error, got: {err_not_jpg:#}"
    );

    // 4. Corrupt/truncated PNG bytes renamed to `.jpg` MUST return structured
    //    `XCLOOM-CAR-UNSUPPORTED` (never an unstructured runtime_error).
    let png_path = tmp.path().join("valid_src.png");
    write_rgba_png(&png_path, 8, 8, &vec![200u8; 8 * 8 * 4]);
    let full_png = fs::read(&png_path).unwrap();
    let trunc_png = &full_png[..full_png.len().min(32)];
    let err_trunc_png_as_jpg = run_case("corrupt_png_as_jpg", "photo.jpg", trunc_png);
    assert!(
        is_unsupported_car_error(&err_trunc_png_as_jpg),
        "corrupt PNG renamed .jpg must return structured UNSUPPORTED, got: {err_trunc_png_as_jpg:#}"
    );
    assert_eq!(
        car_error_code(&err_trunc_png_as_jpg),
        Some(UNSUPPORTED_ASSET_CODE)
    );
    assert!(
        err_trunc_png_as_jpg
            .to_string()
            .contains("corrupt PNG payload"),
        "unexpected message: {err_trunc_png_as_jpg:#}"
    );
}

#[test]
fn jpeg_header_sof_dqt_dht_sos_invariants_reject_corrupt_and_accept_valid_variants() {
    let tmp = tempfile::tempdir().unwrap();

    type DhtSpec = (u8, u8, [u8; 16], Vec<u8>);
    type SofSpec = (u8, u8, u16, u16, Vec<(u8, u8, u8)>, usize);
    type SosSpec = (Vec<(u8, u8)>, [u8; 3]);

    // Minimal programmatic JPEG builder so every header field can be mutated cleanly without
    // committing binary fixtures.
    fn build_synthetic_jpeg(
        dqts: &[(u8, u8, usize)], // (pq, tq, extra_bytes)
        dhts: &[DhtSpec],         // (tc, th, lengths, symbols)
        sof: Option<SofSpec>,     // (marker, P, w, h, [(cid, hv, tq)], extra_bytes)
        sos: Option<SosSpec>,     // ([(cs, td_ta)], [ss, se, ah_al])
    ) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        for &(pq, tq, extra) in dqts {
            let body_len = 1 + 64 * (1 + usize::from(pq.min(1))) + extra;
            let seg_len = (body_len + 2) as u16;
            out.extend_from_slice(&[0xFF, 0xDB]);
            out.extend_from_slice(&seg_len.to_be_bytes());
            out.push((pq << 4) | (tq & 0x0F));
            out.resize(out.len() + body_len - 1, 1);
        }
        for (tc, th, lens, syms) in dhts {
            let seg_len = (2 + 1 + 16 + syms.len()) as u16;
            out.extend_from_slice(&[0xFF, 0xC4]);
            out.extend_from_slice(&seg_len.to_be_bytes());
            out.push((tc << 4) | (th & 0x0F));
            out.extend_from_slice(lens);
            out.extend_from_slice(syms);
        }
        if let Some((marker, p, w, h, comps, extra)) = sof {
            let seg_len = (2 + 6 + comps.len() * 3 + extra) as u16;
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&seg_len.to_be_bytes());
            out.push(p);
            out.extend_from_slice(&h.to_be_bytes());
            out.extend_from_slice(&w.to_be_bytes());
            out.push(comps.len() as u8);
            for (cid, hv, tq) in comps {
                out.push(cid);
                out.push(hv);
                out.push(tq);
            }
            out.resize(out.len() + extra, 0);
        }
        if let Some((comps, tail)) = sos {
            let seg_len = (2 + 1 + comps.len() * 2 + 3) as u16;
            out.extend_from_slice(&[0xFF, 0xDA]);
            out.extend_from_slice(&seg_len.to_be_bytes());
            out.push(comps.len() as u8);
            for (cs, td_ta) in comps {
                out.push(cs);
                out.push(td_ta);
            }
            out.extend_from_slice(&tail);
        }
        out.extend_from_slice(&[0x00, 0x00, 0xFF, 0xD9]);
        out
    }

    let one_sym_lens = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let std_dqt = vec![(0, 0, 0)];
    let std_dht = vec![
        (0, 0, one_sym_lens, vec![0x00]),
        (1, 0, one_sym_lens, vec![0x00]),
    ];
    let std_sof_comps = vec![(1, 0x11, 0), (2, 0x11, 0), (3, 0x11, 0)];
    let std_sos_comps = vec![(1, 0x00), (2, 0x00), (3, 0x00)];

    let compile_case = |label: &str, bytes: &[u8]| {
        let xc = tmp.path().join(format!("{label}.xcassets"));
        let set = xc.join("Sample.imageset");
        fs::create_dir_all(&set).unwrap();
        fs::write(
            xc.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(set.join("sample.jpg"), bytes).unwrap();
        fs::write(
            set.join("Contents.json"),
            r#"{"images":[{"idiom":"universal","scale":"1x","filename":"sample.jpg"}]}"#,
        )
        .unwrap();
        compile_xcassets(
            &xc,
            tmp.path().join(format!("out_{label}")),
            &CompileXcassetsOptions::ios("17.0"),
        )
    };

    let assert_rejected = |label: &str, bytes: &[u8], expected_substr: &str| {
        let err = compile_case(label, bytes).expect_err(&format!(
            "{label}: must be rejected with XCLOOM-CAR-UNSUPPORTED"
        ));
        assert!(
            is_unsupported_car_error(&err),
            "{label}: expected structured UNSUPPORTED, got: {err:#}"
        );
        assert_eq!(
            car_error_code(&err),
            Some(UNSUPPORTED_ASSET_CODE),
            "{label}"
        );
        assert!(
            err.to_string().contains(expected_substr),
            "{label}: expected '{expected_substr}' in error, got: {err:#}"
        );
    };

    // --- Positive controls (valid JPEG modes) ---
    // 1. Valid 8-bit baseline SOF0
    let valid_sof0 = build_synthetic_jpeg(
        &std_dqt,
        &std_dht,
        Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
        Some((std_sos_comps.clone(), [0, 63, 0])),
    );
    assert!(compile_case("valid_sof0", &valid_sof0).is_ok());

    // 2. Valid 12-bit extended SOF1 (DC symbol 15 and AC low-nibble 14 are legal for P=12)
    let valid_sof1_p12 = build_synthetic_jpeg(
        &std_dqt,
        &[
            (0, 0, one_sym_lens, vec![0x0F]),
            (1, 0, one_sym_lens, vec![0x0E]),
        ],
        Some((0xC1, 12, 16, 16, std_sof_comps.clone(), 0)),
        Some((std_sos_comps.clone(), [0, 63, 0])),
    );
    assert!(compile_case("valid_sof1_p12", &valid_sof1_p12).is_ok());

    // 3. Valid progressive SOF2 DC scan without AC DHT table
    let valid_sof2_prog = build_synthetic_jpeg(
        &std_dqt,
        &[(0, 0, one_sym_lens, vec![0x00])],
        Some((0xC2, 8, 16, 16, std_sof_comps.clone(), 0)),
        Some((std_sos_comps.clone(), [0, 0, 1])),
    );
    assert!(compile_case("valid_sof2_prog", &valid_sof2_prog).is_ok());

    // 4. Valid arithmetic SOF9 without any DHT tables
    let valid_sof9_arith = build_synthetic_jpeg(
        &std_dqt,
        &[],
        Some((0xC9, 8, 16, 16, std_sof_comps.clone(), 0)),
        Some((std_sos_comps.clone(), [0, 63, 0])),
    );
    assert!(compile_case("valid_sof9_arith", &valid_sof9_arith).is_ok());

    // 5. Valid APP1 EXIF with an embedded inner JPEG thumbnail + DRI Ri=0 + 4x1 sampling
    let mut valid_app1_thumb_and_dri0 = vec![0xFF, 0xD8];
    let mut app1_payload = b"Exif\0\0".to_vec();
    app1_payload.extend_from_slice(&valid_sof0); // nested SOI/SOF0/SOS/EOI inside APP1
    valid_app1_thumb_and_dri0.extend_from_slice(&[0xFF, 0xE1]);
    valid_app1_thumb_and_dri0.extend_from_slice(&((app1_payload.len() + 2) as u16).to_be_bytes());
    valid_app1_thumb_and_dri0.extend_from_slice(&app1_payload);
    valid_app1_thumb_and_dri0.extend_from_slice(&[0xFF, 0xDD, 0x00, 0x04, 0x00, 0x00]); // DRI Ri=0
    let valid_4x1 = build_synthetic_jpeg(
        &std_dqt,
        &std_dht,
        Some((
            0xC0,
            8,
            16,
            16,
            vec![(1, 0x41, 0), (2, 0x11, 0), (3, 0x11, 0)],
            0,
        )),
        Some((std_sos_comps.clone(), [0, 63, 0])),
    );
    valid_app1_thumb_and_dri0.extend_from_slice(&valid_4x1[2..]);
    assert!(compile_case("valid_app1_thumb_and_dri0", &valid_app1_thumb_and_dri0).is_ok());

    // --- Positive actool-parity regressions (Report 65 Defect #1) ---
    // Every class below is accepted by real Apple `actool` / ImageIO and must compile cleanly.
    // 6a. SOF0 with sample precision 12
    let sof0_p12 = build_synthetic_jpeg(
        &std_dqt,
        &std_dht,
        Some((0xC0, 12, 16, 16, std_sof_comps.clone(), 0)),
        Some((std_sos_comps.clone(), [0, 63, 0])),
    );
    assert!(
        compile_case("actool_accepts_sof0_precision_12", &sof0_p12).is_ok(),
        "SOF0 P=12 must be accepted to match actool"
    );

    // 6b. Sequential SOS with non-0/63/0/0 Ss/Se/Ah/Al (e.g. Se=5, Ss=1, Ah=1)
    for (label, tail) in [
        ("actool_accepts_seq_sos_se5", [0u8, 5, 0]),
        ("actool_accepts_seq_sos_ss1", [1u8, 63, 0]),
        ("actool_accepts_seq_sos_ah1", [0u8, 63, 0x10]),
    ] {
        let bytes = build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), tail)),
        );
        assert!(
            compile_case(label, &bytes).is_ok(),
            "{label} must match actool"
        );
    }

    // 6c. Huffman frame containing arbitrary odd-length DAC (0xFFCC), empty DHT (0xFFC4 len=2),
    //     empty DQT (0xFFDB len=2), duplicate SOF0, and ignored SOF5/SOF13 before real SOF0,
    //     plus reserved marker 0xFFF7 / 0xFFDF on Huffman frame.
    let mut huff_lenient = vec![0xFF, 0xD8];
    huff_lenient.extend_from_slice(&[0xFF, 0xCC, 0x00, 0x05, 0xFF, 0xEE, 0xDD]); // odd/invalid DAC
    huff_lenient.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x02]); // empty DHT
    huff_lenient.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x02]); // empty DQT
    huff_lenient.extend_from_slice(&[0xFF, 0xC5, 0x00, 0x08, 1, 2, 3, 4, 5, 6]); // SOF5 before SOF0
    huff_lenient.extend_from_slice(&[0xFF, 0xCD, 0x00, 0x08, 1, 2, 3, 4, 5, 6]); // SOF13 before SOF0
    huff_lenient.extend_from_slice(&[0xFF, 0xF7, 0x00, 0x06, 0, 0, 0, 0]); // JPG7 on Huffman
    huff_lenient.extend_from_slice(&[0xFF, 0xDF, 0x00, 0x04, 0, 0]); // EXP on Huffman
                                                                     // Duplicate SOF0 before the main valid_sof0 (which also has SOF0)
    huff_lenient.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x11, 8, 0, 16, 0, 16, 3, 1, 0x11, 0, 2, 0x11, 0, 3, 0x11, 0,
    ]);
    huff_lenient.extend_from_slice(&valid_sof0[2..]);
    assert!(
        compile_case("actool_accepts_huffman_dac_empty_tables_dup_sof_pre_sof5", &huff_lenient)
            .is_ok(),
        "Huffman frame with DAC, empty DHT/DQT, duplicate SOF0, and pre-SOF0 SOF5/SOF13 must match actool"
    );

    // 6d. Arithmetic SOF9 without DQT and with duplicate Cs in SOS
    let arith_no_dqt_dup_cs = build_synthetic_jpeg(
        &[],
        &[],
        Some((0xC9, 8, 16, 16, std_sof_comps.clone(), 0)),
        Some((vec![(1, 0x00), (1, 0x00), (3, 0x00)], [0, 63, 0])),
    );
    assert!(
        compile_case("actool_accepts_arith_no_dqt_dup_cs", &arith_no_dqt_dup_cs).is_ok(),
        "Arithmetic SOF9 without DQT / duplicate Cs must match actool"
    );

    // --- Non-header standalone markers before SOS (ITU-T T.81) ---
    for (label, marker_byte) in [
        ("pre_sos_rst0", 0xD0u8),
        ("pre_sos_tem", 0x01u8),
        ("pre_sos_duplicate_soi", 0xD8u8),
    ] {
        let mut bad = vec![0xFF, 0xD8, 0xFF, marker_byte];
        bad.extend_from_slice(&valid_sof0[2..]);
        assert_rejected(label, &bad, "non-header marker");
    }

    // --- Unsupported SOF markers (Report 65 Defect #2) ---
    for marker in [0xC5u8, 0xC6, 0xC7, 0xCB, 0xCD, 0xCE, 0xCF] {
        let bytes = build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((marker, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        );
        assert_rejected(
            &format!("unsupported_sof_{marker:02x}"),
            &bytes,
            "unsupported JPEG SOF marker",
        );
    }

    // --- Arithmetic-frame forbidden markers & invalid DAC (Report 65 Defect #3) ---
    for (label, marker) in [
        ("arith_res_02", 0x02u8),
        ("arith_jpg_c8", 0xC8u8),
        ("arith_jpgn_f0", 0xF0u8),
        ("arith_jpgn_f7", 0xF7u8),
        ("arith_dhp_de", 0xDEu8),
        ("arith_exp_df", 0xDFu8),
        ("arith_sof5_before_sof9", 0xC5u8),
    ] {
        let mut bad = vec![0xFF, 0xD8, 0xFF, marker, 0x00, 0x06, 0, 0, 0, 0];
        bad.extend_from_slice(&valid_sof9_arith[2..]);
        assert_rejected(label, &bad, "arithmetic-coded JPEG");
    }
    let mut bad_arith_dac = vec![0xFF, 0xD8, 0xFF, 0xCC, 0x00, 0x05, 0x00, 0x10, 0x11];
    bad_arith_dac.extend_from_slice(&valid_sof9_arith[2..]);
    assert_rejected("arith_odd_dac", &bad_arith_dac, "DAC segment");

    // --- SOF validation rejections (Report 46 Defects #1 & #2) ---
    assert_rejected(
        "sof_zero_width",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 0, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "SOF",
    );
    assert_rejected(
        "sof_zero_height",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 0, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "SOF",
    );
    assert_rejected(
        "sof_zero_components",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, vec![], 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "SOF",
    );
    assert_rejected(
        "missing_sof_with_complete_sos",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            None,
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "before SOF",
    );
    assert_rejected(
        "sof0_precision_16",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 16, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "sample precision 16",
    );
    assert_rejected(
        "sof_sampling_zero",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, vec![(1, 0x01, 0)], 0)),
            Some((vec![(1, 0x00)], [0, 63, 0])),
        ),
        "invalid sampling factor",
    );
    assert_rejected(
        "sof_sampling_five",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, vec![(1, 0x51, 0)], 0)),
            Some((vec![(1, 0x00)], [0, 63, 0])),
        ),
        "invalid sampling factor",
    );
    assert_rejected(
        "sof_duplicate_component_id",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, vec![(1, 0x11, 0), (1, 0x11, 0)], 0)),
            Some((vec![(1, 0x00)], [0, 63, 0])),
        ),
        "duplicate component id",
    );
    assert_rejected(
        "sof_tq_gt_3",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, vec![(1, 0x11, 4)], 0)),
            Some((vec![(1, 0x00)], [0, 63, 0])),
        ),
        "quantization table selector",
    );
    assert_rejected(
        "sof_trailing_garbage",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 1)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "SOF",
    );

    // --- DQT validation rejections ---
    assert_rejected(
        "dqt_pq_invalid",
        &build_synthetic_jpeg(
            &[(2, 0, 0)],
            &std_dht,
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "DQT table header",
    );
    assert_rejected(
        "dqt_tq_gt_3",
        &build_synthetic_jpeg(
            &[(0, 4, 0)],
            &std_dht,
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "DQT table header",
    );
    assert_rejected(
        "dqt_trailing_garbage",
        &build_synthetic_jpeg(
            &[(0, 0, 1)],
            &std_dht,
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "DQT",
    );
    assert_rejected(
        "missing_dqt_for_sof_tq",
        &build_synthetic_jpeg(
            &[(0, 0, 0)],
            &std_dht,
            Some((0xC0, 8, 16, 16, vec![(1, 0x11, 1)], 0)),
            Some((vec![(1, 0x00)], [0, 63, 0])),
        ),
        "undefined DQT table 1",
    );

    // --- DHT validation rejections (incl. 152-byte 8000x8000 reserved all-ones class) ---
    let all_ones_lens = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    assert_rejected(
        "dht_all_ones_codeword_8000x8000_class",
        &build_synthetic_jpeg(
            &std_dqt,
            &[
                (0, 0, all_ones_lens, vec![0x00, 0x00]),
                (1, 0, all_ones_lens, vec![0x00, 0x00]),
            ],
            Some((0xC0, 8, 8000, 8000, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "all-ones",
    );
    assert_rejected(
        "dht_dc_symbol_exceeds_8bit_limit",
        &build_synthetic_jpeg(
            &std_dqt,
            &[
                (0, 0, one_sym_lens, vec![0x0C]),
                (1, 0, one_sym_lens, vec![0x00]),
            ],
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "DC symbol",
    );
    assert_rejected(
        "dht_ac_symbol_exceeds_8bit_limit",
        &build_synthetic_jpeg(
            &std_dqt,
            &[
                (0, 0, one_sym_lens, vec![0x00]),
                (1, 0, one_sym_lens, vec![0x2E]),
            ],
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "AC symbol",
    );

    // --- SOS validation rejections ---
    assert_rejected(
        "sos_unknown_component_id",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((vec![(1, 0x00), (2, 0x00), (99, 0x00)], [0, 63, 0])),
        ),
        "unknown component id 99",
    );
    assert_rejected(
        "sos_duplicate_component_id",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((vec![(1, 0x00), (1, 0x00)], [0, 63, 0])),
        ),
        "duplicate component id 1",
    );
    assert_rejected(
        "sos_invalid_td_ta_selector",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((vec![(1, 0xC3), (2, 0x00), (3, 0x00)], [0, 63, 0])),
        ),
        "SOS table selector",
    );
    assert_rejected(
        "sos_undefined_dc_dht",
        &build_synthetic_jpeg(
            &std_dqt,
            &[(1, 0, one_sym_lens, vec![0x00])],
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "undefined DC DHT table 0",
    );
    assert_rejected(
        "sos_undefined_ac_dht",
        &build_synthetic_jpeg(
            &std_dqt,
            &[(0, 0, one_sym_lens, vec![0x00])],
            Some((0xC0, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((std_sos_comps.clone(), [0, 63, 0])),
        ),
        "undefined AC DHT table 0",
    );
    assert_rejected(
        "sos_progressive_dc_nonzero_se",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC2, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((vec![(1, 0x00)], [0, 5, 0])),
        ),
        "progressive JPEG SOS parameters",
    );
    assert_rejected(
        "sos_progressive_ac_multi_component",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC2, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((vec![(1, 0x00), (2, 0x00)], [1, 63, 0])),
        ),
        "progressive JPEG SOS parameters",
    );
    assert_rejected(
        "sos_progressive_ah_gt_13",
        &build_synthetic_jpeg(
            &std_dqt,
            &std_dht,
            Some((0xC2, 8, 16, 16, std_sof_comps.clone(), 0)),
            Some((vec![(1, 0x00)], [0, 0, 0xE0])),
        ),
        "progressive JPEG SOS parameters",
    );
}

#[test]
fn unsupported_pdf_xobject_svg_pattern_and_svg_entity_fail_closed_with_code() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. SVG `<pattern>` paint server MUST fail closed with XCLOOM-CAR-UNSUPPORTED.
    let pat_xc = tmp.path().join("Pattern.xcassets");
    let pat_set = pat_xc.join("BrandMark.imageset");
    fs::create_dir_all(&pat_set).unwrap();
    fs::write(
        pat_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        pat_set.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"mark.svg"}]}"#,
    )
    .unwrap();
    fs::write(
        pat_set.join("mark.svg"),
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <pattern id="p1" width="8" height="8" patternUnits="userSpaceOnUse">
      <rect width="4" height="4" fill="#AA5CC3"/>
    </pattern>
  </defs>
  <rect width="64" height="64" fill="url(#p1)"/>
</svg>"##,
    )
    .unwrap();
    let err_pat = compile_xcassets(
        &pat_xc,
        tmp.path().join("pat_out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(is_unsupported_car_error(&err_pat), "{err_pat}");
    assert_eq!(car_error_code(&err_pat), Some(UNSUPPORTED_ASSET_CODE));
    assert!(err_pat
        .downcast_ref::<UnsupportedAssetCatalogError>()
        .is_some());

    // 1b. SVG `<linearGradient>`, `<mask>` + `<use>`, and `<defs><style>` MUST compile cleanly.
    let ok_xc = tmp.path().join("SupportedSvg.xcassets");
    fs::create_dir_all(&ok_xc).unwrap();
    fs::write(
        ok_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    for (set_name, svg_body) in [
        (
            "GradMark",
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="g1" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#AA5CC3"/>
      <stop offset="100%" stop-color="#00A4DC"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" fill="url(#g1)"/>
</svg>"##,
        ),
        (
            "MaskUse",
            r##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="32" height="32" viewBox="0 0 32 32">
  <defs><path id="a" d="M4 4h24v24H4z"/></defs>
  <g fill="none" fill-rule="evenodd">
    <mask id="b" fill="#fff"><use xlink:href="#a"/></mask>
    <g mask="url(#b)" fill="#FFFFFF"><path d="M0 0h32v32H0z"/></g>
  </g>
</svg>"##,
        ),
        (
            "StyleClass",
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 16">
  <defs><style>.cls-1 { fill: none; } .cls-2 { fill: #fff; }</style></defs>
  <rect class="cls-2" width="32" height="16"/>
</svg>"##,
        ),
    ] {
        let sdir = ok_xc.join(format!("{set_name}.imageset"));
        fs::create_dir_all(&sdir).unwrap();
        fs::write(
            sdir.join("Contents.json"),
            r#"{"images":[{"idiom":"universal","filename":"icon.svg"}],"properties":{"preserves-vector-representation":true}}"#,
        )
        .unwrap();
        fs::write(sdir.join("icon.svg"), svg_body).unwrap();
    }
    let compiled = compile_xcassets(
        &ok_xc,
        tmp.path().join("ok_out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect("linearGradient, mask+use, and style class SVGs must compile cleanly");
    assert_eq!(compiled.facet_names.len(), 3);
    assert_eq!(compiled.rendition_count, 12); // 3 sets * (1x, 2x, 3x + preserved vector)

    // 2. SVG `<!ENTITY>` declaration (e.g. kiwix Support) MUST classify as XCLOOM-CAR-UNSUPPORTED.
    let ent_xc = tmp.path().join("Entity.xcassets");
    let ent_set = ent_xc.join("Support.imageset");
    fs::create_dir_all(&ent_set).unwrap();
    fs::write(
        ent_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        ent_set.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"support.svg"}]}"#,
    )
    .unwrap();
    fs::write(
        ent_set.join("support.svg"),
        r#"<!DOCTYPE svg [ <!ENTITY ns_svg "http://www.w3.org/2000/svg"> ]><svg xmlns="&ns_svg;" width="24" height="24"><rect width="24" height="24"/></svg>"#,
    )
    .unwrap();
    let err_ent = compile_xcassets(
        &ent_xc,
        tmp.path().join("ent_out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(is_unsupported_car_error(&err_ent), "{err_ent}");
    assert_eq!(car_error_code(&err_ent), Some(UNSUPPORTED_ASSET_CODE));
    assert!(err_ent.to_string().contains("<!ENTITY>"), "{err_ent}");

    // 3. PDF Form XObject & Image XObject MUST fail closed with XCLOOM-CAR-UNSUPPORTED.
    let xobj_xc = tmp.path().join("XObj.xcassets");
    let xobj_set = xobj_xc.join("Icon.imageset");
    fs::create_dir_all(&xobj_set).unwrap();
    fs::write(
        xobj_xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        xobj_set.join("Contents.json"),
        r#"{"images":[{"idiom":"universal","filename":"icon.pdf"}]}"#,
    )
    .unwrap();
    let form_pdf = b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 24 24] /Contents 4 0 R /Resources << /XObject << /Fm1 5 0 R >> >> >>\nendobj\n\
4 0 obj\n<< /Length 7 >>\nstream\n/Fm1 Do\nendstream\nendobj\n\
5 0 obj\n<< /Type /XObject /Subtype /Form /BBox [0 0 24 24] /Length 23 >>\nstream\n1 0 0 rg 0 0 24 24 re f\nendstream\nendobj\n\
trailer\n<< /Root 1 0 R >>\n%%EOF\n";
    fs::write(xobj_set.join("icon.pdf"), form_pdf).unwrap();
    let err_xobj = compile_xcassets(
        &xobj_xc,
        tmp.path().join("xobj_out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .unwrap_err();
    assert!(is_unsupported_car_error(&err_xobj), "{err_xobj}");
    assert_eq!(car_error_code(&err_xobj), Some(UNSUPPORTED_ASSET_CODE));
    assert!(err_xobj.to_string().contains("XObjects"), "{err_xobj}");
}

#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn svg_linear_gradient_mask_use_and_style_match_actool_and_coreui() {
    use std::process::Command;

    let tmp = tempfile::tempdir().unwrap();
    let xc = tmp.path().join("ParitySvg.xcassets");
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    // Representative cases covering:
    // - objectBoundingBox diagonal linearGradient over cubic Bézier path (like Swiftfin AppIcon/blob)
    // - userSpaceOnUse multi-stop linearGradient with gradientTransform
    // - <mask> + <use xlink:href="#a"/> inheriting parent fill-rule (like home-assistant.svg)
    // - <defs><style> CSS class rules (.cls-1 / .cls-2, like webOS.svg)
    let fixtures: [(&str, &str); 4] = [
        (
            "DiagGradBlob",
            r##"<?xml version="1.0" encoding="UTF-8"?>
<svg width="100px" height="101px" viewBox="0 0 100 101" version="1.1" xmlns="http://www.w3.org/2000/svg">
  <defs>
    <linearGradient x1="19.2532352%" y1="40.8257212%" x2="100.658798%" y2="88.6971024%" id="linearGradient-1">
      <stop stop-color="#1F4EA7" offset="0%"></stop>
      <stop stop-color="#00DDFF" offset="100%"></stop>
    </linearGradient>
  </defs>
  <g stroke="none" stroke-width="1" fill="none" fill-rule="evenodd">
    <g fill="url(#linearGradient-1)" fill-rule="nonzero">
      <path d="M50,0 C63.24,0 105.77,78.10 99.34,91.11 C92.92,104.12 7.16,104.27 0.67,91.11 C-5.83,77.94 36.77,0 50,0 Z"></path>
    </g>
  </g>
</svg>"##,
        ),
        (
            "UserSpaceGrad",
            r##"<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="u1" gradientUnits="userSpaceOnUse" x1="8" y1="8" x2="56" y2="56">
      <stop offset="0%" stop-color="#FF3366"/>
      <stop offset="50%" stop-color="#FFCC00" stop-opacity="0.75"/>
      <stop offset="100%" stop-color="#0099FF"/>
    </linearGradient>
  </defs>
  <rect x="4" y="4" width="56" height="56" fill="url(#u1)"/>
</svg>"##,
        ),
        (
            "MaskUseIcon",
            r##"<svg width="64" height="64" viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">
  <defs>
    <path id="a" d="M8 8h48v48H8zM20 20h24v24H20z"/>
  </defs>
  <g fill="none" fill-rule="evenodd">
    <mask id="b" fill="#fff"><use xlink:href="#a"/></mask>
    <g mask="url(#b)" fill="#FFFFFF"><path d="M0 0h64v64H0z"/></g>
  </g>
</svg>"##,
        ),
        (
            "CssStyleLogo",
            r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 24">
  <defs>
    <style>
      .cls-1 { fill: none; }
      .cls-2 { fill: #fff; }
      .cls-3 { fill: #33aa55; }
    </style>
  </defs>
  <rect class="cls-1" width="48" height="24"/>
  <rect class="cls-2" x="2" y="2" width="20" height="20"/>
  <circle class="cls-3" cx="36" cy="12" r="8"/>
</svg>"##,
        ),
    ];

    let mut names = Vec::new();
    for (name, svg) in fixtures {
        let sdir = xc.join(format!("{name}.imageset"));
        fs::create_dir_all(&sdir).unwrap();
        fs::write(
            sdir.join("Contents.json"),
            r#"{"images":[{"idiom":"universal","filename":"icon.svg"}],"properties":{"preserves-vector-representation":true}}"#,
        )
        .unwrap();
        fs::write(sdir.join("icon.svg"), svg).unwrap();
        names.push(name);
    }

    let xcloom_out = tmp.path().join("xcloom_out");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let coreui_src = repo_root.join("tests/differential/tools/coreui_dump.m");
    let xcode_stamp = fs::read("/Applications/Xcode.app/Contents/version.plist")
        .unwrap_or_else(|_| b"default-xcode".to_vec());

    // Cache the static Apple `actool` reference `.car` and compiled `coreui_dump` helper binary by
    // source + Xcode stamp in a user-owned temp dir so `xcloom-car::compile_xcassets` and live
    // macOS CoreUI pixel diffing still run fresh every time without recompiling `coreui_dump.m`
    // or re-running `actool` on unchanged static SVGs.
    let cache_root = std::env::temp_dir().join("xcloom-car-coreui-cache-v1");
    let _ = fs::create_dir_all(&cache_root);

    let apple_car_path = {
        let mut h = sha2::Sha256::new();
        use sha2::Digest;
        h.update(b"actool-svg-ref-v1\0");
        h.update(&xcode_stamp);
        for (name, svg) in &fixtures {
            h.update(name.as_bytes());
            h.update(b"\0");
            h.update(svg.as_bytes());
            h.update(b"\0");
        }
        let key = hex::encode(&h.finalize()[..8]);
        let cached_car = cache_root.join(format!("apple-svg-{key}.car"));
        if !cached_car.is_file() {
            let apple_out = tmp.path().join("apple_out");
            fs::create_dir_all(&apple_out).unwrap();
            let actool = Command::new("/usr/bin/xcrun")
                .args([
                    "actool",
                    "--platform",
                    "iphonesimulator",
                    "--target-device",
                    "iphone",
                    "--target-device",
                    "ipad",
                    "--minimum-deployment-target",
                    "17.0",
                    "--errors",
                    "--warnings",
                    "--output-format",
                    "human-readable-text",
                    "--compile",
                ])
                .arg(&apple_out)
                .arg("--output-partial-info-plist")
                .arg(apple_out.join("partial.plist"))
                .arg(&xc)
                .output()
                .expect("xcrun actool");
            assert!(
                actool.status.success(),
                "actool failed: {}",
                String::from_utf8_lossy(&actool.stderr)
            );
            let tmp_car = cache_root.join(format!(".apple-svg-{key}-{}.tmp", std::process::id()));
            if fs::copy(apple_out.join("Assets.car"), &tmp_car).is_ok() {
                let _ = fs::rename(&tmp_car, &cached_car);
            }
            if !cached_car.is_file() {
                fs::copy(apple_out.join("Assets.car"), &cached_car).unwrap();
            }
        }
        cached_car
    };

    compile_xcassets(&xc, &xcloom_out, &CompileXcassetsOptions::ios("17.0"))
        .expect("xcloom-car compile failed");

    let coreui_bin = {
        let mut h = sha2::Sha256::new();
        use sha2::Digest;
        h.update(b"coreui-dump-bin-v1\0");
        h.update(&xcode_stamp);
        h.update(fs::read(&coreui_src).expect("read coreui_dump.m"));
        let key = hex::encode(&h.finalize()[..8]);
        let cached_bin = cache_root.join(format!("coreui_dump-{key}"));
        if !cached_bin.is_file() {
            let tmp_bin = cache_root.join(format!(".coreui_dump-{key}-{}", std::process::id()));
            let cc = Command::new("/usr/bin/xcrun")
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
                .arg(&coreui_src)
                .arg("-o")
                .arg(&tmp_bin)
                .output()
                .expect("clang coreui_dump");
            assert!(cc.status.success(), "coreui_dump compile failed");
            if fs::rename(&tmp_bin, &cached_bin).is_err() {
                let _ = fs::remove_file(&tmp_bin);
            }
            assert!(
                cached_bin.is_file(),
                "coreui_dump binary missing after compile"
            );
        }
        cached_bin
    };

    let xcloom_car_path = xcloom_out.join("Assets.car");
    let apple_dump = tmp.path().join("dump_apple");
    let xcloom_dump = tmp.path().join("dump_xcloom");
    for (car, dump) in [
        (&apple_car_path, &apple_dump),
        (&xcloom_car_path, &xcloom_dump),
    ] {
        let out = Command::new(&coreui_bin)
            .arg(car)
            .arg(dump)
            .args(&names)
            .output()
            .expect("coreui_dump run");
        assert!(
            out.status.success(),
            "coreui_dump failed for {}: {}",
            car.display(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Verify `assetutil --info` metadata parity (AssetType, Name, Scale, PixelWidth, PixelHeight,
    // Encoding, Colorspace, Preserved Vector Representation) against Apple `actool`.
    let assetutil = |car: &Path| -> Vec<serde_json::Value> {
        let out = if Path::new("/usr/bin/assetutil").is_file() {
            Command::new("/usr/bin/assetutil")
                .args(["--info"])
                .arg(car)
                .output()
                .expect("assetutil --info")
        } else {
            Command::new("/usr/bin/xcrun")
                .args(["assetutil", "--info"])
                .arg(car)
                .output()
                .expect("xcrun assetutil --info")
        };
        assert!(out.status.success());
        serde_json::from_slice::<serde_json::Value>(&out.stdout)
            .unwrap()
            .as_array()
            .unwrap()
            .clone()
    };
    let apple_au_cache = apple_car_path.with_extension("assetutil.json");
    let apple_au: Vec<serde_json::Value> = if let Ok(raw) = fs::read(&apple_au_cache) {
        serde_json::from_slice(&raw).unwrap_or_else(|_| assetutil(&apple_car_path))
    } else {
        let parsed = assetutil(&apple_car_path);
        if let Ok(bytes) = serde_json::to_vec(&parsed) {
            let tmp_au = apple_au_cache.with_extension(format!("json.{}.tmp", std::process::id()));
            if fs::write(&tmp_au, &bytes).is_ok() {
                let _ = fs::rename(&tmp_au, &apple_au_cache);
            }
        }
        parsed
    };
    let xcloom_au = assetutil(&xcloom_car_path);
    let key_set = |arr: &[serde_json::Value]| -> std::collections::BTreeSet<String> {
        arr.iter()
            .skip(1)
            .filter(|r| {
                !r.get("Name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .starts_with("ZZZZPackedAsset")
            })
            .map(|r| {
                format!(
                    "{}|{}|{}|{}x{}",
                    r.get("AssetType")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(""),
                    r.get("Name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(""),
                    r.get("Scale")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                    r.get("PixelWidth")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                    r.get("PixelHeight")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0),
                )
            })
            .collect()
    };
    assert_eq!(
        key_set(&apple_au),
        key_set(&xcloom_au),
        "assetutil rendition set must match Apple actool"
    );

    let da: serde_json::Value =
        serde_json::from_slice(&fs::read(apple_dump.join("coreui.json")).unwrap()).unwrap();
    let dx: serde_json::Value =
        serde_json::from_slice(&fs::read(xcloom_dump.join("coreui.json")).unwrap()).unwrap();
    assert!(dx.get("load_error").is_none(), "CoreUI load error: {dx:?}");
    let pa = da["probes"].as_object().unwrap();
    let px = dx["probes"].as_object().unwrap();
    let mut checked = 0usize;
    let mut diffs = Vec::new();
    for (k, a) in pa {
        let Some(x) = px.get(k) else {
            diffs.push(format!("{k}: missing in xcloom CoreUI dump"));
            continue;
        };
        if x.get("render_error").is_some() && a.get("render_error").is_none() {
            diffs.push(format!("{k}: render_error={:?}", x.get("render_error")));
            continue;
        }
        if matches!(
            a.get("kind").and_then(serde_json::Value::as_str),
            Some("image" | "vector")
        ) {
            for f in ["class", "vector_based", "scale", "width", "height"] {
                if a.get(f) != x.get(f) {
                    diffs.push(format!(
                        "{k}.{f}: apple={:?} xcloom={:?}",
                        a.get(f),
                        x.get(f)
                    ));
                }
            }
            if let (Some(fa), Some(fx)) = (
                a.get("pixels").and_then(serde_json::Value::as_str),
                x.get("pixels").and_then(serde_json::Value::as_str),
            ) {
                checked += 1;
                let ba = fs::read(apple_dump.join(fa)).unwrap();
                let bx = fs::read(xcloom_dump.join(fx)).unwrap();
                if ba.len() != bx.len() {
                    diffs.push(format!("{k}: len {} vs {}", ba.len(), bx.len()));
                    continue;
                }
                let w = a.get("width").and_then(serde_json::Value::as_u64).unwrap() as usize;
                let h = a.get("height").and_then(serde_json::Value::as_u64).unwrap() as usize;
                let px_at = |buf: &[u8], x: usize, y: usize| -> [u8; 4] {
                    let o = (y * w + x) * 4;
                    [buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]
                };
                if k.contains(".CssStyleLogo.") {
                    let max_d = ba
                        .iter()
                        .zip(&bx)
                        .map(|(u, v)| u.abs_diff(*v))
                        .max()
                        .unwrap_or(0);
                    if max_d > 2 {
                        diffs.push(format!("{k}: CssStyleLogo max delta {max_d} > 2"));
                    }
                } else if k.contains(".MaskUseIcon.") && k.contains(".1x.") {
                    // Exact SVG 1.1 crisp mask geometry: outside (4,4)=transparent,
                    // ring (12,12)=opaque white, inner even-odd hole (32,32)=transparent.
                    assert_eq!(px_at(&bx, 4, 4), [0, 0, 0, 0], "{k} outside");
                    assert_eq!(px_at(&bx, 12, 12), [255, 255, 255, 255], "{k} ring");
                    assert_eq!(px_at(&bx, 32, 32), [0, 0, 0, 0], "{k} inner hole");
                } else if k.contains(".DiagGradBlob.") && k.contains(".1x.") {
                    // Verify SVG 1.1 sRGB gradient ramp along diagonal from #1F4EA7 -> #00DDFF
                    // and exact alpha silhouette matching CoreUI.
                    let top = px_at(&bx, 50, 10);
                    let mid = px_at(&bx, 50, 50);
                    let bot = px_at(&bx, 80, 80);
                    assert_eq!(top[3], 255);
                    assert_eq!(mid[3], 255);
                    assert_eq!(bot[3], 255);
                    assert!(
                        top[0] >= mid[0] && mid[0] >= bot[0] && top[1] < mid[1] && mid[1] < bot[1] && top[2] < mid[2] && mid[2] < bot[2],
                        "{k}: expected monotonic #1F4EA7 -> #00DDFF gradient, got top={top:?} mid={mid:?} bot={bot:?}"
                    );
                    let max_alpha_d = ba
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .zip(bx.as_chunks::<4>().0.iter())
                        .map(|(u, v)| u[3].abs_diff(v[3]))
                        .max()
                        .unwrap_or(0);
                    assert!(
                        max_alpha_d <= 2,
                        "{k}: silhouette alpha delta {max_alpha_d} > 2"
                    );
                } else if k.contains(".UserSpaceGrad.") && k.contains(".1x.") {
                    // Verify start stop (#FF3366), mid semi-transparent stop (#FFCC00 @ 0.75),
                    // and end stop (#0099FF) match SVG 1.1 sRGB interpolation.
                    let p0 = px_at(&bx, 8, 8);
                    let p1 = px_at(&bx, 32, 32);
                    let p2 = px_at(&bx, 56, 56);
                    assert!(p0[0] >= 250 && p0[3] >= 252, "{k} start={p0:?}");
                    assert!(
                        (185..=196).contains(&p1[3]) && p1[1] >= 148,
                        "{k} mid={p1:?}"
                    );
                    assert_eq!(p2, [0, 153, 255, 255], "{k} end={p2:?}");
                    // Also check transparent border outside x=4..60.
                    assert_eq!(px_at(&bx, 1, 1), [0, 0, 0, 0], "{k} border");
                    let _ = h;
                }
            }
        }
    }
    assert!(checked >= 12, "expected >= 12 CoreUI probes, got {checked}");
    assert!(
        diffs.is_empty(),
        "CoreUI parity diffs vs Apple actool:\n{}",
        diffs.join("\n")
    );
    eprintln!("SVG gradient/mask/use/style CoreUI + assetutil parity: {checked} probes PASS");
}

#[test]
fn named_app_icon_missing_from_every_catalog_fails_like_actool() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let xc = tmp.path().join("NoIcon.xcassets");
    let cs = xc.join("Tint.colorset");
    fs::create_dir_all(&cs).unwrap();
    fs::write(
        cs.join("Contents.json"),
        serde_json::json!({
            "colors": [{"idiom": "universal", "color": {"color-space": "srgb",
                "components": {"red": "0.6", "green": "0.4", "blue": "0.2", "alpha": "1.000"}}}],
            "info": {"author": "xcode", "version": 1}
        })
        .to_string(),
    )
    .unwrap();
    let mut opts = CompileXcassetsOptions::ios("17.0");
    opts.app_icon_name = Some("AppIcon".into());
    let err = compile_xcassets(&xc, tmp.path().join("out"), &opts)
        .expect_err("a named app icon that no catalog contains must fail");
    let msg = format!("{err:#}");
    assert!(
        msg.contains(
            "None of the input catalogs contained a matching app icon set named \"AppIcon\""
        ),
        "{msg}"
    );
    // Without a name the same catalog compiles (no icon is required).
    opts.app_icon_name = None;
    let compiled =
        compile_xcassets(&xc, tmp.path().join("out2"), &opts).expect("compile without --app-icon");

    // Every identification string names xcloom-car; none copies Apple's tool names.
    let header = inspect_car_path(&compiled.car_path).unwrap().header;
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(header.tool_version, format!("xcloom-car {version}"));
    let what = format!("@(#)PROGRAM:xcloom-car  PROJECT:xcloom-car-{version}");
    assert_eq!(header.authoring_tool, what);
    assert_eq!(header.main_version, what);
    assert_eq!(header.coreui_version, 1010);
}

#[test]
fn dotted_group_and_namespaced_folders_match_actool_names_without_set_suffix_misclassification() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let xc = tmp.path().join("Dotted.xcassets");
    fs::create_dir_all(&xc).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    let color_json = r#"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"red":"0.2","green":"0.4","blue":"0.6","alpha":"1.000"}}}],"info":{"author":"xcode","version":1}}"#;

    // 1. Non-namespaced dotted folder ending in `set` (`Theme.Reset`) -> bare `ResetColor`.
    let reset_dir = xc.join("Theme.Reset");
    fs::create_dir_all(reset_dir.join("ResetColor.colorset")).unwrap();
    fs::write(
        reset_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        reset_dir.join("ResetColor.colorset/Contents.json"),
        color_json,
    )
    .unwrap();

    // 2. Namespaced dotted folder ending in `set` (`Themes.Sunset`) -> `Themes.Sunset/Deep`.
    let sunset_dir = xc.join("Themes.Sunset");
    fs::create_dir_all(sunset_dir.join("Deep.colorset")).unwrap();
    fs::write(
        sunset_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#,
    )
    .unwrap();
    fs::write(sunset_dir.join("Deep.colorset/Contents.json"), color_json).unwrap();

    // 3. Namespaced dotted folder (`v2.0`) -> full directory name `v2.0/Bg` (NOT stem `v2/Bg`).
    let v2_dir = xc.join("v2.0");
    fs::create_dir_all(v2_dir.join("Bg.colorset")).unwrap();
    fs::write(
        v2_dir.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1},"properties":{"provides-namespace":true}}"#,
    )
    .unwrap();
    fs::write(v2_dir.join("Bg.colorset/Contents.json"), color_json).unwrap();

    let compiled = compile_xcassets(
        &xc,
        tmp.path().join("out"),
        &CompileXcassetsOptions::ios("17.0"),
    )
    .expect("dotted group folders including *.Reset/*.Sunset/v2.0 must compile cleanly");
    assert!(
        compiled.unsupported_assets.is_empty(),
        "dotted group folders must not be misclassified as unsupported asset sets: {:?}",
        compiled.unsupported_assets
    );
    let report = inspect_car(&compiled.car_bytes).unwrap();
    let mut names: Vec<String> = report.renditions.iter().map(|r| r.name.clone()).collect();
    names.sort();
    names.dedup();
    assert_eq!(names, vec!["ResetColor", "Themes.Sunset/Deep", "v2.0/Bg"]);
}

#[test]
fn every_unsupported_asset_set_extension_fails_closed_with_structured_code() {
    let tmp = tempfile::tempdir().expect("tempdir");
    // Pin explicit coverage of the Xcode 27.2 leaf/nested sets verified via real `actool`.
    for required in [
        "glyphset",
        "iconbadgeset",
        "iconstackgradient",
        "iconstackgroup",
        "modelset",
        "sidebariconset",
        "stickerfilmstrip",
        "stickerframeset",
    ] {
        assert!(
            xcloom_car::UNSUPPORTED_ASSET_SET_DIR_EXTS.contains(&required),
            "UNSUPPORTED_ASSET_SET_DIR_EXTS must include .{required}"
        );
    }
    assert!(
        !xcloom_car::is_asset_set_dir_ext("arimageset"),
        ".arimageset is not an Xcode 27.2 asset-set extension (AR images use .arreferenceimage)"
    );

    let color_json = r#"{"colors":[{"idiom":"universal","color":{"color-space":"srgb","components":{"red":"0.2","green":"0.4","blue":"0.6","alpha":"1.000"}}}],"info":{"author":"xcode","version":1}}"#;
    for ext in xcloom_car::UNSUPPORTED_ASSET_SET_DIR_EXTS {
        let xc = tmp.path().join(format!("Fail_{ext}.xcassets"));
        let set_dir = xc.join(format!("Probe.{ext}"));
        let nested_color = set_dir.join("InnerColor.colorset");
        fs::create_dir_all(&nested_color).unwrap();
        fs::write(
            xc.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(
            set_dir.join("Contents.json"),
            r#"{"info":{"author":"xcode","version":1}}"#,
        )
        .unwrap();
        fs::write(nested_color.join("Contents.json"), color_json).unwrap();

        let raw_err = compile_xcassets(
            &xc,
            tmp.path().join(format!("out_{ext}")),
            &CompileXcassetsOptions::ios("17.0"),
        )
        .expect_err(&format!(
            "unsupported asset set `.{ext}` must fail closed instead of silently compiling or skipping"
        ));
        let err = raw_err.to_string();
        assert!(
            is_unsupported_car_error(&raw_err),
            "`.{ext}` must emit structured {UNSUPPORTED_ASSET_CODE}, got: {err}"
        );
        assert_eq!(car_error_code(&raw_err), Some(UNSUPPORTED_ASSET_CODE));
        assert!(
            err.contains(&format!("`.{ext}`")),
            "error for `.{ext}` must name the extension:\n{err}"
        );

        let cats = [xc];
        assert!(
            xcloom_car::catalog_contains_named_set(&cats, "Probe", ext),
            "catalog_contains_named_set must find Probe.{ext}"
        );
        assert!(
            !xcloom_car::catalog_contains_named_set(&cats, "InnerColor", "colorset"),
            "catalog_contains_named_set must NOT descend into leaf set `.{ext}` as a group folder"
        );
    }
}

#[cfg(unix)]
#[test]
fn catalog_contains_named_set_skips_unreadable_sibling_subtree() {
    use std::os::unix::fs::PermissionsExt;

    struct RestoreDirMode(std::path::PathBuf);
    impl Drop for RestoreDirMode {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let xc = tmp.path().join("PartialPerm.xcassets");
    let locked = xc.join("AlphaLocked");
    let zeta = xc.join("Zeta");
    let accent = zeta.join("AccentColor.colorset");
    fs::create_dir_all(&locked).unwrap();
    fs::create_dir_all(&accent).unwrap();
    fs::write(
        xc.join("Contents.json"),
        r#"{"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();
    fs::write(
        accent.join("Contents.json"),
        r#"{"colors":[],"info":{"author":"xcode","version":1}}"#,
    )
    .unwrap();

    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let _guard = RestoreDirMode(locked);

    assert!(
        xcloom_car::catalog_contains_named_set(&[xc], "AccentColor", "colorset"),
        "an unreadable sibling subtree must be skipped without aborting lookup of Zeta/AccentColor.colorset"
    );
}
