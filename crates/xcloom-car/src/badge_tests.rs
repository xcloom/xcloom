use super::*;
use proptest::prelude::*;

fn encode_test_png(
    width: u32,
    height: u32,
    color_type: png::ColorType,
    bit_depth: png::BitDepth,
    palette: Option<&[u8]>,
    data: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut buf, width, height);
        enc.set_color(color_type);
        enc.set_depth(bit_depth);
        if let Some(pal) = palette {
            enc.set_palette(pal.to_vec());
        }
        let mut w = enc.write_header().unwrap();
        w.write_image_data(data).unwrap();
    }
    buf
}

#[test]
fn expands_indexed_grayscale_rgb_and_rgba_pngs_and_embeds_marker() {
    // 1. Indexed-color 24x24 PNG (palette index 0 = navy blue)
    let palette = [20u8, 40, 120, 200, 210, 220];
    let idx_pixels = vec![0u8; 24 * 24];
    let indexed_png = encode_test_png(
        24,
        24,
        png::ColorType::Indexed,
        png::BitDepth::Eight,
        Some(&palette),
        &idx_pixels,
    );
    let badged_idx = badge_png_bytes(&indexed_png, "DEV").unwrap();
    assert!(has_badge_marker(&badged_idx, "DEV"));
    assert!(badged_idx
        .windows(b"XCLoomBadge=DEV".len())
        .any(|w| w == b"XCLoomBadge=DEV"));

    // Verify bottom-right corner changed while top-left stayed navy blue
    let dec = decode_png_to_rgba8(&badged_idx).unwrap();
    assert_eq!(&dec.rgba[0..4], &[20, 40, 120, 255]);
    assert_ne!(dec.rgba, [20, 40, 120, 255].repeat(24 * 24));

    // 2. Grayscale 32x32 PNG
    let gray_png = encode_test_png(
        32,
        32,
        png::ColorType::Grayscale,
        png::BitDepth::Eight,
        None,
        &vec![90u8; 32 * 32],
    );
    let badged_gray = badge_png_bytes(&gray_png, "BETA-2").unwrap();
    assert!(has_badge_marker(&badged_gray, "beta-2"));
    assert_eq!(
        badge_png_bytes(&badged_gray, "BETA-2").unwrap(),
        badged_gray
    );

    // 3. RGB 120x120 PNG
    let rgb_png = encode_test_png(
        120,
        120,
        png::ColorType::Rgb,
        png::BitDepth::Eight,
        None,
        &[40u8, 90, 180].repeat(120 * 120),
    );
    let badged_rgb = badge_png_bytes(&rgb_png, "DEV").unwrap();
    let badged_rgb_twice = badge_png_bytes(&badged_rgb, "dev").unwrap();
    assert_eq!(badged_rgb_twice, badged_rgb);
}

#[test]
fn badge_app_icons_in_dir_badges_plist_and_appicon_pngs_while_skipping_other_pngs() {
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("Sample.app");
    fs::create_dir_all(&app).unwrap();

    let solid = encode_test_png(
        60,
        60,
        png::ColorType::Rgba,
        png::BitDepth::Eight,
        None,
        &[30u8, 120, 200, 255].repeat(60 * 60),
    );
    fs::write(app.join("AppIcon60x60@2x.png"), &solid).unwrap();
    fs::write(app.join("BrandPrimary60x60@3x.png"), &solid).unwrap();
    fs::write(app.join("onboarding_banner.png"), &solid).unwrap();

    let mut primary = Dictionary::new();
    primary.insert(
        "CFBundleIconFiles".into(),
        PlistValue::Array(vec![PlistValue::String("BrandPrimary60x60".into())]),
    );
    let mut icons = Dictionary::new();
    icons.insert(
        "CFBundlePrimaryIcon".into(),
        PlistValue::Dictionary(primary),
    );
    let mut info = Dictionary::new();
    info.insert("CFBundleIcons".into(), PlistValue::Dictionary(icons));
    xcloom_core::plist_ext::write_plist_with_format(
        &app.join("Info.plist"),
        &info,
        xcloom_core::plist_ext::PlistFormat::Xml,
    )
    .unwrap();

    assert_eq!(
        collect_app_icon_pngs(&app).unwrap(),
        vec![
            PathBuf::from("AppIcon60x60@2x.png"),
            PathBuf::from("BrandPrimary60x60@3x.png"),
        ]
    );
    #[cfg(unix)]
    {
        let link_root = tmp.path().join("Link.app");
        std::os::unix::fs::symlink(&app, &link_root).unwrap();
        assert!(collect_app_icon_pngs(&link_root).is_err());
    }

    let n1 = badge_app_icons_in_dir(&app, "DEV").unwrap();
    assert_eq!(n1, 2);

    let icon1 = fs::read(app.join("AppIcon60x60@2x.png")).unwrap();
    let icon2 = fs::read(app.join("BrandPrimary60x60@3x.png")).unwrap();
    let banner = fs::read(app.join("onboarding_banner.png")).unwrap();
    assert!(has_badge_marker(&icon1, "DEV"));
    assert!(has_badge_marker(&icon2, "DEV"));
    assert_eq!(banner, solid, "non-icon PNGs must remain untouched");

    // Second pass must be 100% byte-for-byte idempotent
    let n2 = badge_app_icons_in_dir(&app, "DEV").unwrap();
    assert_eq!(n2, 2);
    assert_eq!(fs::read(app.join("AppIcon60x60@2x.png")).unwrap(), icon1);
    assert_eq!(
        fs::read(app.join("BrandPrimary60x60@3x.png")).unwrap(),
        icon2
    );
}

#[test]
fn rejects_empty_or_control_char_labels_and_corrupt_pngs() {
    let valid = encode_test_png(
        8,
        8,
        png::ColorType::Rgba,
        png::BitDepth::Eight,
        None,
        &[0u8; 8 * 8 * 4],
    );
    assert!(badge_png_bytes(&valid, "").is_err());
    assert!(badge_png_bytes(&valid, "   ").is_err());
    assert!(badge_png_bytes(&valid, "DEV\nBAD").is_err());
    assert!(badge_png_bytes(b"not-a-png", "DEV").is_err());
}

fn encode_synthetic_cgbi_png(
    width: u32,
    height: u32,
    color_type: u8,
    scanlines: &[u8],
    split_into_two_idat_with_idot: bool,
) -> Vec<u8> {
    use flate2::write::DeflateEncoder;

    let mut out = Vec::new();
    out.extend_from_slice(&PNG_SIGNATURE);
    push_png_chunk(&mut out, b"CgBI", &[0x30, 0x00, 0x20, 0x02]).unwrap();
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(color_type);
    ihdr.extend_from_slice(&[0, 0, 0]);
    push_png_chunk(&mut out, b"IHDR", &ihdr).unwrap();

    if split_into_two_idat_with_idot {
        push_png_chunk(&mut out, b"iDOT", &[0u8; 28]).unwrap();
        let mid = scanlines.len() / 2;
        for part in [&scanlines[..mid], &scanlines[mid..]] {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(part).unwrap();
            let raw_deflate = enc.finish().unwrap();
            push_png_chunk(&mut out, b"IDAT", &raw_deflate).unwrap();
        }
    } else {
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(scanlines).unwrap();
        let raw_deflate = enc.finish().unwrap();
        push_png_chunk(&mut out, b"IDAT", &raw_deflate).unwrap();
    }
    push_png_chunk(&mut out, b"IEND", &[]).unwrap();
    out
}

#[test]
fn badges_apple_cgbi_rgba_bgra_premultiplied_multi_idat_and_rgb_pngs() {
    // 1. 24x24 RGBA Apple CgBI PNG with iDOT + 2 independent raw-deflate IDAT chunks:
    //    logical straight RGBA pixel is [R=200, G=100, B=50, A=128] ->
    //    CgBI premultiplied BGRA is [B'=25, G'=50, R'=100, A=128].
    let w = 24u32;
    let h = 24u32;
    let mut row = Vec::with_capacity(1 + (w as usize) * 4);
    row.push(0); // Filter: None
    row.extend_from_slice(&[25u8, 50, 100, 128].repeat(w as usize));
    let scanlines = row.repeat(h as usize);
    let cgbi_rgba = encode_synthetic_cgbi_png(w, h, 6, &scanlines, true);
    let badged = badge_png_bytes(&cgbi_rgba, "DEV").unwrap();
    assert!(has_badge_marker(&badged, "DEV"));
    // Output is a standard PNG (no CgBI/iDOT) and strictly idempotent on second call.
    assert_ne!(&badged[12..16], b"CgBI");
    assert_eq!(badge_png_bytes(&badged, "DEV").unwrap(), badged);

    let dec = decode_png_to_rgba8(&badged).unwrap();
    assert_eq!((dec.width, dec.height), (w, h));
    // Top-left pixel (outside bottom-right badge) must be restored to straight RGBA
    // (within +/-1 rounding from 8-bit premultiplication).
    assert!((dec.rgba[0] as i16 - 200).abs() <= 1, "R={}", dec.rgba[0]);
    assert!((dec.rgba[1] as i16 - 100).abs() <= 1, "G={}", dec.rgba[1]);
    assert!((dec.rgba[2] as i16 - 50).abs() <= 1, "B={}", dec.rgba[2]);
    assert_eq!(dec.rgba[3], 128);

    // 2. 20x20 RGB (color_type=2) Apple CgBI PNG stored as BGR [50, 100, 200].
    let mut rgb_row = Vec::with_capacity(1 + 20 * 3);
    rgb_row.push(0);
    rgb_row.extend_from_slice(&[50u8, 100, 200].repeat(20));
    let rgb_scanlines = rgb_row.repeat(20);
    let cgbi_rgb = encode_synthetic_cgbi_png(20, 20, 2, &rgb_scanlines, false);
    let badged_rgb = badge_png_bytes(&cgbi_rgb, "DEV").unwrap();
    let dec_rgb = decode_png_to_rgba8(&badged_rgb).unwrap();
    assert_eq!(&dec_rgb.rgba[0..4], &[200, 100, 50, 255]);

    // 3. `badge_app_icons_in_dir` handles CgBI `AppIcon60x60@2x.png` in place.
    let tmp = tempfile::tempdir().unwrap();
    let app = tmp.path().join("CgbiApp.app");
    fs::create_dir_all(&app).unwrap();
    fs::write(app.join("AppIcon60x60@2x.png"), &cgbi_rgba).unwrap();
    assert_eq!(badge_app_icons_in_dir(&app, "DEV").unwrap(), 1);
    let on_disk = fs::read(app.join("AppIcon60x60@2x.png")).unwrap();
    assert!(has_badge_marker(&on_disk, "DEV"));
    assert_eq!(badge_app_icons_in_dir(&app, "DEV").unwrap(), 1);
    assert_eq!(fs::read(app.join("AppIcon60x60@2x.png")).unwrap(), on_disk);

    // 4. Corrupt CgBI CRC and malformed CgBI payload length fail closed.
    let mut bad_crc = cgbi_rgba.clone();
    bad_crc[20] ^= 0xff;
    assert!(badge_png_bytes(&bad_crc, "DEV").is_err());

    let mut ihdr_1x1 = Vec::with_capacity(13);
    ihdr_1x1.extend_from_slice(&1u32.to_be_bytes());
    ihdr_1x1.extend_from_slice(&1u32.to_be_bytes());
    ihdr_1x1.extend_from_slice(&[8, 6, 0, 0, 0]);
    let mut raw_1x1_enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::fast());
    raw_1x1_enc.write_all(&[0, 50, 100, 200, 255]).unwrap();
    let raw_1x1 = raw_1x1_enc.finish().unwrap();

    let mut bad_len = Vec::new();
    bad_len.extend_from_slice(&PNG_SIGNATURE);
    push_png_chunk(&mut bad_len, b"CgBI", &[1, 2, 3]).unwrap();
    push_png_chunk(&mut bad_len, b"IHDR", &ihdr_1x1).unwrap();
    push_png_chunk(&mut bad_len, b"IDAT", &raw_1x1).unwrap();
    push_png_chunk(&mut bad_len, b"IEND", &[]).unwrap();
    let bad_len_err = badge_png_bytes(&bad_len, "DEV").unwrap_err().to_string();
    assert!(
        bad_len_err.contains("malformed Apple CgBI chunk"),
        "{bad_len_err}"
    );

    // 5. Strict chunk ordering: iDOT before IHDR, non-consecutive IDAT, and unsupported ct4 fail closed.
    let mut idot_before_ihdr = Vec::new();
    idot_before_ihdr.extend_from_slice(&PNG_SIGNATURE);
    push_png_chunk(&mut idot_before_ihdr, b"CgBI", &[0x30, 0x00, 0x20, 0x02]).unwrap();
    push_png_chunk(&mut idot_before_ihdr, b"iDOT", &[0u8; 28]).unwrap();
    push_png_chunk(&mut idot_before_ihdr, b"IHDR", &ihdr_1x1).unwrap();
    push_png_chunk(&mut idot_before_ihdr, b"IDAT", &raw_1x1).unwrap();
    push_png_chunk(&mut idot_before_ihdr, b"IEND", &[]).unwrap();
    assert!(badge_png_bytes(&idot_before_ihdr, "DEV")
        .unwrap_err()
        .to_string()
        .contains("iDOT appeared before IHDR"));

    let mut split_idat_with_text = Vec::new();
    split_idat_with_text.extend_from_slice(&PNG_SIGNATURE);
    push_png_chunk(
        &mut split_idat_with_text,
        b"CgBI",
        &[0x30, 0x00, 0x20, 0x02],
    )
    .unwrap();
    push_png_chunk(&mut split_idat_with_text, b"IHDR", &ihdr_1x1).unwrap();
    push_png_chunk(&mut split_idat_with_text, b"IDAT", &raw_1x1[..2]).unwrap();
    push_png_chunk(&mut split_idat_with_text, b"tEXt", b"k\0v").unwrap();
    push_png_chunk(&mut split_idat_with_text, b"IDAT", &raw_1x1[2..]).unwrap();
    push_png_chunk(&mut split_idat_with_text, b"IEND", &[]).unwrap();
    assert!(badge_png_bytes(&split_idat_with_text, "DEV")
        .unwrap_err()
        .to_string()
        .contains("non-consecutive IDAT"));

    // 6. Trailing empty or excess raw-deflate blocks fail closed immediately at IHDR scanline bound.
    let mut trailing_empty = raw_1x1.clone();
    trailing_empty.extend_from_slice(&[0x03, 0x00]); // empty final raw-deflate block
    let mut with_trailing = Vec::new();
    with_trailing.extend_from_slice(&PNG_SIGNATURE);
    push_png_chunk(&mut with_trailing, b"CgBI", &[0x30, 0x00, 0x20, 0x02]).unwrap();
    push_png_chunk(&mut with_trailing, b"IHDR", &ihdr_1x1).unwrap();
    push_png_chunk(&mut with_trailing, b"IDAT", &trailing_empty).unwrap();
    push_png_chunk(&mut with_trailing, b"IEND", &[]).unwrap();
    assert!(badge_png_bytes(&with_trailing, "DEV")
        .unwrap_err()
        .to_string()
        .contains("trailing data"));

    let mut excess_enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::fast());
    excess_enc.write_all(&[0u8; 64]).unwrap();
    let excess_raw = excess_enc.finish().unwrap();
    let mut with_excess = Vec::new();
    with_excess.extend_from_slice(&PNG_SIGNATURE);
    push_png_chunk(&mut with_excess, b"CgBI", &[0x30, 0x00, 0x20, 0x02]).unwrap();
    push_png_chunk(&mut with_excess, b"IHDR", &ihdr_1x1).unwrap();
    push_png_chunk(&mut with_excess, b"IDAT", &excess_raw).unwrap();
    push_png_chunk(&mut with_excess, b"IEND", &[]).unwrap();
    assert!(badge_png_bytes(&with_excess, "DEV")
        .unwrap_err()
        .to_string()
        .contains("exceed expected IHDR size"));

    // 7. CgBI flag bit 0x04 treats 4th byte as opaque RGBX padding (alpha=255, no unpremultiply)
    //    and raw-deflate iCCP/zTXt chunks are stripped cleanly from the normalized standard PNG.
    let mut opaque_flag_png = Vec::new();
    opaque_flag_png.extend_from_slice(&PNG_SIGNATURE);
    push_png_chunk(&mut opaque_flag_png, b"CgBI", &[0x30, 0x00, 0x20, 0x06]).unwrap();
    push_png_chunk(&mut opaque_flag_png, b"IHDR", &ihdr_1x1).unwrap();
    push_png_chunk(&mut opaque_flag_png, b"iCCP", b"P3\0\0\x95\xd0\x3f\x6b").unwrap();
    push_png_chunk(&mut opaque_flag_png, b"zTXt", b"k\0\0\xf3\x48\xcd\xc9").unwrap();
    let mut opaque_enc = flate2::write::DeflateEncoder::new(Vec::new(), Compression::fast());
    opaque_enc.write_all(&[0, 25, 50, 100, 128]).unwrap();
    let opaque_idat = opaque_enc.finish().unwrap();
    push_png_chunk(&mut opaque_flag_png, b"IDAT", &opaque_idat).unwrap();
    push_png_chunk(&mut opaque_flag_png, b"IEND", &[]).unwrap();
    let norm = normalize_apple_cgbi_png(&opaque_flag_png).unwrap().unwrap();
    assert!(!norm
        .standard_png
        .windows(4)
        .any(|w| w == b"iCCP" || w == b"zTXt"));
    let dec_opaque = decode_png_to_rgba8(&opaque_flag_png).unwrap();
    assert_eq!(dec_opaque.rgba, vec![100, 50, 25, 255]);

    // 8. 8192x4096 (MAX_BADGE_PIXELS = 32 MP) RGBA CgBI scanline budget allows filter bytes.
    assert_eq!(
        expected_png_raw_scanline_bytes(8192, 4096, 8, 6, 0).unwrap(),
        4096 * (1 + 8192 * 4)
    );
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_badge_png_bytes_is_strictly_idempotent_across_arbitrary_dims_and_labels(
        w in 1u32..72,
        h in 1u32..72,
        label in "[A-Za-z0-9.-]{1,8}",
        fill in any::<[u8; 4]>(),
    ) {
        let pixels = fill.repeat((w * h) as usize);
        let raw_png = encode_test_png(
            w,
            h,
            png::ColorType::Rgba,
            png::BitDepth::Eight,
            None,
            &pixels,
        );
        let once = badge_png_bytes(&raw_png, &label).unwrap();
        let twice = badge_png_bytes(&once, &label).unwrap();
        prop_assert_eq!(&twice, &once, "f(f(x)) must equal f(x) byte-for-byte");
        prop_assert!(has_badge_marker(&once, &label));
    }
}
