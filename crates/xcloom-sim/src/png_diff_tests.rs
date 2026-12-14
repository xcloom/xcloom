use super::*;
use crc32fast::Hasher as Crc32;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::Write;

const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

fn write_png_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len())
        .map_err(|_| anyhow::anyhow!("PNG chunk payload length {} exceeds u32", data.len()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let mut crc = Crc32::new();
    crc.update(ctype);
    crc.update(data);
    out.extend_from_slice(&crc.finalize().to_be_bytes());
    Ok(())
}

#[test]
fn roundtrip_png_and_visual_diff_bbox() {
    let mut img_a = RgbaImage {
        width: 32,
        height: 24,
        pixels: vec![240u8; 32 * 24 * 4],
    };
    for a in img_a.pixels.chunks_exact_mut(4) {
        a[3] = 255;
    }
    let mut img_b = img_a.clone();
    // Paint a 3x2 changed patch at x=10..=12, y=5..=6
    for y in 5..=6usize {
        for x in 10..=12usize {
            let p = (y * 32 + x) * 4;
            img_b.pixels[p] = 10;
            img_b.pixels[p + 1] = 20;
            img_b.pixels[p + 2] = 200;
        }
    }
    let png_a = encode_png_rgba(&img_a).unwrap();
    let png_b = encode_png_rgba(&img_b).unwrap();

    let (sum, diff_out) = compare_png_bytes(&png_a, &png_b, 2, 0.0, true).unwrap();
    assert_eq!(sum.mismatched_pixels, 6);
    assert_eq!(sum.changed_bbox, Some([10, 5, 12, 6]));
    assert_eq!(sum.changed_bbox_text(), "10,5 3x2");
    assert!(!sum.passed);
    let (same, _) = compare_png_bytes(&png_a, &png_a, 2, 0.0, false).unwrap();
    assert_eq!(same.changed_bbox_text(), "none");
    let decoded_diff = decode_png_rgba(&diff_out.unwrap()).unwrap();
    assert_eq!(decoded_diff.width, 32);
    assert_eq!(decoded_diff.height, 24);
}

#[test]
fn rejects_oversized_ihdr_dimensions_and_zlib_bombs_without_oom() {
    // 1. Forged 65535 x 65535 IHDR (~17 GB raw RGBA) must fail immediately with zero huge allocation
    let mut forged = Vec::new();
    forged.extend_from_slice(&PNG_SIG);
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&65_535u32.to_be_bytes());
    ihdr[4..8].copy_from_slice(&65_535u32.to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 6;
    write_png_chunk(&mut forged, b"IHDR", &ihdr).unwrap();
    write_png_chunk(&mut forged, b"IEND", &[]).unwrap();
    let err = decode_png_rgba(&forged).unwrap_err().to_string();
    assert!(err.contains("exceed safety cap"), "unexpected err: {err}");

    // 2. 8x8 PNG header paired with a 2 MiB zlib zero-bomb IDAT must stop at .take(max_inflate)
    let mut zenc = ZlibEncoder::new(Vec::new(), Compression::fast());
    zenc.write_all(&vec![0u8; 2 * 1024 * 1024]).unwrap();
    let bomb_idat = zenc.finish().unwrap();

    let mut bomb_png = Vec::new();
    bomb_png.extend_from_slice(&PNG_SIG);
    let mut small_ihdr = [0u8; 13];
    small_ihdr[0..4].copy_from_slice(&8u32.to_be_bytes());
    small_ihdr[4..8].copy_from_slice(&8u32.to_be_bytes());
    small_ihdr[8] = 8;
    small_ihdr[9] = 6;
    write_png_chunk(&mut bomb_png, b"IHDR", &small_ihdr).unwrap();
    write_png_chunk(&mut bomb_png, b"IDAT", &bomb_idat).unwrap();
    write_png_chunk(&mut bomb_png, b"IEND", &[]).unwrap();
    let bomb_err = decode_png_rgba(&bomb_png).unwrap_err().to_string();
    assert!(bomb_err.contains("zlib bomb"), "unexpected err: {bomb_err}");
}

#[test]
fn decodes_grayscale_rgb_palette_trns_and_gray_alpha_color_types_with_all_5_filters() {
    let make_custom_png = |w: u32,
                           h: u32,
                           color_type: u8,
                           plte: Option<&[u8]>,
                           trns: Option<&[u8]>,
                           raw_scanlines: &[u8]|
     -> Vec<u8> {
        let mut z = ZlibEncoder::new(Vec::new(), Compression::fast());
        z.write_all(raw_scanlines).unwrap();
        let idat = z.finish().unwrap();

        let mut out = Vec::new();
        out.extend_from_slice(&PNG_SIG);
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&w.to_be_bytes());
        ihdr[4..8].copy_from_slice(&h.to_be_bytes());
        ihdr[8] = 8;
        ihdr[9] = color_type;
        write_png_chunk(&mut out, b"IHDR", &ihdr).unwrap();
        if let Some(p) = plte {
            write_png_chunk(&mut out, b"PLTE", p).unwrap();
        }
        if let Some(t) = trns {
            write_png_chunk(&mut out, b"tRNS", t).unwrap();
        }
        write_png_chunk(&mut out, b"IDAT", &idat).unwrap();
        write_png_chunk(&mut out, b"IEND", &[]).unwrap();
        out
    };

    // 1. Grayscale (color_type=0), 2x1, filter 0 (None): [0, 80, 200]
    let g = decode_png_rgba(&make_custom_png(2, 1, 0, None, None, &[0, 80, 200])).unwrap();
    assert_eq!(&g.pixels[0..8], &[80, 80, 80, 255, 200, 200, 200, 255]);

    // 2. Indexed Palette (color_type=3) + tRNS alpha: index 0 -> (10,20,30,128), index 1 -> (200,210,220,255)
    let pal = [10u8, 20, 30, 200, 210, 220];
    let trns = [128u8];
    let p = decode_png_rgba(&make_custom_png(
        2,
        1,
        3,
        Some(&pal),
        Some(&trns),
        &[0, 0, 1],
    ))
    .unwrap();
    assert_eq!(&p.pixels[0..8], &[10, 20, 30, 128, 200, 210, 220, 255]);

    // 3. Grayscale+Alpha (color_type=4), filter 1 (Sub): [1, 50, 200, 10, 55] -> px0=(50,200), px1=(60,255)
    let ga = decode_png_rgba(&make_custom_png(2, 1, 4, None, None, &[1, 50, 200, 10, 55])).unwrap();
    assert_eq!(&ga.pixels[0..8], &[50, 50, 50, 200, 60, 60, 60, 255]);

    // 4. RGB (color_type=2), 1x5 testing filters 0 (None), 1 (Sub), 2 (Up), 3 (Average), 4 (Paeth)!
    let rows = [
        0, 10, 20, 30, // row 0 (None): (10,20,30)
        1, 15, 25, 35, // row 1 (Sub, left=0): (15,25,35)
        2, 5, 5, 5, // row 2 (Up + row1): (20,30,40)
        3, 10, 10, 10, // row 3 (Avg(0, row2) = (10,15,20) + 10): (20,25,30)
        4, 1, 2, 3, // row 4 (Paeth(0, row3, 0) = row3 + (1,2,3)): (21,27,33)
    ];
    let rgb = decode_png_rgba(&make_custom_png(1, 5, 2, None, None, &rows)).unwrap();
    assert_eq!(&rgb.pixels[16..20], &[21, 27, 33, 255]);
}

#[test]
fn crop_points_to_1x_box_averages_3x_blocks_and_pads_outside_with_black() {
    // 6x3 px image at 3x = 2x1 pt: left point white, right point red.
    let mut pixels = Vec::new();
    for _y in 0..3 {
        for x in 0..6 {
            pixels.extend_from_slice(if x < 3 {
                &[255, 255, 255, 255]
            } else {
                &[255, 0, 0, 255]
            });
        }
    }
    let img = RgbaImage {
        width: 6,
        height: 3,
        pixels,
    };
    let one_x = img.crop_points_to_1x(0.0, 0.0, 2, 1, 3.0).unwrap();
    assert_eq!((one_x.width, one_x.height), (2, 1));
    assert_eq!(one_x.pixels, vec![255, 255, 255, 255, 255, 0, 0, 255]);

    let shifted = img.crop_points_to_1x(1.0, 0.0, 2, 1, 3.0).unwrap();
    assert_eq!(&shifted.pixels[0..4], &[255, 0, 0, 255]);
    assert_eq!(
        &shifted.pixels[4..8],
        &[0, 0, 0, 255],
        "outside the source is opaque black"
    );

    assert!(img.crop_points_to_1x(0.0, 0.0, 0, 1, 3.0).is_err());
    assert!(img.crop_points_to_1x(0.0, 0.0, 1, 1, f64::NAN).is_err());
}

#[test]
fn decode_bmp_rgba_supports_top_down_bottom_up_24_32_bitfields_and_matches_png_parity() {
    // 1. Round-trip 3x2 RGBA image through encode_bmp_rgba (top-down 32-bit BI_BITFIELDS)
    //    and verify bit-for-bit parity with PNG encode/decode.
    let src = RgbaImage {
        width: 3,
        height: 2,
        pixels: vec![
            10, 20, 30, 255, 40, 50, 60, 128, 70, 80, 90, 255, // row 0
            100, 110, 120, 255, 130, 140, 150, 64, 160, 170, 180, 255, // row 1
        ],
    };
    let bmp = encode_bmp_rgba(&src).unwrap();
    let from_bmp = decode_bmp_rgba(&bmp).unwrap();
    let png = encode_png_rgba(&src).unwrap();
    let from_png = decode_png_rgba(&png).unwrap();
    assert_eq!(from_bmp.width, from_png.width);
    assert_eq!(from_bmp.height, from_png.height);
    assert_eq!(from_bmp.pixels, from_png.pixels);

    // 2. Bottom-up 24-bit BI_RGB BMP with 3-pixel rows (9 bytes padded to 12-byte 4-byte stride).
    let mut bmp24 = vec![0u8; 54 + 24];
    bmp24[0..2].copy_from_slice(b"BM");
    bmp24[2..6].copy_from_slice(&(78u32).to_le_bytes());
    bmp24[10..14].copy_from_slice(&(54u32).to_le_bytes());
    bmp24[14..18].copy_from_slice(&(40u32).to_le_bytes());
    bmp24[18..22].copy_from_slice(&(3i32).to_le_bytes());
    bmp24[22..26].copy_from_slice(&(2i32).to_le_bytes()); // bottom-up
    bmp24[26..28].copy_from_slice(&(1u16).to_le_bytes());
    bmp24[28..30].copy_from_slice(&(24u16).to_le_bytes());
    // Bottom row (row 1): (100,110,120), (130,140,150), (160,170,180) in BGR + 3 pad bytes
    bmp24[54..63].copy_from_slice(&[120, 110, 100, 150, 140, 130, 180, 170, 160]);
    // Top row (row 0): (10,20,30), (40,50,60), (70,80,90) in BGR + 3 pad bytes
    bmp24[66..75].copy_from_slice(&[30, 20, 10, 60, 50, 40, 90, 80, 70]);
    let dec24 = decode_bmp_rgba(&bmp24).unwrap();
    assert_eq!((dec24.width, dec24.height), (3, 2));
    assert_eq!(&dec24.pixels[0..4], &[10, 20, 30, 255]);
    assert_eq!(&dec24.pixels[12..16], &[100, 110, 120, 255]);

    // 3. Top-down 32-bit BITMAPV5HEADER (124-byte DIB header, BI_BITFIELDS, as emitted by
    //    macOS `simctl io screenshot --type=bmp`) with custom RGBA bitmasks.
    let mut bmp_v5 = vec![0u8; 138 + 4];
    bmp_v5[0..2].copy_from_slice(b"BM");
    bmp_v5[2..6].copy_from_slice(&(142u32).to_le_bytes());
    bmp_v5[10..14].copy_from_slice(&(138u32).to_le_bytes());
    bmp_v5[14..18].copy_from_slice(&(124u32).to_le_bytes()); // BITMAPV5HEADER
    bmp_v5[18..22].copy_from_slice(&(1i32).to_le_bytes());
    bmp_v5[22..26].copy_from_slice(&(-1i32).to_le_bytes()); // top-down
    bmp_v5[26..28].copy_from_slice(&(1u16).to_le_bytes());
    bmp_v5[28..30].copy_from_slice(&(32u16).to_le_bytes());
    bmp_v5[30..34].copy_from_slice(&(3u32).to_le_bytes()); // BI_BITFIELDS
                                                           // Custom RGBA order masks: R=0x000000ff, G=0x0000ff00, B=0x00ff0000, A=0 (opaque)
    bmp_v5[54..58].copy_from_slice(&0x0000_00ffu32.to_le_bytes());
    bmp_v5[58..62].copy_from_slice(&0x0000_ff00u32.to_le_bytes());
    bmp_v5[62..66].copy_from_slice(&0x00ff_0000u32.to_le_bytes());
    bmp_v5[66..70].copy_from_slice(&0u32.to_le_bytes());
    bmp_v5[138..142].copy_from_slice(&[12, 34, 56, 0]);
    let dec_v5 = decode_bmp_rgba(&bmp_v5).unwrap();
    assert_eq!(dec_v5.pixels, vec![12, 34, 56, 255]);

    // 4. 32-bit BI_RGB (compression == 0): byte 3 is reserved BGRX padding, NOT alpha, so
    //    X=0x00 must decode as opaque A=255.
    let mut bmp32_rgb = vec![0u8; 54 + 4];
    bmp32_rgb[0..2].copy_from_slice(b"BM");
    bmp32_rgb[2..6].copy_from_slice(&(58u32).to_le_bytes());
    bmp32_rgb[10..14].copy_from_slice(&(54u32).to_le_bytes());
    bmp32_rgb[14..18].copy_from_slice(&(40u32).to_le_bytes());
    bmp32_rgb[18..22].copy_from_slice(&(1i32).to_le_bytes());
    bmp32_rgb[22..26].copy_from_slice(&(-1i32).to_le_bytes());
    bmp32_rgb[26..28].copy_from_slice(&(1u16).to_le_bytes());
    bmp32_rgb[28..30].copy_from_slice(&(32u16).to_le_bytes());
    bmp32_rgb[30..34].copy_from_slice(&(0u32).to_le_bytes()); // BI_RGB
    bmp32_rgb[54..58].copy_from_slice(&[90, 80, 70, 0]); // B=90, G=80, R=70, X=0
    let dec32_rgb = decode_bmp_rgba(&bmp32_rgb).unwrap();
    assert_eq!(dec32_rgb.pixels, vec![70, 80, 90, 255]);

    // 5. Fail-closed on malformed / truncated / unsupported BMP & 0x0 / huge encodes.
    assert!(decode_bmp_rgba(b"not a bmp").is_err());
    assert!(decode_bmp_rgba(&bmp[..40]).is_err());
    assert!(decode_bmp_rgba(&bmp[..bmp.len() - 1]).is_err());
    let mut bad_comp = bmp.clone();
    bad_comp[30..34].copy_from_slice(&1u32.to_le_bytes()); // BI_RLE8 unsupported
    assert!(decode_bmp_rgba(&bad_comp).is_err());
    let mut huge_dim = bmp.clone();
    huge_dim[18..22].copy_from_slice(&(20_000i32).to_le_bytes());
    assert!(decode_bmp_rgba(&huge_dim).is_err());

    let zero_img = RgbaImage {
        width: 0,
        height: 0,
        pixels: Vec::new(),
    };
    assert!(encode_png_rgba(&zero_img).is_err());
    assert!(encode_bmp_rgba(&zero_img).is_err());
    let huge_img = RgbaImage {
        width: 20_000,
        height: 1,
        pixels: Vec::new(),
    };
    assert!(encode_png_rgba(&huge_img).is_err());
    assert!(encode_bmp_rgba(&huge_img).is_err());
}

use proptest::prelude::*;
proptest! {
    #![proptest_config(ProptestConfig {
        cases: 32,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_png_rgba_encode_decode_lossless_roundtrip(
        w in 1u32..24u32,
        h in 1u32..24u32,
        seed in any::<u8>()
    ) {
        let mut pixels = vec![0u8; (w * h * 4) as usize];
        for (i, b) in pixels.iter_mut().enumerate() {
            *b = seed.wrapping_add((i as u8).wrapping_mul(17));
        }
        let img = RgbaImage { width: w, height: h, pixels: pixels.clone() };
        let encoded = encode_png_rgba(&img).unwrap();
        let decoded = decode_png_rgba(&encoded).unwrap();
        prop_assert_eq!(decoded.width, w);
        prop_assert_eq!(decoded.height, h);
        prop_assert_eq!(decoded.pixels, pixels);
    }
}
