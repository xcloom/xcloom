use super::*;

#[test]
fn qr_encodes_short_and_long_urls_beyond_v10_and_renders_utf8_svg_and_png() {
    let install_url =
        "https://preview-edge.trycloudflare.com/install/9f8e7d6c5b4a3210fedcba9876543210";
    let qr = encode_qr_matrix(install_url.as_bytes(), QrEcLevel::M).unwrap();
    assert!((1..=40).contains(&qr.version));
    assert_eq!(qr.size, 17 + 4 * usize::from(qr.version));
    // Finder pattern centers must be dark.
    assert!(qr.get(3, 3));
    assert!(qr.get(qr.size - 4, 3));
    assert!(qr.get(3, qr.size - 4));

    let rendered = render_qr_utf8_half_blocks(&qr);
    assert!(rendered.contains('█'));
    assert!(rendered.contains('▀'));
    assert!(rendered.contains('▄'));
    assert!(!rendered.contains("127.0.0.1"));

    let svg = render_qr_svg(&qr, 4);
    assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    assert!(svg.contains("<path d=\"M"));
    assert!(svg.ends_with("</svg>"));

    let png_bytes = render_qr_png(&qr, 4, 8).unwrap();
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));
    let decoder = png::Decoder::new(std::io::Cursor::new(&png_bytes));
    let mut reader = decoder.read_info().unwrap();
    let expected_dim = u32::try_from((qr.size + 8) * 8).unwrap();
    assert_eq!(reader.info().width, expected_dim);
    assert_eq!(reader.info().height, expected_dim);
    assert_eq!(reader.info().color_type, png::ColorType::Grayscale);
    let mut buf = vec![0u8; reader.output_buffer_size().expect("PNG buffer size")];
    let frame = reader.next_frame(&mut buf).unwrap();
    let bytes = &buf[..frame.buffer_size()];
    let stride = expected_dim as usize;
    // Top-left quiet-zone pixel must be white (0xff).
    assert_eq!(bytes[0], 0xff);
    // Center of top-left finder pattern (module (3,3) + quiet zone 4) must be black (0x00).
    assert_eq!(bytes[((4 + 3) * 8) * stride + ((4 + 3) * 8)], 0x00);

    // Long custom-domain URLs (>271 bytes) encode cleanly into higher QR versions.
    let long_url = format!("https://preview.example.com/p/{}", "a".repeat(320));
    let long_qr = encode_qr_matrix(long_url.as_bytes(), QrEcLevel::M).unwrap();
    assert!(long_qr.version > 10);
    assert!(render_qr_svg(&long_qr, 4).contains("<path d=\"M"));
    assert!(render_qr_png(&long_qr, 4, 4)
        .unwrap()
        .starts_with(b"\x89PNG\r\n\x1a\n"));

    assert!(encode_qr_matrix(b"", QrEcLevel::M).is_err());
}
