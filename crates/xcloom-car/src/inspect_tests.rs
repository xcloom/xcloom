use super::decode_mlec_bitmap_pixels;

fn build_csi_with_mlec(tlvs: &[u8], comp_id: u32, chunk_count: u32, body: &[u8]) -> Vec<u8> {
    let mut csi = vec![0u8; 184];
    csi[0..4].copy_from_slice(b"ISTC");
    csi[168..172].copy_from_slice(&(tlvs.len() as u32).to_le_bytes());
    csi[180..184].copy_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    csi.extend_from_slice(tlvs);
    csi.extend_from_slice(b"MLEC");
    csi.extend_from_slice(&0u32.to_le_bytes());
    csi.extend_from_slice(&comp_id.to_le_bytes());
    csi.extend_from_slice(&chunk_count.to_le_bytes());
    csi.extend_from_slice(body);
    csi
}

fn bpr_tlv(bpr: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x03efu32.to_le_bytes());
    out.extend_from_slice(&4u32.to_le_bytes());
    out.extend_from_slice(&bpr.to_le_bytes());
    out
}

#[test]
fn decodes_raw_zlib_lzfse_kcbc_padded_and_ga8_and_rejects_bombs_overflow_and_truncation() {
    // 1. Raw BGRA (2x2 = 16 bytes)
    let tight_bgra: Vec<u8> = (0u8..16).collect();
    let raw_csi = build_csi_with_mlec(&[], 0, 0, &tight_bgra);
    assert_eq!(
        decode_mlec_bitmap_pixels(&raw_csi, 2, 2, "BGRA", 1024),
        Some(tight_bgra.clone())
    );

    // 2. Zlib (comp_id 2 and 3)
    let mut zenc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut zenc, &tight_bgra).unwrap();
    let zbytes = zenc.finish().unwrap();
    for comp_id in [2u32, 3u32] {
        let z_csi = build_csi_with_mlec(&[], comp_id, 0, &zbytes);
        assert_eq!(
            decode_mlec_bitmap_pixels(&z_csi, 2, 2, "BGRA", 1024),
            Some(tight_bgra.clone())
        );
    }

    // 3. Unchunked LZFSE (comp_id 4)
    let mut lzfse_buf = Vec::new();
    lzfse_rust::LzfseEncoder::default()
        .encode_bytes(&tight_bgra, &mut lzfse_buf)
        .unwrap();
    let lzfse_csi = build_csi_with_mlec(&[], 4, 0, &lzfse_buf);
    assert_eq!(
        decode_mlec_bitmap_pixels(&lzfse_csi, 2, 2, "BGRA", 1024),
        Some(tight_bgra.clone())
    );

    // 4. Chunked KCBC LZFSE (2 strips of 1 row each)
    let mut kcbc_body = Vec::new();
    for row in [&tight_bgra[0..8], &tight_bgra[8..16]] {
        let mut c = Vec::new();
        lzfse_rust::LzfseEncoder::default()
            .encode_bytes(row, &mut c)
            .unwrap();
        kcbc_body.extend_from_slice(b"KCBC");
        kcbc_body.extend_from_slice(&[0u8; 12]);
        kcbc_body.extend_from_slice(&(c.len() as u32).to_le_bytes());
        kcbc_body.extend_from_slice(&c);
    }
    let kcbc_csi = build_csi_with_mlec(&[], 4, 2, &kcbc_body);
    assert_eq!(
        decode_mlec_bitmap_pixels(&kcbc_csi, 2, 2, "BGRA", 1024),
        Some(tight_bgra.clone())
    );

    // 5. 0x03ef BytesPerRow TLV padded scanlines normalized to tight rows (row=8, bpr=16)
    let mut padded = Vec::new();
    padded.extend_from_slice(&tight_bgra[0..8]);
    padded.extend_from_slice(&[0xAA; 8]);
    padded.extend_from_slice(&tight_bgra[8..16]);
    padded.extend_from_slice(&[0xBB; 8]);
    let padded_csi = build_csi_with_mlec(&bpr_tlv(16), 0, 0, &padded);
    assert_eq!(
        decode_mlec_bitmap_pixels(&padded_csi, 2, 2, "BGRA", 1024),
        Some(tight_bgra.clone())
    );

    // 6. GA8 (2 bytes/pixel, 3x2 = 12 bytes)
    let ga8: Vec<u8> = (10u8..22).collect();
    let ga8_csi = build_csi_with_mlec(&[], 0, 0, &ga8);
    assert_eq!(
        decode_mlec_bitmap_pixels(&ga8_csi, 3, 2, "GA8", 1024),
        Some(ga8)
    );

    // 7. Decompression bomb rejection: declared dims fit max_bytes (16 <= 256), but compressed
    //    stream inflates to 4096 bytes (> 256) and must be rejected mid-decompression.
    let bomb_raw = vec![0x42u8; 4096];
    let mut zb = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut zb, &bomb_raw).unwrap();
    let zb_bytes = zb.finish().unwrap();
    let zb_csi = build_csi_with_mlec(&[], 2, 0, &zb_bytes);
    assert_eq!(decode_mlec_bitmap_pixels(&zb_csi, 2, 2, "BGRA", 256), None);

    let mut lb = Vec::new();
    lzfse_rust::LzfseEncoder::default()
        .encode_bytes(&bomb_raw, &mut lb)
        .unwrap();
    let lb_csi = build_csi_with_mlec(&[], 4, 0, &lb);
    assert_eq!(decode_mlec_bitmap_pixels(&lb_csi, 2, 2, "BGRA", 256), None);

    // 8. width * height * bpp overflow / zero dimensions
    assert_eq!(
        decode_mlec_bitmap_pixels(&raw_csi, u32::MAX, u32::MAX, "BGRA", 1024),
        None
    );
    assert_eq!(
        decode_mlec_bitmap_pixels(&raw_csi, 0, 2, "BGRA", 1024),
        None
    );

    // 9. Truncated CSI / MLEC / KCBC headers
    assert_eq!(decode_mlec_bitmap_pixels(b"ISTC", 2, 2, "BGRA", 1024), None);
    assert_eq!(
        decode_mlec_bitmap_pixels(&raw_csi[..190], 2, 2, "BGRA", 1024),
        None
    );
    assert_eq!(
        decode_mlec_bitmap_pixels(&kcbc_csi[..kcbc_csi.len() - 4], 2, 2, "BGRA", 1024),
        None
    );
}
