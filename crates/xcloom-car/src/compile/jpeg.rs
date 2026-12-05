#[derive(Debug, Clone, Copy)]
struct JpegSofComponent {
    id: u8,
    tq: u8,
}

#[derive(Debug)]
struct JpegSofFrame {
    marker: u8,
    precision: u8,
    width: u32,
    height: u32,
    components: Vec<JpegSofComponent>,
}

fn validate_jpeg_dqt_segment(
    seg: &[u8],
    dqt_defined: &mut [bool; 4],
) -> std::result::Result<(), String> {
    let mut i = 0usize;
    while i < seg.len() {
        let pq_tq = seg[i];
        let pq = pq_tq >> 4;
        let tq = pq_tq & 0x0F;
        if pq > 1 || tq >= 4 {
            return Err(format!(
                "corrupt JPEG DQT table header (precision={pq}, id={tq})"
            ));
        }
        let table_bytes = 1 + 64 * (1 + pq as usize);
        if i + table_bytes > seg.len() {
            return Err(format!(
                "corrupt or truncated JPEG DQT table (id={tq}, precision={pq}, remaining {} bytes)",
                seg.len() - i
            ));
        }
        dqt_defined[tq as usize] = true;
        i += table_bytes;
    }
    Ok(())
}

fn validate_jpeg_dht_segment<'a>(
    seg: &'a [u8],
    dht_defined: &mut [[bool; 4]; 2],
    dht_tables: &mut Vec<(u8, &'a [u8])>,
) -> std::result::Result<(), String> {
    let mut i = 0usize;
    while i < seg.len() {
        if i + 17 > seg.len() {
            return Err("corrupt or truncated JPEG DHT Huffman table header".to_string());
        }
        let tc_th = seg[i];
        let tc = tc_th >> 4;
        let th = tc_th & 0x0F;
        if tc > 1 || th >= 4 {
            return Err(format!(
                "corrupt JPEG DHT table selector (class={tc}, id={th})"
            ));
        }
        let mut total = 0usize;
        let mut code: u32 = 0;
        for len in 1..=16usize {
            let count = seg[i + len] as u32;
            total += count as usize;
            code += count;
            // ITU-T T.81 Annex C reserves the all-ones codeword at every length, so valid
            // canonical tables strictly satisfy `code < (1 << len)`.
            if code >= (1u32 << len) {
                return Err(format!(
                    "corrupt JPEG DHT Huffman table (over-subscribed or reserved all-ones code at length {len})"
                ));
            }
            code <<= 1;
        }
        i += 17;
        if total == 0 || total > 256 || i + total > seg.len() {
            return Err(format!(
                "corrupt or truncated JPEG DHT symbol list (declared {total} symbols)"
            ));
        }
        dht_defined[tc as usize][th as usize] = true;
        dht_tables.push((tc, &seg[i..i + total]));
        i += total;
    }
    Ok(())
}

fn parse_jpeg_sof_segment(marker: u8, seg: &[u8]) -> std::result::Result<JpegSofFrame, String> {
    if seg.len() < 6 {
        return Err(format!(
            "truncated JPEG SOF segment 0xFF{marker:02X} (payload length {})",
            seg.len()
        ));
    }
    let precision = seg[0];
    let height = u16::from_be_bytes([seg[1], seg[2]]) as u32;
    let width = u16::from_be_bytes([seg[3], seg[4]]) as u32;
    let nf = seg[5] as usize;
    if width == 0 || height == 0 || nf == 0 || nf > 4 || seg.len() != 6 + nf * 3 {
        return Err(format!(
            "corrupt JPEG SOF segment 0xFF{marker:02X} ({width}x{height}, components={nf}, payload={})",
            seg.len()
        ));
    }
    // Match Apple ImageIO / actool: SOF3 lossless accepts 2..=16; supported DCT SOFs
    // (SOF0, SOF1, SOF2, SOF9, SOF10) accept 8 or 12.
    let valid_precision = if marker == 0xC3 {
        (2..=16).contains(&precision)
    } else {
        precision == 8 || precision == 12
    };
    if !valid_precision {
        return Err(format!(
            "corrupt JPEG SOF segment 0xFF{marker:02X} (unsupported sample precision {precision})"
        ));
    }

    let mut components = Vec::with_capacity(nf);
    for idx in 0..nf {
        let off = 6 + idx * 3;
        let id = seg[off];
        let hv = seg[off + 1];
        let hi = hv >> 4;
        let vi = hv & 0x0F;
        let tq = seg[off + 2];
        if components.iter().any(|c: &JpegSofComponent| c.id == id) {
            return Err(format!(
                "corrupt JPEG SOF segment 0xFF{marker:02X} (duplicate component id {id})"
            ));
        }
        if !(1..=4).contains(&hi) || !(1..=4).contains(&vi) {
            return Err(format!(
                "corrupt JPEG SOF segment 0xFF{marker:02X} (invalid sampling factor {hi}x{vi} for component {id})"
            ));
        }
        if tq >= 4 {
            return Err(format!(
                "corrupt JPEG SOF segment 0xFF{marker:02X} (invalid quantization table selector {tq} for component {id})"
            ));
        }
        components.push(JpegSofComponent { id, tq });
    }

    Ok(JpegSofFrame {
        marker,
        precision,
        width,
        height,
        components,
    })
}

fn validate_jpeg_sos_and_tables(
    seg: &[u8],
    frame: &JpegSofFrame,
    dqt_defined: &[bool; 4],
    dht_defined: &[[bool; 4]; 2],
    dht_tables: &[(u8, &[u8])],
    dac_segments: &[&[u8]],
    saw_arith_forbidden: Option<u8>,
) -> std::result::Result<(), String> {
    let is_lossless = frame.marker == 0xC3;
    let is_progressive = matches!(frame.marker, 0xC2 | 0xCA);
    let is_arithmetic = matches!(frame.marker, 0xC9 | 0xCA);

    if is_arithmetic {
        if let Some(m) = saw_arith_forbidden {
            return Err(format!(
                "unsupported marker 0xFF{m:02X} in arithmetic-coded JPEG frame"
            ));
        }
        for dseg in dac_segments {
            if !dseg.len().is_multiple_of(2) {
                return Err(format!(
                    "corrupt JPEG DAC segment (invalid payload length {})",
                    dseg.len()
                ));
            }
            for pair in dseg.as_chunks::<2>().0 {
                let tc = pair[0] >> 4;
                let tb = pair[0] & 0x0F;
                if tc > 1 || tb >= 4 {
                    return Err(format!(
                        "corrupt JPEG DAC table selector (class={tc}, id={tb})"
                    ));
                }
            }
        }
    }

    if !is_lossless {
        // Apple ImageIO's Huffman path requires every SOF Tq to be defined before SOS;
        // its arithmetic fallback (libjpeg) accepts frames without explicit DQT.
        if !is_arithmetic {
            for comp in &frame.components {
                if !dqt_defined[comp.tq as usize] {
                    return Err(format!(
                        "corrupt JPEG header (SOF component {} references undefined DQT table {})",
                        comp.id, comp.tq
                    ));
                }
            }
        }
        // ITU-T T.81 Tables F.1-F.4: DCT Huffman DC category <= P + 3, AC low-nibble <= P + 2.
        let max_dc = frame.precision.saturating_add(3);
        let max_ac_lo = frame.precision.saturating_add(2);
        for &(tc, syms) in dht_tables {
            if tc == 0 {
                if let Some(&bad) = syms.iter().find(|&&s| s > max_dc) {
                    return Err(format!(
                        "corrupt JPEG DHT DC symbol 0x{bad:02X} exceeds {}-bit precision limit {max_dc}",
                        frame.precision
                    ));
                }
            } else if let Some(&bad) = syms.iter().find(|&&s| (s & 0x0F) > max_ac_lo) {
                return Err(format!(
                    "corrupt JPEG DHT AC symbol 0x{bad:02X} exceeds {}-bit precision limit {max_ac_lo}",
                    frame.precision
                ));
            }
        }
    }

    if seg.is_empty() {
        return Err("corrupt JPEG SOS segment (empty)".to_string());
    }
    let ns = seg[0] as usize;
    if ns == 0 || ns > 4 || ns > frame.components.len() || seg.len() != 1 + ns * 2 + 3 {
        return Err(format!(
            "corrupt JPEG SOS segment (component count {ns}, frame components {}, payload length {})",
            frame.components.len(),
            seg.len()
        ));
    }

    let ss = seg[1 + ns * 2];
    let se = seg[1 + ns * 2 + 1];
    let ah_al = seg[1 + ns * 2 + 2];
    let ah = ah_al >> 4;
    let al = ah_al & 0x0F;
    // Match actool: enforce spectral-selection / successive-approximation bounds on progressive
    // scans; sequential scans ignore Ss/Se/Ah/Al.
    if is_progressive
        && (ss > se || se > 63 || (ss == 0 && se != 0) || (ss > 0 && ns != 1) || ah > 13 || al > 13)
    {
        return Err(format!(
            "corrupt progressive JPEG SOS parameters (Ns={ns}, Ss={ss}, Se={se}, Ah={ah}, Al={al})"
        ));
    }

    let mut seen_cs = [0u8; 4];
    for j in 0..ns {
        let cs = seg[1 + j * 2];
        let td_ta = seg[1 + j * 2 + 1];
        let td = td_ta >> 4;
        let ta = td_ta & 0x0F;
        if !frame.components.iter().any(|c| c.id == cs) {
            return Err(format!(
                "corrupt JPEG SOS segment (unknown component id {cs} not declared in SOF)"
            ));
        }
        if !is_arithmetic && seen_cs[..j].contains(&cs) {
            return Err(format!(
                "corrupt JPEG SOS segment (duplicate component id {cs})"
            ));
        }
        seen_cs[j] = cs;
        if td >= 4 || ta >= 4 {
            return Err(format!(
                "corrupt JPEG SOS table selector (component={cs}, Td={td}, Ta={ta})"
            ));
        }
        if !is_arithmetic {
            let need_dc = !is_progressive || ss == 0;
            let need_ac = (!is_progressive && !is_lossless) || (is_progressive && se > 0);
            if need_dc && !dht_defined[0][td as usize] {
                return Err(format!(
                    "corrupt JPEG SOS segment (component {cs} references undefined DC DHT table {td})"
                ));
            }
            if need_ac && !dht_defined[1][ta as usize] {
                return Err(format!(
                    "corrupt JPEG SOS segment (component {cs} references undefined AC DHT table {ta})"
                ));
            }
        }
    }

    Ok(())
}

/// Validate JPEG header marker structure (`SOI`, segment lengths, `DQT`, `DHT` table bounds and
/// symbol ranges, `SOF` frame/component invariants, and `SOS` scan/table references) and return
/// `(width, height)` without decoding entropy scan data. Used for raw `.jpg`/`.jpeg` passthrough
/// into `GEPJ`/`DWAR` renditions.
pub(super) fn validate_jpeg_header_dimensions(
    data: &[u8],
) -> std::result::Result<(u32, u32), String> {
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 || data[2] != 0xFF {
        return Err("invalid JPEG signature (missing SOI 0xFFD8FF)".to_string());
    }
    let mut pos = 2usize;
    let mut sof: Option<JpegSofFrame> = None;
    let mut dqt_defined = [false; 4];
    let mut dht_defined = [[false; 4]; 2];
    let mut dht_tables: Vec<(u8, &[u8])> = Vec::new();
    let mut dac_segments: Vec<&[u8]> = Vec::new();
    let mut saw_unsupported_sof: Option<u8> = None;
    let mut saw_arith_forbidden: Option<u8> = None;
    let mut saw_sos = false;

    while pos < data.len() {
        if data[pos] != 0xFF {
            return Err(format!(
                "corrupt JPEG header structure (expected marker 0xFF at byte offset {pos})"
            ));
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= data.len() {
            return Err("truncated JPEG header after 0xFF marker prefix".to_string());
        }
        let marker = data[pos];
        pos += 1;

        if marker == 0xD9 {
            break;
        }
        // ITU-T T.81: stuffed 0xFF00, TEM (0xFF01), restart markers RST0..RST7 (0xFFD0..=0xFFD7),
        // and duplicate SOI (0xFFD8) are not valid top-level markers inside the pre-SOS header.
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            return Err(format!(
                "corrupt JPEG header (unexpected non-header marker 0xFF{marker:02X} before SOS)"
            ));
        }
        if pos + 2 > data.len() {
            return Err(format!(
                "truncated JPEG segment length for marker 0xFF{marker:02X}"
            ));
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            return Err(format!(
                "corrupt or truncated JPEG segment 0xFF{marker:02X} (declared length {seg_len})"
            ));
        }
        let seg = &data[pos + 2..pos + seg_len];

        match marker {
            0xDA => {
                let frame = sof.as_ref().ok_or_else(|| {
                    if let Some(m) = saw_unsupported_sof {
                        format!("unsupported JPEG SOF marker 0xFF{m:02X}")
                    } else {
                        "corrupt JPEG header (SOS marker 0xFFDA before SOF frame header)"
                            .to_string()
                    }
                })?;
                validate_jpeg_sos_and_tables(
                    seg,
                    frame,
                    &dqt_defined,
                    &dht_defined,
                    &dht_tables,
                    &dac_segments,
                    saw_arith_forbidden,
                )?;
                saw_sos = true;
                break;
            }
            0xDB => validate_jpeg_dqt_segment(seg, &mut dqt_defined)?,
            0xC4 => validate_jpeg_dht_segment(seg, &mut dht_defined, &mut dht_tables)?,
            0xDD => {
                if seg.len() != 2 {
                    return Err(format!(
                        "corrupt JPEG DRI segment (expected 2-byte payload, got {})",
                        seg.len()
                    ));
                }
            }
            0xCC => {
                dac_segments.push(seg);
            }
            0xC0 | 0xC1 | 0xC2 | 0xC3 | 0xC9 | 0xCA => {
                sof = Some(parse_jpeg_sof_segment(marker, seg)?);
            }
            // Hierarchical/differential and arithmetic-lossless SOFs are unsupported by actool:
            // skipped on Huffman frames when a supported SOF is present, rejected when sole SOF
            // or inside an arithmetic frame.
            0xC5 | 0xC6 | 0xC7 | 0xCB | 0xCD | 0xCE | 0xCF => {
                saw_unsupported_sof.get_or_insert(marker);
                saw_arith_forbidden.get_or_insert(marker);
            }
            // Reserved/extension markers (`RES`, `JPG`, `JPGn`, `DHP`, `EXP`): ignored on Huffman
            // frames by AppleJPEG, rejected on arithmetic frames by libjpeg.
            0x02..=0xBF | 0xC8 | 0xDE | 0xDF | 0xF0..=0xFD => {
                saw_arith_forbidden.get_or_insert(marker);
            }
            _ => {}
        }

        pos += seg_len;
    }

    if !saw_sos {
        return Err("truncated JPEG header (missing SOS scan marker 0xFFDA)".to_string());
    }
    sof.map(|f| (f.width, f.height))
        .ok_or_else(|| "corrupt JPEG header (missing valid SOF frame dimensions)".to_string())
}
