use super::*;

const RECTS: &[u8] = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 40 30] >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << >> >>\nendobj\n4 0 obj\n<< /Length 52 >>\nstream\n1 0 0 rg 0 0 20 30 re f\n0 0 1 rg 20 0 20 15 re f\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n";

#[test]
fn rectangles_render_y_up_with_inherited_media_box() {
    let img = PdfImage::parse(RECTS).unwrap();
    assert_eq!((img.width, img.height), (40.0, 30.0));
    let c = img.render(2.0);
    assert_eq!((c.w, c.h), (80, 60));
    let px = |x: usize, y: usize| &c.px[(y * c.w + x) * 4..(y * c.w + x) * 4 + 4];
    assert_eq!(px(5, 5), &[255, 0, 0, 255]);
    assert_eq!(px(60, 50), &[0, 0, 255, 255]); // bottom right (y-up origin)
    assert_eq!(px(60, 5), &[0, 0, 0, 0]);
}

#[test]
fn flate_streams_and_unsupported_operators() {
    use std::io::Write;
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(b"0 1 0 rg 0 0 1 1 re f").unwrap();
    let body = z.finish().unwrap();
    let mut pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] >> endobj\n3 0 obj << /Type /Page /MediaBox [0 0 1 1] /Contents 4 0 R >> endobj\n".to_vec();
    pdf.extend_from_slice(
        format!(
            "4 0 obj << /Length {} /Filter /FlateDecode >> stream\n",
            body.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&body);
    pdf.extend_from_slice(b"\nendstream endobj\ntrailer << /Root 1 0 R >>\n");
    let c = PdfImage::parse(&pdf).unwrap().render(1.0);
    assert_eq!(c.px, vec![0, 255, 0, 255]);
    let stroked = String::from_utf8_lossy(RECTS).replace("0 0 20 30 re f", "0 0 20 30 re S");
    let e = PdfImage::parse(stroked.as_bytes()).unwrap_err();
    assert!(e.downcast_ref::<crate::svg::Unsupported>().is_some(), "{e}");
    assert!(PdfImage::parse(b"not a pdf").is_err());
}

fn make_pdf(content: &str, media: &str) -> Vec<u8> {
    format!(
            "%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [{media}] /Contents 4 0 R /Resources << >> >>\nendobj\n\
4 0 obj\n<< /Length {} >>\nstream\n{content}\nendstream\nendobj\n\
trailer\n<< /Root 1 0 R >>\n%%EOF\n",
            content.len()
        )
        .into_bytes()
}

#[test]
fn pdf_clipping_operators_fail_closed_as_unsupported() {
    // Every PDF clipping path form (`W`, `W*`, `W n`, `W f`, `W* f*`, nested `q/Q` clip)
    // must fail closed with `Unsupported` (XCLOOM-CAR-UNSUPPORTED) rather than emitting
    // approximate rasterized pixels until the path-fill rasterizer achieves <= 2/255 parity
    // on real-world overlapping/curved PDFs.
    let k = 12.0 * crate::raster::KAPPA;
    let bezier_clip = format!(
        "q \
             32 20 m \
             32 {y1:.4} {x1:.4} 32 20 32 c \
             {x0:.4} 32 8 {y1:.4} 8 20 c \
             8 {y0:.4} {x0:.4} 8 20 8 c \
             {x1:.4} 8 32 {y0:.4} 32 20 c h W n \
             0 0.5 1 rg 0 0 40 40 re f \
             Q",
        x0 = 20.0 - k,
        x1 = 20.0 + k,
        y0 = 20.0 - k,
        y1 = 20.0 + k,
    );
    for stream in [
        "q 1 0 0 1 5 5 cm 0 0 20 20 re W n 1 0 0 rg -5 -5 40 40 re f Q",
        bezier_clip.as_str(),
        "4 4 32 32 re 12 12 16 16 re W* n 0 1 0 rg 0 0 40 40 re f",
        "q 0 0 30 40 re W n q 10 10 30 20 re W n 1 0 0 rg 0 0 40 40 re f Q Q",
        "1 0 0 rg 10 10 20 20 re W f 0 0 1 rg 20 0 20 40 re f",
        "1 0 0 rg 4 4 32 32 re 12 12 16 16 re W* f 0 0 1 rg 0 0 40 40 re f",
        "0 0 20 20 re W S",
        "0 0 20 20 re W n BT ET",
        "0 0 20 20 re W n /Sh0 sh",
        "0 0 20 20 re W n /Im0 Do",
        "/Pattern cs /P0 scn 0 0 20 20 re f",
        "/DeviceCMYK cs 0 1 1 0 sc 0 0 20 20 re f",
        "/CMYK cs 0 1 1 0 sc 0 0 20 20 re f",
    ] {
        let err = PdfImage::parse(&make_pdf(stream, "0 0 40 40")).unwrap_err();
        assert!(
            err.downcast_ref::<crate::svg::Unsupported>().is_some(),
            "expected Unsupported for `{stream}`, got: {err}"
        );
    }
}

fn build_custom_pdf(version: &str, objs: &[Vec<u8>]) -> Vec<u8> {
    let mut out = format!("%PDF-{version}\n").into_bytes();
    let mut offs = Vec::new();
    for (i, body) in objs.iter().enumerate() {
        offs.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }
    let xref = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes());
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
}

#[test]
fn pdf_form_and_image_xobjects_fail_closed_as_unsupported() {
    // Real Form XObject (/Subtype /Form) and Image XObject (/Subtype /Image) MUST fail closed
    // with `Unsupported` (XCLOOM-CAR-UNSUPPORTED) rather than emitting approximate pixels.
    let form_pdf = build_custom_pdf(
            "1.4",
            &[
                b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 24 24] /Contents 4 0 R /Resources << /XObject << /Fm1 5 0 R >> >> >>".to_vec(),
                b"<< /Length 7 >>\nstream\n/Fm1 Do\nendstream".to_vec(),
                b"<< /Type /XObject /Subtype /Form /BBox [0 0 24 24] /Length 23 >>\nstream\n1 0 0 rg 0 0 24 24 re f\nendstream".to_vec(),
            ],
        );
    let err_form = PdfImage::parse(&form_pdf).unwrap_err();
    assert!(
        err_form.downcast_ref::<crate::svg::Unsupported>().is_some(),
        "Form XObject must fail closed as Unsupported, got: {err_form}"
    );

    let img_pdf = build_custom_pdf(
            "1.4",
            &[
                b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
                b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
                b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 2 2] /Contents 4 0 R /Resources << /XObject << /Im1 5 0 R >> >> >>".to_vec(),
                b"<< /Length 21 >>\nstream\n2 0 0 2 0 0 cm /Im1 Do\nendstream".to_vec(),
                b"<< /Type /XObject /Subtype /Image /Width 1 /Height 1 /ColorSpace /DeviceRGB /BitsPerComponent 8 /Length 3 >>\nstream\n\xff\x00\x00\nendstream".to_vec(),
            ],
        );
    let err_img = PdfImage::parse(&img_pdf).unwrap_err();
    assert!(
        err_img.downcast_ref::<crate::svg::Unsupported>().is_some(),
        "Image XObject must fail closed as Unsupported, got: {err_img}"
    );
}

#[test]
fn pdf_16_flatedecode_missing_adler32_short_length_and_corrupt_rejection() {
    use std::io::Write;
    let payload = b"0 1 0 rg 0 0 4 4 re f\n";
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    z.write_all(payload).unwrap();
    let z_full = z.finish().unwrap();

    let make_stream_pdf = |bytes: &[u8], declared_len: usize| -> Vec<u8> {
        let mut obj4 =
            format!("<< /Length {declared_len} /Filter /FlateDecode >>\nstream\n").into_bytes();
        obj4.extend_from_slice(bytes);
        obj4.extend_from_slice(b"\nendstream");
        build_custom_pdf(
                "1.6",
                &[
                    b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
                    b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
                    b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 4 4] /Contents 4 0 R /Resources << >> >>".to_vec(),
                    obj4,
                ],
            )
    };

    // 1. Missing trailing 4-byte Adler-32 checksum (valid BFINAL deflate payload).
    let no_adler = &z_full[..z_full.len() - 4];
    let c1 = PdfImage::parse(&make_stream_pdf(no_adler, no_adler.len()))
        .expect("PDF 1.6 FlateDecode missing Adler-32 must decode")
        .render(1.0);
    assert_eq!(&c1.px[0..4], &[0, 255, 0, 255]);

    // 2. Declared /Length 2 bytes shorter than actual stream before `endstream`.
    let c2 = PdfImage::parse(&make_stream_pdf(&z_full, z_full.len() - 2))
        .expect("PDF 1.6 FlateDecode with short /Length must recover via endstream")
        .render(1.0);
    assert_eq!(&c2.px[0..4], &[0, 255, 0, 255]);

    // 3. Leading newline before zlib header.
    let mut lead_nl = vec![b'\n'];
    lead_nl.extend_from_slice(&z_full);
    let c3 = PdfImage::parse(&make_stream_pdf(&lead_nl, lead_nl.len()))
        .expect("PDF 1.6 FlateDecode with leading newline must decode")
        .render(1.0);
    assert_eq!(&c3.px[0..4], &[0, 255, 0, 255]);

    // 4. Genuinely truncated deflate payload AND garbage bytes MUST still fail closed!
    let mid_truncated = &z_full[..z_full.len() / 2];
    assert!(
        PdfImage::parse(&make_stream_pdf(mid_truncated, mid_truncated.len())).is_err(),
        "mid-payload truncated deflate stream must fail"
    );
    let garbage = b"\x78\x9c\xff\xff\x00\x00\xde\xad";
    assert!(
        PdfImage::parse(&make_stream_pdf(garbage, garbage.len())).is_err(),
        "corrupt deflate garbage must fail"
    );
}
