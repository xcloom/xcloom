use super::*;
use crate::raster::Path;

#[test]
fn doctype_without_entities_is_accepted_and_entities_are_never_expanded() {
    let ok = br#"<?xml version="1.0"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<svg xmlns="http://www.w3.org/2000/svg" width="4" height="4"><rect width="4" height="4"/></svg>"#;
    assert!(SvgImage::parse(ok).is_ok());
    let internal_subset_ok =
        br#"<!DOCTYPE svg [ <!ELEMENT svg ANY> <!-- c --> ]><svg width="1" height="1"/>"#;
    assert!(parse_xml(internal_subset_ok).is_ok());
    for bad in [
        &br#"<!DOCTYPE svg [ <!ENTITY a "aaaa"> ]><svg width="1" height="1">&a;</svg>"#[..],
        br#"<!DOCTYPE svg [ <!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;"> ]><svg>&lol2;</svg>"#,
        br#"<!DOCTYPE svg [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]><svg>&x;</svg>"#,
        br#"<!DOCTYPE svg [ <!ENTITY % p SYSTEM "http://e/x.dtd"> %p; ]><svg/>"#,
        br#"<!DOCTYPE svg [ <!entity x "lower"> ]><svg/>"#,
        br#"<svg width="1" height="1"><text>&undeclared;</text></svg>"#,
        br#"<svg width="1" height="1" id="&undeclared;"/>"#,
        br#"<svg width="1" height="1" id="a<b"/>"#,
        br#"<svg width="1" height="1">a & b</svg>"#,
        br#"<svg><!DOCTYPE foo></svg>"#,
        br#"<svg></g>"#,
        br#"<svg>"#,
        br#"<svg/><svg/>"#,
        br#"prefix<svg/>"#,
        br#"<svg/>suffix"#,
        &[0xff, 0xfe, b'<', b's', b'v', b'g', b'/', b'>'][..],
    ] {
        assert!(parse_xml(bad).is_err(), "{}", String::from_utf8_lossy(bad));
    }
    // Verify <!ENTITY> and undeclared entity references surface as `Unsupported`.
    let entity_err = parse_xml(br#"<!DOCTYPE svg [ <!ENTITY a "1"> ]><svg/>"#).unwrap_err();
    assert!(
        entity_err.downcast_ref::<Unsupported>().is_some(),
        "expected Unsupported for <!ENTITY>, got: {entity_err}"
    );
    let attr_ref_err = parse_xml(br#"<svg id="&evil;"/>"#).unwrap_err();
    assert!(
        attr_ref_err.downcast_ref::<Unsupported>().is_some(),
        "expected Unsupported for attribute entity ref, got: {attr_ref_err}"
    );
    let text_ref_err = parse_xml(br#"<svg>&evil;</svg>"#).unwrap_err();
    assert!(
        text_ref_err.downcast_ref::<Unsupported>().is_some(),
        "expected Unsupported for text entity ref, got: {text_ref_err}"
    );
    // Max nesting depth guard (MAX_XML_DEPTH = 256).
    let deep = format!("{}<x/>{}", "<a>".repeat(260), "</a>".repeat(260));
    assert!(parse_xml(deep.as_bytes()).is_err());
    // Max attributes per element guard (MAX_XML_ATTRS_PER_ELEMENT = 1024).
    let mut many_attrs = String::from("<svg");
    for i in 0..1025 {
        many_attrs.push_str(&format!(" a{i}=\"1\""));
    }
    many_attrs.push_str("/>");
    assert!(parse_xml(many_attrs.as_bytes()).is_err());
    // UTF-8 BOM + predefined entities + numeric character references + CDATA.
    let bom_xml =
        b"\xEF\xBB\xBF<svg a=\"&lt;&#65;&#x42;&amp;&quot;&apos;\"><![CDATA[x<y&z]]>&gt;</svg>";
    let el = parse_xml(bom_xml).unwrap();
    assert_eq!(el.attr("a"), Some("<AB&\"'"));
    assert_eq!(el.text, "x<y&z>");

    // Double UTF-8 BOM and non-uppercase `<!doctype` are rejected (matching real actool 27.2).
    assert!(
        parse_xml(b"\xEF\xBB\xBF\xEF\xBB\xBF<svg width=\"1\" height=\"1\"/>").is_err(),
        "double UTF-8 BOM must be rejected"
    );
    assert!(
        parse_xml(br#"<!doctype svg><svg width="1" height="1"/>"#).is_err(),
        "lowercase <!doctype must be rejected"
    );
    assert!(
        parse_xml(br#"<!DocType svg><svg width="1" height="1"/>"#).is_err(),
        "mixed-case <!DocType must be rejected"
    );
}

#[test]
fn path_data_grammar_covers_relative_implicit_and_arc_commands() {
    let mut p = Path::new();
    parse_path_data(
        "M10 10h5v5H10zm1-1l1 1 1-1c0 1 1 1 1 0s1-1 1 0q1 1 2 0t2 0a2 2 0 0 1 4 0",
        &mut p,
    )
    .unwrap();
    assert!(p.segs.len() > 10);
    let (x0, _, x1, _) = p.control_bounds().unwrap();
    assert!(x0 <= 10.0 && x1 >= 19.0);
    assert!(parse_path_data("10 10", &mut Path::new()).is_err());
}

#[test]
fn unsupported_features_are_reported_not_dropped() {
    for svg in [
            &br##"<svg width="4" height="4"><rect width="4" height="4" stroke="#000"/></svg>"##[..],
            br##"<svg width="4" height="4"><defs><pattern id="p"/></defs><rect width="4" height="4" fill="url(#p)"/></svg>"##,
            br#"<svg width="4" height="4"><text>Hi</text></svg>"#,
            br#"<svg width="4" height="4"><rect width="4" height="4" rx="1"/></svg>"#,
            br#"<svg width="4" height="4"><g opacity="0.5"><rect width="1" height="1"/><rect width="2" height="2"/></g></svg>"#,
        ] {
            let e = SvgImage::parse(svg).unwrap_err();
            assert!(e.downcast_ref::<Unsupported>().is_some(), "{e}");
        }
}

#[test]
fn svg_linear_gradient_mask_use_and_style_render_accurately() {
    // 1. Horizontal linearGradient from #000000 to #FFFFFF across 4px width.
    let grad_svg =
        br##"<svg xmlns="http://www.w3.org/2000/svg" width="4" height="2" viewBox="0 0 4 2">
            <defs>
              <linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stop-color="#000000"/>
                <stop offset="100%" stop-color="#FFFFFF"/>
              </linearGradient>
            </defs>
            <rect width="4" height="2" fill="url(#g)"/>
        </svg>"##;
    let g = SvgImage::parse(grad_svg).unwrap().render(1.0);
    // Pixel centers at x = 0.5, 1.5, 2.5, 3.5 -> t = 0.125, 0.375, 0.625, 0.875 -> 32, 96, 159, 223.
    assert_eq!(&g.px[0..4], &[32, 32, 32, 255]);
    assert_eq!(&g.px[4..8], &[96, 96, 96, 255]);
    assert_eq!(&g.px[8..12], &[159, 159, 159, 255]);
    assert_eq!(&g.px[12..16], &[223, 223, 223, 255]);

    // 2. <defs><style> CSS class fills.
    let style_svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2 2">
            <defs><style>.cls-w { fill: #fff; } .cls-n { fill: none; }</style></defs>
            <rect class="cls-w" width="2" height="2"/>
            <rect class="cls-n" width="2" height="2"/>
        </svg>"##;
    let s = SvgImage::parse(style_svg).unwrap().render(1.0);
    assert_eq!(&s.px[0..4], &[255, 255, 255, 255]);

    // 3. <mask> + <use xlink:href="#a"/> luminance masking.
    let mask_svg = br##"<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="4" height="2" viewBox="0 0 4 2">
            <defs><rect id="a" x="0" y="0" width="2" height="2"/></defs>
            <g fill="none">
              <mask id="b" fill="#fff"><use xlink:href="#a"/></mask>
              <g mask="url(#b)" fill="#00FF00"><rect x="0" y="0" width="4" height="2"/></g>
            </g>
        </svg>"##;
    let m = SvgImage::parse(mask_svg).unwrap().render(1.0);
    assert_eq!(&m.px[0..4], &[0, 255, 0, 255]);
    assert_eq!(&m.px[4..8], &[0, 255, 0, 255]);
    assert_eq!(&m.px[8..12], &[0, 0, 0, 0]);
    assert_eq!(&m.px[12..16], &[0, 0, 0, 0]);
}

#[test]
fn fmt_g_matches_c_percent_g() {
    assert_eq!(fmt_g(0.17), "0.17");
    assert_eq!(fmt_g(13.43), "13.43");
    assert_eq!(fmt_g(0.1328125), "0.132812");
    assert_eq!(fmt_g(18.915_492), "18.9155");
    assert_eq!(fmt_g(5.315_492), "5.31549");
    assert_eq!(fmt_g(-0.0), "0");
}
