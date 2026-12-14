use super::*;
use xcloom_car::CarRenditionEntry;

fn rendition(name: &str, idiom: &str, scale: u32, px: u32, bytes: u64) -> CarRenditionEntry {
    CarRenditionEntry {
        name: name.into(),
        rendition_name: format!("{name}.png"),
        identifier: 1,
        kind: AssetKind::Image,
        asset_type: "Image".into(),
        width: px,
        height: px,
        scale,
        idiom: idiom.into(),
        appearance: "UIAppearanceAny".into(),
        compression: "lzfse".into(),
        pixel_format: "ARGB".into(),
        color_space: "srgb".into(),
        is_opaque: false,
        uti: None,
        color_components: None,
        size_on_disk: bytes,
        payload_bytes: bytes,
        payload_sha256: format!("{name}-{idiom}-{scale}"),
        thinning_key: "17=1;7=0".into(),
    }
}

fn kind_probe(kind: AssetKind, asset_type: &str, pixel_format: &str) -> CarRenditionEntry {
    let mut r = rendition("test", "universal", 1, 0, 512);
    r.kind = kind;
    r.asset_type = asset_type.into();
    r.pixel_format = pixel_format.into();
    r
}

#[test]
fn resolve_rendition_asset_kind_classifies_vector_glyph_svg_gvs_and_standard_kinds() {
    let cases = [
        (
            AssetKind::VectorGlyph,
            "Vector Glyph",
            "SVG",
            AssetKind::VectorGlyph,
        ),
        (AssetKind::Asset, "Asset", "GVS", AssetKind::VectorGlyph),
        (AssetKind::Asset, "Color", "", AssetKind::Color),
        (AssetKind::Asset, "Vector", "PDF", AssetKind::Vector),
        (AssetKind::Asset, "Image", "BGRA", AssetKind::Image),
    ];
    for (kind, asset_type, pixel_format, want) in cases {
        assert_eq!(
            resolve_rendition_asset_kind(&kind_probe(kind, asset_type, pixel_format)),
            want,
            "{asset_type}/{pixel_format}"
        );
    }
}

#[test]
fn iphone_thinning_drops_pad_copy_of_single_size_icon() {
    // One 1024 px app icon stored for both phone and pad, as Xcode emits for a universal
    // single-size icon: the pad copy never reaches an iPhone.
    let rs = vec![
        rendition("AppIcon", "phone", 1, 1024, 1_200_000),
        rendition("AppIcon", "pad", 1, 1024, 1_200_000),
    ];
    let t = estimate_iphone_thinning(&rs);
    assert_eq!(t.other_idiom_bytes, 1_200_000);
    assert_eq!(t.other_scale_bytes, 0);
    assert_eq!(t.total(), 1_200_000);
}

#[test]
fn iphone_thinning_keeps_3x_and_drops_lower_scales_of_the_same_slot() {
    let rs = vec![
        rendition("hero", "universal", 1, 100, 1_000),
        rendition("hero", "universal", 2, 200, 4_000),
        rendition("hero", "universal", 3, 300, 9_000),
    ];
    let t = estimate_iphone_thinning(&rs);
    assert_eq!(t.other_scale_bytes, 5_000);
    assert_eq!(t.other_idiom_bytes, 0);
}

#[test]
fn iphone_thinning_falls_back_to_2x_when_no_3x_exists() {
    let rs = vec![
        rendition("badge", "universal", 1, 50, 700),
        rendition("badge", "universal", 2, 100, 2_000),
    ];
    assert_eq!(estimate_iphone_thinning(&rs).other_scale_bytes, 700);
}

#[test]
fn iphone_thinning_prefers_phone_over_universal_and_keeps_carplay() {
    let rs = vec![
        rendition("tile", "universal", 3, 90, 3_000),
        rendition("tile", "phone", 3, 90, 2_500),
        rendition("tile", "car", 2, 60, 1_100),
    ];
    let t = estimate_iphone_thinning(&rs);
    assert_eq!(t.other_scale_bytes, 3_000);
    assert_eq!(t.other_idiom_bytes, 0);
}

#[test]
fn iphone_thinning_keeps_variants_whose_key_or_point_size_differ() {
    // Different point sizes (20 pt and 40 pt icons) and different key attributes (appearance
    // or gamut, carried in `thinning_key`) are separate slots: nothing is removable.
    let mut dark = rendition("icon", "phone", 3, 60, 900);
    dark.thinning_key.push_str(";7=1");
    let rs = vec![
        rendition("icon", "phone", 3, 60, 1_000),
        rendition("icon", "phone", 3, 120, 2_000),
        dark,
    ];
    assert_eq!(estimate_iphone_thinning(&rs), CarThinning::default());
}
