use crate::pdf::PdfImage;
use crate::raster::Canvas;
use crate::svg::{SvgImage, Unsupported};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use super::bitmap::{
    apply_slices, bitmap_istc, decode_png_rgba8, parse_alignment_insets, parse_slice_spec,
    sniff_image_format, Bitmap, PixelEncoding, SniffedImageFormat,
};
use super::jpeg::validate_jpeg_header_dimensions;
use super::rendition::{
    build_image_tlvs, build_istc_block, describe_appearances, encode_dwar_lzfse_or_raw,
    encode_dwar_payload, entry_platform_matches, localization_identifier, macos_idiom_priority,
    parse_appearance_id, parse_scale, parse_size_class_id, raster_scales, resolve_entry_idiom,
    write_tlv, AppearanceSpec, BuiltRendition, PlatformIdiom, RenditionKey, PART_REGULAR,
    PART_VECTOR_PDF, RFLAG_PRESERVED_VECTOR, RFLAG_VECTOR_BASED,
};
use super::{read_contents_json_if_regular, resolve_confined_asset_file};

#[derive(Debug, Default, Deserialize)]
pub(super) struct ImageSetContents {
    #[serde(default)]
    pub(super) images: Vec<ImageEntry>,
    #[serde(default)]
    properties: ImageSetProperties,
}

#[derive(Debug, Default, Deserialize)]
struct ImageSetProperties {
    #[serde(default, rename = "template-rendering-intent")]
    template_rendering_intent: Option<String>,
    #[serde(default, rename = "on-demand-resource-tags")]
    on_demand_resource_tags: Option<serde_json::Value>,
    #[serde(default, rename = "preserves-vector-representation")]
    preserves_vector_representation: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub(super) struct ImageEntry {
    #[serde(default)]
    pub(super) filename: Option<String>,
    #[serde(default)]
    pub(super) idiom: Option<String>,
    #[serde(default)]
    pub(super) scale: Option<String>,
    #[serde(default, rename = "display-gamut")]
    pub(super) display_gamut: Option<String>,
    #[serde(default, rename = "width-class")]
    width_class: Option<String>,
    #[serde(default, rename = "height-class")]
    height_class: Option<String>,
    #[serde(default)]
    pub(super) appearances: Vec<AppearanceSpec>,
    #[serde(default)]
    pub(super) size: Option<String>,
    #[serde(default)]
    pub(super) platform: Option<String>,
    #[serde(default)]
    locale: Option<String>,
    #[serde(default, rename = "language-direction")]
    language_direction: Option<String>,
    #[serde(default)]
    subtype: Option<String>,
    #[serde(default)]
    memory: Option<String>,
    #[serde(default, rename = "graphics-feature-set")]
    graphics_feature_set: Option<String>,
    #[serde(default, rename = "screen-width")]
    screen_width: Option<String>,
    #[serde(default)]
    resizing: Option<serde_json::Value>,
    #[serde(default, rename = "alignment-insets")]
    alignment_insets: Option<serde_json::Value>,
}

impl ImageEntry {
    /// Variant attributes CoreUI keys on that this compiler does not encode; such entries
    /// would overwrite the default rendition, so they are left out.
    fn unencoded_variant(&self) -> Option<String> {
        for (k, v) in [
            ("language-direction", &self.language_direction),
            ("subtype", &self.subtype),
            ("memory", &self.memory),
            ("graphics-feature-set", &self.graphics_feature_set),
            ("screen-width", &self.screen_width),
        ] {
            if let Some(v) = v.as_deref().filter(|v| !v.trim().is_empty()) {
                return Some(format!("{k}={v}"));
            }
        }
        None
    }
}

fn template_mode_rflags(intent: Option<&str>) -> u32 {
    // CoreUI csiheader.renditionFlags bits 3..4 (`mode << 3`):
    // 0 = original, 1 = template (0x08), 2 = automatic (0x10).
    match intent.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("original") => 0,
        Some("template") => 1 << 3,
        _ => 2 << 3,
    }
}

fn image_entry_is_vector(entry: &ImageEntry) -> bool {
    entry
        .filename
        .as_deref()
        .and_then(|f| Path::new(f).extension())
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pdf") || ext.eq_ignore_ascii_case("svg"))
}

/// `round()` the way `actool` sizes the content slice of fractional vector images.
fn round_half_up(v: f64) -> u32 {
    (v + 0.5 + 1e-9).floor().max(0.0) as u32
}

enum VectorSource {
    Pdf(PdfImage),
    Svg(SvgImage),
}

impl VectorSource {
    fn size(&self) -> (f64, f64) {
        match self {
            VectorSource::Pdf(p) => (p.width, p.height),
            VectorSource::Svg(s) => (s.width, s.height),
        }
    }

    fn render(&self, scale: f64) -> Canvas {
        match self {
            VectorSource::Pdf(p) => p.render(scale),
            VectorSource::Svg(s) => s.render(scale),
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn compile_imageset(
    set_dir: &Path,
    logical_name: &str,
    name_id: u16,
    canonical_platform: &str,
    locales: &mut BTreeMap<String, u16>,
    unsupported: &mut Vec<String>,
) -> Result<(u16, Vec<BuiltRendition>)> {
    let Some((contents_path, contents_bytes)) = read_contents_json_if_regular(set_dir)? else {
        return Ok((PART_REGULAR, Vec::new()));
    };
    let contents: ImageSetContents = serde_json::from_slice(&contents_bytes)
        .with_context(|| format!("parsing {}", contents_path.display()))?;

    let tmpl_flags = template_mode_rflags(contents.properties.template_rendering_intent.as_deref());
    let preserve_vector = contents
        .properties
        .preserves_vector_representation
        .unwrap_or(false);
    let preserve_flag = if preserve_vector {
        RFLAG_PRESERVED_VECTOR
    } else {
        0
    };
    let mut out = Vec::new();
    if contents.properties.on_demand_resource_tags.is_some() {
        unsupported.push(format!(
            "{logical_name}: on-demand resource tags are not supported; image compiled into the main Assets.car"
        ));
    }

    // Order vectors before explicit-scale rasters (and `universal` before `mac` within each kind)
    // so explicit-scale bitmaps always take precedence over vector pre-renders (matching `actool`).
    let mut entries: Vec<&ImageEntry> = contents.images.iter().collect();
    entries.sort_by_key(|e| {
        (
            u8::from(!image_entry_is_vector(e)),
            macos_idiom_priority(e.idiom.as_deref(), canonical_platform),
        )
    });

    for entry in entries {
        let Some(ref filename) = entry.filename else {
            continue;
        };
        if !entry_platform_matches(entry.platform.as_deref(), canonical_platform) {
            continue;
        }
        let idiom = match resolve_entry_idiom(entry.idiom.as_deref(), canonical_platform) {
            PlatformIdiom::Include(id) => id,
            PlatformIdiom::Skip => continue,
            PlatformIdiom::Unsupported => {
                unsupported.push(format!(
                    "{logical_name}: idiom '{}' is not supported; left out",
                    entry.idiom.as_deref().unwrap_or("")
                ));
                continue;
            }
        };
        if let Some(variant) = entry.unencoded_variant() {
            unsupported.push(format!(
                "{logical_name}: {filename}: variant {variant} is not encoded (it would replace the default image for every configuration); left out"
            ));
            continue;
        }
        let Some(appearance) =
            parse_appearance_id(&entry.appearances, canonical_platform).filter(|a| *a != 10)
        else {
            unsupported.push(format!(
                "{logical_name}: appearance variant [{}] is not supported; left out",
                describe_appearances(&entry.appearances)
            ));
            continue;
        };
        let (Some(size_class_h), Some(size_class_v)) = (
            parse_size_class_id(entry.width_class.as_deref()),
            parse_size_class_id(entry.height_class.as_deref()),
        ) else {
            unsupported.push(format!(
                "{logical_name}: size class ({:?}, {:?}) is not supported; left out",
                entry.width_class, entry.height_class
            ));
            continue;
        };
        if canonical_platform == "macosx" && (size_class_h != 0 || size_class_v != 0) {
            continue;
        }
        let display_gamut = match entry
            .display_gamut
            .as_deref()
            .map(|g| g.trim().to_ascii_lowercase())
            .as_deref()
        {
            None | Some("") | Some("srgb") => 0,
            Some("display-p3") => 1,
            Some(other) => {
                unsupported.push(format!("{logical_name}: {filename}: display gamut '{other}' is not supported; left out"));
                continue;
            }
        };
        let file_path = resolve_confined_asset_file(set_dir, filename, &contents_path)?;
        let raw_file =
            fs::read(&file_path).with_context(|| format!("reading {}", file_path.display()))?;
        let localization = match entry
            .locale
            .as_deref()
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            Some(l) => localization_identifier(l, locales),
            None => 0,
        };
        let scale = parse_scale(entry.scale.as_deref(), Some(filename));
        let ext = file_path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let sniffed = sniff_image_format(&raw_file, &ext);
        let is_vector = matches!(sniffed, SniffedImageFormat::Svg | SniffedImageFormat::Pdf);
        if canonical_platform == "macosx" && !is_vector && scale > 2 {
            // `actool --platform macosx --target-device mac` compiles 1x and 2x rasters only.
            continue;
        }
        let base = RenditionKey {
            appearance,
            localization,
            idiom,
            display_gamut,
            size_class_h,
            size_class_v,
            ..RenditionKey::new(name_id, PART_REGULAR, scale)
        };

        if sniffed == SniffedImageFormat::Webp {
            unsupported.push(format!(
                "{logical_name}: {filename}: WebP image payload (RIFF/WEBP) is not supported without a WebP decoder dependency; left out"
            ));
            continue;
        }
        if sniffed == SniffedImageFormat::Heif {
            unsupported.push(format!(
                "{logical_name}: {filename}: HEIC/HEIF image payload is not supported without a HEIF decoder dependency; left out"
            ));
            continue;
        }

        // Output encoding & colorspace follow the file extension to match Apple `actool`:
        // `.jpg`/`.jpeg` -> JPEG (`GEPJ` / `DWAR`, no Colorspace), `.png`/other raster -> ARGB/sRGB.
        // Magic-byte sniffing (`sniffed`) only controls how the input bytes are parsed/decoded.
        if ext == "jpg" || ext == "jpeg" {
            if entry.resizing.is_some() || entry.alignment_insets.is_some() {
                unsupported.push(format!(
                    "{logical_name}: {filename}: slicing / alignment insets on JPEG images are not encoded; left out"
                ));
                continue;
            }
            let (w, h) = if sniffed == SniffedImageFormat::Png {
                match decode_png_rgba8(&raw_file, entry.display_gamut.as_deref()) {
                    Ok(decoded) => (decoded.width, decoded.height),
                    Err(err) => {
                        unsupported.push(format!(
                            "{logical_name}: {filename}: corrupt PNG payload with '.{ext}' extension ({err}); left out"
                        ));
                        continue;
                    }
                }
            } else {
                match validate_jpeg_header_dimensions(&raw_file) {
                    Ok(dims) => dims,
                    Err(why) => {
                        unsupported.push(format!("{logical_name}: {filename}: {why}; left out"));
                        continue;
                    }
                }
            };
            let tlvs = build_image_tlvs(w, h, None);
            let payload = encode_dwar_payload(&raw_file);
            let istc = build_istc_block(
                tmpl_flags | preserve_flag,
                0,
                0,
                (scale as u32) * 100,
                *b"GEPJ",
                0,
                12,
                filename,
                &tlvs,
                &payload,
            );
            out.push(BuiltRendition::new(base, istc));
        } else if is_vector {
            let is_pdf = sniffed == SniffedImageFormat::Pdf;
            let Some(scales) = raster_scales(canonical_platform) else {
                unsupported.push(format!(
                    "{logical_name}: {filename}: vector images are only pre-rendered for iOS and macOS targets (other platforms are not verified against actool); left out"
                ));
                continue;
            };
            if entry.scale.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                unsupported.push(format!(
                    "{logical_name}: {filename}: a vector image assigned to an explicit scale is not encoded; left out"
                ));
                continue;
            }
            if entry.resizing.is_some() || entry.alignment_insets.is_some() {
                unsupported.push(format!(
                    "{logical_name}: {filename}: slicing / alignment insets on vector images are not encoded; left out"
                ));
                continue;
            }
            let parsed = if is_pdf {
                PdfImage::parse(&raw_file).map(VectorSource::Pdf)
            } else {
                SvgImage::parse(&raw_file).map(VectorSource::Svg)
            };
            let source = match parsed {
                Ok(s) => s,
                Err(e) if e.downcast_ref::<Unsupported>().is_some() => {
                    unsupported.push(format!("{logical_name}: {filename}: {e}; left out"));
                    continue;
                }
                Err(e) => {
                    return Err(e).with_context(|| {
                        format!("parsing {} in '{logical_name}'", file_path.display())
                    })
                }
            };
            // Vector representation (CoreUI loads it as CUINamedVectorPDFImage / ...SVGImage).
            let mut tlvs = Vec::with_capacity(28);
            let mut blend = Vec::with_capacity(8);
            blend.extend_from_slice(&0u32.to_le_bytes());
            blend.extend_from_slice(&1.0f32.to_le_bytes());
            write_tlv(&mut tlvs, 0x03ec, &blend);
            write_tlv(&mut tlvs, 0x03ee, &1u32.to_le_bytes());
            let (pixel_format, payload) = if is_pdf {
                (*b" FDP", encode_dwar_payload(&raw_file))
            } else {
                (*b" GVS", encode_dwar_lzfse_or_raw(&raw_file))
            };
            let vector_istc = build_istc_block(
                RFLAG_VECTOR_BASED,
                0,
                0,
                0,
                pixel_format,
                0,
                9,
                filename,
                &tlvs,
                &payload,
            );
            let vector_key = if preserve_vector {
                RenditionKey {
                    scale: 1,
                    part: PART_VECTOR_PDF,
                    ..base
                }
            } else {
                RenditionKey { scale: 0, ..base }
            };
            out.push(BuiltRendition::new(vector_key, vector_istc));
            // Pre-rendered bitmaps, one per device scale.
            let (vw, vh) = source.size();
            let flags = tmpl_flags | RFLAG_VECTOR_BASED | preserve_flag;
            for &s in scales {
                let canvas = source.render(s as f64);
                let mut bitmap = Bitmap::from_canvas(&canvas);
                // `actool` never flags pre-rendered vector bitmaps as opaque.
                bitmap.is_opaque = false;
                if bitmap
                    .premul
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .all(|p| p[0] == p[1] && p[1] == p[2])
                {
                    bitmap.encoding = PixelEncoding::GrayAlpha;
                    bitmap.color_space_id = 2;
                }
                let (bw, bh) = (bitmap.width, bitmap.height);
                let (sw, sh) = (
                    round_half_up(vw * s as f64).min(bw),
                    round_half_up(vh * s as f64).min(bh),
                );
                let istc = bitmap_istc(
                    &bitmap,
                    flags,
                    s,
                    12,
                    filename,
                    &[[0, bh - sh, sw, sh]],
                    [0, 0, 0, 0, bw, bh],
                );
                out.push(BuiltRendition::vector_prerender(
                    RenditionKey { scale: s, ..base },
                    istc,
                ));
            }
        } else if sniffed == SniffedImageFormat::Jpeg {
            // JPEG bytes with a non-JPEG extension (e.g. `.png`): `actool` decodes via Apple
            // ImageIO and encodes ARGB/sRGB (or Display P3), which third-party JPEG decoders do
            // not reproduce within 2/255 on real photos or ICC profiles. Fail closed cleanly.
            unsupported.push(format!(
                "{logical_name}: {filename}: JPEG image payload with non-JPEG extension '.{ext}' cannot be raster-decoded to match Apple ImageIO; rename to .jpg or convert to PNG; left out"
            ));
            continue;
        } else {
            // PNG bitmap -> premultiplied BGRA (or grey + alpha) + MLEC + KCBC LZFSE
            let decoded = decode_png_rgba8(&raw_file, entry.display_gamut.as_deref())
                .with_context(|| {
                    format!("decoding PNG {} in '{logical_name}'", file_path.display())
                })?;
            let mut bitmap = Bitmap::from_straight(&decoded);
            let mut layout = 12u16;
            let mut slices = vec![[0, 0, bitmap.width, bitmap.height]];
            if let Some(spec) = entry.resizing.as_ref().map(parse_slice_spec) {
                match spec {
                    Ok(Some(spec)) => match apply_slices(&bitmap, &spec) {
                        Ok((cropped, s, l)) => {
                            bitmap = cropped;
                            slices = s;
                            layout = l;
                        }
                        Err(why) => {
                            unsupported
                                .push(format!("{logical_name}: {filename}: {why}; left out"));
                            continue;
                        }
                    },
                    Ok(None) => {}
                    Err(why) => {
                        unsupported.push(format!("{logical_name}: {filename}: {why}; left out"));
                        continue;
                    }
                }
            }
            let (bw, bh) = (bitmap.width, bitmap.height);
            let [al, at, ar, ab] = entry
                .alignment_insets
                .as_ref()
                .map(parse_alignment_insets)
                .unwrap_or([0; 4]);
            if al + ar > bw || at + ab > bh {
                unsupported.push(format!(
                    "{logical_name}: {filename}: alignment insets exceed the image; left out"
                ));
                continue;
            }
            let metrics = [al, at, ar, ab, bw - al - ar, bh - at - ab];
            let istc = bitmap_istc(
                &bitmap,
                tmpl_flags | preserve_flag,
                scale,
                layout,
                filename,
                &slices,
                metrics,
            );
            out.push(BuiltRendition::new(base, istc));
        }
    }

    Ok((PART_REGULAR, out))
}
