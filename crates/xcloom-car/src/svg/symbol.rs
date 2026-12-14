//! SF Symbol template normalization, variable-anchor interpolation, and glyph cache rendering.

use super::parse::{parse_xml, XmlElement};
use super::path::{parse_length, parse_transform};
use super::render::shape_path;
use super::unsupported;
use crate::raster::{fill_mask, Affine, FillRule, Path};
use anyhow::{bail, Result};

/// SF Pro cap height / em, used by `actool` to recover a template's point size from its guides.
const CAP_HEIGHT_RATIO: f64 = 0.7046;
/// Reference point size of every compiled glyph on iOS / watchOS / tvOS / visionOS.
pub(crate) const GLYPH_REFERENCE_POINT_SIZE: u32 = 17;
/// Reference point size of every compiled glyph on macOS (`actool --platform macosx`).
pub(crate) const GLYPH_MACOS_REFERENCE_POINT_SIZE: u32 = 13;
/// Pre-rendered glyph sizes `actool` stores on iOS (`Glyph Cached Index` -> point size).
pub(crate) const GLYPH_CACHE_POINT_SIZES: [(u16, u32); 3] = [(0, 15), (1, 17), (2, 20)];
/// Pre-rendered glyph sizes `actool` stores on macOS (`Glyph Cached Index` -> point size).
pub(crate) const GLYPH_MACOS_CACHE_POINT_SIZES: [(u16, u32); 3] = [(0, 11), (1, 13), (2, 17)];
/// Constant vertical alignment inset per reference point (`actool`: `595/512` at 17 pt, `455/512` at 13 pt).
const GLYPH_VERTICAL_INSET_PER_PT: f32 = 35.0 / 512.0;

#[derive(Debug, Clone)]
pub(crate) struct SymbolGlyph {
    pub weight_id: u16,
    pub size_id: u16,
    /// Reference point size this glyph's metrics and outline were normalized to (`17` iOS, `13` macOS).
    pub reference_point_size: u32,
    /// Glyph box in points at the reference size.
    pub width: f64,
    pub height: f64,
    pub baseline: f32,
    pub capline: f32,
    pub template_version: f32,
    pub left_margin: f32,
    pub right_margin: f32,
    pub vertical_inset: f32,
    /// True when this template is a Variable Template (`v3.0+`) whose 3 Small-scale anchor layers
    /// (`Ultralight-S`, `Regular-S`, `Black-S`) share identical path topology (`0x03fa` flag bit 2).
    pub interpolatable: bool,
    /// Glyph outline in glyph space (points at `reference_point_size`, y down, bounding box at the origin).
    pub outline: Path,
    /// Standalone SVG stored in the Vector Glyph rendition.
    pub svg: Vec<u8>,
}

fn weight_id(s: &str) -> Option<u16> {
    Some(match s.to_ascii_lowercase().as_str() {
        "ultralight" => 1,
        "thin" => 2,
        "light" => 3,
        "regular" => 4,
        "medium" => 5,
        "semibold" => 6,
        "bold" => 7,
        "heavy" => 8,
        "black" => 9,
        _ => return None,
    })
}

fn size_id(s: &str) -> Option<u16> {
    Some(match s.to_ascii_uppercase().as_str() {
        "S" => 1,
        "M" => 2,
        "L" => 3,
        _ => return None,
    })
}

fn layer_id(id: &str) -> Option<(u16, u16)> {
    let (w, s) = id.trim().rsplit_once('-')?;
    Some((weight_id(w)?, size_id(s)?))
}

/// `%g` with 6 significant digits, the way `actool` writes numbers into glyph SVGs.
pub(crate) fn fmt_g(v: f64) -> String {
    if v == 0.0 || !v.is_finite() {
        return "0".to_string();
    }
    let exp = v.abs().log10().floor() as i32;
    let decimals = (5 - exp).clamp(0, 12) as usize;
    let mut s = format!("{v:.decimals$}");
    if s.contains('.') {
        while s.ends_with('0') {
            s.pop();
        }
        if s.ends_with('.') {
            s.pop();
        }
    }
    if s == "-0" {
        s = "0".to_string();
    }
    s
}

fn path_to_svg_d(p: &Path) -> String {
    use crate::raster::Seg;
    let mut d = String::new();
    let pt = |d: &mut String, p: (f64, f64)| {
        d.push_str(&fmt_g(p.0));
        if p.1 >= 0.0 {
            d.push(' ');
        }
        d.push_str(&fmt_g(p.1));
    };
    for s in &p.segs {
        match *s {
            Seg::Move(a) => {
                d.push('M');
                pt(&mut d, a);
            }
            Seg::Line(a) => {
                d.push('L');
                pt(&mut d, a);
            }
            Seg::Cubic(a, b, c) => {
                d.push('C');
                pt(&mut d, a);
                d.push(' ');
                pt(&mut d, b);
                d.push(' ');
                pt(&mut d, c);
            }
            Seg::Quad(a, c) => {
                d.push('Q');
                pt(&mut d, a);
                d.push(' ');
                pt(&mut d, c);
            }
            Seg::Close => d.push('Z'),
        }
    }
    d
}

/// Collect the outline of a layer group: paths in layer-local coordinates (transforms below the
/// layer group applied), for SF Symbol templates that only contain filled shapes.
fn collect_layer_outline(el: &XmlElement, xf: &Affine, out: &mut Path) -> Result<()> {
    for c in &el.children {
        let cxf = match c.attr("transform") {
            Some(t) => xf.after(&parse_transform(t)?),
            None => *xf,
        };
        match c.local() {
            "g" => collect_layer_outline(c, &cxf, out)?,
            "path" | "rect" | "circle" | "ellipse" | "polygon" => {
                if let Some(p) = shape_path(c)? {
                    out.append_transformed(&p, &cxf);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn find_by_id<'a>(root: &'a XmlElement, id: &str) -> Option<&'a XmlElement> {
    let mut found = None;
    root.walk(&mut |e| {
        if found.is_none() && e.attr("id") == Some(id) {
            found = Some(e);
        }
    });
    found
}

fn line_coord(el: &XmlElement, a: &str, b: &str) -> Option<f64> {
    el.attr(a)
        .or_else(|| el.attr(b))
        .and_then(|v| parse_length(v, a).ok())
}

/// Transform from an element's coordinates to the document root (ancestors' transforms).
fn root_transform_of(root: &XmlElement, target: *const XmlElement) -> Result<Option<Affine>> {
    fn rec(el: &XmlElement, target: *const XmlElement, acc: &Affine) -> Result<Option<Affine>> {
        let here = match el.attr("transform") {
            Some(t) => acc.after(&parse_transform(t)?),
            None => *acc,
        };
        if std::ptr::eq(el, target) {
            return Ok(Some(here));
        }
        for c in &el.children {
            if let Some(m) = rec(c, target, &here)? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }
    rec(root, target, &Affine::IDENTITY)
}

/// Normalise an SF Symbol template into the glyphs `actool` compiles (one per weight/size layer).
pub(crate) fn parse_symbol_template(
    bytes: &[u8],
    reference_point_size: u32,
) -> Result<Vec<SymbolGlyph>> {
    if bytes.len() > 8 * 1024 * 1024 {
        bail!(
            "SVG exceeds maximum allowed size ({} > 8388608 bytes)",
            bytes.len()
        );
    }
    let root = parse_xml(bytes)?;
    if root.local() != "svg" {
        bail!("invalid SVG document: missing <svg> root element");
    }
    let template_version = find_by_id(&root, "template-version").and_then(|e| {
        let t: String = e
            .text
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        t.parse::<f32>().ok().filter(|v| v.is_finite() && *v >= 0.0)
    });
    let guide_y = |name: &str| -> Result<Option<f64>> {
        let Some(el) = find_by_id(&root, name) else {
            return Ok(None);
        };
        let Some(y) = line_coord(el, "y1", "y2") else {
            return Ok(None);
        };
        let m = root_transform_of(&root, el)?.unwrap_or(Affine::IDENTITY);
        Ok(Some(m.apply((0.0, y)).1))
    };
    let guide_x = |name: &str| -> Result<Option<f64>> {
        let Some(el) = find_by_id(&root, name) else {
            return Ok(None);
        };
        let Some(x) = line_coord(el, "x1", "x2") else {
            return Ok(None);
        };
        let m = root_transform_of(&root, el)?.unwrap_or(Affine::IDENTITY);
        Ok(Some(m.apply((x, 0.0)).0))
    };

    let mut layers: Vec<&XmlElement> = Vec::new();
    root.walk(&mut |e| {
        if e.local() == "g" && e.attr("id").and_then(layer_id).is_some() {
            layers.push(e);
        }
    });
    let has_layer = |wid: u16, sid: u16| {
        layers
            .iter()
            .any(|l| l.attr("id").and_then(layer_id) == Some((wid, sid)))
    };
    let has_regular_medium = has_layer(4, 2);
    // SF Symbols Variable Templates (v3.0+, e.g. Apple's Template v.4.0) only require the 3
    // Small-scale anchor layers (`Ultralight-S`, `Regular-S`, `Black-S`); CoreUI interpolates
    // every other weight and scale (including Medium and Large) from those anchors.
    let has_small_variable_anchors = template_version.is_some_and(|v| v >= 3.0)
        && has_layer(1, 1)
        && has_layer(4, 1)
        && has_layer(9, 1);
    if !has_regular_medium && !has_small_variable_anchors {
        // Same rule (and wording) as actool: a symbol image needs either Regular-Medium, or
        // (for v3.0+ variable templates) all three Small-scale anchor layers.
        bail!("Symbol image file must have a glyph for Regular weight Medium size (no <g id=\"Regular-M\"> layer in the SF Symbols template)");
    }
    // Then, like actool, the full set of size guides, whatever layers the template has.
    // Templates that use `<path>` guides or omit a baseline/capline guide fail closed with
    // `Unsupported` (XCLOOM-CAR-UNSUPPORTED) rather than an unstructured runtime error.
    for size in ["S", "M", "L"] {
        if guide_y(&format!("Baseline-{size}"))?.is_none() {
            return unsupported(format!(
                "Symbol image file is missing a baseline guide for Baseline-{size}"
            ));
        }
        if guide_y(&format!("Capline-{size}"))?.is_none() {
            return unsupported(format!(
                "Symbol image file is missing a capline guide for Capline-{size}"
            ));
        }
    }
    let mut out = Vec::new();
    let mut scales: Vec<f64> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for layer in layers {
        let id = layer.attr("id").unwrap_or_default();
        let (wid, sid) = layer_id(id).unwrap_or((4, 2));
        if !seen.insert((wid, sid)) {
            continue;
        }
        let size_letter = id.rsplit('-').next().unwrap_or("M").to_ascii_uppercase();
        let base_y = guide_y(&format!("Baseline-{size_letter}"))?.or(guide_y("Baseline-M")?);
        let cap_y = guide_y(&format!("Capline-{size_letter}"))?.or(guide_y("Capline-M")?);
        let (Some(base_y), Some(cap_y)) = (base_y, cap_y) else {
            return unsupported(format!(
                "SF Symbol template layer '{id}' has no Baseline-{size_letter}/Capline-{size_letter} guides"
            ));
        };
        let span = base_y - cap_y;
        if !(span.is_finite() && span > 0.01) {
            bail!(
                "SF Symbol template: Capline-{size_letter} must lie above Baseline-{size_letter}"
            );
        }
        let template_pt = (span / CAP_HEIGHT_RATIO).round();
        if !(1.0..=100_000.0).contains(&template_pt) {
            bail!("SF Symbol template guides imply an out-of-range point size ({template_pt})");
        }
        let k = reference_point_size as f64 / template_pt;

        let mut local = Path::new();
        collect_layer_outline(layer, &Affine::IDENTITY, &mut local)?;
        if local.is_empty() {
            return unsupported(format!(
                "SF Symbol template layer '{id}' has no filled shapes"
            ));
        }
        let to_root = root_transform_of(&root, layer)?.unwrap_or(Affine::IDENTITY);
        let in_root = local.transformed(&to_root);
        let Some((minx, miny, maxx, maxy)) = in_root.control_bounds() else {
            return unsupported(format!("SF Symbol template layer '{id}' is empty"));
        };
        let gw = (maxx - minx) * k;
        let gh = (maxy - miny) * k;
        if !(gw > 0.0 && gh > 0.0 && gw < 65_535.0 && gh < 65_535.0) {
            bail!("SF Symbol template layer '{id}' produced an out-of-range glyph box");
        }
        // Glyph space: scale to points, bounding box at the origin.
        let to_glyph = Affine::new(k, 0.0, 0.0, k, -minx * k, -miny * k).after(&to_root);
        let outline = local.transformed(&to_glyph);
        let weight_name = id
            .trim()
            .rsplit_once('-')
            .map(|(w, _)| w)
            .unwrap_or("Regular");
        let margin = |side: &str, edge: f64, sign: f64| -> Result<Option<f32>> {
            if template_version.is_none() {
                return Ok(Some((0.5 * k) as f32));
            }
            let line = guide_x(&format!("{side}-margin-{weight_name}-{size_letter}"))?;
            Ok(line.map(|x| ((edge - x) * sign * k) as f32))
        };
        // Layers without their own margin guides inherit the Regular-Medium values (filled in below).
        let left_margin = margin("left", minx, 1.0)?.unwrap_or(f32::NAN);
        let right_margin = margin("right", maxx, -1.0)?.unwrap_or(f32::NAN);
        let m = to_glyph;
        let svg = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg version=\"1.1\" viewBox=\"0 0 {} {}\"><g id=\"s\" transform=\"matrix({} {} {} {} {} {})\"><path d=\"{}\"/></g></svg>\n",
            fmt_g(gw),
            fmt_g(gh),
            fmt_g(m.a),
            fmt_g(m.b),
            fmt_g(m.c),
            fmt_g(m.d),
            fmt_g(m.e),
            fmt_g(m.f),
            path_to_svg_d(&local)
        );
        scales.push(k);
        out.push(SymbolGlyph {
            weight_id: wid,
            size_id: sid,
            reference_point_size,
            width: gw,
            height: gh,
            baseline: ((maxy - base_y) * k) as f32,
            capline: (span * k) as f32,
            template_version: template_version.unwrap_or(0.0),
            left_margin,
            right_margin,
            vertical_inset: reference_point_size as f32 * GLYPH_VERTICAL_INSET_PER_PT,
            interpolatable: false,
            outline,
            svg: svg.into_bytes(),
        });
    }
    let reference = out
        .iter()
        .find(|g| g.is_regular_medium())
        .or_else(|| out.iter().find(|g| g.is_regular_small()))
        .map(|g| (g.left_margin, g.right_margin));
    let (rl, rr) = reference.unwrap_or((f32::NAN, f32::NAN));
    for (g, k) in out.iter_mut().zip(scales) {
        let half_unit = (0.5 * k) as f32;
        if g.left_margin.is_nan() {
            g.left_margin = if rl.is_nan() { half_unit } else { rl };
        }
        if g.right_margin.is_nan() {
            g.right_margin = if rr.is_nan() { half_unit } else { rr };
        }
    }
    if has_small_variable_anchors {
        let ultra = out.iter().find(|g| g.weight_id == 1 && g.size_id == 1);
        let reg = out.iter().find(|g| g.weight_id == 4 && g.size_id == 1);
        let black = out.iter().find(|g| g.weight_id == 9 && g.size_id == 1);
        if let (Some(u), Some(r), Some(b)) = (ultra, reg, black)
            && paths_interpolatable(&u.outline, &r.outline)
            && paths_interpolatable(&r.outline, &b.outline)
        {
            for g in &mut out {
                g.interpolatable = true;
            }
        }
    }
    Ok(out)
}

fn paths_interpolatable(a: &Path, b: &Path) -> bool {
    a.segs.len() == b.segs.len()
        && a.segs
            .iter()
            .zip(&b.segs)
            .all(|(sa, sb)| std::mem::discriminant(sa) == std::mem::discriminant(sb))
}

fn lerp_pt(a: (f64, f64), b: (f64, f64), t: f64, scale: f64) -> (f64, f64) {
    (
        (a.0 * (1.0 - t) + b.0 * t) * scale,
        (a.1 * (1.0 - t) + b.1 * t) * scale,
    )
}

impl SymbolGlyph {
    pub fn is_regular_medium(&self) -> bool {
        self.weight_id == 4 && self.size_id == 2
    }

    pub fn is_regular_small(&self) -> bool {
        self.weight_id == 4 && self.size_id == 1
    }

    /// Synthesizes a Medium (`size_id == 2`) or Large (`size_id == 3`) Regular glyph outline from
    /// the Small-scale variable anchors (`Regular-S` + `Ultralight-S`), matching CoreUI's scale
    /// factor and optical stroke-weight compensation used by `actool` for pre-rendered caches.
    pub fn synthesized_for_size(
        &self,
        ultralight: &SymbolGlyph,
        target_size_id: u16,
    ) -> Option<SymbolGlyph> {
        use crate::raster::Seg;
        if !self.interpolatable || !paths_interpolatable(&self.outline, &ultralight.outline) {
            return None;
        }
        // Measured against Apple `xcrun actool` (Xcode 27.1 CoreUI):
        // Small -> Medium: scale = 1 / 0.7836 (~1.27616), optical weight t = 0.1823 toward Ultralight-S.
        // Small -> Large:  scale = 28 / 17 (~1.64706), optical weight t = 0.3696 toward Ultralight-S.
        let (scale, t) = match target_size_id {
            2 => (1.0 / 0.7836, 0.1823),
            3 => (28.0 / 17.0, 0.3696),
            _ => return None,
        };
        let mut interp = Path::new();
        for (sr, su) in self.outline.segs.iter().zip(&ultralight.outline.segs) {
            match (*sr, *su) {
                (Seg::Move(a), Seg::Move(b)) => interp.move_to(lerp_pt(a, b, t, scale)),
                (Seg::Line(a), Seg::Line(b)) => interp.line_to(lerp_pt(a, b, t, scale)),
                (Seg::Cubic(a1, a2, a3), Seg::Cubic(b1, b2, b3)) => interp.cubic_to(
                    lerp_pt(a1, b1, t, scale),
                    lerp_pt(a2, b2, t, scale),
                    lerp_pt(a3, b3, t, scale),
                ),
                (Seg::Quad(a1, a2), Seg::Quad(b1, b2)) => {
                    interp.quad_to(lerp_pt(a1, b1, t, scale), lerp_pt(a2, b2, t, scale))
                }
                (Seg::Close, Seg::Close) => interp.close(),
                _ => return None,
            }
        }
        let (minx, miny, maxx, maxy) = interp.control_bounds()?;
        let gw = maxx - minx;
        let gh = maxy - miny;
        if !(gw > 0.0 && gh > 0.0) {
            return None;
        }
        let shifted = interp.transformed(&Affine::translate(-minx, -miny));
        Some(SymbolGlyph {
            weight_id: self.weight_id,
            size_id: target_size_id,
            reference_point_size: self.reference_point_size,
            width: gw,
            height: gh,
            baseline: self.baseline,
            capline: self.capline,
            template_version: self.template_version,
            left_margin: self.left_margin,
            right_margin: self.right_margin,
            vertical_inset: self.vertical_inset,
            interpolatable: self.interpolatable,
            outline: shifted,
            svg: Vec::new(),
        })
    }

    /// Pre-rendered glyph (premultiplied grey 0 + alpha) at `point_size` and `scale`, the way
    /// `actool` caches it: bottom-aligned in a pixel-rounded box.
    ///
    /// Stored SVG glyphs (`clip_viewport = true`) are rasterized by CoreSVG through the SVG
    /// viewport clip rect; synthesized variable-template caches (`clip_viewport = false`) are
    /// rasterized from the interpolated `CGPath` directly without an extra viewport clip mask.
    pub fn render_cache_with_clip(
        &self,
        point_size: u32,
        scale: f64,
        clip_viewport: bool,
    ) -> (usize, usize, Vec<u8>) {
        // Same floating-point evaluation order as actool (plain `ceil`, no snapping: a glyph
        // box of exactly 12.000000000000002 pt gets 13 pixels there too).
        let f = point_size as f64 / self.reference_point_size as f64 * scale;
        let (gw, gh) = (self.width * f, self.height * f);
        let (w, h) = ((gw.ceil() as usize).max(1), (gh.ceil() as usize).max(1));
        let dy = h as f64 - gh;
        let dev = Affine::new(f, 0.0, 0.0, f, 0.0, dy);
        let mut mask = fill_mask(&self.outline.transformed(&dev), w, h, FillRule::NonZero);
        if clip_viewport {
            let mut clip = Path::new();
            clip.rect(0.0, dy, gw, gh);
            let clip = fill_mask(&clip, w, h, FillRule::NonZero);
            crate::raster::mask_multiply(&mut mask, &clip);
        }
        (w, h, mask)
    }

    /// Pre-rendered glyph cache for a stored SVG glyph (clipped to its SVG viewport).
    pub fn render_cache(&self, point_size: u32, scale: f64) -> (usize, usize, Vec<u8>) {
        self.render_cache_with_clip(point_size, scale, true)
    }
}
