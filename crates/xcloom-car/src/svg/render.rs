//! SVG stylesheet/defs resolution, linear gradients, masking, draw collection, and rasterization.

use super::parse::{parse_xml, XmlElement};
use super::path::{
    parse_color, parse_length, parse_opacity, parse_paint, parse_path_data, parse_transform,
    parse_url_ref, NumScanner, Paint,
};
use super::unsupported;
use crate::raster::{
    fill_mask, Affine, Canvas, FillRule, GradientStop, LinearGradientPaint, Path, SpreadMethod,
};
use anyhow::{bail, Result};
use std::collections::HashMap;

#[derive(Debug, Clone)]
struct Style {
    fill: Paint,
    color: [u8; 3],
    fill_opacity: f64,
    fill_rule: FillRule,
    stroke: Paint,
    stroke_width: f64,
    stroke_opacity: f64,
    visible: bool,
}

impl Default for Style {
    fn default() -> Self {
        Self {
            fill: Paint::Color([0, 0, 0]),
            color: [0, 0, 0],
            fill_opacity: 1.0,
            fill_rule: FillRule::NonZero,
            stroke: Paint::None,
            stroke_width: 1.0,
            stroke_opacity: 1.0,
            visible: true,
        }
    }
}

#[derive(Debug, Clone)]
enum CssSelector {
    Id(String),
    Class(String),
    TagClass(String, String),
    Tag(String),
}

impl CssSelector {
    fn specificity(&self) -> u32 {
        match self {
            CssSelector::Id(_) => 100,
            CssSelector::TagClass(_, _) => 11,
            CssSelector::Class(_) => 10,
            CssSelector::Tag(_) => 1,
        }
    }

    fn matches(&self, el: &XmlElement) -> bool {
        match self {
            CssSelector::Id(id) => el.attr("id") == Some(id.as_str()),
            CssSelector::Class(cls) => el
                .attr("class")
                .is_some_and(|c| c.split_whitespace().any(|tok| tok == cls)),
            CssSelector::TagClass(tag, cls) => {
                el.local() == tag
                    && el
                        .attr("class")
                        .is_some_and(|c| c.split_whitespace().any(|tok| tok == cls))
            }
            CssSelector::Tag(tag) => el.local() == tag,
        }
    }
}

#[derive(Debug, Clone)]
struct CssRule {
    selector: CssSelector,
    order: usize,
    decls: Vec<(String, String)>,
}

fn strip_css_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        let after = &rest[i + 2..];
        if let Some(end) = after.find("*/") {
            rest = &after[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn parse_simple_css_selector(raw: &str) -> Result<CssSelector> {
    let s = raw.trim();
    if s.is_empty()
        || s.contains(char::is_whitespace)
        || s.contains('>')
        || s.contains('+')
        || s.contains('~')
        || s.contains(':')
        || s.contains('[')
        || s.contains('*')
    {
        return unsupported(format!("SVG <style> selector '{s}' is not rendered"));
    }
    if let Some(id) = s.strip_prefix('#') {
        if id.is_empty() || id.contains('.') || id.contains('#') {
            return unsupported(format!("SVG <style> selector '{s}' is not rendered"));
        }
        return Ok(CssSelector::Id(id.to_string()));
    }
    if let Some(cls) = s.strip_prefix('.') {
        if cls.is_empty() || cls.contains('.') || cls.contains('#') {
            return unsupported(format!("SVG <style> selector '{s}' is not rendered"));
        }
        return Ok(CssSelector::Class(cls.to_string()));
    }
    if let Some((tag, cls)) = s.split_once('.') {
        if tag.is_empty() || cls.is_empty() || cls.contains('.') || cls.contains('#') {
            return unsupported(format!("SVG <style> selector '{s}' is not rendered"));
        }
        return Ok(CssSelector::TagClass(tag.to_string(), cls.to_string()));
    }
    if s.contains('#') {
        return unsupported(format!("SVG <style> selector '{s}' is not rendered"));
    }
    Ok(CssSelector::Tag(s.to_string()))
}

fn parse_css_stylesheet(raw: &str, base_order: &mut usize) -> Result<Vec<CssRule>> {
    let clean = strip_css_comments(raw);
    let mut rules = Vec::new();
    let mut rest = clean.as_str();
    loop {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }
        if rest.starts_with('@') {
            return unsupported("SVG <style> at-rules (@media/@import) are not rendered");
        }
        let Some(open) = rest.find('{') else {
            return unsupported("SVG <style> syntax is not rendered");
        };
        let sel_list = rest[..open].trim();
        let after_open = &rest[open + 1..];
        let Some(close) = after_open.find('}') else {
            return unsupported("SVG <style> has an unclosed block");
        };
        let body = &after_open[..close];
        let mut decls = Vec::new();
        for decl in body.split(';') {
            let decl = decl.trim();
            if decl.is_empty() {
                continue;
            }
            if let Some((k, v)) = decl.split_once(':') {
                let val = v.trim();
                let val = val.strip_suffix("!important").unwrap_or(val).trim();
                decls.push((k.trim().to_string(), val.to_string()));
            }
        }
        for sel in sel_list.split(',') {
            let parsed = parse_simple_css_selector(sel)?;
            let ord = *base_order;
            *base_order += 1;
            rules.push(CssRule {
                selector: parsed,
                order: ord,
                decls: decls.clone(),
            });
        }
        rest = &after_open[close + 1..];
    }
    Ok(rules)
}

struct SvgDefs<'a> {
    by_id: HashMap<&'a str, &'a XmlElement>,
    ancestors: HashMap<*const XmlElement, Vec<&'a XmlElement>>,
    css_rules: Vec<CssRule>,
    viewport_w: f64,
    viewport_h: f64,
}

impl<'a> SvgDefs<'a> {
    fn collect(root: &'a XmlElement, viewport_w: f64, viewport_h: f64) -> Result<Self> {
        let mut by_id = HashMap::new();
        let mut ancestors = HashMap::new();
        let mut css_rules = Vec::new();
        let mut css_order = 0usize;
        let mut stack: Vec<&'a XmlElement> = Vec::new();
        fn walk<'a>(
            el: &'a XmlElement,
            stack: &mut Vec<&'a XmlElement>,
            by_id: &mut HashMap<&'a str, &'a XmlElement>,
            ancestors: &mut HashMap<*const XmlElement, Vec<&'a XmlElement>>,
            css_rules: &mut Vec<CssRule>,
            css_order: &mut usize,
        ) -> Result<()> {
            ancestors.insert(el as *const XmlElement, stack.clone());
            if let Some(id) = el.attr("id")
                && !id.is_empty()
            {
                by_id.entry(id).or_insert(el);
            }
            if el.local() == "style" {
                let mut parsed = parse_css_stylesheet(&el.text, css_order)?;
                css_rules.append(&mut parsed);
            }
            stack.push(el);
            for c in &el.children {
                walk(c, stack, by_id, ancestors, css_rules, css_order)?;
            }
            stack.pop();
            Ok(())
        }
        walk(
            root,
            &mut stack,
            &mut by_id,
            &mut ancestors,
            &mut css_rules,
            &mut css_order,
        )?;
        Ok(Self {
            by_id,
            ancestors,
            css_rules,
            viewport_w,
            viewport_h,
        })
    }
}

/// Property values of an element: presentation attributes, then matching `<style>` rules
/// (ordered by specificity then source order), then inline `style=""` declarations (highest).
fn properties_with_css(el: &XmlElement, defs: &SvgDefs<'_>) -> Vec<(String, String)> {
    let mut props: Vec<(String, String)> = el
        .attrs
        .iter()
        .filter(|(k, _)| k != "style")
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if !defs.css_rules.is_empty() {
        let mut matched: Vec<&CssRule> = defs
            .css_rules
            .iter()
            .filter(|r| r.selector.matches(el))
            .collect();
        matched.sort_by_key(|r| (r.selector.specificity(), r.order));
        for rule in matched {
            for (k, v) in &rule.decls {
                props.push((k.clone(), v.clone()));
            }
        }
    }
    if let Some(style) = el.attr("style") {
        for decl in style.split(';') {
            if let Some((k, v)) = decl.split_once(':') {
                props.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    props
}

fn parse_gradient_coord(s: &str, object_bbox: bool, viewport_dim: f64, what: &str) -> Result<f64> {
    let t = s.trim();
    if let Some(pct) = t.strip_suffix('%') {
        let v: f64 = pct
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("SVG gradient {what} '{t}'"))?;
        if !v.is_finite() {
            bail!("SVG gradient {what} '{t}' is not finite");
        }
        return Ok(if object_bbox {
            v / 100.0
        } else {
            (v / 100.0) * viewport_dim
        });
    }
    parse_length(t, what)
}

fn parse_stop_offset(s: &str) -> Result<f64> {
    let t = s.trim();
    let v = if let Some(pct) = t.strip_suffix('%') {
        pct.trim()
            .parse::<f64>()
            .map(|n| n / 100.0)
            .map_err(|_| anyhow::anyhow!("SVG stop offset '{t}'"))?
    } else {
        t.parse::<f64>()
            .map_err(|_| anyhow::anyhow!("SVG stop offset '{t}'"))?
    };
    if !v.is_finite() {
        bail!("SVG stop offset '{t}' is not finite");
    }
    Ok(v.clamp(0.0, 1.0))
}

fn href_target_id(el: &XmlElement) -> Option<&str> {
    el.attr("href")
        .or_else(|| el.attr("xlink:href"))
        .and_then(|s| s.trim().strip_prefix('#'))
        .filter(|id| !id.is_empty())
}

fn resolve_linear_gradient(
    id: &str,
    defs: &SvgDefs<'_>,
    current_color: [u8; 3],
) -> Result<LinearGradientPaint> {
    // Walk `href` / `xlink:href` inheritance chain (child first, base last).
    let mut chain: Vec<&XmlElement> = Vec::new();
    let mut cur_id = id;
    for _ in 0..16 {
        let Some(&el) = defs.by_id.get(cur_id) else {
            return unsupported(format!(
                "SVG paint server 'url(#{id})' (gradients / patterns) is not rendered"
            ));
        };
        if el.local() != "linearGradient" {
            return unsupported(format!(
                "SVG paint server 'url(#{id})' (<{}>) is not rendered",
                el.local()
            ));
        }
        if chain.iter().any(|p| std::ptr::eq(*p, el)) {
            return unsupported(format!("SVG linearGradient '#{id}' has a reference cycle"));
        }
        chain.push(el);
        if let Some(next_id) = href_target_id(el) {
            cur_id = next_id;
        } else {
            break;
        }
    }
    let find_attr = |name: &str| -> Option<&str> { chain.iter().find_map(|el| el.attr(name)) };

    let object_bounding_box = match find_attr("gradientUnits").map(str::trim) {
        None | Some("objectBoundingBox") => true,
        Some("userSpaceOnUse") => false,
        Some(other) => {
            return unsupported(format!(
                "SVG linearGradient gradientUnits='{other}' is not rendered"
            ))
        }
    };
    let spread = match find_attr("spreadMethod").map(str::trim) {
        None | Some("pad") => SpreadMethod::Pad,
        Some("repeat") => SpreadMethod::Repeat,
        Some("reflect") => SpreadMethod::Reflect,
        Some(other) => {
            return unsupported(format!(
                "SVG linearGradient spreadMethod='{other}' is not rendered"
            ))
        }
    };
    let transform = match find_attr("gradientTransform") {
        Some(t) => parse_transform(t)?,
        None => Affine::IDENTITY,
    };
    let default_x2 = if object_bounding_box {
        1.0
    } else {
        defs.viewport_w
    };
    let x1 = match find_attr("x1") {
        Some(v) => parse_gradient_coord(v, object_bounding_box, defs.viewport_w, "x1")?,
        None => 0.0,
    };
    let y1 = match find_attr("y1") {
        Some(v) => parse_gradient_coord(v, object_bounding_box, defs.viewport_h, "y1")?,
        None => 0.0,
    };
    let x2 = match find_attr("x2") {
        Some(v) => parse_gradient_coord(v, object_bounding_box, defs.viewport_w, "x2")?,
        None => default_x2,
    };
    let y2 = match find_attr("y2") {
        Some(v) => parse_gradient_coord(v, object_bounding_box, defs.viewport_h, "y2")?,
        None => 0.0,
    };

    // Stops come from the first gradient in the inheritance chain that declares any `<stop>`.
    let stop_owner = chain
        .iter()
        .copied()
        .find(|el| el.children.iter().any(|c| c.local() == "stop"));
    let mut stops = Vec::new();
    if let Some(owner) = stop_owner {
        let mut prev_offset = 0.0f64;
        for child in &owner.children {
            if child.local() != "stop" {
                continue;
            }
            let mut offset = 0.0f64;
            let mut rgb = [0u8, 0, 0];
            let mut stop_op = 1.0f64;
            let mut stop_color_current = current_color;
            for (k, v) in properties_with_css(child, defs) {
                match k.as_str() {
                    "offset" => offset = parse_stop_offset(&v)?,
                    "color" => {
                        if let Some(c) = parse_color(&v)? {
                            stop_color_current = c;
                        }
                    }
                    "stop-color" => {
                        let t = v.trim();
                        if t == "currentColor" {
                            rgb = stop_color_current;
                        } else if let Some(c) = parse_color(t)? {
                            rgb = c;
                        }
                    }
                    "stop-opacity" => stop_op = parse_opacity(&v)?,
                    _ => {}
                }
            }
            offset = offset.max(prev_offset);
            prev_offset = offset;
            stops.push(GradientStop {
                offset,
                rgb,
                opacity: stop_op,
            });
        }
    }

    Ok(LinearGradientPaint {
        x1,
        y1,
        x2,
        y2,
        object_bounding_box,
        transform,
        spread,
        stops,
    })
}

#[derive(Debug, Clone)]
enum SvgDrawOp {
    FillSolid {
        path: Path,
        rule: FillRule,
        rgb: [u8; 3],
        alpha: f64,
    },
    FillLinearGradient {
        local_path: Path,
        ctm: Affine,
        rule: FillRule,
        gradient: LinearGradientPaint,
        alpha: f64,
    },
    Masked {
        content: Vec<SvgDrawOp>,
        mask: Vec<SvgDrawOp>,
        mask_type_alpha: bool,
        opacity: f64,
    },
}

/// A parsed SVG image ready to rasterize at any scale.
#[derive(Debug, Clone)]
pub(crate) struct SvgImage {
    /// Intrinsic size in points.
    pub width: f64,
    pub height: f64,
    /// User space -> points.
    view: Affine,
    /// Ordered draw operations in SVG root user coordinates.
    ops: Vec<SvgDrawOp>,
}

fn view_box_transform(el: &XmlElement, w: f64, h: f64) -> Result<Affine> {
    let Some(vb) = el.attr("viewBox") else {
        return Ok(Affine::IDENTITY);
    };
    let mut sc = NumScanner::new(vb);
    let mut v = Vec::new();
    while !sc.at_end() {
        v.push(sc.number()?);
    }
    if v.len() != 4 || v[2] <= 0.0 || v[3] <= 0.0 {
        bail!("SVG: invalid viewBox '{vb}'");
    }
    let (vx, vy, vw, vh) = (v[0], v[1], v[2], v[3]);
    let par = el
        .attr("preserveAspectRatio")
        .unwrap_or("xMidYMid meet")
        .trim()
        .to_string();
    let mut parts = par.split_whitespace();
    let align = parts.next().unwrap_or("xMidYMid");
    let slice = parts.next() == Some("slice");
    let (sx, sy) = (w / vw, h / vh);
    if align == "none" {
        return Ok(Affine::new(sx, 0.0, 0.0, sy, -vx * sx, -vy * sy));
    }
    let s = if slice { sx.max(sy) } else { sx.min(sy) };
    let (ax, ay) = match align {
        "xMinYMin" => (0.0, 0.0),
        "xMidYMin" => (0.5, 0.0),
        "xMaxYMin" => (1.0, 0.0),
        "xMinYMid" => (0.0, 0.5),
        "xMidYMid" => (0.5, 0.5),
        "xMaxYMid" => (1.0, 0.5),
        "xMinYMax" => (0.0, 1.0),
        "xMidYMax" => (0.5, 1.0),
        "xMaxYMax" => (1.0, 1.0),
        other => bail!("SVG: invalid preserveAspectRatio '{other}'"),
    };
    let tx = (w - vw * s) * ax - vx * s;
    let ty = (h - vh * s) * ay - vy * s;
    Ok(Affine::new(s, 0.0, 0.0, s, tx, ty))
}

const IGNORED_ELEMENTS: &[&str] = &["title", "desc", "metadata", "defs", "style", "mask"];

/// Shape geometry of a leaf element in its own user space.
pub(super) fn shape_path(el: &XmlElement) -> Result<Option<Path>> {
    let num = |name: &str| -> Result<f64> {
        match el.attr(name) {
            Some(v) => parse_length(v, name),
            None => Ok(0.0),
        }
    };
    let mut p = Path::new();
    match el.local() {
        "path" => {
            if let Some(d) = el.attr("d") {
                parse_path_data(d, &mut p)?;
            }
        }
        "rect" => {
            let (x, y, w, h) = (num("x")?, num("y")?, num("width")?, num("height")?);
            let rx = el.attr("rx").map(|v| parse_length(v, "rx")).transpose()?;
            let ry = el.attr("ry").map(|v| parse_length(v, "ry")).transpose()?;
            if rx.or(ry).unwrap_or(0.0) > 0.0 {
                return unsupported(
                    "SVG rounded rectangles (rect rx/ry) are not reproduced; convert them to paths",
                );
            }
            if w > 0.0 && h > 0.0 {
                p.rect(x, y, w, h);
            }
        }
        "circle" => {
            let r = num("r")?;
            if r > 0.0 {
                p.ellipse(num("cx")?, num("cy")?, r, r);
            }
        }
        "ellipse" => {
            let (rx, ry) = (num("rx")?, num("ry")?);
            if rx > 0.0 && ry > 0.0 {
                p.ellipse(num("cx")?, num("cy")?, rx, ry);
            }
        }
        "polygon" | "polyline" => {
            let mut sc = NumScanner::new(el.attr("points").unwrap_or(""));
            let mut first = true;
            while !sc.at_end() {
                let x = sc.number()?;
                let y = sc.number()?;
                if first {
                    p.move_to((x, y));
                    first = false;
                } else {
                    p.line_to((x, y));
                }
            }
            if el.local() == "polygon" {
                p.close();
            }
        }
        "line" => {}
        _ => return Ok(None),
    }
    Ok(Some(p))
}

fn apply_element_props(
    el: &XmlElement,
    parent: &Style,
    defs: &SvgDefs<'_>,
) -> Result<(Style, f64, Affine, bool, Option<String>)> {
    let mut st = parent.clone();
    let mut opacity = 1.0;
    let mut xf = Affine::IDENTITY;
    let mut display_none = false;
    let mut mask_id: Option<String> = None;
    for (k, v) in properties_with_css(el, defs) {
        match k.as_str() {
            "fill" => st.fill = parse_paint(&v)?,
            "fill-opacity" => st.fill_opacity = parse_opacity(&v)?,
            "fill-rule" => {
                st.fill_rule = if v.trim() == "evenodd" {
                    FillRule::EvenOdd
                } else {
                    FillRule::NonZero
                }
            }
            "color" => {
                if let Some(c) = parse_color(&v)? {
                    st.color = c;
                }
            }
            "stroke" => st.stroke = parse_paint(&v)?,
            "stroke-width" => st.stroke_width = parse_length(&v, "stroke-width").unwrap_or(1.0),
            "stroke-opacity" => st.stroke_opacity = parse_opacity(&v)?,
            "opacity" => opacity = parse_opacity(&v)?,
            "display" => display_none = v.trim() == "none",
            "visibility" => st.visible = !matches!(v.trim(), "hidden" | "collapse"),
            "transform" => xf = parse_transform(&v)?,
            "mask" => {
                let t = v.trim();
                if t != "none" && !t.is_empty() {
                    let Some(id) = parse_url_ref(t) else {
                        return unsupported(format!("SVG mask='{t}' is not rendered"));
                    };
                    mask_id = Some(id.to_string());
                } else {
                    mask_id = None;
                }
            }
            "clip-path" | "filter" if v.trim() != "none" => {
                return unsupported(format!("SVG '{k}' is not rendered"));
            }
            _ => {}
        }
    }
    Ok((st, opacity, xf, display_none, mask_id))
}

fn resolve_ancestor_style_and_ctm(el: &XmlElement, defs: &SvgDefs<'_>) -> Result<(Style, Affine)> {
    let mut st = Style::default();
    let mut ctm = Affine::IDENTITY;
    if let Some(chain) = defs.ancestors.get(&(el as *const XmlElement)) {
        for anc in chain {
            let (next_st, _, xf, _, _) = apply_element_props(anc, &st, defs)?;
            st = next_st;
            ctm = ctm.after(&xf);
        }
    }
    Ok((st, ctm))
}

#[allow(clippy::too_many_arguments)]
fn collect_draws(
    el: &XmlElement,
    parent: &Style,
    ctm: &Affine,
    group_opacity: f64,
    defs: &SvgDefs<'_>,
    use_depth: usize,
    ignore_self_mask: bool,
    draws: &mut Vec<SvgDrawOp>,
) -> Result<()> {
    let local = el.local();
    if el.name.contains(':') && !el.name.starts_with("svg:") {
        return Ok(()); // foreign namespace (editor metadata)
    }
    if IGNORED_ELEMENTS.contains(&local) {
        return Ok(());
    }
    let (st, opacity, xf, display_none, mask_id) = apply_element_props(el, parent, defs)?;
    if display_none {
        return Ok(());
    }

    if !ignore_self_mask && let Some(mid) = mask_id {
        if use_depth >= 16 {
            return unsupported("SVG <mask> recursion depth exceeded");
        }
        let Some(&mask_el) = defs.by_id.get(mid.as_str()) else {
            return unsupported(format!("SVG mask 'url(#{mid})' target not found"));
        };
        if mask_el.local() != "mask" {
            return unsupported(format!(
                "SVG mask 'url(#{mid})' targets <{}>, not <mask>",
                mask_el.local()
            ));
        }
        if let Some(mcu) = mask_el.attr("maskContentUnits").map(str::trim)
            && mcu != "userSpaceOnUse"
        {
            return unsupported(format!(
                "SVG <mask maskContentUnits='{mcu}'> is not rendered"
            ));
        }
        if mask_el.attr("x").is_some()
            || mask_el.attr("y").is_some()
            || mask_el.attr("width").is_some()
            || mask_el.attr("height").is_some()
        {
            return unsupported(
                "SVG <mask> explicit clip bounds (x/y/width/height) are not rendered",
            );
        }
        let mask_type_alpha = properties_with_css(mask_el, defs)
            .iter()
            .rev()
            .find(|(k, _)| k == "mask-type")
            .is_some_and(|(_, v)| v.trim().eq_ignore_ascii_case("alpha"));

        let (anc_st, anc_ctm) = resolve_ancestor_style_and_ctm(mask_el, defs)?;
        let (mask_st, mask_op, mask_xf, mask_disp, _) =
            apply_element_props(mask_el, &anc_st, defs)?;
        let mut mask_draws = Vec::new();
        if !mask_disp {
            let m_ctm = anc_ctm.after(&mask_xf);
            for mc in &mask_el.children {
                collect_draws(
                    mc,
                    &mask_st,
                    &m_ctm,
                    mask_op,
                    defs,
                    use_depth + 1,
                    false,
                    &mut mask_draws,
                )?;
            }
        }
        let mut content_draws = Vec::new();
        collect_draws(
            el,
            parent,
            ctm,
            1.0,
            defs,
            use_depth + 1,
            true,
            &mut content_draws,
        )?;
        draws.push(SvgDrawOp::Masked {
            content: content_draws,
            mask: mask_draws,
            mask_type_alpha,
            opacity: group_opacity * opacity,
        });
        return Ok(());
    }

    let ctm = ctm.after(&xf);
    let eff_opacity = if ignore_self_mask { 1.0 } else { opacity };
    match local {
        "svg" | "g" | "a" | "switch" => {
            let mut renderable = 0usize;
            el.walk(&mut |e| {
                if matches!(
                    e.local(),
                    "path"
                        | "rect"
                        | "circle"
                        | "ellipse"
                        | "polygon"
                        | "polyline"
                        | "line"
                        | "use"
                ) {
                    renderable += 1;
                }
            });
            if eff_opacity < 1.0 && renderable > 1 {
                return unsupported("SVG group opacity over several shapes (needs a transparency layer) is not reproduced");
            }
            for c in &el.children {
                if c.local() == "svg" {
                    return unsupported("nested <svg> elements are not reproduced");
                }
                collect_draws(
                    c,
                    &st,
                    &ctm,
                    group_opacity * eff_opacity,
                    defs,
                    use_depth,
                    false,
                    draws,
                )?;
            }
            Ok(())
        }
        "use" => {
            if use_depth >= 16 {
                return unsupported("SVG <use> recursion depth exceeded");
            }
            let Some(ref_id) = href_target_id(el) else {
                return unsupported("SVG <use> without internal #id reference is not rendered");
            };
            let Some(&target) = defs.by_id.get(ref_id) else {
                return unsupported(format!("SVG <use href='#{ref_id}'> target not found"));
            };
            if matches!(target.local(), "svg" | "symbol" | "mask") {
                return unsupported(format!(
                    "SVG <use> targeting <{}> is not rendered",
                    target.local()
                ));
            }
            let ux = el
                .attr("x")
                .map(|v| parse_length(v, "x"))
                .transpose()?
                .unwrap_or(0.0);
            let uy = el
                .attr("y")
                .map(|v| parse_length(v, "y"))
                .transpose()?
                .unwrap_or(0.0);
            let use_ctm = ctm.after(&Affine::translate(ux, uy));
            collect_draws(
                target,
                &st,
                &use_ctm,
                group_opacity * eff_opacity,
                defs,
                use_depth + 1,
                false,
                draws,
            )
        }
        "path" | "rect" | "circle" | "ellipse" | "polygon" | "polyline" | "line" => {
            let stroked = !matches!(st.stroke, Paint::None)
                && st.stroke_width > 0.0
                && st.stroke_opacity > 0.0;
            if stroked && st.visible {
                return unsupported("SVG strokes are not reproduced; outline them (Object > Outline Stroke) before export");
            }
            let Some(path) = shape_path(el)? else {
                return Ok(());
            };
            if !st.visible || path.is_empty() {
                return Ok(());
            }
            let alpha = st.fill_opacity * eff_opacity * group_opacity;
            if alpha <= 0.0 {
                return Ok(());
            }
            match &st.fill {
                Paint::None => Ok(()),
                Paint::Color(c) => {
                    draws.push(SvgDrawOp::FillSolid {
                        path: path.transformed(&ctm),
                        rule: st.fill_rule,
                        rgb: *c,
                        alpha,
                    });
                    Ok(())
                }
                Paint::CurrentColor => {
                    draws.push(SvgDrawOp::FillSolid {
                        path: path.transformed(&ctm),
                        rule: st.fill_rule,
                        rgb: st.color,
                        alpha,
                    });
                    Ok(())
                }
                Paint::Url(id) => {
                    let grad = resolve_linear_gradient(id, defs, st.color)?;
                    if !grad.stops.is_empty() {
                        draws.push(SvgDrawOp::FillLinearGradient {
                            local_path: path,
                            ctm,
                            rule: st.fill_rule,
                            gradient: grad,
                            alpha,
                        });
                    }
                    Ok(())
                }
            }
        }
        "linearGradient" => Ok(()),
        "image" | "text" | "tspan" | "textPath" | "radialGradient" | "pattern" | "clipPath"
        | "filter" | "symbol" | "marker" | "foreignObject" => {
            unsupported(format!("SVG <{local}> is not rendered"))
        }
        _ => Ok(()),
    }
}

fn render_svg_ops(ops: &[SvgDrawOp], dev: &Affine, canvas: &mut Canvas) {
    let (w, h) = (canvas.w, canvas.h);
    for op in ops {
        match op {
            SvgDrawOp::FillSolid {
                path,
                rule,
                rgb,
                alpha,
            } => {
                let mask = fill_mask(&path.transformed(dev), w, h, *rule);
                canvas.fill(&mask, *rgb, *alpha);
            }
            SvgDrawOp::FillLinearGradient {
                local_path,
                ctm,
                rule,
                gradient,
                alpha,
            } => {
                let user_to_dev = dev.after(ctm);
                let mask = fill_mask(&local_path.transformed(&user_to_dev), w, h, *rule);
                let grad_to_dev = if gradient.object_bounding_box {
                    let Some((x0, y0, x1, y1)) = local_path.tight_bounds() else {
                        continue;
                    };
                    let (bw, bh) = (x1 - x0, y1 - y0);
                    if !(bw > 0.0 && bh > 0.0) {
                        continue;
                    }
                    let bbox_xf = Affine::new(bw, 0.0, 0.0, bh, x0, y0);
                    user_to_dev.after(&bbox_xf).after(&gradient.transform)
                } else {
                    user_to_dev.after(&gradient.transform)
                };
                canvas.fill_linear_gradient(&mask, gradient, &grad_to_dev, *alpha);
            }
            SvgDrawOp::Masked {
                content,
                mask,
                mask_type_alpha,
                opacity,
            } => {
                let mut mask_canvas = Canvas::new(w, h);
                render_svg_ops(mask, dev, &mut mask_canvas);
                let mut content_canvas = Canvas::new(w, h);
                render_svg_ops(content, dev, &mut content_canvas);
                canvas.composite_masked(&content_canvas, &mask_canvas, *mask_type_alpha, *opacity);
            }
        }
    }
}

impl SvgImage {
    pub fn parse(bytes: &[u8]) -> Result<SvgImage> {
        let root = parse_xml(bytes)?;
        if root.local() != "svg" {
            bail!("not an SVG document (root element <{}>)", root.name);
        }
        let vb = root.attr("viewBox").map(|vb| -> Result<(f64, f64)> {
            let mut sc = NumScanner::new(vb);
            let mut v = Vec::new();
            while !sc.at_end() {
                v.push(sc.number()?);
            }
            if v.len() != 4 {
                bail!("SVG: invalid viewBox '{vb}'");
            }
            Ok((v[2], v[3]))
        });
        let vb = vb.transpose()?;
        let dim = |name: &str, fallback: Option<f64>| -> Result<f64> {
            match root.attr(name) {
                Some(v) if v.trim().ends_with('%') => match fallback {
                    Some(f) if v.trim() == "100%" => Ok(f),
                    _ => unsupported(format!("SVG {name}='{v}' (relative size)")),
                },
                Some(v) => parse_length(v, name),
                None => {
                    fallback.ok_or_else(|| anyhow::anyhow!("SVG has neither {name} nor viewBox"))
                }
            }
        };
        let width = dim("width", vb.map(|v| v.0))?;
        let height = dim("height", vb.map(|v| v.1))?;
        if !(width > 0.0 && height > 0.0 && width <= 16_384.0 && height <= 16_384.0) {
            bail!("SVG size {width}x{height} is out of range");
        }
        let view = view_box_transform(&root, width, height)?;
        let (vp_w, vp_h) = vb.unwrap_or((width, height));
        let defs = SvgDefs::collect(&root, vp_w, vp_h)?;
        let mut ops = Vec::new();
        collect_draws(
            &root,
            &Style::default(),
            &Affine::IDENTITY,
            1.0,
            &defs,
            0,
            false,
            &mut ops,
        )?;
        Ok(SvgImage {
            width,
            height,
            view,
            ops,
        })
    }

    /// Pixel size at `scale` (`actool` rounds up).
    pub fn pixel_size(&self, scale: f64) -> (usize, usize) {
        (ceil_px(self.width * scale), ceil_px(self.height * scale))
    }

    pub fn render(&self, scale: f64) -> Canvas {
        let (w, h) = self.pixel_size(scale);
        let mut canvas = Canvas::new(w, h);
        // CoreGraphics draws with a y-up origin, so a fractional height leaves the spare
        // partial row at the top of the bitmap.
        let dy = h as f64 - self.height * scale;
        let dev = Affine::new(scale, 0.0, 0.0, scale, 0.0, dy).after(&self.view);
        render_svg_ops(&self.ops, &dev, &mut canvas);
        canvas
    }
}

/// `ceil` that ignores floating-point noise just above an integer.
pub(crate) fn ceil_px(v: f64) -> usize {
    let r = v.round();
    if (v - r).abs() < 1e-6 {
        r.max(1.0) as usize
    } else {
        v.ceil().max(1.0) as usize
    }
}
