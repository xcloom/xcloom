//! Safe XML / SVG handling for asset catalogs:
//! - a minimal XML parser that accepts a `<!DOCTYPE>` declaration but never loads external
//!   entities and never expands entities (any `<!ENTITY>` declaration or reference to an
//!   undeclared entity is rejected),
//! - an SVG renderer for the subset `actool` users ship as vector images (filled shapes, paths,
//!   transforms, solid colors, opacity); anything else is reported as unsupported,
//! - SF Symbol template normalization (glyph metrics + the standalone glyph SVG `actool` stores).

use crate::raster::{
    fill_mask, Affine, Canvas, FillRule, GradientStop, LinearGradientPaint, Path, SpreadMethod,
};
use anyhow::{bail, Result};
use std::collections::HashMap;
use std::fmt;

/// A feature the pure-Rust compiler cannot reproduce faithfully. Reported as
/// `XCLOOM-CAR-UNSUPPORTED` by the compiler instead of producing a different image.
#[derive(Debug, Clone)]
pub(crate) struct Unsupported(pub String);

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unsupported {}

pub(crate) fn unsupported<T>(msg: impl Into<String>) -> Result<T> {
    Err(Unsupported(msg.into()).into())
}

// ---------------------------------------------------------------------------------------------
// XML
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub(crate) struct XmlElement {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<XmlElement>,
    pub text: String,
}

impl XmlElement {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Local element name (`svg:path` -> `path`).
    pub fn local(&self) -> &str {
        self.name.rsplit(':').next().unwrap_or(&self.name)
    }

    pub fn walk<'a>(&'a self, f: &mut dyn FnMut(&'a XmlElement)) {
        f(self);
        for c in &self.children {
            c.walk(f);
        }
    }
}

const MAX_XML_DEPTH: usize = 256;
const MAX_XML_NODES: usize = 200_000;

struct XmlParser<'a> {
    s: &'a str,
    b: &'a [u8],
    pos: usize,
    nodes: usize,
}

fn decode_entities(raw: &str) -> Result<String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(end) = after.find(';') else {
            bail!("malformed XML: '&' without a terminating ';'");
        };
        let name = &after[..end];
        match name {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "amp" => out.push('&'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            n if n.starts_with("#x") || n.starts_with("#X") => {
                let v = u32::from_str_radix(&n[2..], 16)
                    .map_err(|_| anyhow::anyhow!("malformed character reference &{n};"))?;
                out.push(char::from_u32(v).ok_or_else(|| anyhow::anyhow!("invalid character reference &{n};"))?);
            }
            n if n.starts_with('#') => {
                let v: u32 = n[1..]
                    .parse()
                    .map_err(|_| anyhow::anyhow!("malformed character reference &{n};"))?;
                out.push(char::from_u32(v).ok_or_else(|| anyhow::anyhow!("invalid character reference &{n};"))?);
            }
            n => {
                return unsupported(format!(
                    "XML references entity &{n}; which is never expanded (only the five predefined XML entities and character references are allowed)"
                ))
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

impl<'a> XmlParser<'a> {
    fn starts(&self, p: &str) -> bool {
        self.s[self.pos..].starts_with(p)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.b.len() && self.b[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn skip_until(&mut self, end: &str) -> Result<()> {
        match self.s[self.pos..].find(end) {
            Some(i) => {
                self.pos += i + end.len();
                Ok(())
            }
            None => bail!("malformed XML: missing '{end}'"),
        }
    }

    /// `<!DOCTYPE ...>`: external identifiers are skipped (never fetched); an internal subset is
    /// allowed only when it declares no entities.
    fn skip_doctype(&mut self) -> Result<()> {
        self.pos += "<!DOCTYPE".len();
        loop {
            let Some(&c) = self.b.get(self.pos) else {
                bail!("malformed XML: unterminated <!DOCTYPE");
            };
            match c {
                b'"' | b'\'' => {
                    let q = c as char;
                    self.pos += 1;
                    let Some(i) = self.s[self.pos..].find(q) else {
                        bail!("malformed XML: unterminated literal in <!DOCTYPE");
                    };
                    self.pos += i + 1;
                }
                b'[' => {
                    self.pos += 1;
                    loop {
                        self.skip_ws();
                        if self.starts("]") {
                            self.pos += 1;
                            break;
                        }
                        if self.starts("<!--") {
                            self.skip_until("-->")?;
                        } else if self.starts("<?") {
                            self.skip_until("?>")?;
                        } else if self.s[self.pos..].len() >= 8
                            && self.s[self.pos..self.pos + 8].eq_ignore_ascii_case("<!ENTITY")
                        {
                            return unsupported("SVG declares an XML entity (<!ENTITY>); entity declarations are rejected (XML bomb / XXE guard)");
                        } else if self.starts("<!") {
                            // ELEMENT / ATTLIST / NOTATION: skip, honouring quoted literals.
                            self.pos += 2;
                            loop {
                                let Some(&d) = self.b.get(self.pos) else {
                                    bail!("malformed XML: unterminated markup declaration");
                                };
                                if d == b'"' || d == b'\'' {
                                    let q = d as char;
                                    self.pos += 1;
                                    let Some(i) = self.s[self.pos..].find(q) else {
                                        bail!("malformed XML: unterminated literal");
                                    };
                                    self.pos += i + 1;
                                } else if d == b'>' {
                                    self.pos += 1;
                                    break;
                                } else {
                                    self.pos += 1;
                                }
                            }
                        } else if self.starts("%") {
                            bail!("SVG uses a parameter entity in its DOCTYPE; rejected (XML bomb / XXE guard)");
                        } else {
                            bail!("malformed XML: unexpected content in DOCTYPE internal subset");
                        }
                    }
                }
                b'>' => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => self.pos += 1,
            }
        }
    }

    fn name(&mut self) -> Result<String> {
        let start = self.pos;
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if c.is_ascii_whitespace() || c == b'>' || c == b'/' || c == b'=' {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            bail!("malformed XML: expected a name");
        }
        Ok(self.s[start..self.pos].to_string())
    }

    fn element(&mut self, depth: usize) -> Result<XmlElement> {
        if depth > MAX_XML_DEPTH {
            bail!("XML nesting deeper than {MAX_XML_DEPTH} levels");
        }
        self.nodes += 1;
        if self.nodes > MAX_XML_NODES {
            bail!("XML has more than {MAX_XML_NODES} elements");
        }
        self.pos += 1; // '<'
        let name = self.name()?;
        let mut el = XmlElement {
            name,
            ..Default::default()
        };
        loop {
            self.skip_ws();
            if self.starts("/>") {
                self.pos += 2;
                return Ok(el);
            }
            if self.starts(">") {
                self.pos += 1;
                break;
            }
            let an = self.name()?;
            self.skip_ws();
            if !self.starts("=") {
                bail!("malformed XML: attribute '{an}' without a value");
            }
            self.pos += 1;
            self.skip_ws();
            let Some(&q) = self.b.get(self.pos) else {
                bail!("malformed XML: truncated attribute");
            };
            if q != b'"' && q != b'\'' {
                bail!("malformed XML: unquoted attribute '{an}'");
            }
            self.pos += 1;
            let Some(i) = self.s[self.pos..].find(q as char) else {
                bail!("malformed XML: unterminated attribute '{an}'");
            };
            let raw = &self.s[self.pos..self.pos + i];
            if raw.contains('<') {
                bail!("malformed XML: '<' in attribute value");
            }
            el.attrs.push((an, decode_entities(raw)?));
            self.pos += i + 1;
        }
        // content
        loop {
            if self.pos >= self.b.len() {
                bail!("malformed XML: element <{}> is not closed", el.name);
            }
            if self.starts("</") {
                self.pos += 2;
                let end = self.name()?;
                self.skip_ws();
                if !self.starts(">") {
                    bail!("malformed XML: bad end tag </{end}");
                }
                self.pos += 1;
                if end != el.name {
                    bail!("malformed XML: </{end}> closes <{}>", el.name);
                }
                return Ok(el);
            } else if self.starts("<!--") {
                self.skip_until("-->")?;
            } else if self.starts("<![CDATA[") {
                self.pos += 9;
                let Some(i) = self.s[self.pos..].find("]]>") else {
                    bail!("malformed XML: unterminated CDATA");
                };
                el.text.push_str(&self.s[self.pos..self.pos + i]);
                self.pos += i + 3;
            } else if self.starts("<?") {
                self.skip_until("?>")?;
            } else if self.starts("<!") {
                bail!("malformed XML: markup declaration inside an element");
            } else if self.starts("<") {
                let child = self.element(depth + 1)?;
                el.children.push(child);
            } else {
                let i = self.s[self.pos..]
                    .find('<')
                    .unwrap_or(self.s.len() - self.pos);
                let raw = &self.s[self.pos..self.pos + i];
                el.text.push_str(&decode_entities(raw)?);
                self.pos += i;
            }
        }
    }
}

/// Parse an XML document; returns the root element.
pub(crate) fn parse_xml(bytes: &[u8]) -> Result<XmlElement> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let s = std::str::from_utf8(bytes).map_err(|_| anyhow::anyhow!("SVG is not UTF-8 text"))?;
    let mut p = XmlParser {
        s,
        b: s.as_bytes(),
        pos: 0,
        nodes: 0,
    };
    loop {
        p.skip_ws();
        if p.pos >= p.b.len() {
            bail!("malformed XML: no root element");
        }
        if p.starts("<?") {
            p.skip_until("?>")?;
        } else if p.starts("<!--") {
            p.skip_until("-->")?;
        } else if p.starts("<!DOCTYPE") {
            p.skip_doctype()?;
        } else if p.starts("<!") {
            bail!("SVG contains an unexpected markup declaration before the root element");
        } else if p.starts("<") {
            let root = p.element(0)?;
            // Trailing misc
            loop {
                p.skip_ws();
                if p.pos >= p.b.len() {
                    return Ok(root);
                }
                if p.starts("<!--") {
                    p.skip_until("-->")?;
                } else if p.starts("<?") {
                    p.skip_until("?>")?;
                } else {
                    bail!("malformed XML: content after the root element");
                }
            }
        } else {
            bail!("malformed XML: text before the root element");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Numbers, path data, transforms, colors
// ---------------------------------------------------------------------------------------------

struct NumScanner<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> NumScanner<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            b: s.as_bytes(),
            pos: 0,
        }
    }

    fn skip_sep(&mut self) {
        while self.pos < self.b.len()
            && (self.b[self.pos].is_ascii_whitespace() || self.b[self.pos] == b',')
        {
            self.pos += 1;
        }
    }

    fn at_end(&mut self) -> bool {
        self.skip_sep();
        self.pos >= self.b.len()
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_sep();
        self.b.get(self.pos).copied()
    }

    fn number(&mut self) -> Result<f64> {
        self.skip_sep();
        let start = self.pos;
        let b = self.b;
        let mut i = self.pos;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let mut digits = 0;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
            digits += 1;
        }
        if i < b.len() && b[i] == b'.' {
            i += 1;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
                digits += 1;
            }
        }
        if digits == 0 {
            bail!("SVG: expected a number");
        }
        if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
            let mut j = i + 1;
            if j < b.len() && (b[j] == b'+' || b[j] == b'-') {
                j += 1;
            }
            if j < b.len() && b[j].is_ascii_digit() {
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                i = j;
            }
        }
        self.pos = i;
        let s = std::str::from_utf8(&b[start..i]).unwrap_or("");
        let v: f64 = s
            .parse()
            .map_err(|_| anyhow::anyhow!("SVG: bad number '{s}'"))?;
        if !v.is_finite() || v.abs() > 1e9 {
            bail!("SVG coordinate '{s}' is non-finite or out of range");
        }
        Ok(v)
    }

    fn flag(&mut self) -> Result<bool> {
        self.skip_sep();
        match self.b.get(self.pos) {
            Some(b'0') => {
                self.pos += 1;
                Ok(false)
            }
            Some(b'1') => {
                self.pos += 1;
                Ok(true)
            }
            _ => bail!("SVG: bad arc flag"),
        }
    }
}

/// Append SVG path data (`d`) to `path` (user space).
pub(crate) fn parse_path_data(d: &str, path: &mut Path) -> Result<()> {
    let mut sc = NumScanner::new(d);
    let mut cmd: u8 = 0;
    let mut cur = (0.0f64, 0.0f64);
    let mut start = (0.0f64, 0.0f64);
    let mut last_c2: Option<(f64, f64)> = None; // reflected control for S
    let mut last_q: Option<(f64, f64)> = None; // reflected control for T
    let mut count = 0usize;
    while !sc.at_end() {
        count += 1;
        if count > 2_000_000 {
            bail!("SVG path data too long");
        }
        let c = sc.peek().unwrap_or(0);
        if c.is_ascii_alphabetic() {
            sc.pos += 1;
            cmd = c;
            if cmd == b'Z' || cmd == b'z' {
                path.close();
                cur = start;
                last_c2 = None;
                last_q = None;
                continue;
            }
        } else if cmd == 0 {
            bail!("SVG path data must start with a command");
        }
        let rel = cmd.is_ascii_lowercase();
        let base = if rel { cur } else { (0.0, 0.0) };
        let pt = |sc: &mut NumScanner, base: (f64, f64)| -> Result<(f64, f64)> {
            let x = sc.number()?;
            let y = sc.number()?;
            Ok((base.0 + x, base.1 + y))
        };
        match cmd.to_ascii_uppercase() {
            b'M' => {
                let p = pt(&mut sc, base)?;
                path.move_to(p);
                cur = p;
                start = p;
                cmd = if rel { b'l' } else { b'L' };
                last_c2 = None;
                last_q = None;
            }
            b'L' => {
                let p = pt(&mut sc, base)?;
                path.line_to(p);
                cur = p;
                last_c2 = None;
                last_q = None;
            }
            b'H' => {
                let x = sc.number()? + if rel { cur.0 } else { 0.0 };
                cur = (x, cur.1);
                path.line_to(cur);
                last_c2 = None;
                last_q = None;
            }
            b'V' => {
                let y = sc.number()? + if rel { cur.1 } else { 0.0 };
                cur = (cur.0, y);
                path.line_to(cur);
                last_c2 = None;
                last_q = None;
            }
            b'C' => {
                let c1 = pt(&mut sc, base)?;
                let c2 = pt(&mut sc, base)?;
                let p = pt(&mut sc, base)?;
                path.cubic_to(c1, c2, p);
                cur = p;
                last_c2 = Some(c2);
                last_q = None;
            }
            b'S' => {
                let c1 = match last_c2 {
                    Some(c) => (2.0 * cur.0 - c.0, 2.0 * cur.1 - c.1),
                    None => cur,
                };
                let c2 = pt(&mut sc, base)?;
                let p = pt(&mut sc, base)?;
                path.cubic_to(c1, c2, p);
                cur = p;
                last_c2 = Some(c2);
                last_q = None;
            }
            b'Q' => {
                let q = pt(&mut sc, base)?;
                let p = pt(&mut sc, base)?;
                path.quad_to(q, p);
                cur = p;
                last_q = Some(q);
                last_c2 = None;
            }
            b'T' => {
                let q = match last_q {
                    Some(c) => (2.0 * cur.0 - c.0, 2.0 * cur.1 - c.1),
                    None => cur,
                };
                let p = pt(&mut sc, base)?;
                path.quad_to(q, p);
                cur = p;
                last_q = Some(q);
                last_c2 = None;
            }
            b'A' => {
                let rx = sc.number()?;
                let ry = sc.number()?;
                let rot = sc.number()?;
                let large = sc.flag()?;
                let sweep = sc.flag()?;
                let p = pt(&mut sc, base)?;
                arc_to(path, cur, rx, ry, rot, large, sweep, p);
                cur = p;
                last_c2 = None;
                last_q = None;
            }
            other => bail!("SVG path: unknown command '{}'", other as char),
        }
    }
    Ok(())
}

/// SVG elliptical arc (endpoint parameterisation) as cubic segments of at most 90 degrees.
#[allow(clippy::too_many_arguments)]
fn arc_to(
    path: &mut Path,
    p0: (f64, f64),
    rx: f64,
    ry: f64,
    rot_deg: f64,
    large: bool,
    sweep: bool,
    p1: (f64, f64),
) {
    let (mut rx, mut ry) = (rx.abs(), ry.abs());
    if rx == 0.0 || ry == 0.0 || (p0.0 == p1.0 && p0.1 == p1.1) {
        path.line_to(p1);
        return;
    }
    let phi = rot_deg.to_radians();
    let (sinp, cosp) = phi.sin_cos();
    let dx = (p0.0 - p1.0) / 2.0;
    let dy = (p0.1 - p1.1) / 2.0;
    let x1p = cosp * dx + sinp * dy;
    let y1p = -sinp * dx + cosp * dy;
    let lam = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry);
    if lam > 1.0 {
        let s = lam.sqrt();
        rx *= s;
        ry *= s;
    }
    let num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p;
    let den = rx * rx * y1p * y1p + ry * ry * x1p * x1p;
    let mut coef = if den > 0.0 {
        (num / den).max(0.0).sqrt()
    } else {
        0.0
    };
    if large == sweep {
        coef = -coef;
    }
    let cxp = coef * rx * y1p / ry;
    let cyp = -coef * ry * x1p / rx;
    let cx = cosp * cxp - sinp * cyp + (p0.0 + p1.0) / 2.0;
    let cy = sinp * cxp + cosp * cyp + (p0.1 + p1.1) / 2.0;
    let ang = |ux: f64, uy: f64, vx: f64, vy: f64| -> f64 {
        let dot = ux * vx + uy * vy;
        let len = (ux * ux + uy * uy).sqrt() * (vx * vx + vy * vy).sqrt();
        let mut a = (dot / len).clamp(-1.0, 1.0).acos();
        if ux * vy - uy * vx < 0.0 {
            a = -a;
        }
        a
    };
    let theta1 = ang(1.0, 0.0, (x1p - cxp) / rx, (y1p - cyp) / ry);
    let mut dtheta = ang(
        (x1p - cxp) / rx,
        (y1p - cyp) / ry,
        (-x1p - cxp) / rx,
        (-y1p - cyp) / ry,
    );
    if !sweep && dtheta > 0.0 {
        dtheta -= std::f64::consts::TAU;
    } else if sweep && dtheta < 0.0 {
        dtheta += std::f64::consts::TAU;
    }
    let n = (dtheta.abs() / std::f64::consts::FRAC_PI_2).ceil().max(1.0) as usize;
    let delta = dtheta / n as f64;
    let t = 4.0 / 3.0 * (delta / 4.0).tan();
    let mut th = theta1;
    let map = |x: f64, y: f64| {
        (
            cosp * rx * x - sinp * ry * y + cx,
            sinp * rx * x + cosp * ry * y + cy,
        )
    };
    for i in 0..n {
        let (s1, c1) = th.sin_cos();
        let th2 = th + delta;
        let (s2, c2) = th2.sin_cos();
        let cp1 = map(c1 - t * s1, s1 + t * c1);
        let cp2 = map(c2 + t * s2, s2 - t * c2);
        let end = if i + 1 == n { p1 } else { map(c2, s2) };
        path.cubic_to(cp1, cp2, end);
        th = th2;
    }
}

/// Parse an SVG `transform` list into one matrix.
pub(crate) fn parse_transform(s: &str) -> Result<Affine> {
    let mut m = Affine::IDENTITY;
    let mut rest = s.trim();
    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if rest.is_empty() {
            break;
        }
        let Some(open) = rest.find('(') else {
            bail!("SVG: malformed transform '{s}'");
        };
        let Some(close) = rest.find(')') else {
            bail!("SVG: malformed transform '{s}'");
        };
        let name = rest[..open].trim();
        let mut sc = NumScanner::new(&rest[open + 1..close]);
        let mut v = Vec::new();
        while !sc.at_end() {
            v.push(sc.number()?);
            if v.len() > 6 {
                bail!("SVG: too many transform arguments in '{s}'");
            }
        }
        let t = match (name, v.len()) {
            ("matrix", 6) => Affine::new(v[0], v[1], v[2], v[3], v[4], v[5]),
            ("translate", 1) => Affine::translate(v[0], 0.0),
            ("translate", 2) => Affine::translate(v[0], v[1]),
            ("scale", 1) => Affine::scale(v[0], v[0]),
            ("scale", 2) => Affine::scale(v[0], v[1]),
            ("rotate", 1) | ("rotate", 3) => {
                let (sn, cs) = v[0].to_radians().sin_cos();
                let r = Affine::new(cs, sn, -sn, cs, 0.0, 0.0);
                if v.len() == 3 {
                    Affine::translate(v[1], v[2])
                        .after(&r)
                        .after(&Affine::translate(-v[1], -v[2]))
                } else {
                    r
                }
            }
            ("skewX", 1) => Affine::new(1.0, 0.0, v[0].to_radians().tan(), 1.0, 0.0, 0.0),
            ("skewY", 1) => Affine::new(1.0, v[0].to_radians().tan(), 0.0, 1.0, 0.0, 0.0),
            _ => bail!(
                "SVG: unsupported transform '{name}' with {} arguments",
                v.len()
            ),
        };
        m = m.after(&t);
        rest = &rest[close + 1..];
    }
    if !m.is_finite() {
        bail!("SVG: non-finite transform '{s}'");
    }
    Ok(m)
}

const NAMED_COLORS: &[(&str, [u8; 3])] = &[
    ("black", [0, 0, 0]),
    ("silver", [192, 192, 192]),
    ("gray", [128, 128, 128]),
    ("grey", [128, 128, 128]),
    ("white", [255, 255, 255]),
    ("maroon", [128, 0, 0]),
    ("red", [255, 0, 0]),
    ("purple", [128, 0, 128]),
    ("fuchsia", [255, 0, 255]),
    ("magenta", [255, 0, 255]),
    ("green", [0, 128, 0]),
    ("lime", [0, 255, 0]),
    ("olive", [128, 128, 0]),
    ("yellow", [255, 255, 0]),
    ("navy", [0, 0, 128]),
    ("blue", [0, 0, 255]),
    ("teal", [0, 128, 128]),
    ("aqua", [0, 255, 255]),
    ("cyan", [0, 255, 255]),
    ("orange", [255, 165, 0]),
    ("darkgray", [169, 169, 169]),
    ("darkgrey", [169, 169, 169]),
    ("lightgray", [211, 211, 211]),
    ("lightgrey", [211, 211, 211]),
    ("dimgray", [105, 105, 105]),
    ("dimgrey", [105, 105, 105]),
    ("gold", [255, 215, 0]),
    ("pink", [255, 192, 203]),
    ("brown", [165, 42, 42]),
    ("darkred", [139, 0, 0]),
    ("darkgreen", [0, 100, 0]),
    ("darkblue", [0, 0, 139]),
    ("indigo", [75, 0, 130]),
    ("violet", [238, 130, 238]),
    ("crimson", [220, 20, 60]),
    ("coral", [255, 127, 80]),
    ("tomato", [255, 99, 71]),
    ("salmon", [250, 128, 114]),
    ("skyblue", [135, 206, 235]),
    ("steelblue", [70, 130, 180]),
    ("royalblue", [65, 105, 225]),
    ("dodgerblue", [30, 144, 255]),
    ("turquoise", [64, 224, 208]),
    ("khaki", [240, 230, 140]),
    ("beige", [245, 245, 220]),
    ("ivory", [255, 255, 240]),
    ("tan", [210, 180, 140]),
    ("chocolate", [210, 105, 30]),
    ("firebrick", [178, 34, 34]),
    ("forestgreen", [34, 139, 34]),
    ("seagreen", [46, 139, 87]),
    ("limegreen", [50, 205, 50]),
    ("slategray", [112, 128, 144]),
    ("slategrey", [112, 128, 144]),
    ("whitesmoke", [245, 245, 245]),
    ("gainsboro", [220, 220, 220]),
];

#[derive(Debug, Clone, PartialEq)]
enum Paint {
    None,
    Color([u8; 3]),
    CurrentColor,
    Url(String),
}

fn parse_color(s: &str) -> Result<Option<[u8; 3]>> {
    let t = s.trim();
    let lower = t.to_ascii_lowercase();
    if let Some(hex) = t.strip_prefix('#') {
        let v: Vec<u8> = hex.bytes().collect();
        let h = |c: u8| -> Option<u8> { (c as char).to_digit(16).map(|d| d as u8) };
        return Ok(match v.len() {
            3 => {
                let (Some(r), Some(g), Some(b)) = (h(v[0]), h(v[1]), h(v[2])) else {
                    bail!("SVG: bad color '{t}'");
                };
                Some([r * 17, g * 17, b * 17])
            }
            6 => {
                let p = |i: usize| -> Option<u8> { Some(h(v[i])? * 16 + h(v[i + 1])?) };
                let (Some(r), Some(g), Some(b)) = (p(0), p(2), p(4)) else {
                    bail!("SVG: bad color '{t}'");
                };
                Some([r, g, b])
            }
            _ => {
                return unsupported(format!(
                    "SVG color '{t}' (only #rgb / #rrggbb / rgb() / basic names are reproduced)"
                ))
            }
        });
    }
    if let Some(inner) = lower.strip_prefix("rgb(").and_then(|r| r.strip_suffix(')')) {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 3 {
            return unsupported(format!("SVG color '{t}'"));
        }
        let mut out = [0u8; 3];
        for (i, p) in parts.iter().enumerate() {
            let v = if let Some(pc) = p.strip_suffix('%') {
                let f: f64 = pc
                    .trim()
                    .parse()
                    .map_err(|_| anyhow::anyhow!("SVG: bad color '{t}'"))?;
                (f.clamp(0.0, 100.0) * 2.55).round()
            } else {
                let f: f64 = p
                    .parse()
                    .map_err(|_| anyhow::anyhow!("SVG: bad color '{t}'"))?;
                f.round().clamp(0.0, 255.0)
            };
            out[i] = v as u8;
        }
        return Ok(Some(out));
    }
    if let Some((_, c)) = NAMED_COLORS.iter().find(|(n, _)| *n == lower) {
        return Ok(Some(*c));
    }
    unsupported(format!("SVG color '{t}' is not reproduced (use #rrggbb)"))
}

fn parse_url_ref(s: &str) -> Option<&str> {
    let t = s.trim();
    let rest = t.strip_prefix("url(")?;
    let inner = rest.strip_suffix(')')?.trim();
    let unquoted = inner
        .strip_prefix('"')
        .and_then(|u| u.strip_suffix('"'))
        .or_else(|| inner.strip_prefix('\'').and_then(|u| u.strip_suffix('\'')))
        .unwrap_or(inner)
        .trim();
    let id = unquoted.strip_prefix('#')?;
    (!id.is_empty()).then_some(id)
}

fn parse_paint(s: &str) -> Result<Paint> {
    let t = s.trim();
    if t == "none" {
        return Ok(Paint::None);
    }
    if t == "currentColor" {
        return Ok(Paint::CurrentColor);
    }
    if t.starts_with("url(") {
        if let Some(id) = parse_url_ref(t) {
            return Ok(Paint::Url(id.to_string()));
        }
        return unsupported(format!(
            "SVG paint server '{t}' (gradients / patterns) is not rendered"
        ));
    }
    Ok(match parse_color(t)? {
        Some(c) => Paint::Color(c),
        None => Paint::None,
    })
}

fn parse_opacity(s: &str) -> Result<f64> {
    let t = s.trim();
    let v = if let Some(p) = t.strip_suffix('%') {
        p.trim().parse::<f64>().map(|v| v / 100.0)
    } else {
        t.parse::<f64>()
    }
    .map_err(|_| anyhow::anyhow!("SVG: bad opacity '{t}'"))?;
    Ok(v.clamp(0.0, 1.0))
}

fn parse_length(s: &str, what: &str) -> Result<f64> {
    let t = s.trim();
    let num = t.strip_suffix("px").unwrap_or(t).trim();
    match num.parse::<f64>() {
        Ok(v) if v.is_finite() && v.abs() <= 1e9 => Ok(v),
        Ok(_) => bail!("SVG {what} '{t}' is out of range"),
        Err(_) => unsupported(format!(
            "SVG {what} '{t}' (only unitless / px lengths are reproduced)"
        )),
    }
}

// ---------------------------------------------------------------------------------------------
// SVG images
// ---------------------------------------------------------------------------------------------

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
fn shape_path(el: &XmlElement) -> Result<Option<Path>> {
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

// ---------------------------------------------------------------------------------------------
// SF Symbol templates
// ---------------------------------------------------------------------------------------------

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

#[cfg(test)]
mod tests {
    use super::*;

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
            br#"<!DOCTYPE svg [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]><svg>&x;</svg>"#,
            br#"<!DOCTYPE svg [ <!ENTITY % p SYSTEM "http://e/x.dtd"> %p; ]><svg/>"#,
            br#"<svg width="1" height="1"><text>&undeclared;</text></svg>"#,
        ] {
            assert!(parse_xml(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        let el = parse_xml(br#"<svg a="&lt;&#65;&#x42;&amp;"/>"#).unwrap();
        assert_eq!(el.attr("a"), Some("<AB&"));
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
}
