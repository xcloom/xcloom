//! SVG numeric scanner, path-data grammar, affine transforms, colors, paints, and lengths.

use super::unsupported;
use crate::raster::{Affine, Path};
use anyhow::{bail, Result};

pub(super) struct NumScanner<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> NumScanner<'a> {
    pub(super) fn new(s: &'a str) -> Self {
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

    pub(super) fn at_end(&mut self) -> bool {
        self.skip_sep();
        self.pos >= self.b.len()
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_sep();
        self.b.get(self.pos).copied()
    }

    pub(super) fn number(&mut self) -> Result<f64> {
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
pub(super) enum Paint {
    None,
    Color([u8; 3]),
    CurrentColor,
    Url(String),
}

pub(super) fn parse_color(s: &str) -> Result<Option<[u8; 3]>> {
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

pub(super) fn parse_url_ref(s: &str) -> Option<&str> {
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

pub(super) fn parse_paint(s: &str) -> Result<Paint> {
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

pub(super) fn parse_opacity(s: &str) -> Result<f64> {
    let t = s.trim();
    let v = if let Some(p) = t.strip_suffix('%') {
        p.trim().parse::<f64>().map(|v| v / 100.0)
    } else {
        t.parse::<f64>()
    }
    .map_err(|_| anyhow::anyhow!("SVG: bad opacity '{t}'"))?;
    Ok(v.clamp(0.0, 1.0))
}

pub(super) fn parse_length(s: &str, what: &str) -> Result<f64> {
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
