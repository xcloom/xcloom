//! Anti-aliased path rasterizer calibrated against CoreGraphics, used to pre-render vector
//! images (PDF / SVG) and SF Symbol glyph caches the way `actool` does.
//!
//! Calibration (measured against `CGContextFillPath` into 8-bit alpha contexts):
//! - Straight edges get exact area coverage.
//! - Cubic Béziers are split recursively at `t = 0.5` until
//!   `max(|p0 - 2 p1 + p2|_inf, |p1 - 2 p2 + p3|_inf) <= 1/15` device pixels, then each piece
//!   is replaced by its chord. With this rule circles of radius 0.5..60 px match CoreGraphics
//!   to within 1/255 at every pixel.
//! - Coverage `c` in `[0, 1]` maps to alpha `min(255, floor(c * 256))`.

/// 2D affine transform `[a b c d e f]` mapping `(x, y)` to `(a x + c y + e, b x + d y + f)`
/// (same convention as SVG `matrix()` and PDF `cm`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Affine {
    pub a: f64,
    pub b: f64,
    pub c: f64,
    pub d: f64,
    pub e: f64,
    pub f: f64,
}

impl Affine {
    pub const IDENTITY: Affine = Affine {
        a: 1.0,
        b: 0.0,
        c: 0.0,
        d: 1.0,
        e: 0.0,
        f: 0.0,
    };

    pub fn new(a: f64, b: f64, c: f64, d: f64, e: f64, f: f64) -> Self {
        Self { a, b, c, d, e, f }
    }

    pub fn translate(tx: f64, ty: f64) -> Self {
        Self::new(1.0, 0.0, 0.0, 1.0, tx, ty)
    }

    pub fn scale(sx: f64, sy: f64) -> Self {
        Self::new(sx, 0.0, 0.0, sy, 0.0, 0.0)
    }

    /// `self` applied after `inner`: `self.then_after(inner)(p) = self(inner(p))`.
    pub fn after(&self, inner: &Affine) -> Affine {
        Affine {
            a: self.a * inner.a + self.c * inner.b,
            b: self.b * inner.a + self.d * inner.b,
            c: self.a * inner.c + self.c * inner.d,
            d: self.b * inner.c + self.d * inner.d,
            e: self.a * inner.e + self.c * inner.f + self.e,
            f: self.b * inner.e + self.d * inner.f + self.f,
        }
    }

    pub fn apply(&self, p: (f64, f64)) -> (f64, f64) {
        (
            self.a * p.0 + self.c * p.1 + self.e,
            self.b * p.0 + self.d * p.1 + self.f,
        )
    }

    pub fn is_finite(&self) -> bool {
        [self.a, self.b, self.c, self.d, self.e, self.f]
            .iter()
            .all(|v| v.is_finite())
    }

    pub fn invert(&self) -> Option<Affine> {
        let det = self.a * self.d - self.b * self.c;
        if !det.is_finite() || det.abs() <= 1e-18 {
            return None;
        }
        let inv = 1.0 / det;
        let out = Affine {
            a: self.d * inv,
            b: -self.b * inv,
            c: -self.c * inv,
            d: self.a * inv,
            e: (self.c * self.f - self.d * self.e) * inv,
            f: (self.b * self.e - self.a * self.f) * inv,
        };
        out.is_finite().then_some(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Seg {
    Move((f64, f64)),
    Line((f64, f64)),
    Cubic((f64, f64), (f64, f64), (f64, f64)),
    /// Quadratic Bézier (kept so control-point bounds match CoreGraphics; flattened as the
    /// equivalent cubic, which CoreGraphics subdivides identically).
    Quad((f64, f64), (f64, f64)),
    Close,
}

/// A path in user space (cubic Béziers only; quadratics and arcs are converted on input).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct Path {
    pub segs: Vec<Seg>,
    current: (f64, f64),
    start: (f64, f64),
    has_current: bool,
}

/// Bézier kappa for a quarter circle, the constant CoreGraphics uses in `CGPathAddEllipseInRect`.
pub(crate) const KAPPA: f64 = 0.552_284_749_830_793_6;

impl Path {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }

    pub fn current(&self) -> Option<(f64, f64)> {
        self.has_current.then_some(self.current)
    }

    pub fn move_to(&mut self, p: (f64, f64)) {
        self.segs.push(Seg::Move(p));
        self.current = p;
        self.start = p;
        self.has_current = true;
    }

    pub fn line_to(&mut self, p: (f64, f64)) {
        if !self.has_current {
            self.move_to(p);
            return;
        }
        self.segs.push(Seg::Line(p));
        self.current = p;
    }

    pub fn cubic_to(&mut self, c1: (f64, f64), c2: (f64, f64), p: (f64, f64)) {
        if !self.has_current {
            self.move_to(c1);
        }
        self.segs.push(Seg::Cubic(c1, c2, p));
        self.current = p;
    }

    /// Quadratic Bézier.
    pub fn quad_to(&mut self, q: (f64, f64), p: (f64, f64)) {
        if !self.has_current {
            self.move_to(q);
        }
        self.segs.push(Seg::Quad(q, p));
        self.current = p;
    }

    pub fn close(&mut self) {
        if self.has_current {
            self.segs.push(Seg::Close);
            self.current = self.start;
        }
    }

    /// Axis-aligned rectangle (`CGPathAddRect` order: origin, +x, +x+y, +y).
    pub fn rect(&mut self, x: f64, y: f64, w: f64, h: f64) {
        self.move_to((x, y));
        self.line_to((x + w, y));
        self.line_to((x + w, y + h));
        self.line_to((x, y + h));
        self.close();
    }

    /// Ellipse inscribed in a rectangle, built like `CGPathAddEllipseInRect`: four cubic arcs
    /// starting at `(maxX, midY)`.
    pub fn ellipse(&mut self, cx: f64, cy: f64, rx: f64, ry: f64) {
        let kx = KAPPA * rx;
        let ky = KAPPA * ry;
        self.move_to((cx + rx, cy));
        self.cubic_to((cx + rx, cy + ky), (cx + kx, cy + ry), (cx, cy + ry));
        self.cubic_to((cx - kx, cy + ry), (cx - rx, cy + ky), (cx - rx, cy));
        self.cubic_to((cx - rx, cy - ky), (cx - kx, cy - ry), (cx, cy - ry));
        self.cubic_to((cx + kx, cy - ry), (cx + rx, cy - ky), (cx + rx, cy));
        self.close();
    }

    /// Append `other` transformed by `xf`.
    pub fn append_transformed(&mut self, other: &Path, xf: &Affine) {
        for s in &other.segs {
            match *s {
                Seg::Move(p) => self.move_to(xf.apply(p)),
                Seg::Line(p) => self.line_to(xf.apply(p)),
                Seg::Cubic(a, b, p) => self.cubic_to(xf.apply(a), xf.apply(b), xf.apply(p)),
                Seg::Quad(q, p) => self.quad_to(xf.apply(q), xf.apply(p)),
                Seg::Close => self.close(),
            }
        }
    }

    pub fn transformed(&self, xf: &Affine) -> Path {
        let mut p = Path::new();
        p.append_transformed(self, xf);
        p
    }

    /// Bounding box of all points including control points (`CGPathGetBoundingBox`), which is
    /// what `actool` measures SF Symbol glyphs with.
    pub fn control_bounds(&self) -> Option<(f64, f64, f64, f64)> {
        let mut bb: Option<(f64, f64, f64, f64)> = None;
        let mut add = |p: (f64, f64)| {
            bb = Some(match bb {
                None => (p.0, p.1, p.0, p.1),
                Some((x0, y0, x1, y1)) => (x0.min(p.0), y0.min(p.1), x1.max(p.0), y1.max(p.1)),
            });
        };
        for s in &self.segs {
            match *s {
                Seg::Move(p) | Seg::Line(p) => add(p),
                Seg::Cubic(a, b, p) => {
                    add(a);
                    add(b);
                    add(p);
                }
                Seg::Quad(q, p) => {
                    add(q);
                    add(p);
                }
                Seg::Close => {}
            }
        }
        bb
    }

    /// Tight geometric bounding box of all curve points (`CGPathGetPathBoundingBox`), evaluating
    /// analytic extrema for cubic and quadratic Béziers rather than convex-hull control points.
    pub fn tight_bounds(&self) -> Option<(f64, f64, f64, f64)> {
        let mut bb: Option<(f64, f64, f64, f64)> = None;
        let mut add = |x: f64, y: f64| {
            if !x.is_finite() || !y.is_finite() {
                return;
            }
            bb = Some(match bb {
                None => (x, y, x, y),
                Some((x0, y0, x1, y1)) => (x0.min(x), y0.min(y), x1.max(x), y1.max(y)),
            });
        };
        let eval_cubic_1d = |p0: f64, p1: f64, p2: f64, p3: f64, t: f64| -> f64 {
            let u = 1.0 - t;
            u * u * u * p0 + 3.0 * u * u * t * p1 + 3.0 * u * t * t * p2 + t * t * t * p3
        };
        let cubic_extrema_1d = |p0: f64, p1: f64, p2: f64, p3: f64, out: &mut [f64; 2]| -> usize {
            let a = -p0 + 3.0 * p1 - 3.0 * p2 + p3;
            let b = 2.0 * (p0 - 2.0 * p1 + p2);
            let c = p1 - p0;
            let mut n = 0;
            if a.abs() <= 1e-12 {
                if b.abs() > 1e-12 {
                    let t = -c / b;
                    if t > 0.0 && t < 1.0 {
                        out[n] = t;
                        n += 1;
                    }
                }
            } else {
                let disc = b * b - 4.0 * a * c;
                if disc >= 0.0 {
                    let sq = disc.sqrt();
                    for t in [(-b - sq) / (2.0 * a), (-b + sq) / (2.0 * a)] {
                        if t > 0.0 && t < 1.0 {
                            out[n] = t;
                            n += 1;
                        }
                    }
                }
            }
            n
        };
        let mut cur = (0.0, 0.0);
        let mut start = (0.0, 0.0);
        let mut has_cur = false;
        for s in &self.segs {
            match *s {
                Seg::Move(p) => {
                    add(p.0, p.1);
                    cur = p;
                    start = p;
                    has_cur = true;
                }
                Seg::Line(p) => {
                    if has_cur {
                        add(cur.0, cur.1);
                    }
                    add(p.0, p.1);
                    cur = p;
                    has_cur = true;
                }
                Seg::Cubic(c1, c2, p3) => {
                    let p0 = if has_cur { cur } else { c1 };
                    add(p0.0, p0.1);
                    add(p3.0, p3.1);
                    let mut ts = [0.0; 2];
                    let nx = cubic_extrema_1d(p0.0, c1.0, c2.0, p3.0, &mut ts);
                    for &t in &ts[..nx] {
                        add(
                            eval_cubic_1d(p0.0, c1.0, c2.0, p3.0, t),
                            eval_cubic_1d(p0.1, c1.1, c2.1, p3.1, t),
                        );
                    }
                    let ny = cubic_extrema_1d(p0.1, c1.1, c2.1, p3.1, &mut ts);
                    for &t in &ts[..ny] {
                        add(
                            eval_cubic_1d(p0.0, c1.0, c2.0, p3.0, t),
                            eval_cubic_1d(p0.1, c1.1, c2.1, p3.1, t),
                        );
                    }
                    cur = p3;
                    has_cur = true;
                }
                Seg::Quad(q, p2) => {
                    let p0 = if has_cur { cur } else { q };
                    add(p0.0, p0.1);
                    add(p2.0, p2.1);
                    for (a, b, c) in [(p0.0, q.0, p2.0), (p0.1, q.1, p2.1)] {
                        let denom = a - 2.0 * b + c;
                        if denom.abs() > 1e-12 {
                            let t = (a - b) / denom;
                            if t > 0.0 && t < 1.0 {
                                let u = 1.0 - t;
                                add(
                                    u * u * p0.0 + 2.0 * u * t * q.0 + t * t * p2.0,
                                    u * u * p0.1 + 2.0 * u * t * q.1 + t * t * p2.1,
                                );
                            }
                        }
                    }
                    cur = p2;
                    has_cur = true;
                }
                Seg::Close => {
                    if has_cur {
                        cur = start;
                    }
                }
            }
        }
        bb
    }
}

/// One colour stop in an SVG gradient (`offset` in `[0.0, 1.0]`, sRGB `rgb`, `opacity` in `[0.0, 1.0]`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct GradientStop {
    pub offset: f64,
    pub rgb: [u8; 3],
    pub opacity: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpreadMethod {
    Pad,
    Repeat,
    Reflect,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct LinearGradientPaint {
    pub x1: f64,
    pub y1: f64,
    pub x2: f64,
    pub y2: f64,
    pub object_bounding_box: bool,
    pub transform: Affine,
    pub spread: SpreadMethod,
    pub stops: Vec<GradientStop>,
}

impl LinearGradientPaint {
    #[inline]
    fn sample_rgba(&self, t: f64) -> ([u8; 3], f64) {
        let stops = &self.stops;
        if stops.is_empty() {
            return ([0, 0, 0], 0.0);
        }
        if stops.len() == 1 || t <= stops[0].offset {
            return (stops[0].rgb, stops[0].opacity);
        }
        let last = stops[stops.len() - 1];
        if t >= last.offset {
            return (last.rgb, last.opacity);
        }
        for w in stops.windows(2) {
            let (a, b) = (w[0], w[1]);
            if t <= b.offset {
                let span = b.offset - a.offset;
                if span <= 1e-12 {
                    return (b.rgb, b.opacity);
                }
                let f = ((t - a.offset) / span).clamp(0.0, 1.0);
                let lerp = |u: u8, v: u8| -> u8 {
                    (u as f64 + (v as f64 - u as f64) * f)
                        .round()
                        .clamp(0.0, 255.0) as u8
                };
                let rgb = [
                    lerp(a.rgb[0], b.rgb[0]),
                    lerp(a.rgb[1], b.rgb[1]),
                    lerp(a.rgb[2], b.rgb[2]),
                ];
                let op = (a.opacity + (b.opacity - a.opacity) * f).clamp(0.0, 1.0);
                return (rgb, op);
            }
        }
        (last.rgb, last.opacity)
    }
}

/// Control points of the cubic identical to the quadratic `p0 q p`.
pub(crate) fn elevate(p0: (f64, f64), q: (f64, f64), p: (f64, f64)) -> ((f64, f64), (f64, f64)) {
    (
        (
            p0.0 + 2.0 / 3.0 * (q.0 - p0.0),
            p0.1 + 2.0 / 3.0 * (q.1 - p0.1),
        ),
        (p.0 + 2.0 / 3.0 * (q.0 - p.0), p.1 + 2.0 / 3.0 * (q.1 - p.1)),
    )
}

/// Filled shapes in draw order: (device or user-space path, fill rule, sRGB colour, opacity).
pub(crate) type DrawList = Vec<(Path, FillRule, [u8; 3], f64)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FillRule {
    NonZero,
    EvenOdd,
}

/// Flatten a device-space cubic the way CoreGraphics does (see module docs).
fn flatten_cubic(
    p0: (f64, f64),
    p1: (f64, f64),
    p2: (f64, f64),
    p3: (f64, f64),
    depth: u32,
    out: &mut Vec<(f64, f64)>,
) {
    const TOL: f64 = 1.0 / 15.0;
    let dd1 = ((p0.0 - 2.0 * p1.0 + p2.0).abs()).max((p0.1 - 2.0 * p1.1 + p2.1).abs());
    let dd2 = ((p1.0 - 2.0 * p2.0 + p3.0).abs()).max((p1.1 - 2.0 * p2.1 + p3.1).abs());
    if depth >= 16 || dd1.max(dd2) <= TOL || !dd1.is_finite() || !dd2.is_finite() {
        out.push(p3);
        return;
    }
    let m = |a: (f64, f64), b: (f64, f64)| ((a.0 + b.0) * 0.5, (a.1 + b.1) * 0.5);
    let p01 = m(p0, p1);
    let p12 = m(p1, p2);
    let p23 = m(p2, p3);
    let p012 = m(p01, p12);
    let p123 = m(p12, p23);
    let mid = m(p012, p123);
    flatten_cubic(p0, p01, p012, mid, depth + 1, out);
    flatten_cubic(mid, p123, p23, p3, depth + 1, out);
}

/// Flatten a device-space path into closed polygons.
pub(crate) fn flatten(path: &Path) -> Vec<Vec<(f64, f64)>> {
    let mut polys = Vec::new();
    let mut cur: Vec<(f64, f64)> = Vec::new();
    for s in &path.segs {
        match *s {
            Seg::Move(p) => {
                if cur.len() > 1 {
                    polys.push(std::mem::take(&mut cur));
                }
                cur.clear();
                cur.push(p);
            }
            Seg::Line(p) => cur.push(p),
            Seg::Cubic(c1, c2, p) => {
                let p0 = *cur.last().unwrap_or(&c1);
                if cur.is_empty() {
                    cur.push(p0);
                }
                flatten_cubic(p0, c1, c2, p, 0, &mut cur);
            }
            Seg::Quad(q, p) => {
                let p0 = *cur.last().unwrap_or(&q);
                if cur.is_empty() {
                    cur.push(p0);
                }
                let (c1, c2) = elevate(p0, q, p);
                flatten_cubic(p0, c1, c2, p, 0, &mut cur);
            }
            Seg::Close => {
                if cur.len() > 1 {
                    let start = cur[0];
                    polys.push(std::mem::take(&mut cur));
                    cur.push(start);
                } else {
                    cur.clear();
                }
            }
        }
    }
    if cur.len() > 1 {
        polys.push(cur);
    }
    polys
}

/// Coverage accumulator (signed area per cell, rows independent).
struct Accum {
    w: usize,
    h: usize,
    stride: usize,
    acc: Vec<f64>,
}

impl Accum {
    fn new(w: usize, h: usize) -> Self {
        let stride = w + 2;
        Self {
            w,
            h,
            stride,
            acc: vec![0.0; stride * h],
        }
    }

    fn add(&mut self, row: usize, x: isize, v: f64) {
        let x = x.clamp(0, self.w as isize + 1) as usize;
        self.acc[row * self.stride + x] += v;
    }

    /// Accumulate a line whose x coordinates are already within `[0, w]`.
    fn line_in_range(&mut self, p0: (f64, f64), p1: (f64, f64)) {
        let (mut x0, mut y0, mut x1, mut y1) = (p0.0, p0.1, p1.0, p1.1);
        if (y0 - y1).abs() < f64::EPSILON || !y0.is_finite() || !y1.is_finite() {
            return;
        }
        let mut dir = 1.0;
        if y0 > y1 {
            dir = -1.0;
            std::mem::swap(&mut x0, &mut x1);
            std::mem::swap(&mut y0, &mut y1);
        }
        let dxdy = (x1 - x0) / (y1 - y0);
        let mut x = x0;
        if y0 < 0.0 {
            x -= y0 * dxdy;
        }
        let ystart = y0.max(0.0).floor() as isize;
        let yend = (y1.min(self.h as f64)).ceil() as isize;
        for y in ystart.max(0)..yend.min(self.h as isize) {
            let yf = y as f64;
            let dy = (yf + 1.0).min(y1) - yf.max(y0);
            if dy <= 0.0 {
                continue;
            }
            let xnext = x + dxdy * dy;
            let d = dy * dir;
            let (xa, xb) = if x < xnext { (x, xnext) } else { (xnext, x) };
            let xa_floor = xa.floor();
            let xa_i = xa_floor as isize;
            let xb_ceil = xb.ceil();
            let xb_i = xb_ceil as isize;
            let row = y as usize;
            if xb_i <= xa_i + 1 {
                let xmf = 0.5 * (x + xnext) - xa_floor;
                self.add(row, xa_i, d - d * xmf);
                self.add(row, xa_i + 1, d * xmf);
            } else {
                let s = 1.0 / (xb - xa);
                let x0f = xa - xa_floor;
                let a0 = 0.5 * s * (1.0 - x0f) * (1.0 - x0f);
                let x1f = xb - xb_ceil + 1.0;
                let am = 0.5 * s * x1f * x1f;
                self.add(row, xa_i, d * a0);
                if xb_i == xa_i + 2 {
                    self.add(row, xa_i + 1, d * (1.0 - a0 - am));
                } else {
                    let a1 = s * (1.5 - x0f);
                    self.add(row, xa_i + 1, d * (a1 - a0));
                    for xi in (xa_i + 2)..(xb_i - 1) {
                        self.add(row, xi, d * s);
                    }
                    let a2 = a1 + (xb_i - xa_i - 3) as f64 * s;
                    self.add(row, xb_i - 1, d * (1.0 - a2 - am));
                }
                self.add(row, xb_i, d * am);
            }
            x = xnext;
        }
    }

    /// Accumulate an arbitrary line; parts left of the canvas collapse onto `x = 0` (they still
    /// carry winding), parts right of it onto `x = w` (outside the visible cells).
    fn line(&mut self, p0: (f64, f64), p1: (f64, f64)) {
        let w = self.w as f64;
        let mut pts = vec![p0];
        let (x0, x1) = (p0.0, p1.0);
        let mut cuts: Vec<f64> = Vec::new();
        for edge in [0.0, w] {
            if (x0 - edge) * (x1 - edge) < 0.0 {
                cuts.push((edge - x0) / (x1 - x0));
            }
        }
        cuts.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        for t in cuts {
            pts.push((x0 + (x1 - x0) * t, p0.1 + (p1.1 - p0.1) * t));
        }
        pts.push(p1);
        for win in pts.windows(2) {
            let a = (win[0].0.clamp(0.0, w), win[0].1);
            let b = (win[1].0.clamp(0.0, w), win[1].1);
            self.line_in_range(a, b);
        }
    }

    fn coverage(&self, rule: FillRule) -> Vec<f64> {
        let mut out = vec![0.0; self.w * self.h];
        for y in 0..self.h {
            let mut a = 0.0;
            for x in 0..self.w {
                a += self.acc[y * self.stride + x];
                let c = match rule {
                    FillRule::NonZero => a.abs().min(1.0),
                    FillRule::EvenOdd => {
                        let m = a.abs() % 2.0;
                        if m > 1.0 {
                            2.0 - m
                        } else {
                            m
                        }
                    }
                };
                out[y * self.w + x] = c;
            }
        }
        out
    }
}

/// CoreGraphics' 8-bit coverage quantization.
pub(crate) fn coverage_to_alpha(c: f64) -> u8 {
    if c <= 0.0 || !c.is_finite() {
        0
    } else {
        ((c * 256.0).floor() as i64).clamp(0, 255) as u8
    }
}

/// Rasterize a device-space path into an 8-bit coverage mask (`w * h`, row 0 = top).
pub(crate) fn fill_mask(path: &Path, w: usize, h: usize, rule: FillRule) -> Vec<u8> {
    let mut acc = Accum::new(w, h);
    for poly in flatten(path) {
        for i in 0..poly.len() {
            let a = poly[i];
            let b = poly[(i + 1) % poly.len()];
            if a.0.is_finite() && a.1.is_finite() && b.0.is_finite() && b.1.is_finite() {
                acc.line(a, b);
            }
        }
    }
    acc.coverage(rule)
        .into_iter()
        .map(coverage_to_alpha)
        .collect()
}

/// Multiply two 8-bit masks the way CoreGraphics combines a clip mask with shape coverage.
pub(crate) fn mask_multiply(a: &mut [u8], b: &[u8]) {
    for (x, y) in a.iter_mut().zip(b) {
        *x = ((*x as u32 * *y as u32) / 255) as u8;
    }
}

/// Premultiplied RGBA8 canvas (row 0 = top).
pub(crate) struct Canvas {
    pub w: usize,
    pub h: usize,
    pub px: Vec<u8>,
}

impl Canvas {
    pub fn new(w: usize, h: usize) -> Self {
        Self {
            w,
            h,
            px: vec![0; w * h * 4],
        }
    }

    /// Source-over a solid colour (`rgb` 0..=255, `opacity` 0..=1) through `mask`.
    pub fn fill(&mut self, mask: &[u8], rgb: [u8; 3], opacity: f64) {
        let op = (opacity.clamp(0.0, 1.0) * 255.0).round() as u32;
        for (i, &m) in mask.iter().enumerate() {
            if m == 0 {
                continue;
            }
            let sa = if op == 255 {
                m as u32
            } else {
                (m as u32 * op + 127) / 255
            };
            if sa == 0 {
                continue;
            }
            let o = i * 4;
            let src = [
                (rgb[0] as u32 * sa + 127) / 255,
                (rgb[1] as u32 * sa + 127) / 255,
                (rgb[2] as u32 * sa + 127) / 255,
                sa,
            ];
            let inv = 255 - sa;
            for (dst, s) in self.px[o..o + 4].iter_mut().zip(src) {
                *dst = if sa == 255 {
                    s as u8
                } else {
                    (s + (*dst as u32 * inv + 127) / 255).min(255) as u8
                };
            }
        }
    }

    /// Source-over an SVG linear gradient (`grad`, mapped to device pixels via `grad_to_dev`)
    /// through `mask`.
    pub fn fill_linear_gradient(
        &mut self,
        mask: &[u8],
        grad: &LinearGradientPaint,
        grad_to_dev: &Affine,
        opacity: f64,
    ) {
        if grad.stops.is_empty() || opacity <= 0.0 {
            return;
        }
        let dx = grad.x2 - grad.x1;
        let dy = grad.y2 - grad.y1;
        let len2 = dx * dx + dy * dy;
        if len2 <= 1e-18 || !len2.is_finite() {
            let last = grad.stops[grad.stops.len() - 1];
            self.fill(mask, last.rgb, last.opacity * opacity);
            return;
        }
        let Some(inv) = grad_to_dev.invert() else {
            return;
        };
        let dtx = (inv.a * dx + inv.b * dy) / len2;
        let dty = (inv.c * dx + inv.d * dy) / len2;
        let t00 = ((inv.e - grad.x1) * dx + (inv.f - grad.y1) * dy) / len2 + 0.5 * (dtx + dty);
        let w = self.w;
        let h = self.h;
        let opacity = opacity.clamp(0.0, 1.0);
        for y in 0..h {
            let row_off = y * w;
            let row_t0 = t00 + (y as f64) * dty;
            let mask_row = &mask[row_off..row_off + w];
            for (x, &m) in mask_row.iter().enumerate() {
                if m == 0 {
                    continue;
                }
                let raw_t = row_t0 + (x as f64) * dtx;
                let t = match grad.spread {
                    SpreadMethod::Pad => raw_t.clamp(0.0, 1.0),
                    SpreadMethod::Repeat => raw_t.rem_euclid(1.0),
                    SpreadMethod::Reflect => {
                        let r = raw_t.rem_euclid(2.0);
                        if r > 1.0 {
                            2.0 - r
                        } else {
                            r
                        }
                    }
                };
                let (rgb, stop_op) = grad.sample_rgba(t);
                let eff_op = stop_op * opacity;
                let sa = if eff_op >= 1.0 {
                    m as u32
                } else {
                    ((m as f64 * eff_op).round() as i64).clamp(0, 255) as u32
                };
                if sa == 0 {
                    continue;
                }
                let o = (row_off + x) * 4;
                let src = [
                    (rgb[0] as u32 * sa + 127) / 255,
                    (rgb[1] as u32 * sa + 127) / 255,
                    (rgb[2] as u32 * sa + 127) / 255,
                    sa,
                ];
                let inv_a = 255 - sa;
                for (dst, s) in self.px[o..o + 4].iter_mut().zip(src) {
                    *dst = if sa == 255 {
                        s as u8
                    } else {
                        (s + (*dst as u32 * inv_a + 127) / 255).min(255) as u8
                    };
                }
            }
        }
    }

    /// Source-over a rendered `content` canvas modulated by `mask_canvas` (SVG `<mask>`).
    ///
    /// Because `mask_canvas` stores premultiplied RGBA8 pixels, SVG luminance masking
    /// (`(0.2126*R + 0.7152*G + 0.0722*B) * A`) equals `0.2126*r + 0.7152*g + 0.0722*b`
    /// directly on the premultiplied channels.
    pub fn composite_masked(
        &mut self,
        content: &Canvas,
        mask_canvas: &Canvas,
        alpha_mode: bool,
        opacity: f64,
    ) {
        debug_assert_eq!(self.px.len(), content.px.len());
        debug_assert_eq!(self.px.len(), mask_canvas.px.len());
        let opacity = opacity.clamp(0.0, 1.0);
        if opacity <= 0.0 {
            return;
        }
        for i in 0..(self.w * self.h) {
            let o = i * 4;
            let ca = content.px[o + 3];
            if ca == 0 {
                continue;
            }
            let m = if alpha_mode {
                mask_canvas.px[o + 3] as f64 / 255.0
            } else {
                (0.2126 * mask_canvas.px[o] as f64
                    + 0.7152 * mask_canvas.px[o + 1] as f64
                    + 0.0722 * mask_canvas.px[o + 2] as f64)
                    / 255.0
            };
            let factor = (m * opacity).clamp(0.0, 1.0);
            if factor <= 0.0 {
                continue;
            }
            let src = [
                (content.px[o] as f64 * factor).round().clamp(0.0, 255.0) as u32,
                (content.px[o + 1] as f64 * factor)
                    .round()
                    .clamp(0.0, 255.0) as u32,
                (content.px[o + 2] as f64 * factor)
                    .round()
                    .clamp(0.0, 255.0) as u32,
                (ca as f64 * factor).round().clamp(0.0, 255.0) as u32,
            ];
            let sa = src[3];
            if sa == 0 {
                continue;
            }
            let inv_a = 255 - sa;
            for (dst, s) in self.px[o..o + 4].iter_mut().zip(src) {
                *dst = if sa == 255 {
                    s as u8
                } else {
                    (s + (*dst as u32 * inv_a + 127) / 255).min(255) as u8
                };
            }
        }
    }

    pub fn is_opaque(&self) -> bool {
        self.px.as_chunks::<4>().0.iter().all(|p| p[3] == 255)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_pixel_rect_is_opaque_and_half_pixel_edge_is_half_covered() {
        let mut p = Path::new();
        p.rect(1.0, 1.0, 2.0, 1.5);
        let m = fill_mask(&p, 4, 4, FillRule::NonZero);
        assert_eq!(m[4 + 1], 255);
        assert_eq!(m[4 + 2], 255);
        assert_eq!(m[2 * 4 + 1], 128);
        assert_eq!(m[0], 0);
        assert_eq!(m[3 * 4 + 3], 0);
    }

    #[test]
    fn opposite_winding_hole_is_empty_and_even_odd_matches() {
        let mut p = Path::new();
        p.rect(0.0, 0.0, 6.0, 6.0);
        // inner square, opposite direction
        p.move_to((2.0, 2.0));
        p.line_to((2.0, 4.0));
        p.line_to((4.0, 4.0));
        p.line_to((4.0, 2.0));
        p.close();
        let nz = fill_mask(&p, 6, 6, FillRule::NonZero);
        assert_eq!(nz[3 * 6 + 3], 0);
        assert_eq!(nz[0], 255);
        let mut q = Path::new();
        q.rect(0.0, 0.0, 6.0, 6.0);
        q.rect(2.0, 2.0, 2.0, 2.0);
        let eo = fill_mask(&q, 6, 6, FillRule::EvenOdd);
        assert_eq!(eo[3 * 6 + 3], 0);
        assert_eq!(eo[0], 255);
    }

    #[test]
    fn shapes_outside_the_canvas_keep_winding_and_never_panic() {
        let mut p = Path::new();
        p.rect(-10.0, -3.0, 13.5, 100.0);
        let m = fill_mask(&p, 5, 5, FillRule::NonZero);
        for y in 0..5 {
            assert_eq!(&m[y * 5..y * 5 + 3], &[255, 255, 255]);
            assert_eq!(m[y * 5 + 3], 128);
            assert_eq!(m[y * 5 + 4], 0);
        }
        let mut huge = Path::new();
        huge.ellipse(1e7, -1e7, 1e9, 1e9);
        let _ = fill_mask(&huge, 3, 3, FillRule::EvenOdd);
    }

    #[test]
    fn circle_area_is_close_to_pi_r_squared() {
        let mut p = Path::new();
        p.ellipse(16.0, 16.0, 10.0, 10.0);
        let m = fill_mask(&p, 32, 32, FillRule::NonZero);
        let area: f64 = m.iter().map(|&a| a as f64 / 255.0).sum();
        assert!((area - std::f64::consts::PI * 100.0).abs() < 2.0, "{area}");
    }

    #[test]
    fn control_bounds_include_control_points_like_cgpathgetboundingbox() {
        let mut p = Path::new();
        p.move_to((0.0, 0.0));
        p.cubic_to((0.0, 10.0), (10.0, 10.0), (10.0, 0.0));
        p.quad_to((5.0, -4.0), (0.0, 0.0));
        assert_eq!(p.control_bounds(), Some((0.0, -4.0, 10.0, 10.0)));
    }

    #[test]
    fn premultiplied_source_over_rounds_like_coregraphics() {
        let mut c = Canvas::new(1, 1);
        c.fill(&[243], [32, 192, 64], 1.0);
        assert_eq!(c.px, vec![30, 183, 61, 243]);
    }
}
