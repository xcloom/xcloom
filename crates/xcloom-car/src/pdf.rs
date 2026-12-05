//! Minimal PDF reader + content-stream renderer for vector image sets.
//!
//! Supports what icon exports are made of: filled paths (`m l c v y h re`, `f F f*`), the CTM
//! (`q Q cm`), DeviceRGB / DeviceGray / sRGB ICC fill colors and constant fill alpha
//! (`ExtGState /ca`). Strokes, clipping (`W` / `W*`), text, images, shadings, patterns, soft
//! masks and non-normal blend modes are reported as unsupported instead of being rendered
//! approximately.

use crate::raster::{fill_mask, Affine, Canvas, DrawList, FillRule, Path};
use crate::svg::unsupported;
use anyhow::{anyhow, bail, Result};
use std::collections::HashMap;
use std::io::Read;

const MAX_DECODED_STREAM: usize = 64 * 1024 * 1024;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
enum Obj {
    Null,
    Bool(bool),
    Num(f64),
    Str(Vec<u8>),
    Name(String),
    Array(Vec<Obj>),
    Dict(Vec<(String, Obj)>),
    Ref(u32),
    Stream(Vec<(String, Obj)>, Vec<u8>),
    Op(String),
}

impl Obj {
    fn dict(&self) -> Option<&[(String, Obj)]> {
        match self {
            Obj::Dict(d) | Obj::Stream(d, _) => Some(d),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&Obj> {
        self.dict()?.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn num(&self) -> Option<f64> {
        match self {
            Obj::Num(n) => Some(*n),
            _ => None,
        }
    }

    fn name(&self) -> Option<&str> {
        match self {
            Obj::Name(n) => Some(n),
            _ => None,
        }
    }
}

fn is_ws(c: u8) -> bool {
    matches!(c, 0 | 9 | 10 | 12 | 13 | 32)
}

fn is_delim(c: u8) -> bool {
    matches!(
        c,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

struct Lexer<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if is_ws(c) {
                self.pos += 1;
            } else if c == b'%' {
                while self.pos < self.b.len()
                    && self.b[self.pos] != b'\n'
                    && self.b[self.pos] != b'\r'
                {
                    self.pos += 1;
                }
            } else {
                break;
            }
        }
    }

    fn regular(&mut self) -> &'a [u8] {
        let start = self.pos;
        while self.pos < self.b.len() && !is_ws(self.b[self.pos]) && !is_delim(self.b[self.pos]) {
            self.pos += 1;
        }
        &self.b[start..self.pos]
    }

    /// Parse one object (operators are returned as `Obj::Op`).
    fn object(&mut self, depth: usize) -> Result<Option<Obj>> {
        if depth > MAX_DEPTH {
            bail!("PDF nesting too deep");
        }
        self.skip_ws();
        let Some(&c) = self.b.get(self.pos) else {
            return Ok(None);
        };
        Ok(Some(match c {
            b'/' => {
                self.pos += 1;
                let raw = self.regular();
                let mut name = Vec::with_capacity(raw.len());
                let mut i = 0;
                while i < raw.len() {
                    if raw[i] == b'#' && i + 3 <= raw.len() {
                        let hex = std::str::from_utf8(&raw[i + 1..i + 3]).unwrap_or("zz");
                        if let Ok(v) = u8::from_str_radix(hex, 16) {
                            name.push(v);
                            i += 3;
                            continue;
                        }
                    }
                    name.push(raw[i]);
                    i += 1;
                }
                Obj::Name(String::from_utf8_lossy(&name).into_owned())
            }
            b'[' => {
                self.pos += 1;
                let mut v = Vec::new();
                loop {
                    self.skip_ws();
                    if self.b.get(self.pos) == Some(&b']') {
                        self.pos += 1;
                        break;
                    }
                    match self.object(depth + 1)? {
                        Some(o) => push_folding_refs(&mut v, o),
                        None => bail!("PDF: unterminated array"),
                    }
                }
                Obj::Array(v)
            }
            b'<' if self.b.get(self.pos + 1) == Some(&b'<') => {
                self.pos += 2;
                let mut items: Vec<Obj> = Vec::new();
                loop {
                    self.skip_ws();
                    if self.b.get(self.pos) == Some(&b'>')
                        && self.b.get(self.pos + 1) == Some(&b'>')
                    {
                        self.pos += 2;
                        break;
                    }
                    match self.object(depth + 1)? {
                        Some(o) => push_folding_refs(&mut items, o),
                        None => bail!("PDF: unterminated dictionary"),
                    }
                }
                if !items.len().is_multiple_of(2) {
                    bail!("PDF: dictionary with an odd number of items");
                }
                let mut d = Vec::with_capacity(items.len() / 2);
                let mut it = items.into_iter();
                while let (Some(k), Some(v)) = (it.next(), it.next()) {
                    let Obj::Name(k) = k else {
                        bail!("PDF: dictionary key is not a name");
                    };
                    d.push((k, v));
                }
                Obj::Dict(d)
            }
            b'<' => {
                self.pos += 1;
                let start = self.pos;
                while self.pos < self.b.len() && self.b[self.pos] != b'>' {
                    self.pos += 1;
                }
                let hex: Vec<u8> = self.b[start..self.pos]
                    .iter()
                    .copied()
                    .filter(|c| !is_ws(*c))
                    .collect();
                self.pos += 1;
                let mut out = Vec::new();
                for ch in hex.chunks(2) {
                    let s = std::str::from_utf8(ch).unwrap_or("0");
                    let s = if s.len() == 1 {
                        format!("{s}0")
                    } else {
                        s.to_string()
                    };
                    out.push(
                        u8::from_str_radix(&s, 16).map_err(|_| anyhow!("PDF: bad hex string"))?,
                    );
                }
                Obj::Str(out)
            }
            b'(' => {
                self.pos += 1;
                let mut depth_p = 1;
                let mut out = Vec::new();
                while self.pos < self.b.len() {
                    let ch = self.b[self.pos];
                    self.pos += 1;
                    match ch {
                        b'\\' => {
                            if let Some(&n) = self.b.get(self.pos) {
                                self.pos += 1;
                                out.push(match n {
                                    b'n' => b'\n',
                                    b'r' => b'\r',
                                    b't' => b'\t',
                                    b'b' => 8,
                                    b'f' => 12,
                                    other => other,
                                });
                            }
                        }
                        b'(' => {
                            depth_p += 1;
                            out.push(ch);
                        }
                        b')' => {
                            depth_p -= 1;
                            if depth_p == 0 {
                                break;
                            }
                            out.push(ch);
                        }
                        _ => out.push(ch),
                    }
                }
                Obj::Str(out)
            }
            b']' | b'>' | b')' | b'{' | b'}' => {
                self.pos += 1;
                Obj::Op((c as char).to_string())
            }
            _ => {
                let tok = self.regular();
                if tok.is_empty() {
                    self.pos += 1;
                    return Ok(Some(Obj::Op("?".into())));
                }
                let s = std::str::from_utf8(tok).unwrap_or("");
                if let Ok(n) = s.parse::<f64>() {
                    if !n.is_finite() {
                        bail!("PDF: non-finite number");
                    }
                    Obj::Num(n)
                } else if s.starts_with(['+', '-', '.']) || s.as_bytes()[0].is_ascii_digit() {
                    // Malformed numbers such as "--5" or "1.2.3": take the leading valid part.
                    let lead: String = s
                        .chars()
                        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
                        .collect();
                    Obj::Num(lead.trim_start_matches('-').parse::<f64>().unwrap_or(0.0))
                } else {
                    match s {
                        "true" => Obj::Bool(true),
                        "false" => Obj::Bool(false),
                        "null" => Obj::Null,
                        "R" => Obj::Op("R".into()),
                        _ => Obj::Op(s.to_string()),
                    }
                }
            }
        }))
    }
}

/// Push `o`, folding `a b R` into `Obj::Ref(a)` inside arrays / dictionaries.
fn push_folding_refs(items: &mut Vec<Obj>, o: Obj) {
    if o == Obj::Op("R".into())
        && items.len() >= 2
        && let (Obj::Num(g), Obj::Num(n)) = (&items[items.len() - 1], &items[items.len() - 2])
        && *g >= 0.0
        && *n >= 0.0
        && n.fract() == 0.0
    {
        let id = *n as u32;
        items.pop();
        items.pop();
        items.push(Obj::Ref(id));
        return;
    }
    items.push(o);
}

struct Doc {
    data: Vec<u8>,
    offsets: HashMap<u32, usize>,
    objstm: HashMap<u32, Obj>,
}

fn valid_zlib_header(bytes: &[u8]) -> bool {
    if bytes.len() < 2 {
        return false;
    }
    let cmf = bytes[0];
    let flg = bytes[1];
    (cmf & 0x0f) == 8 && (cmf >> 4) <= 7 && ((cmf as u16) * 256 + (flg as u16)).is_multiple_of(31)
}

fn decompress_flate(raw: &[u8]) -> Result<Vec<u8>> {
    let try_zlib = |input: &[u8]| -> std::io::Result<Vec<u8>> {
        let mut out = Vec::new();
        flate2::read::ZlibDecoder::new(input)
            .take(MAX_DECODED_STREAM as u64 + 1)
            .read_to_end(&mut out)?;
        Ok(out)
    };

    let first_err = match try_zlib(raw) {
        Ok(out) => {
            if out.len() > MAX_DECODED_STREAM {
                bail!("PDF stream decompresses beyond {MAX_DECODED_STREAM} bytes");
            }
            return Ok(out);
        }
        Err(e) => e,
    };

    // PDF 1.6 writers occasionally leave leading ASCII whitespace before the zlib header
    // or omit/truncate the trailing 4-byte Adler-32 checksum after a complete RFC 1951
    // deflate stream (ending in a valid BFINAL EOB block).
    let trimmed = {
        let start = raw
            .iter()
            .position(|&b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .unwrap_or(raw.len());
        &raw[start..]
    };
    if trimmed.len() != raw.len()
        && valid_zlib_header(trimmed)
        && let Ok(out) = try_zlib(trimmed)
    {
        if out.len() > MAX_DECODED_STREAM {
            bail!("PDF stream decompresses beyond {MAX_DECODED_STREAM} bytes");
        }
        return Ok(out);
    }

    if valid_zlib_header(trimmed) && (trimmed[1] & 0x20) == 0 {
        let deflate_input = &trimmed[2..];
        let mut decoder = flate2::read::DeflateDecoder::new(deflate_input);
        let mut out = Vec::new();
        if (&mut decoder)
            .take(MAX_DECODED_STREAM as u64 + 1)
            .read_to_end(&mut out)
            .is_ok()
        {
            if out.len() > MAX_DECODED_STREAM {
                bail!("PDF stream decompresses beyond {MAX_DECODED_STREAM} bytes");
            }
            let consumed = decoder.total_in() as usize;
            let trailing = deflate_input.get(consumed..).unwrap_or(&[]);
            let trailing_non_ws = trailing.iter().rev().skip_while(|&&b| is_ws(b)).count();
            // Accept only when the RFC 1951 stream completed cleanly and at most the
            // 4-byte Adler-32 trailer was missing, truncated, or mismatched.
            if trailing_non_ws <= 4 {
                return Ok(out);
            }
        }
    }

    bail!("PDF: FlateDecode failed: {first_err}")
}

fn decode_stream(dict: &[(String, Obj)], raw: &[u8]) -> Result<Vec<u8>> {
    let filters: Vec<String> = match dict.iter().find(|(k, _)| k == "Filter").map(|(_, v)| v) {
        None => Vec::new(),
        Some(Obj::Name(n)) => vec![n.clone()],
        Some(Obj::Array(a)) => a
            .iter()
            .filter_map(|o| o.name().map(str::to_string))
            .collect(),
        Some(_) => bail!("PDF: bad /Filter"),
    };
    if dict
        .iter()
        .any(|(k, v)| k == "DecodeParms" && !matches!(v, Obj::Null))
    {
        return unsupported("PDF streams with /DecodeParms (predictors) are not decoded");
    }
    let mut data = raw.to_vec();
    for f in filters {
        match f.as_str() {
            "FlateDecode" | "Fl" => {
                data = decompress_flate(&data)?;
            }
            other => return unsupported(format!("PDF stream filter /{other} is not decoded")),
        }
    }
    Ok(data)
}

impl Doc {
    fn parse(data: &[u8]) -> Result<Doc> {
        if !data.starts_with(b"%PDF-") && !data.windows(5).take(1024).any(|w| w == b"%PDF-") {
            bail!("not a PDF document");
        }
        let mut offsets = HashMap::new();
        // Index every "N G obj" (later definitions win, matching incremental updates).
        let b = data;
        let mut i = 0;
        while let Some(rel) = b[i..].windows(3).position(|w| w == b"obj") {
            let at = i + rel;
            i = at + 3;
            if b.get(at + 3).is_some_and(|c| !is_ws(*c) && !is_delim(*c)) {
                continue;
            }
            // walk back: ws, generation, ws, object number
            let mut j = at;
            while j > 0 && is_ws(b[j - 1]) {
                j -= 1;
            }
            let gen_end = j;
            while j > 0 && b[j - 1].is_ascii_digit() {
                j -= 1;
            }
            if j == gen_end {
                continue;
            }
            while j > 0 && is_ws(b[j - 1]) {
                j -= 1;
            }
            let num_end = j;
            while j > 0 && b[j - 1].is_ascii_digit() {
                j -= 1;
            }
            if j == num_end {
                continue;
            }
            if let Ok(n) = std::str::from_utf8(&b[j..num_end])
                .unwrap_or("x")
                .parse::<u32>()
            {
                offsets.insert(n, at + 3);
            }
        }
        let mut doc = Doc {
            data: data.to_vec(),
            offsets,
            objstm: HashMap::new(),
        };
        // Object streams.
        let ids: Vec<u32> = doc.offsets.keys().copied().collect();
        for id in ids {
            let Ok(o) = doc.direct(id) else { continue };
            if let Obj::Stream(d, raw) = &o
                && d.iter()
                    .any(|(k, v)| k == "Type" && v.name() == Some("ObjStm"))
            {
                let n = d
                    .iter()
                    .find(|(k, _)| k == "N")
                    .and_then(|(_, v)| v.num())
                    .unwrap_or(0.0) as usize;
                let first = d
                    .iter()
                    .find(|(k, _)| k == "First")
                    .and_then(|(_, v)| v.num())
                    .unwrap_or(0.0) as usize;
                let body = decode_stream(d, raw)?;
                let mut lx = Lexer { b: &body, pos: 0 };
                let mut pairs = Vec::new();
                for _ in 0..n.min(100_000) {
                    let (Some(Obj::Num(a)), Some(Obj::Num(off))) = (lx.object(0)?, lx.object(0)?)
                    else {
                        break;
                    };
                    pairs.push((a as u32, off as usize));
                }
                for (oid, off) in pairs {
                    if doc.offsets.contains_key(&oid) {
                        continue;
                    }
                    let mut lx = Lexer {
                        b: &body,
                        pos: first.saturating_add(off).min(body.len()),
                    };
                    if let Some(o) = lx.object(0)? {
                        doc.objstm.insert(oid, o);
                    }
                }
            }
        }
        Ok(doc)
    }

    fn direct(&self, id: u32) -> Result<Obj> {
        if let Some(o) = self.objstm.get(&id) {
            return Ok(o.clone());
        }
        let Some(&off) = self.offsets.get(&id) else {
            return Ok(Obj::Null);
        };
        let mut lx = Lexer {
            b: &self.data,
            pos: off,
        };
        let Some(o) = lx.object(0)? else {
            return Ok(Obj::Null);
        };
        lx.skip_ws();
        if self.data[lx.pos..].starts_with(b"stream") {
            let Obj::Dict(d) = o else {
                bail!("PDF: stream without a dictionary");
            };
            let mut p = lx.pos + 6;
            let mut ws_end = p;
            while matches!(self.data.get(ws_end), Some(b' ' | b'\t')) {
                ws_end += 1;
            }
            if matches!(self.data.get(ws_end), Some(b'\r' | b'\n')) {
                p = ws_end;
            }
            if self.data.get(p) == Some(&b'\r') {
                p += 1;
            }
            if self.data.get(p) == Some(&b'\n') {
                p += 1;
            }
            let len = match d.iter().find(|(k, _)| k == "Length").map(|(_, v)| v) {
                Some(Obj::Num(n)) if *n >= 0.0 => Some(*n as usize),
                Some(Obj::Ref(r)) if *r != id => self
                    .direct(*r)?
                    .num()
                    .filter(|n| *n >= 0.0)
                    .map(|n| n as usize),
                _ => None,
            };
            let length_matches_endstream = |l: usize| -> bool {
                let Some(tail) = self.data.get(p.saturating_add(l)..) else {
                    return false;
                };
                let ws = tail.iter().take_while(|&&b| is_ws(b)).count();
                tail.get(ws..)
                    .is_some_and(|rest| rest.starts_with(b"endstream"))
            };
            let end = match len {
                Some(l) if length_matches_endstream(l) => p + l,
                _ => {
                    let rel = self.data[p..]
                        .windows(9)
                        .position(|w| w == b"endstream")
                        .ok_or_else(|| anyhow!("PDF: stream without endstream"))?;
                    let mut e = p + rel;
                    // Strip at most one EOL marker (\r\n, \n, or \r) before `endstream` so
                    // binary payloads ending in 0x0A/0x0D (e.g. a zlib Adler-32 byte) stay intact.
                    if e >= p + 2 && self.data[e - 2] == b'\r' && self.data[e - 1] == b'\n' {
                        e -= 2;
                    } else if e > p && (self.data[e - 1] == b'\n' || self.data[e - 1] == b'\r') {
                        e -= 1;
                    }
                    e
                }
            };
            return Ok(Obj::Stream(d, self.data[p..end].to_vec()));
        }
        Ok(o)
    }

    fn resolve(&self, o: &Obj) -> Result<Obj> {
        let mut cur = o.clone();
        for _ in 0..32 {
            match cur {
                Obj::Ref(id) => cur = self.direct(id)?,
                other => return Ok(other),
            }
        }
        bail!("PDF: reference cycle")
    }

    fn root(&self) -> Result<Obj> {
        // trailer dictionary or cross-reference stream
        let data = &self.data;
        let mut root_ref = None;
        let mut search = 0;
        while let Some(rel) = data[search..].windows(7).position(|w| w == b"trailer") {
            let at = search + rel + 7;
            search = at;
            let mut lx = Lexer { b: data, pos: at };
            if let Ok(Some(t)) = lx.object(0)
                && let Some(r) = t.get("Root")
            {
                root_ref = Some(r.clone());
            }
        }
        if root_ref.is_none() {
            for id in self.offsets.keys() {
                if let Ok(o) = self.direct(*id) {
                    if o.get("Type").and_then(Obj::name) == Some("XRef") {
                        if let Some(r) = o.get("Root") {
                            root_ref = Some(r.clone());
                        }
                    } else if o.get("Type").and_then(Obj::name) == Some("Catalog")
                        && root_ref.is_none()
                    {
                        root_ref = Some(Obj::Ref(*id));
                    }
                }
            }
        }
        let root = self.resolve(&root_ref.ok_or_else(|| anyhow!("PDF: no document catalog"))?)?;
        Ok(root)
    }

    fn first_page(&self) -> Result<(Obj, Vec<Obj>)> {
        let root = self.root()?;
        let mut node = self.resolve(
            root.get("Pages")
                .ok_or_else(|| anyhow!("PDF: catalog without /Pages"))?,
        )?;
        let mut ancestors = Vec::new();
        for _ in 0..64 {
            match node.get("Type").and_then(Obj::name) {
                Some("Page") => return Ok((node, ancestors)),
                _ => {
                    let kids = match node.get("Kids") {
                        Some(k) => self.resolve(k)?,
                        None => bail!("PDF: page tree without /Kids"),
                    };
                    let Obj::Array(kids) = kids else {
                        bail!("PDF: /Kids is not an array");
                    };
                    let first = kids.first().ok_or_else(|| anyhow!("PDF has no pages"))?;
                    let next = self.resolve(first)?;
                    ancestors.push(node);
                    node = next;
                }
            }
        }
        bail!("PDF page tree too deep")
    }
}

fn rect_of(doc: &Doc, o: &Obj) -> Result<[f64; 4]> {
    let Obj::Array(a) = doc.resolve(o)? else {
        bail!("PDF: page box is not an array");
    };
    let v: Vec<f64> = a
        .iter()
        .map(|x| {
            doc.resolve(x)
                .ok()
                .and_then(|x| x.num())
                .unwrap_or(f64::NAN)
        })
        .collect();
    if v.len() != 4 || v.iter().any(|x| !x.is_finite()) {
        bail!("PDF: malformed page box");
    }
    Ok([
        v[0].min(v[2]),
        v[1].min(v[3]),
        v[0].max(v[2]),
        v[1].max(v[3]),
    ])
}

#[derive(Debug, Clone, Copy)]
enum FillSpace {
    Rgb,
    Gray,
}

#[derive(Debug, Clone, Copy)]
struct Gs {
    ctm: Affine,
    fill: [u8; 3],
    alpha: f64,
    space: FillSpace,
}

fn to_u8(v: f64) -> u8 {
    (v.clamp(0.0, 1.0) * 255.0).round() as u8
}

/// A parsed single-page PDF, ready to rasterize at any scale.
#[derive(Debug, Clone)]
pub(crate) struct PdfImage {
    pub width: f64,
    pub height: f64,
    origin: (f64, f64),
    draws: DrawList,
}

impl PdfImage {
    pub fn parse(bytes: &[u8]) -> Result<PdfImage> {
        let doc = Doc::parse(bytes)?;
        let (page, ancestors) = doc.first_page()?;
        let inherited = |key: &str| -> Option<Obj> {
            page.get(key)
                .cloned()
                .or_else(|| ancestors.iter().rev().find_map(|a| a.get(key).cloned()))
        };
        let media = rect_of(
            &doc,
            &inherited("MediaBox").ok_or_else(|| anyhow!("PDF page has no /MediaBox"))?,
        )?;
        if let Some(crop) = inherited("CropBox") {
            let c = rect_of(&doc, &crop)?;
            if c.iter()
                .zip(media.iter())
                .any(|(a, b)| (a - b).abs() > 1e-6)
            {
                return unsupported(
                    "PDF pages with a /CropBox different from the /MediaBox are not reproduced",
                );
            }
        }
        if let Some(rot) = inherited("Rotate")
            && doc.resolve(&rot)?.num().unwrap_or(0.0) % 360.0 != 0.0
        {
            return unsupported("rotated PDF pages (/Rotate) are not reproduced");
        }
        let resources = match inherited("Resources") {
            Some(r) => doc.resolve(&r)?,
            None => Obj::Dict(Vec::new()),
        };
        let contents = match page.get("Contents") {
            None => Vec::new(),
            Some(c) => match doc.resolve(c)? {
                Obj::Array(items) => {
                    let mut out = Vec::new();
                    for it in items {
                        if let Obj::Stream(d, raw) = doc.resolve(&it)? {
                            out.extend(decode_stream(&d, &raw)?);
                            out.push(b'\n');
                        }
                    }
                    out
                }
                Obj::Stream(d, raw) => decode_stream(&d, &raw)?,
                _ => Vec::new(),
            },
        };
        let width = media[2] - media[0];
        let height = media[3] - media[1];
        if !(width > 0.0 && height > 0.0 && width <= 16_384.0 && height <= 16_384.0) {
            bail!("PDF page size {width}x{height} is out of range");
        }
        let draws = interpret(&doc, &resources, &contents)?;
        Ok(PdfImage {
            width,
            height,
            origin: (media[0], media[1]),
            draws,
        })
    }

    /// Pixel size at `scale`: `actool` rounds PDF page sizes to the nearest pixel (SVG sizes are
    /// rounded up).
    pub fn pixel_size(&self, scale: f64) -> (usize, usize) {
        let r = |v: f64| ((v + 0.5 + 1e-9).floor() as usize).max(1);
        (r(self.width * scale), r(self.height * scale))
    }

    pub fn render(&self, scale: f64) -> Canvas {
        let (w, h) = self.pixel_size(scale);
        let mut canvas = Canvas::new(w, h);
        // PDF user space is y-up; the canvas is y-down with the page at the bottom-left origin.
        let dev = Affine::new(
            scale,
            0.0,
            0.0,
            -scale,
            -self.origin.0 * scale,
            h as f64 + self.origin.1 * scale,
        );
        for (path, rule, rgb, alpha) in &self.draws {
            let mask = fill_mask(&path.transformed(&dev), w, h, *rule);
            canvas.fill(&mask, *rgb, *alpha);
        }
        canvas
    }
}

fn resource(doc: &Doc, resources: &Obj, category: &str, name: &str) -> Result<Option<Obj>> {
    let Some(cat) = resources.get(category) else {
        return Ok(None);
    };
    let cat = doc.resolve(cat)?;
    match cat.get(name) {
        Some(o) => Ok(Some(doc.resolve(o)?)),
        None => Ok(None),
    }
}

fn icc_is_srgb(doc: &Doc, stream: &Obj) -> Result<bool> {
    let Obj::Stream(d, raw) = stream else {
        return Ok(false);
    };
    let n = d
        .iter()
        .find(|(k, _)| k == "N")
        .and_then(|(_, v)| v.num())
        .unwrap_or(0.0);
    if n != 3.0 {
        return Ok(false);
    }
    let _ = doc;
    let prof = decode_stream(d, raw)?;
    let ascii = prof.windows(4).any(|w| w == b"sRGB");
    let utf16 = prof
        .windows(8)
        .any(|w| w == [0, b's', 0, b'R', 0, b'G', 0, b'B']);
    Ok(ascii || utf16)
}

fn color_space(doc: &Doc, resources: &Obj, name: &str) -> Result<FillSpace> {
    match name {
        "DeviceRGB" | "RGB" => return Ok(FillSpace::Rgb),
        "DeviceGray" | "G" => return Ok(FillSpace::Gray),
        "Pattern" => return unsupported("PDF color space /Pattern is not reproduced"),
        "DeviceCMYK" | "CMYK" => {
            return unsupported("PDF DeviceCMYK fill colors are not color-matched")
        }
        _ => {}
    }
    let Some(cs) = resource(doc, resources, "ColorSpace", name)? else {
        bail!("PDF: unknown color space /{name}");
    };
    match &cs {
        Obj::Name(n) if n == "DeviceRGB" => Ok(FillSpace::Rgb),
        Obj::Name(n) if n == "DeviceGray" => Ok(FillSpace::Gray),
        Obj::Array(a) if a.first().and_then(Obj::name) == Some("ICCBased") => {
            let prof = doc.resolve(a.get(1).unwrap_or(&Obj::Null))?;
            if icc_is_srgb(doc, &prof)? {
                Ok(FillSpace::Rgb)
            } else {
                unsupported(format!(
                    "PDF color space /{name} (ICC profile other than sRGB) is not color-matched"
                ))
            }
        }
        _ => unsupported(format!("PDF color space /{name} is not reproduced")),
    }
}

fn interpret(doc: &Doc, resources: &Obj, content: &[u8]) -> Result<DrawList> {
    let mut lx = Lexer { b: content, pos: 0 };
    let mut operands: Vec<Obj> = Vec::new();
    let mut gs = Gs {
        ctm: Affine::IDENTITY,
        fill: [0, 0, 0],
        alpha: 1.0,
        space: FillSpace::Gray,
    };
    let mut stack: Vec<Gs> = Vec::new();
    let mut path = Path::new();
    let mut draws = DrawList::new();
    let mut ops = 0usize;
    while let Some(o) = lx.object(0)? {
        let Obj::Op(op) = o else {
            operands.push(o);
            if operands.len() > 64 {
                bail!("PDF content: too many operands");
            }
            continue;
        };
        ops += 1;
        if ops > 5_000_000 {
            bail!("PDF content stream too long");
        }
        // Operators consume their operands from the top of the stack (extra ones are ignored,
        // like CoreGraphics does).
        let arity = match op.as_str() {
            "cm" => 6,
            "c" => 6,
            "re" | "v" | "y" => 4,
            "rg" => 3,
            "m" | "l" => 2,
            "g" => 1,
            _ => operands.len(),
        };
        if operands.len() < arity {
            bail!("PDF content: operator '{op}' expects {arity} operands");
        }
        let first = operands.len() - arity;
        let n = |i: usize| -> Result<f64> {
            operands
                .get(first + i)
                .and_then(Obj::num)
                .ok_or_else(|| anyhow!("PDF content: operator '{op}' expects numbers"))
        };
        let pt = |i: usize| -> Result<(f64, f64)> { Ok((n(i)?, n(i + 1)?)) };
        match op.as_str() {
            "q" => {
                if stack.len() > 256 {
                    bail!("PDF content: graphics state stack overflow");
                }
                stack.push(gs);
            }
            "Q" => {
                if let Some(s) = stack.pop() {
                    gs = s;
                }
            }
            "cm" => {
                let m = Affine::new(n(0)?, n(1)?, n(2)?, n(3)?, n(4)?, n(5)?);
                gs.ctm = gs.ctm.after(&m);
                if !gs.ctm.is_finite() {
                    bail!("PDF content: non-finite transform");
                }
            }
            "m" => path.move_to(gs.ctm.apply(pt(0)?)),
            "l" => path.line_to(gs.ctm.apply(pt(0)?)),
            "c" => path.cubic_to(
                gs.ctm.apply(pt(0)?),
                gs.ctm.apply(pt(2)?),
                gs.ctm.apply(pt(4)?),
            ),
            "v" => {
                let c1 = path.current().unwrap_or(gs.ctm.apply(pt(0)?));
                path.cubic_to(c1, gs.ctm.apply(pt(0)?), gs.ctm.apply(pt(2)?));
            }
            "y" => {
                let p = gs.ctm.apply(pt(2)?);
                path.cubic_to(gs.ctm.apply(pt(0)?), p, p);
            }
            "h" => path.close(),
            "re" => {
                let (x, y, w, h) = (n(0)?, n(1)?, n(2)?, n(3)?);
                let mut r = Path::new();
                r.rect(x, y, w, h);
                path.append_transformed(&r, &gs.ctm);
            }
            "f" | "F" | "f*" => {
                let rule = if op == "f*" {
                    FillRule::EvenOdd
                } else {
                    FillRule::NonZero
                };
                if gs.alpha > 0.0 && !path.is_empty() {
                    draws.push((std::mem::take(&mut path), rule, gs.fill, gs.alpha));
                } else {
                    path = Path::new();
                }
            }
            "n" => path = Path::new(),
            "W" | "W*" => {
                return unsupported(
                    "PDF clipping paths (W / W*) are not reproduced; compile with actool or flatten clipped vector artwork",
                );
            }
            "S" | "s" | "B" | "B*" | "b" | "b*" => {
                return unsupported("PDF strokes are not reproduced; outline strokes before export")
            }
            "rg" => {
                gs.space = FillSpace::Rgb;
                gs.fill = [to_u8(n(0)?), to_u8(n(1)?), to_u8(n(2)?)];
            }
            "g" => {
                gs.space = FillSpace::Gray;
                let v = to_u8(n(0)?);
                gs.fill = gray_to_srgb(v);
            }
            "k" => return unsupported("PDF DeviceCMYK fill colors are not color-matched"),
            "cs" => {
                let name = operands
                    .last()
                    .and_then(Obj::name)
                    .unwrap_or("")
                    .to_string();
                gs.space = color_space(doc, resources, &name)?;
                gs.fill = match gs.space {
                    FillSpace::Rgb => [0, 0, 0],
                    FillSpace::Gray => gray_to_srgb(0),
                };
            }
            "sc" | "scn" => {
                if operands.iter().any(|o| matches!(o, Obj::Name(_))) {
                    return unsupported("PDF pattern fills are not reproduced");
                }
                let comps = match gs.space {
                    FillSpace::Rgb => 3,
                    FillSpace::Gray => 1,
                };
                if operands.len() < comps {
                    bail!("PDF content: bad color operands for '{op}'");
                }
                let v: Vec<f64> = operands[operands.len() - comps..]
                    .iter()
                    .filter_map(Obj::num)
                    .collect();
                if v.len() != comps {
                    bail!("PDF content: bad color operands for '{op}'");
                }
                gs.fill = match gs.space {
                    FillSpace::Rgb => [to_u8(v[0]), to_u8(v[1]), to_u8(v[2])],
                    FillSpace::Gray => gray_to_srgb(to_u8(v[0])),
                };
            }
            "gs" => {
                let name = operands
                    .last()
                    .and_then(Obj::name)
                    .unwrap_or("")
                    .to_string();
                let Some(ext) = resource(doc, resources, "ExtGState", &name)? else {
                    bail!("PDF: unknown ExtGState /{name}");
                };
                for (k, v) in ext.dict().unwrap_or(&[]) {
                    let v = doc.resolve(v)?;
                    match k.as_str() {
                        "ca" => gs.alpha = v.num().unwrap_or(1.0).clamp(0.0, 1.0),
                        "BM" => {
                            let ok = match &v {
                                Obj::Name(n) => n == "Normal" || n == "Compatible",
                                Obj::Array(a) => a
                                    .first()
                                    .and_then(Obj::name)
                                    .is_some_and(|n| n == "Normal" || n == "Compatible"),
                                _ => false,
                            };
                            if !ok {
                                return unsupported(
                                    "PDF blend modes other than Normal are not reproduced",
                                );
                            }
                        }
                        "SMask" => {
                            if v.name() != Some("None") {
                                return unsupported("PDF soft masks are not reproduced");
                            }
                        }
                        "Font" | "TR" | "TR2" | "BG" | "BG2" | "UCR" | "UCR2" | "HT" => {
                            return unsupported(format!("PDF ExtGState /{k} is not reproduced"));
                        }
                        _ => {}
                    }
                }
            }
            "Do" => {
                return unsupported("PDF XObjects (embedded images / forms) are not reproduced")
            }
            "BI" | "ID" | "EI" => return unsupported("PDF inline images are not reproduced"),
            "sh" => return unsupported("PDF shadings (gradients) are not reproduced"),
            "BT" | "ET" | "Tj" | "TJ" | "'" | "\"" | "Tf" | "Td" | "TD" | "Tm" | "T*" | "Tc"
            | "Tw" | "Tz" | "TL" | "Tr" | "Ts" | "d0" | "d1" => {
                return unsupported("PDF text is not reproduced; convert text to outlines")
            }
            // Stroke-only and marked-content state: no effect on fills.
            "w" | "J" | "j" | "M" | "d" | "ri" | "i" | "RG" | "G" | "K" | "CS" | "SC" | "SCN"
            | "BMC" | "BDC" | "EMC" | "MP" | "DP" | "BX" | "EX" => {}
            "]" | "{" | "}" | ">" | ")" | "?" => continue,
            other => return unsupported(format!("PDF operator '{other}' is not reproduced")),
        }
        operands.clear();
    }
    Ok(draws)
}

/// DeviceGray drawn into an sRGB bitmap: CoreGraphics treats device gray as sRGB-encoded gray.
fn gray_to_srgb(v: u8) -> [u8; 3] {
    [v, v, v]
}

#[cfg(test)]
mod tests {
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
        out.extend_from_slice(
            format!("xref\n0 {}\n0000000000 65535 f \n", objs.len() + 1).as_bytes(),
        );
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
}
