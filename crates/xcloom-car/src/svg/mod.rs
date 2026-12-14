//! Safe XML / SVG handling for asset catalogs:
//! - hardened `quick-xml` parsing with XXE, entity-expansion, depth, node, and attribute guards,
//! - an SVG renderer for the subset `actool` users ship as vector images,
//! - SF Symbol template normalization (glyph metrics + standalone glyph SVGs).

mod parse;
mod path;
mod render;
mod symbol;

use anyhow::Result;
use std::fmt;

#[cfg(test)]
pub(crate) use parse::parse_xml;
#[cfg(test)]
pub(crate) use path::parse_path_data;
pub(crate) use render::SvgImage;
#[cfg(test)]
pub(crate) use symbol::fmt_g;
pub(crate) use symbol::{
    parse_symbol_template, SymbolGlyph, GLYPH_CACHE_POINT_SIZES, GLYPH_MACOS_CACHE_POINT_SIZES,
    GLYPH_MACOS_REFERENCE_POINT_SIZE, GLYPH_REFERENCE_POINT_SIZE,
};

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

#[cfg(test)]
mod tests;
