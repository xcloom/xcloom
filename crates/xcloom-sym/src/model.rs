use serde::{Deserialize, Serialize};

/// One source-level frame of a symbolicated address, in the same order `atos -i` prints them:
/// the innermost inlined callee first, the concrete (out-of-line) function last.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFrame {
    pub function: String,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
    /// `true` for frames that were inlined into their caller (every frame except the last).
    pub inlined: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolicatedLocation {
    pub query_address: String,
    pub vmaddr: String,
    pub image_name: String,
    pub uuid: String,
    pub symbol: String,
    pub symbol_offset: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inlined_frames: Vec<String>,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
    /// `false` when neither the symbol table nor DWARF covers the address; `symbol` then holds
    /// the bare address and must be read as "unknown", never as a function name.
    #[serde(default)]
    pub resolved: bool,
    /// Per-frame function + source location (innermost inlined frame first), from DWARF.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<SourceFrame>,
}

impl SymbolicatedLocation {
    /// Text of an address nothing resolves: the address that was looked up and where it falls
    /// in its image, `0x1a0001234 (libsystem_kernel.dylib + 4660)`. Shared by `xcloom crash`
    /// and `xcloom symbolicate`.
    pub fn unresolved_text(&self) -> String {
        format!(
            "{} ({} + {})",
            self.query_address, self.image_name, self.symbol_offset
        )
    }

    /// Human-readable lines for this location, one per source frame (innermost first), in the
    /// `name (in image) (file:line)` shape `atos -i` uses. Unresolved addresses are labelled.
    pub fn display_lines(&self) -> Vec<String> {
        if !self.resolved {
            return vec![format!(
                "{} [unresolved: no symbol or DWARF range covers this address]",
                self.unresolved_text()
            )];
        }
        if self.frames.is_empty() {
            let src = match (&self.file, self.line) {
                (Some(f), Some(l)) => format!(" ({f}:{l})"),
                _ => String::new(),
            };
            return vec![format!(
                "{} (in {}) + {}{}",
                self.symbol, self.image_name, self.symbol_offset, src
            )];
        }
        self.frames
            .iter()
            .map(|fr| {
                let src = match (&fr.file, fr.line) {
                    (Some(f), Some(l)) => format!(" ({f}:{l})"),
                    (Some(f), None) => format!(" ({f})"),
                    _ => String::new(),
                };
                if fr.inlined {
                    format!("{} (in {}) [inlined]{}", fr.function, self.image_name, src)
                } else {
                    format!(
                        "{} (in {}) + {}{}",
                        fr.function, self.image_name, self.symbol_offset, src
                    )
                }
            })
            .collect()
    }
}

pub type SymbolicatedFrame = SymbolicatedLocation;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashThreadReport {
    pub index: usize,
    pub name: Option<String>,
    pub triggered: bool,
    pub frames: Vec<String>,
    pub rich_frames: Vec<SymbolicatedLocation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolicatedCrashReport {
    pub app_name: String,
    pub exception_summary: String,
    pub faulting_thread: Option<usize>,
    pub matched_dsyms: Vec<String>,
    pub threads: Vec<CrashThreadReport>,
    pub elapsed_ms: f64,
}
