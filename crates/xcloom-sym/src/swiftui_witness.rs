use crate::{clean_symbol_name, LoadedDsymSlice};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwiftUiBodyWitnessKind {
    View,
    ViewModifier,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwiftUiBodyWitnessInfo {
    pub kind: SwiftUiBodyWitnessKind,
    pub qualified_type: String,
    pub short_name: String,
    pub raw_symbol: String,
    pub demangled_symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<u32>,
}

fn strip_leading_generic_clause(mut s: &str) -> &str {
    s = s.trim_start();
    if !s.starts_with('<') {
        return s;
    }
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return s[idx + 1..].trim_start();
                }
            }
            _ => {}
        }
    }
    s
}

fn short_type_name_from_qualified(qualified: &str) -> String {
    let mut last_seg_start = 0usize;
    let mut angle_depth = 0usize;
    let mut paren_depth = 0usize;
    for (idx, ch) in qualified.char_indices() {
        match ch {
            '<' => angle_depth += 1,
            '>' => angle_depth = angle_depth.saturating_sub(1),
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            '.' if angle_depth == 0 && paren_depth == 0 => {
                last_seg_start = idx + 1;
            }
            _ => {}
        }
    }
    let mut tail = qualified[last_seg_start..].trim();
    if let Some(inner) = tail.strip_prefix('(').and_then(|t| t.strip_suffix(')'))
        && let Some((priv_name, _)) = inner.split_once(" in ")
    {
        tail = priv_name.trim();
    }
    if let Some((base, _)) = tail.split_once('<') {
        let b = base.trim();
        if !b.is_empty() {
            return b.to_string();
        }
    }
    tail.to_string()
}

/// Classify a raw Mach-O symbol as a `SwiftUI.View.body` or `SwiftUI.ViewModifier.body`
/// protocol witness thunk (`TW`), returning `(kind, qualified_type, short_name, demangled)`.
///
/// Matches both opaque `var body: some View` and concrete `var body: Text` witnesses while
/// rejecting `SwiftUI.Scene.body`, `SwiftUI.ToolbarContent.body`, `SwiftUI.Commands.body`,
/// concrete getters, and closures.
pub fn classify_swiftui_body_witness_symbol(
    raw_sym: &str,
) -> Option<(SwiftUiBodyWitnessKind, String, String, String)> {
    let trimmed = raw_sym.trim();
    if trimmed.is_empty() {
        return None;
    }
    let demangled = clean_symbol_name(trimmed);
    let (kind, proto_marker) =
        if demangled.starts_with("protocol witness for SwiftUI.View.body.getter") {
            (SwiftUiBodyWitnessKind::View, " : SwiftUI.View")
        } else if demangled.starts_with("protocol witness for SwiftUI.ViewModifier.body(") {
            (
                SwiftUiBodyWitnessKind::ViewModifier,
                " : SwiftUI.ViewModifier",
            )
        } else {
            return None;
        };

    let (_, after_conf) = demangled.split_once(" in conformance ")?;
    let after_generics = strip_leading_generic_clause(after_conf);
    let (qualified_raw, rest) = after_generics.split_once(proto_marker)?;
    // Ensure `proto_marker` is not a prefix of another protocol name such as `SwiftUI.ViewSomething`.
    if let Some(next_ch) = rest.chars().next()
        && (next_ch.is_ascii_alphanumeric() || next_ch == '_' || next_ch == '.')
    {
        return None;
    }
    let qualified_type = qualified_raw.trim().to_string();
    if qualified_type.is_empty() {
        return None;
    }
    let short_name = short_type_name_from_qualified(&qualified_type);
    if short_name.is_empty() {
        return None;
    }
    Some((kind, qualified_type, short_name, demangled))
}

fn is_usable_source_location(file: Option<&str>, line: Option<u32>) -> bool {
    let Some(f) = file else {
        return false;
    };
    let Some(l) = line else {
        return false;
    };
    l > 0 && !f.is_empty() && !f.contains("<compiler-generated>")
}

impl LoadedDsymSlice {
    /// Resolve a slice-relative `pc_offset` (`runtime_pc - image_load_address`) directly against
    /// this slice's `preferred_text_vmaddr` without requiring the runtime ASLR slide.
    pub fn symbolicate_pc_offset(&self, pc_offset: u64) -> crate::SymbolicatedLocation {
        let vmaddr = self.preferred_text_vmaddr.saturating_add(pc_offset);
        self.symbolicate_runtime_address(vmaddr, self.preferred_text_vmaddr)
    }

    /// Resolve a `pc_offset` recorded by SanitizerCoverage (`__sancov_pcs`) to a `SwiftUI.View`
    /// or `SwiftUI.ViewModifier` protocol witness thunk, enriching `<compiler-generated>:0`
    /// witness thunks with the concrete `body` implementation's DWARF `File.swift:line`.
    pub fn resolve_swiftui_body_witness_at_offset(
        &self,
        pc_offset: u64,
    ) -> Option<SwiftUiBodyWitnessInfo> {
        let vmaddr = self.preferred_text_vmaddr.saturating_add(pc_offset);
        let (entry_addr, raw_symbol) = self.lookup_raw_symtab_symbol(vmaddr)?;
        if vmaddr.saturating_sub(entry_addr) > 64 {
            return None;
        }
        let (kind, qualified_type, short_name, demangled_symbol) =
            classify_swiftui_body_witness_symbol(&raw_symbol)?;

        let mut resolved_file: Option<String> = None;
        let mut resolved_line: Option<u32> = None;
        let mut resolved_col: Option<u32> = None;

        for probe_vmaddr in [vmaddr, entry_addr, entry_addr.saturating_add(4)] {
            if let Some((f, l, c)) = self.lookup_dwarf_file_line(probe_vmaddr)
                && is_usable_source_location(f.as_deref(), l)
            {
                resolved_file = f;
                resolved_line = l;
                resolved_col = c;
                break;
            }
        }

        if !is_usable_source_location(resolved_file.as_deref(), resolved_line)
            && let Some(concrete_addr) = self.find_concrete_swiftui_body_addr(kind, &qualified_type)
        {
            for delta in [0u64, 4, 8, 12, 16] {
                if let Some((f, l, c)) =
                    self.lookup_dwarf_file_line(concrete_addr.saturating_add(delta))
                    && is_usable_source_location(f.as_deref(), l)
                {
                    resolved_file = f;
                    resolved_line = l;
                    resolved_col = c;
                    break;
                }
            }
        }

        Some(SwiftUiBodyWitnessInfo {
            kind,
            qualified_type,
            short_name,
            raw_symbol,
            demangled_symbol,
            file: resolved_file,
            line: resolved_line,
            column: resolved_col,
        })
    }

    fn find_concrete_swiftui_body_addr(
        &self,
        kind: SwiftUiBodyWitnessKind,
        qualified_type: &str,
    ) -> Option<u64> {
        let expected_prefix = match kind {
            SwiftUiBodyWitnessKind::View => format!("{qualified_type}.body.getter"),
            SwiftUiBodyWitnessKind::ViewModifier => format!("{qualified_type}.body(content:"),
        };
        for (addr, raw_name) in self.iter_raw_symtab_symbols() {
            if !raw_name.contains("4body") {
                continue;
            }
            if raw_name.ends_with("TW") {
                continue;
            }
            let dem = clean_symbol_name(raw_name);
            if dem.starts_with(&expected_prefix) {
                return Some(addr);
            }
        }
        None
    }
}
