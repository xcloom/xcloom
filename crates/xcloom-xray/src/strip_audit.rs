//! Symbol-table strip audit: reports only what stripping would still remove.
//!
//! `LC_SYMTAB` keeps three kinds of entries after a build: local and debug symbols (removed by
//! `STRIP_STYLE=non-global`), defined global symbols (kept by `non-global`, removed from an
//! executable by `STRIP_STYLE=all`), and undefined symbols (the imports dyld binds, kept by
//! every strip style). The insight names what is left and why instead of repeating build
//! settings the project may already use.

use crate::macho_deep::{MachoBinaryAudit, MH_EXECUTE};
use crate::report::fmt_bytes;
use crate::XrayInsight;

/// Local and debug symbols worth reporting.
const LOCAL_SYMBOL_BYTES_THRESHOLD: u64 = 64 * 1024;
/// Global symbols in executables worth reporting.
const EXECUTABLE_GLOBAL_BYTES_THRESHOLD: u64 = 256 * 1024;
/// Local-symbol bytes small enough to call the binary stripped.
const STRIPPED_LOCAL_RESIDUE_BYTES: u64 = 4 * 1024;

fn largest<'a>(
    bins: &[&'a MachoBinaryAudit],
    key: impl Fn(&MachoBinaryAudit) -> u64,
) -> Option<(&'a str, u64)> {
    bins.iter()
        .map(|b| (b.relative_path.as_str(), key(b)))
        .max_by_key(|(_, v)| *v)
}

pub(crate) fn symtab_insight(binaries: &[MachoBinaryAudit]) -> Option<XrayInsight> {
    let shipped: Vec<&MachoBinaryAudit> = binaries
        .iter()
        .filter(|b| !b.relative_path.contains(".dSYM/"))
        .collect();
    let local_syms: u64 = shipped.iter().map(|b| b.symtab.local_symbols as u64).sum();
    let local_bytes: u64 = shipped.iter().map(|b| b.symtab.local_bytes).sum();

    if local_bytes >= LOCAL_SYMBOL_BYTES_THRESHOLD {
        let (path, bytes) = largest(&shipped, |b| b.symtab.local_bytes)?;
        return Some(XrayInsight {
            severity: "MEDIUM".into(),
            title: "Local symbols left in Mach-O symbol tables (LC_SYMTAB)".into(),
            detail: format!(
                "{local_syms} local and debug symbols ({}) remain, most in {path} ({}). These are what stripping removes; exported and undefined symbols stay. Build with `STRIP_INSTALLED_PRODUCT=YES` and `DEPLOYMENT_POSTPROCESSING=YES` (`STRIP_STYLE=non-global`, or `all` for app executables), and keep dSYMs for symbolication.",
                fmt_bytes(local_bytes),
                fmt_bytes(bytes)
            ),
            estimated_savings_bytes: local_bytes,
        });
    }

    let executables: Vec<&MachoBinaryAudit> = shipped
        .iter()
        .copied()
        .filter(|b| b.filetype == MH_EXECUTE)
        .collect();
    let global_syms: u64 = executables
        .iter()
        .map(|b| b.symtab.global_symbols as u64)
        .sum();
    let global_bytes: u64 = executables.iter().map(|b| b.symtab.global_bytes).sum();
    if global_bytes < EXECUTABLE_GLOBAL_BYTES_THRESHOLD {
        return None;
    }
    let undefined_syms: u64 = executables
        .iter()
        .map(|b| b.symtab.undefined_symbols as u64)
        .sum();
    let undefined_bytes: u64 = executables.iter().map(|b| b.symtab.undefined_bytes).sum();
    let (path, bytes) = largest(&executables, |b| b.symtab.global_bytes)?;
    let local_note = if local_syms == 0 {
        "Local symbols are already stripped".to_string()
    } else if local_bytes < STRIPPED_LOCAL_RESIDUE_BYTES {
        // `strip` itself leaves a marker stab (`radr://5614542`) behind.
        format!(
            "Local symbols are already stripped ({local_syms} entries, {} left)",
            fmt_bytes(local_bytes)
        )
    } else {
        format!(
            "{local_syms} local symbols ({}) remain",
            fmt_bytes(local_bytes)
        )
    };
    Some(XrayInsight {
        severity: "LOW".into(),
        title: "Global symbols left in app executables (LC_SYMTAB)".into(),
        detail: format!(
            "{local_note}. What is left in the executables' symbol tables: {global_syms} defined global symbols ({}, most in {path} with {}), which `STRIP_STYLE=non-global` keeps, and {undefined_syms} undefined symbols ({}) that dyld needs to bind imports. Nothing links against an app or extension executable, so `STRIP_STYLE=all` on those targets would remove the global symbols; keep `non-global` on a target that a test bundle loads through `BUNDLE_LOADER`.",
            fmt_bytes(global_bytes),
            fmt_bytes(bytes),
            fmt_bytes(undefined_bytes)
        ),
        estimated_savings_bytes: global_bytes,
    })
}

#[cfg(test)]
#[path = "strip_audit_tests.rs"]
mod tests;
