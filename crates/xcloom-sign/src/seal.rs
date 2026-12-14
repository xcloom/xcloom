use crate::verify;
use anyhow::{bail, Result};
use std::path::Path;

/// The cdhashes named by a requirement made only of `cdhash H"..."` clauses joined by `or` (what
/// codesign seals ad-hoc nested code with); `None` for any other requirement.
pub(crate) fn cdhash_only_requirement(req: &str) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    for clause in req.split(" or ") {
        let hex_str = clause
            .trim()
            .strip_prefix("cdhash H\"")?
            .strip_suffix('"')?;
        out.push(hex::decode(hex_str).ok()?);
    }
    (!out.is_empty()).then_some(out)
}

pub(crate) fn cdhash_prefix_matches(full: &[u8], sealed: &[u8]) -> bool {
    !sealed.is_empty() && full.len() >= sealed.len() && &full[..sealed.len()] == sealed
}

/// A sealed nested-code entry must name one of the nested item's slices in `cdhash`, and a
/// cdhash-only requirement must accept every slice: codesign evaluates it against the slice the
/// host runs, so a requirement listing one slice of a universal binary fails on the other hosts.
pub(crate) fn check_nested_code_seal(
    rel: &str,
    sealed_cdhash: &[u8],
    requirement: Option<&str>,
    slice_cdhashes: &[Vec<u8>],
) -> Result<()> {
    if !slice_cdhashes
        .iter()
        .any(|h| cdhash_prefix_matches(h, sealed_cdhash))
    {
        bail!("sealed nested code cdhash mismatch after signing: {rel}");
    }
    if let Some(listed) = requirement.and_then(cdhash_only_requirement) {
        for (i, h) in slice_cdhashes.iter().enumerate() {
            if !listed.iter().any(|l| cdhash_prefix_matches(h, l)) {
                bail!(
                    "sealed nested code '{rel}': its requirement names no cdhash of slice {i} (of {}), so codesign rejects it on hosts that run that slice",
                    slice_cdhashes.len()
                );
            }
        }
    }
    Ok(())
}

pub(crate) fn extract_nested_code_seal(
    item_path: &Path,
    enclosing_root: &Path,
) -> Option<(Vec<u8>, String)> {
    let rep =
        verify::verify_signature_pure_with_enclosing_root(item_path, Some(enclosing_root)).ok()?;
    if rep.cdhash_sha256.len() < 40 {
        return None;
    }
    let cdhash_20 = hex::decode(&rep.cdhash_sha256[..40]).ok()?;
    let req_str = if rep.adhoc || rep.identifier.is_empty() {
        // Like codesign: the preferred slice first, then every other slice in file order.
        let mut hashes: Vec<&str> = vec![&rep.cdhash_sha256[..40]];
        for h in &rep.slice_cdhashes {
            if h.len() >= 40 && !hashes.contains(&&h[..40]) {
                hashes.push(&h[..40]);
            }
        }
        hashes
            .iter()
            .map(|h| format!("cdhash H\"{h}\""))
            .collect::<Vec<_>>()
            .join(" or ")
    } else if rep.apple_generic_anchor {
        format!("anchor apple generic and identifier \"{}\"", rep.identifier)
    } else {
        format!("identifier \"{}\"", rep.identifier)
    };
    Some((cdhash_20, req_str))
}
