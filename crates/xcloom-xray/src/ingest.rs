use crate::car::parse_assets_car;
use crate::code_size::{self, attribute_macho_code, DsymIndex};
use crate::dead_strip::{
    collect_json_resource_tokens, collect_plist_resource_tokens, extract_macho_dead_strip_facts,
    MAX_JSON_RESOURCE_SCAN_BYTES, MAX_PLIST_RESOURCE_SCAN_BYTES,
};
use crate::macho_deep::{inspect_macho_deep, is_probably_macho, MachoBinaryAudit};
use crate::model::{AnalyzedItem, FileSizeEntry};
use crate::reachability::{extract_imported_external_symbols, extract_macho_reachability_graph};
use crate::symbols::{demangle_symbol, parse_xcode_linkmap};
use anyhow::{Context, Result};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use xcloom_core::zip_read::ZipArchiveReader;

pub(crate) fn categorize_path(rel_path: &str, is_macho: bool) -> &'static str {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".car") {
        "Asset Catalogs (CAR)"
    } else if rel_path.contains("Frameworks/") || lower.ends_with(".dylib") {
        "Frameworks & Dylibs"
    } else if rel_path.contains("PlugIns/")
        || rel_path.contains("Extensions/")
        || lower.contains(".appex/")
    {
        "App Extensions"
    } else if is_macho {
        "Mach-O Binaries"
    } else if lower.contains(".mlmodelc/") || lower.ends_with(".mil") || lower.ends_with(".mlmodel")
    {
        "ML Models"
    } else if lower.contains(".lproj/")
        || lower.ends_with(".loctable")
        || lower.ends_with(".strings")
    {
        "Localizations"
    } else if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".heic")
        || lower.ends_with(".pdf")
        || lower.ends_with(".ttf")
        || lower.ends_with(".otf")
        || lower.ends_with(".mp4")
        || lower.ends_with(".m4a")
        || lower.ends_with(".wav")
    {
        "Media & Fonts"
    } else {
        "Other Resources"
    }
}

pub(crate) fn estimate_compressed_size(rel_path: &str, uncomp_len: u64) -> u64 {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".car")
        || lower.ends_with(".mp4")
        || lower.ends_with(".heic")
    {
        (uncomp_len as f64 * 0.96) as u64
    } else {
        (uncomp_len as f64 * 0.43) as u64
    }
}

pub(crate) fn stream_file_sha256(path: &Path) -> Result<(u64, String, [u8; 32])> {
    let mut f = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut total = 0u64;
    let mut first32 = [0u8; 32];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if total == 0 {
            let take = n.min(32);
            first32[..take].copy_from_slice(&buf[..take]);
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize()), first32))
}

pub(crate) fn analyze_in_memory_bytes(
    rel_path: String,
    compressed_bytes: u64,
    bytes: &[u8],
    dsyms: &DsymIndex,
) -> AnalyzedItem {
    let macho = if is_probably_macho(bytes) {
        inspect_macho_deep(&rel_path, bytes).ok()
    } else {
        None
    };
    analyze_in_memory_bytes_with_macho(rel_path, compressed_bytes, bytes, dsyms, macho)
}

pub(crate) fn analyze_in_memory_bytes_with_macho(
    rel_path: String,
    compressed_bytes: u64,
    bytes: &[u8],
    dsyms: &DsymIndex,
    macho: Option<MachoBinaryAudit>,
) -> AnalyzedItem {
    let sha256 = hex::encode(Sha256::digest(bytes));
    let is_dsym = rel_path.contains(".dSYM/");

    let lower = rel_path.to_ascii_lowercase();
    let sym_attr = if macho.is_some() && !is_dsym {
        attribute_macho_code(bytes, dsyms, 15).map(|mut s| {
            if let Some(reason) = s.data_unsized_reason.take() {
                s.data_unsized_reason = Some(format!("{rel_path}: {reason}"));
            }
            s
        })
    } else if lower.ends_with("linkmap.txt") && bytes.len() <= 64 * 1024 * 1024 {
        std::str::from_utf8(bytes)
            .ok()
            .and_then(|txt| parse_xcode_linkmap(txt, 15).ok())
    } else {
        None
    };

    let (dead_facts, reach_graph, imported_syms) = if macho.is_some() && !is_dsym {
        let df = extract_macho_dead_strip_facts(bytes);
        let imp = extract_imported_external_symbols(bytes);
        let rg = extract_macho_reachability_graph(bytes).map(|mut g| {
            // Stripped binaries leave most functions unnamed; the matching dSYM names them.
            let names = code_size::dsym_symbol_names(bytes, dsyms);
            if !names.is_empty() {
                g.name_unnamed_functions(|addr| names.get(&addr).map(|n| demangle_symbol(n)));
            }
            g
        });
        (df, rg, (!imp.is_empty()).then_some(imp))
    } else {
        (None, None, None)
    };

    let plist_tokens = if !is_dsym {
        if (lower.ends_with(".plist") || lower.ends_with(".xcprivacy"))
            && bytes.len() <= MAX_PLIST_RESOURCE_SCAN_BYTES
        {
            let mut set = HashSet::new();
            collect_plist_resource_tokens(bytes, &mut set);
            (!set.is_empty()).then_some(set)
        } else if lower.ends_with(".json") && bytes.len() <= MAX_JSON_RESOURCE_SCAN_BYTES {
            let mut set = HashSet::new();
            collect_json_resource_tokens(bytes, &mut set);
            (!set.is_empty()).then_some(set)
        } else {
            None
        }
    } else {
        None
    };

    let car = if rel_path.ends_with(".car") {
        parse_assets_car(bytes, 30)
            .ok()
            .map(|c| (rel_path.clone(), c))
    } else {
        None
    };
    let car_parse_failed = rel_path.ends_with(".car") && car.is_none();

    let cat = categorize_path(&rel_path, macho.is_some()).to_string();
    let entry = FileSizeEntry {
        path: rel_path,
        category: cat,
        uncompressed_bytes: bytes.len() as u64,
        compressed_bytes,
        sha256,
    };
    AnalyzedItem {
        entry,
        macho,
        car,
        car_parse_failed,
        sym_attr,
        dead_facts,
        reach_graph,
        imported_syms,
        plist_tokens,
    }
}

/// Stream-analyze an `.ipa` / `.zip` one entry at a time so multi-GB game/ML IPAs never buffer all files in RAM!
pub(crate) fn analyze_from_ipa(
    ipa_path: &Path,
    dsyms: &DsymIndex,
) -> Result<(Vec<AnalyzedItem>, Option<Vec<u8>>, u64)> {
    let mut zr = ZipArchiveReader::open(ipa_path)?;
    let metas: Vec<_> = zr
        .entries()
        .iter()
        .filter(|m| !m.is_dir() && !m.is_symlink() && m.name.starts_with("Payload/"))
        .cloned()
        .collect();

    let app_prefix = metas
        .iter()
        .find_map(|m| {
            let rest = m.name.strip_prefix("Payload/")?;
            let app_seg = rest.split('/').next()?;
            if app_seg.ends_with(".app") {
                Some(format!("Payload/{app_seg}/"))
            } else {
                None
            }
        })
        .unwrap_or_else(|| "Payload/".to_string());

    let mut analyzed = Vec::with_capacity(metas.len());
    let mut info_plist_bytes = None;
    let mut payload_compressed_sum = 0u64;

    for m in metas {
        let rel = m
            .name
            .strip_prefix(&app_prefix)
            .unwrap_or(&m.name)
            .to_string();
        payload_compressed_sum += m.compressed_size;
        let data = zr.read_member_bytes(&m)?;
        if (rel == "Info.plist" || rel == "Contents/Info.plist") && info_plist_bytes.is_none() {
            info_plist_bytes = Some(data.clone());
        }
        let item = analyze_in_memory_bytes(rel, m.compressed_size, &data, dsyms);
        // `data` drops immediately at end of loop iteration — O(single_entry) peak RAM!
        analyzed.push(item);
    }

    let ipa_disk = fs::metadata(ipa_path)?.len();
    let effective_comp = if payload_compressed_sum > 0 {
        payload_compressed_sum
    } else {
        ipa_disk
    };
    Ok((analyzed, info_plist_bytes, effective_comp))
}

pub(crate) fn analyze_from_app_dir(
    app_dir: &Path,
    dsyms: &DsymIndex,
) -> Result<(Vec<AnalyzedItem>, Option<Vec<u8>>, u64)> {
    let mut paths = Vec::new();
    walk_dir_files(app_dir, &mut paths)?;

    let mut info_plist_bytes = None;
    for cand in ["Info.plist", "Contents/Info.plist"] {
        let ip = app_dir.join(cand);
        if let Ok(sm) = fs::symlink_metadata(&ip)
            && !sm.file_type().is_symlink()
            && sm.file_type().is_file()
            && sm.len() <= MAX_PLIST_RESOURCE_SCAN_BYTES as u64
        {
            info_plist_bytes = fs::read(&ip).ok();
            break;
        }
    }

    let analyzed: Vec<AnalyzedItem> = paths
        .into_par_iter()
        .map(|p| -> Result<AnalyzedItem> {
            let rel = p
                .strip_prefix(app_dir)?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let meta_len = fs::metadata(&p)?.len();
            let est_comp = estimate_compressed_size(&rel, meta_len);

            // Stream-hash large (> 4 MB) non-CAR / non-Mach-O media & ML files in 64 KB chunks!
            let lower = rel.to_ascii_lowercase();
            let maybe_special = lower.ends_with(".car")
                || lower.ends_with("linkmap.txt")
                || meta_len <= 4 * 1024 * 1024;
            if !maybe_special {
                let (sz, sha, first32) = stream_file_sha256(&p)?;
                if !is_probably_macho(&first32) {
                    let cat = categorize_path(&rel, false).to_string();
                    return Ok(AnalyzedItem {
                        entry: FileSizeEntry {
                            path: rel,
                            category: cat,
                            uncompressed_bytes: sz,
                            compressed_bytes: est_comp,
                            sha256: sha,
                        },
                        macho: None,
                        car: None,
                        car_parse_failed: false,
                        sym_attr: None,
                        dead_facts: None,
                        reach_graph: None,
                        imported_syms: None,
                        plist_tokens: None,
                    });
                }
            }
            let bytes = fs::read(&p)?;
            Ok(analyze_in_memory_bytes(rel, est_comp, &bytes, dsyms))
        })
        .collect::<Result<Vec<_>>>()?;

    let est_total_comp = analyzed.iter().map(|i| i.entry.compressed_bytes).sum();
    Ok((analyzed, info_plist_bytes, est_total_comp))
}

pub(crate) fn walk_dir_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let p = entry.path();
        let sm = fs::symlink_metadata(&p)?;
        if sm.file_type().is_symlink() {
            continue;
        }
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == ".DS_Store" || fname.starts_with("._") {
            continue;
        }
        if sm.is_dir() {
            walk_dir_files(&p, out)?;
        } else if sm.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

pub(crate) enum SimulatorSliceDisposition {
    /// Fat binary containing an `x86_64` or `i386` slice alongside another slice;
    /// stripping the x86 slice via `lipo -remove` is genuinely applicable.
    FatWithRemovableX86 {
        removable_arch: &'static str,
        x86_slices: u64,
        total_slices: u64,
    },
    /// Fat binary combining device and non-x86 simulator slices (e.g. `arm64e` ios + `arm64` ios-simulator).
    FatWithEmbeddedArmSimulator { sim_slices: u64, total_slices: u64 },
    /// Thin simulator-only binary (e.g. single-slice `arm64` `ios-simulator`) — not strippable with `lipo`.
    SimulatorOnly { archs: String, platforms: String },
}

pub(crate) fn classify_simulator_slice_disposition(
    b: &MachoBinaryAudit,
) -> Option<SimulatorSliceDisposition> {
    if !b.has_simulator_or_x86_slice || b.relative_path.contains(".dSYM/") {
        return None;
    }

    if !b.build_versions.is_empty() && b.build_versions.iter().all(|v| v.platform == "macos") {
        return None;
    }

    let total_slices = b.build_versions.len().max(b.archs.len()).max(1) as u64;
    let is_fat = total_slices > 1;
    let has_x86_64 = b.archs.iter().any(|a| a == "x86_64");
    let has_i386 = b.archs.iter().any(|a| a == "i386");
    let has_x86 = has_x86_64 || has_i386;

    let sim_platforms: Vec<&str> = b
        .build_versions
        .iter()
        .filter(|v| v.platform.ends_with("-simulator"))
        .map(|v| v.platform.as_str())
        .collect();
    let has_sim_platform = !sim_platforms.is_empty();
    let has_device_platform = b
        .build_versions
        .iter()
        .any(|v| !v.platform.ends_with("-simulator"));

    if is_fat && has_x86 {
        let x86_slices = if !b.build_versions.is_empty() {
            b.build_versions
                .iter()
                .filter(|v| v.arch == "x86_64" || v.arch == "i386")
                .count()
                .max(1) as u64
        } else {
            b.archs
                .iter()
                .filter(|a| a.as_str() == "x86_64" || a.as_str() == "i386")
                .count()
                .max(1) as u64
        };
        let removable_arch = if has_x86_64 { "x86_64" } else { "i386" };
        return Some(SimulatorSliceDisposition::FatWithRemovableX86 {
            removable_arch,
            x86_slices,
            total_slices,
        });
    }

    if is_fat && has_sim_platform && has_device_platform {
        return Some(SimulatorSliceDisposition::FatWithEmbeddedArmSimulator {
            sim_slices: sim_platforms.len() as u64,
            total_slices,
        });
    }

    if has_sim_platform {
        let mut uniq_plats: Vec<&str> = Vec::new();
        for p in sim_platforms {
            if !uniq_plats.contains(&p) {
                uniq_plats.push(p);
            }
        }
        let archs = if b.archs.is_empty() {
            "unknown".to_string()
        } else {
            b.archs.join("+")
        };
        return Some(SimulatorSliceDisposition::SimulatorOnly {
            archs,
            platforms: uniq_plats.join(", "),
        });
    }

    None
}
