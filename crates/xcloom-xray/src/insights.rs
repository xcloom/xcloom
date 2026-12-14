use crate::car::CarSummary;
use crate::dead_strip::DeadStripAudit;
use crate::ingest::{classify_simulator_slice_disposition, SimulatorSliceDisposition};
use crate::macho_deep::MachoBinaryAudit;
use crate::model::{ColdStartAudit, DuplicateGroup, XrayInsight};
use crate::strip_audit::symtab_insight;
use std::collections::BTreeMap;

pub(crate) fn generate_insights(
    uncompressed_bytes: u64,
    thinned_compressed_bytes: Option<u64>,
    binaries: &[MachoBinaryAudit],
    cars: &BTreeMap<String, CarSummary>,
    duplicates: &[DuplicateGroup],
    cold_start: &ColdStartAudit,
    dead_strip: &DeadStripAudit,
) -> Vec<XrayInsight> {
    let mut out = Vec::new();

    for b in binaries {
        match classify_simulator_slice_disposition(b) {
            Some(SimulatorSliceDisposition::FatWithRemovableX86 {
                removable_arch,
                x86_slices,
                total_slices,
            }) => {
                out.push(XrayInsight {
                    severity: "HIGH".into(),
                    title: format!("Simulator {removable_arch} slice inside {}", b.relative_path),
                    detail: format!(
                        "Strip non-device slices with `lipo -remove {removable_arch}` before App Store packaging."
                    ),
                    estimated_savings_bytes: b.total_file_bytes.saturating_mul(x86_slices)
                        / total_slices.max(1),
                });
            }
            Some(SimulatorSliceDisposition::FatWithEmbeddedArmSimulator {
                sim_slices,
                total_slices,
            }) => {
                out.push(XrayInsight {
                    severity: "HIGH".into(),
                    title: format!("Embedded simulator slice inside {}", b.relative_path),
                    detail: "Binary mixes device and simulator Mach-O slices; ship only the device slice from its .xcframework before App Store packaging.".into(),
                    estimated_savings_bytes: b.total_file_bytes.saturating_mul(sim_slices)
                        / total_slices.max(1),
                });
            }
            Some(SimulatorSliceDisposition::SimulatorOnly { archs, platforms }) => {
                out.push(XrayInsight {
                    severity: "INFO".into(),
                    title: format!("Simulator-only {archs} binary ({})", b.relative_path),
                    detail: format!(
                        "Built for {platforms} ({archs} thin slice); rebuild for a device target before App Store packaging (not strippable with `lipo`)."
                    ),
                    estimated_savings_bytes: 0,
                });
            }
            None => {}
        }
    }

    out.extend(symtab_insight(binaries));

    let total_refl: u64 = binaries
        .iter()
        .filter(|b| !b.relative_path.contains(".dSYM/"))
        .map(|b| b.swift_reflection_str_bytes)
        .sum();
    if total_refl > 512 * 1024 {
        out.push(XrayInsight {
            severity: "LOW".into(),
            title: "Swift reflection field metadata (__swift5_reflstr / __swift5_fieldmd)".into(),
            detail: "If runtime `Mirror` introspection is unused, `SWIFT_REFLECTION_METADATA_LEVEL=none` strips reflection strings.".into(),
            estimated_savings_bytes: (total_refl as f64 * 0.80) as u64,
        });
    }

    if dead_strip.dead_function_count > 0 {
        // Static analysis cannot prove code unused, so this insight is never HIGH: it is at most
        // MEDIUM, and only when medium-confidence candidates add up to a meaningful size.
        let severity = if dead_strip.medium_confidence_candidate_bytes >= 256 * 1024 {
            "MEDIUM"
        } else if dead_strip.medium_confidence_candidate_bytes >= 16 * 1024 {
            "LOW"
        } else {
            "INFO"
        };
        let samples: Vec<String> = dead_strip
            .dead_functions
            .iter()
            .take(3)
            .map(|f| format!("{} [{}]", f.symbol, f.confidence))
            .collect();
        out.push(XrayInsight {
            severity: severity.into(),
            title: format!(
                "{} functions with no static reference found ({} medium-confidence, {} Swift types without references)",
                dead_strip.dead_function_count,
                dead_strip.medium_confidence_candidate_count,
                dead_strip.dead_swift_type_count
            ),
            detail: format!(
                "Candidates only (largest: {}): no reference was found from LC_MAIN, initializers, dyld exports, ObjC selectors, or Swift metadata. Dynamic dispatch, reflection, dlsym, selectors built from strings, and Storyboard/XIB references are invisible to this scan, so this is not proof the code is unused. Review candidates against tests or runtime coverage, and let `-dead_strip` / `DEAD_CODE_STRIPPING=YES` remove only what the linker can prove unused. Upper bound: {} bytes.",
                samples.join(", "),
                dead_strip.estimated_reclaimable_code_bytes
            ),
            estimated_savings_bytes: dead_strip.medium_confidence_candidate_bytes,
        });
    }

    if dead_strip.unused_vector_glyph_count > 0 {
        let samples: Vec<&str> = dead_strip
            .unused_vector_glyphs
            .iter()
            .take(3)
            .map(|r| r.path.as_str())
            .collect();
        out.push(XrayInsight {
            severity: "LOW".into(),
            title: format!(
                "{} unreferenced custom SF Symbol vector glyphs (.symbolset)",
                dead_strip.unused_vector_glyph_count
            ),
            detail: format!(
                "Compiled VectorGlyph renditions in `Assets.car` with zero symbol-name or `ImageResource` references (largest: {}).",
                samples.join(", ")
            ),
            estimated_savings_bytes: dead_strip.unused_vector_glyph_bytes,
        });
    }

    if dead_strip.unused_car_facet_count > 0 {
        let severity = if dead_strip.unused_car_facet_bytes >= 512 * 1024 {
            "HIGH"
        } else if dead_strip.unused_car_facet_bytes >= 32 * 1024 {
            "MEDIUM"
        } else {
            "LOW"
        };
        let samples: Vec<&str> = dead_strip
            .unused_car_facets
            .iter()
            .take(3)
            .map(|r| r.path.as_str())
            .collect();
        out.push(XrayInsight {
            severity: severity.into(),
            title: format!(
                "{} unreferenced Assets.car facets",
                dead_strip.unused_car_facet_count
            ),
            detail: format!(
                "Not referenced in `__cstring`/`__ustring`, decoded Swift small-string literals, property lists, or Swift `ImageResource`/`ColorResource` symbols (largest: {}). Short names that could not be confirmed are listed separately as `low_confidence_unused_car_facets`.",
                samples.join(", ")
            ),
            estimated_savings_bytes: dead_strip.unused_car_facet_bytes,
        });
    }

    let car_dup_wasted: u64 = cars
        .values()
        .map(|c| c.duplicate_rendition_wasted_bytes)
        .sum();
    if car_dup_wasted > 4096 {
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: "Duplicate identical renditions inside Assets.car".into(),
            detail: "Multiple catalog assets contain byte-identical compressed renditions (matched by SHA-256). Consolidate duplicate imagesets.".into(),
            estimated_savings_bytes: car_dup_wasted,
        });
    }

    if dead_strip.unused_resource_count > 0 {
        let severity = if dead_strip.unused_resource_bytes >= 1024 * 1024 {
            "HIGH"
        } else if dead_strip.unused_resource_bytes >= 32 * 1024 {
            "MEDIUM"
        } else {
            "LOW"
        };
        let samples: Vec<&str> = dead_strip
            .unused_resources
            .iter()
            .take(3)
            .map(|r| r.path.as_str())
            .collect();
        out.push(XrayInsight {
            severity: severity.into(),
            title: format!(
                "{} potentially unused loose bundle resources",
                dead_strip.unused_resource_count
            ),
            detail: format!(
                "No references found in Mach-O `__cstring`/`__ustring`, decoded Swift small-string literals, or property lists (largest: {}). Confirm, then remove dead files or move active images into `Assets.car`. Short names that could not be confirmed are listed separately as `low_confidence_unused_resources`.",
                samples.join(", ")
            ),
            estimated_savings_bytes: dead_strip.unused_resource_bytes,
        });
    }

    if dead_strip.unreferenced_objc_selector_count > 0 {
        let severity = if dead_strip.estimated_dead_objc_bytes >= 32 * 1024
            || dead_strip.unreferenced_objc_selector_count >= 25
        {
            "MEDIUM"
        } else {
            "LOW"
        };
        let samples: Vec<&str> = dead_strip
            .sample_unreferenced_selectors
            .iter()
            .take(3)
            .map(|s| s.as_str())
            .collect();
        out.push(XrayInsight {
            severity: severity.into(),
            title: format!(
                "{} unreferenced Objective-C selectors/methods",
                dead_strip.unreferenced_objc_selector_count
            ),
            detail: format!(
                "Defined in `__objc_classlist`/`__objc_methname` with zero callers in `__objc_selrefs` (e.g. {}). Remove dead `@objc` methods or enable `DEAD_CODE_STRIPPING=YES`.",
                samples.join(", ")
            ),
            estimated_savings_bytes: dead_strip.estimated_dead_objc_bytes,
        });
    }

    let uncomp_car: u64 = cars.values().map(|c| c.uncompressed_bitmap_bytes).sum();
    if uncomp_car > 256 * 1024 {
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: "Uncompressed BGRA/ARGB bitmaps inside Assets.car".into(),
            detail: "Enable lossy/ASTC texture compression or vector symbols on large raster renditions in `.xcassets`.".into(),
            estimated_savings_bytes: (uncomp_car as f64 * 0.65) as u64,
        });
    }

    let dup_wasted: u64 = duplicates.iter().map(|d| d.wasted_bytes).sum();
    if dup_wasted > 64 * 1024 {
        let sample = duplicates
            .first()
            .map(|d| d.paths.join(" == "))
            .unwrap_or_default();
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: format!(
                "{} duplicate file groups across bundle tree",
                duplicates.len()
            ),
            detail: format!(
                "Deduplicate shared resources into a common framework (largest: {sample})."
            ),
            estimated_savings_bytes: dup_wasted,
        });
    }

    if cold_start.total_objc_nonlazy_load_classes > 0 || cold_start.total_static_initializers > 25 {
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: "Pre-main() cold-start overhead detected".into(),
            detail: format!(
                "{} static initializers (`__init_offsets`/`__mod_init_func`) and {} Objective-C `+load` classes execute synchronously before `main()`. Generate a linker order file via `--emit-order-file`.",
                cold_start.total_static_initializers, cold_start.total_objc_nonlazy_load_classes
            ),
            estimated_savings_bytes: 0,
        });
    }
    if cold_start.embedded_dynamic_libraries > 6 {
        out.push(XrayInsight {
            severity: "MEDIUM".into(),
            title: format!(
                "{} embedded dynamic frameworks slow dyld launch",
                cold_start.embedded_dynamic_libraries
            ),
            detail: "Apple recommends <= 6 non-system dynamic frameworks; merge internal Swift packages statically or enable Mergeable Libraries (`MERGED_BINARY_TYPE=automatic`).".into(),
            estimated_savings_bytes: 0,
        });
    }

    // The cellular threshold applies to the single-device download, so only the thinned
    // estimate is compared against it.
    match thinned_compressed_bytes {
        Some(t) if t > 200_000_000 => out.push(XrayInsight {
            severity: "HIGH".into(),
            title: "Estimated App-Thinned OTA exceeds Apple's 200 MB cellular threshold".into(),
            detail: "Users on cellular connections may be prompted before downloading.".into(),
            estimated_savings_bytes: 0,
        }),
        Some(_) if uncompressed_bytes > 50_000_000 => out.push(XrayInsight {
            severity: "INFO".into(),
            title: "Above 50 MB App Clip / lightweight install tier".into(),
            detail:
                "Estimated App-Thinned OTA download is under Apple's 200 MB cellular threshold."
                    .into(),
            estimated_savings_bytes: 0,
        }),
        _ => {}
    }

    out
}
