//! Interface Builder (`ibtool` for `.storyboard` / `.xib`) parallel CAS compilation and
//! bundle materialization.

use super::super::keys::cas_hit_dir;
use super::super::DirectBuildCtx;
use super::{
    ensure_cas_dir_entry, hash_nul_parts, ibtool_common_args, run_c_tool_ctx,
    run_resource_items_parallel,
};
use crate::pbxproj_build::display_rel;
use anyhow::{bail, Context, Result};
use plist::Dictionary;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_car::merge_partial_info_plist;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::read_plist_preserving_format;

/// Internal filename written inside each `ibtool` CAS directory to preserve `--output-partial-info-plist`
/// (e.g. `UIAppFonts` emitted by `--auto-activate-custom-fonts`). Excluded when materializing
/// compiled `.nib`/`.storyboardc` outputs into the target bundle.
const IBTOOL_PARTIAL_INFO_PLIST_NAME: &str = ".xcloom-partial-info.plist";

pub(in crate::direct_macos) struct CompiledIbtoolCas {
    /// `(lproj_opt, cas_entry)` entries to copy into `dest_bundle_dir` in deterministic order.
    staged_copies: Vec<(Option<String>, PathBuf)>,
    /// Merged partial `Info.plist` entries emitted by `ibtool --output-partial-info-plist`.
    pub(in crate::direct_macos) partial_info_plist: Dictionary,
}

fn ibtool_lproj_from_path(ib: &Path) -> Option<String> {
    ib.parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .filter(|n| n.ends_with(".lproj"))
        .map(str::to_string)
}

pub(in crate::direct_macos) fn compile_ibtool_to_cas(
    ib_files: &[PathBuf],
    source_root: &Path,
    module_name: &str,
    min_os: &str,
    device_families: &[String],
    ctx: &DirectBuildCtx<'_>,
) -> Result<CompiledIbtoolCas> {
    let entries: Vec<(Option<String>, PathBuf)> = ib_files
        .iter()
        .map(|ib| (ibtool_lproj_from_path(ib), ib.clone()))
        .collect();
    compile_ibtool_entries_to_cas(
        &entries,
        source_root,
        module_name,
        min_os,
        device_families,
        ctx,
    )
}

fn validate_ibtool_output_dir(dir: &Path, ib: &Path, is_storyboard: bool) -> Result<Vec<PathBuf>> {
    let mut storyboards = Vec::new();
    let mut has_nib = false;
    for ent in fs::read_dir(dir)? {
        let ent = ent?;
        let p = ent.path();
        if is_storyboard {
            if p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("storyboardc"))
            {
                storyboards.push(p);
            }
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("nib"))
        {
            has_nib = true;
        }
    }
    if is_storyboard {
        storyboards.sort();
        if storyboards.is_empty() {
            bail!(
                "ibtool compiled {} without producing a .storyboardc bundle in {}",
                ib.display(),
                dir.display()
            );
        }
    } else if !has_nib {
        bail!(
            "ibtool compiled {} without producing a .nib output in {}",
            ib.display(),
            dir.display()
        );
    }
    Ok(storyboards)
}

pub(in crate::direct_macos) fn compile_ibtool_entries_to_cas(
    ib_entries: &[(Option<String>, PathBuf)],
    source_root: &Path,
    module_name: &str,
    min_os: &str,
    device_families: &[String],
    ctx: &DirectBuildCtx<'_>,
) -> Result<CompiledIbtoolCas> {
    let tc = ctx.tc;
    if ib_entries.is_empty() {
        return Ok(CompiledIbtoolCas {
            staged_copies: Vec::new(),
            partial_info_plist: Dictionary::new(),
        });
    }
    let ibtool = tc.ibtool_bin.as_ref().ok_or_else(|| {
        crate::unsupported::DirectUnsupportedError::prefixed(
            "unsupported direct-engine build rule [interface-builder]: ibtool not found in Xcode DEVELOPER_DIR"
                .to_string(),
        )
    })?;

    struct CompiledIbOne {
        key: String,
        cas_entry: PathBuf,
        lproj_opt: Option<String>,
        is_storyboard: bool,
        storyboards: Vec<PathBuf>,
    }

    let compiled_items = run_resource_items_parallel(
        ib_entries,
        ctx,
        |(lproj_opt, ib)| -> Result<CompiledIbOne> {
            let rel = display_rel(ib, source_root);
            let ext = ib
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_storyboard = ext == "storyboard";
            let (ib_len, ib_sha) = ctx
                .stat_cache
                .hash_file(ib)
                .with_context(|| format!("hashing {}", ib.display()))?;
            let mut h = Sha256::new();
            hash_nul_parts(
                &mut h,
                &[
                    "xcloom-direct-ibtool-v5",
                    &rel,
                    lproj_opt.as_deref().unwrap_or(""),
                    module_name,
                    tc.sdk_target().sdk_platform_name(),
                    min_os,
                    &tc.xcode_product_build,
                ],
            );
            for dev in device_families {
                h.update(dev.as_bytes());
                h.update(b",");
            }
            h.update(ib_len.to_le_bytes());
            h.update(ib_sha);
            let key = hex::encode(h.finalize());
            let cas_entry = ensure_cas_dir_entry(
                ctx,
                "ibtool",
                &key,
                "Interface Builder (ibtool)",
                cas_hit_dir,
                |stage| {
                    let mut args = ibtool_common_args(module_name, min_os, device_families);
                    let partial_out = stage.join(IBTOOL_PARTIAL_INFO_PLIST_NAME);
                    args.extend([
                        "--output-partial-info-plist".into(),
                        partial_out.display().to_string(),
                        "--compilation-directory".into(),
                        stage.display().to_string(),
                        ib.display().to_string(),
                    ]);
                    run_c_tool_ctx(ibtool, &args, ctx, "ibtool --compile")?;
                    validate_ibtool_output_dir(stage, ib, is_storyboard).map(|_| ())
                },
            )?;

            let storyboards = validate_ibtool_output_dir(&cas_entry, ib, is_storyboard)?;
            Ok(CompiledIbOne {
                key,
                cas_entry,
                lproj_opt: lproj_opt.clone(),
                is_storyboard,
                storyboards,
            })
        },
    )?;

    let mut staged_copies: Vec<(Option<String>, PathBuf)> = Vec::new();
    let mut partial_info_plist = Dictionary::new();
    let mut compiled_storyboards_by_lproj: BTreeMap<Option<String>, Vec<(String, PathBuf)>> =
        BTreeMap::new();

    for item in compiled_items {
        let partial_path = item.cas_entry.join(IBTOOL_PARTIAL_INFO_PLIST_NAME);
        if partial_path.is_file() {
            let (partial_dict, _) =
                read_plist_preserving_format(&partial_path).with_context(|| {
                    format!(
                        "parsing ibtool partial Info.plist {}",
                        partial_path.display()
                    )
                })?;
            merge_partial_info_plist(&mut partial_info_plist, &partial_dict);
        }
        if item.is_storyboard {
            let entry = compiled_storyboards_by_lproj
                .entry(item.lproj_opt)
                .or_default();
            for sbc in item.storyboards {
                entry.push((item.key.clone(), sbc));
            }
        } else {
            staged_copies.push((item.lproj_opt, item.cas_entry));
        }
    }

    type IbLinkGroup = (Option<String>, Vec<(String, PathBuf)>);
    let link_groups: Vec<IbLinkGroup> = compiled_storyboards_by_lproj
        .into_iter()
        .map(|(lp, mut items)| {
            items.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            (lp, items)
        })
        .collect();

    let linked = run_resource_items_parallel(
        &link_groups,
        ctx,
        |(lproj_opt, items)| -> Result<(Option<String>, PathBuf)> {
            let mut lh = Sha256::new();
            hash_nul_parts(
                &mut lh,
                &[
                    "xcloom-direct-ibtool-link-v1",
                    module_name,
                    tc.sdk_target().sdk_platform_name(),
                    min_os,
                    &tc.xcode_product_build,
                ],
            );
            for dev in device_families {
                lh.update(dev.as_bytes());
                lh.update(b",");
            }
            lh.update(b"\0");
            hash_nul_parts(&mut lh, &[lproj_opt.as_deref().unwrap_or("")]);
            for (ckey, sbc_path) in items {
                lh.update(ckey.as_bytes());
                lh.update(b":");
                if let Some(fname) = sbc_path.file_name().and_then(|s| s.to_str()) {
                    lh.update(fname.as_bytes());
                }
                lh.update(b"\0");
            }
            let link_key = hex::encode(lh.finalize());
            let link_cas_entry = ensure_cas_dir_entry(
                ctx,
                "ibtool-link",
                &link_key,
                "Interface Builder link (ibtool)",
                cas_hit_dir,
                |stage| {
                    let mut args = ibtool_common_args(module_name, min_os, device_families);
                    args.extend(["--link".into(), stage.display().to_string()]);
                    args.extend(items.iter().map(|(_, p)| p.display().to_string()));
                    run_c_tool_ctx(ibtool, &args, ctx, "ibtool --link")
                },
            )?;
            Ok((lproj_opt.clone(), link_cas_entry))
        },
    )?;

    for (lproj_opt, link_cas_entry) in linked {
        staged_copies.push((lproj_opt, link_cas_entry));
    }

    Ok(CompiledIbtoolCas {
        staged_copies,
        partial_info_plist,
    })
}

pub(in crate::direct_macos) fn materialize_ibtool_cas(
    compiled: &CompiledIbtoolCas,
    dest_bundle_dir: &Path,
) -> Result<()> {
    for (lproj_opt, cas_entry) in &compiled.staged_copies {
        let target_out_dir = if let Some(lproj) = lproj_opt {
            let d = dest_bundle_dir.join(lproj);
            fs::create_dir_all(&d)?;
            d
        } else {
            fs::create_dir_all(dest_bundle_dir)?;
            dest_bundle_dir.to_path_buf()
        };
        let mut entries: Vec<PathBuf> = fs::read_dir(cas_entry)?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for src in entries {
            if let Some(fname) = src.file_name() {
                if fname == IBTOOL_PARTIAL_INFO_PLIST_NAME {
                    continue;
                }
                clone_or_copy_entry(&src, &target_out_dir.join(fname))?;
            }
        }
    }
    Ok(())
}
