//! Stages 3 & 4 of the side-by-side OTA packaging pipeline:
//! - Stage 0 ([`run_in_isolated_staging`]): clones `src_app` into an isolated staging directory
//!   FIRST (eliminating snapshot -> clone TOCTOU races), runs Stages 1–4 exclusively against the
//!   frozen staging clone, and atomically commits to `dst_app` via
//!   [`xcloom_core::fs_clone::replace_dir_with_staged`].
//! - Stage 3 ([`apply_side_by_side_plan`]): executes a pure [`SideBySidePlan`] against `staged_app`
//!   in one deterministic pass, enforcing strict root confinement on every relative path.
//! - Stage 4 ([`sign_and_verify_staged_app`]): confines every planned signing target, signs
//!   `staged_app` via `xcloom_sign`, and verifies code signatures before commit.

use super::overlay_files::apply_planned_overlay_files;
use super::plan::{ProfileAction, SideBySidePlan};
use super::prebuilt_runtime::MAX_PREBUILT_DYLIB_BYTES;
use super::snapshot::{ensure_not_symlink, reject_forbidden_bundle_symlinks};
use anyhow::{bail, Context, Result};
use plist::Dictionary;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use xcloom_core::fs_clone::{
    clone_or_copy_entry, normalize_entry_path_nofollow, replace_dir_with_staged,
};
use xcloom_core::fs_safe::{atomic_write_bytes, read_bounded_regular_bytes};
use xcloom_core::macho::inject_lc_load_dylib_in_place;
use xcloom_core::plist_ext::write_plist_with_format;
use xcloom_sign::{resign_app_tree_pure, verify_signature_pure, SigningMaterial};

const MAX_ICON_PNG_BYTES: u64 = 16 * 1024 * 1024;

/// Result of executing Stage 3 ([`apply_side_by_side_plan`]) on a staged bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ApplyOutcome {
    pub any_mutated: bool,
    pub badged_icons: usize,
}

fn default_unix_permissions(mode: u32) -> Option<fs::Permissions> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        Some(fs::Permissions::from_mode(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        None
    }
}

fn write_staged_file(dst: &Path, bytes: &[u8], perms: Option<fs::Permissions>) -> Result<()> {
    atomic_write_bytes(dst, bytes)?;
    if let Some(p) = perms {
        fs::set_permissions(dst, p)
            .with_context(|| format!("setting permissions for {}", dst.display()))?;
    }
    Ok(())
}

/// Resolve a bundle-relative path strictly inside `staged_app` / `staged_canon`:
/// - Rejects empty paths, leading `/`, Windows prefixes, `.`, and `..` (only `Component::Normal`).
/// - Checks every existing component from `staged_app` downward via `ensure_not_symlink`, failing
///   closed on any intermediate or leaf symlink.
/// - Verifies the deepest existing ancestor canonicalizes inside `staged_canon`.
/// - When `allow_missing_parents` is `false`, requires every parent directory to exist as a
///   non-symlink directory inside `staged_canon`.
fn resolve_confined_staged_path(
    staged_app: &Path,
    staged_canon: &Path,
    rel: &Path,
    role: &str,
    allow_missing_parents: bool,
) -> Result<(PathBuf, Option<fs::Metadata>)> {
    let comps: Vec<Component<'_>> = rel.components().collect();
    if comps.is_empty() || !comps.iter().all(|c| matches!(c, Component::Normal(_))) {
        bail!(
            "refusing non-confined {role} path '{}': must be a plain relative path inside the bundle",
            rel.display()
        );
    }

    let mut cur = staged_app.to_path_buf();
    let mut deepest_existing = staged_app.to_path_buf();
    let mut leaf_meta: Option<fs::Metadata> = None;
    let last_idx = comps.len() - 1;

    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp.as_os_str());
        let meta = ensure_not_symlink(&cur, role)?;
        match meta {
            Some(sm) => {
                if idx < last_idx && !sm.is_dir() {
                    bail!(
                        "refusing {role} path '{}' whose ancestor '{}' is not a directory",
                        rel.display(),
                        cur.display()
                    );
                }
                deepest_existing = cur.clone();
                if idx == last_idx {
                    leaf_meta = Some(sm);
                }
            }
            None => {
                if idx < last_idx && !allow_missing_parents {
                    bail!(
                        "missing parent directory for {role} path '{}': {}",
                        rel.display(),
                        cur.display()
                    );
                }
                for rest in &comps[idx + 1..] {
                    cur.push(rest.as_os_str());
                }
                break;
            }
        }
    }

    let ancestor_canon = fs::canonicalize(&deepest_existing)
        .with_context(|| format!("canonicalizing {role} path {}", deepest_existing.display()))?;
    if !ancestor_canon.starts_with(staged_canon) {
        bail!(
            "{role} path '{}' escapes staged bundle root ({} -> {})",
            rel.display(),
            deepest_existing.display(),
            ancestor_canon.display()
        );
    }

    Ok((cur, leaf_meta))
}

/// Stage 3: Execute every planned mutation in `plan` against `staged_app` in one deterministic
/// pass (overlay files, `Info.plist` rewrites, runtime dylib copy + `LC_LOAD_DYLIB` injection,
/// provisioning profile sync/strip, and icon badging), enforcing strict bundle-root confinement
/// on every relative target path.
pub(crate) fn apply_side_by_side_plan(
    staged_app: &Path,
    plan: &SideBySidePlan,
) -> Result<ApplyOutcome> {
    reject_forbidden_bundle_symlinks(staged_app)?;
    let staged_canon = fs::canonicalize(staged_app)
        .with_context(|| format!("canonicalizing staged bundle {}", staged_app.display()))?;

    let mut any_mutated = false;

    // 1. Overlay configuration file replacements (atomic sibling temp + rename, one buffer at a time).
    if !plan.overlay_copies.is_empty() {
        apply_planned_overlay_files(&staged_canon, &plan.overlay_copies)?;
        any_mutated = true;
    }

    // 2. Write mutated root and nested Info.plist files atomically, preserving XML/binary format.
    for pw in &plan.plist_writes {
        if !pw.mutated {
            continue;
        }
        let (target, meta) = resolve_confined_staged_path(
            staged_app,
            &staged_canon,
            &pw.rel_path,
            "staged Info.plist",
            false,
        )?;
        if let Some(sm) = meta
            && !sm.is_file()
        {
            bail!(
                "refusing non-regular staged Info.plist: {}",
                target.display()
            );
        }
        write_plist_with_format(&target, &pw.dict, pw.format)?;
        any_mutated = true;
    }

    // 3. Copy planned runtime dylibs into Frameworks/ and inject LC_LOAD_DYLIB into the target binary.
    for inj in &plan.runtime_injections {
        let (dst_dylib, dst_meta) = resolve_confined_staged_path(
            staged_app,
            &staged_canon,
            &inj.dst_rel,
            "embedded runtime dylib",
            true,
        )?;
        if let Some(sm) = dst_meta
            && !sm.is_file()
        {
            bail!(
                "refusing non-regular embedded runtime dylib target: {}",
                dst_dylib.display()
            );
        }
        if let Some(fw_dir) = dst_dylib.parent() {
            fs::create_dir_all(fw_dir).with_context(|| format!("creating {}", fw_dir.display()))?;
            let fw_canon = fs::canonicalize(fw_dir)
                .with_context(|| format!("canonicalizing {}", fw_dir.display()))?;
            if !fw_canon.starts_with(&staged_canon) {
                bail!(
                    "Frameworks directory escapes staged bundle root: {}",
                    fw_dir.display()
                );
            }
        }
        let needs_copy = match read_bounded_regular_bytes(
            &dst_dylib,
            MAX_PREBUILT_DYLIB_BYTES,
            Some(&staged_canon),
        ) {
            Ok(existing) => existing.as_slice() != inj.bytes.as_ref(),
            Err(_) => true,
        };
        if needs_copy {
            write_staged_file(&dst_dylib, &inj.bytes, default_unix_permissions(0o755))?;
            any_mutated = true;
        }
        let (injection_target, target_meta) = resolve_confined_staged_path(
            staged_app,
            &staged_canon,
            &inj.injection_target_rel,
            "runtime injection target binary",
            false,
        )?;
        if !target_meta.is_some_and(|sm| sm.is_file()) {
            bail!(
                "runtime injection target binary does not exist or is not a regular file: {}",
                injection_target.display()
            );
        }
        if inject_lc_load_dylib_in_place(&injection_target, &inj.install_name)? {
            any_mutated = true;
        }
    }

    // 4. Sync or clean embedded provisioning profiles across main and nested bundles.
    for pa in &plan.profile_actions {
        let (target, meta) = resolve_confined_staged_path(
            staged_app,
            &staged_canon,
            &pa.profile_rel,
            "embedded provisioning profile",
            false,
        )?;
        match &pa.action {
            ProfileAction::Keep => {}
            ProfileAction::Write(bytes) => {
                if let Some(sm) = meta
                    && !sm.is_file()
                {
                    bail!(
                        "refusing non-regular embedded provisioning profile target: {}",
                        target.display()
                    );
                }
                write_staged_file(&target, bytes, default_unix_permissions(0o644))?;
                any_mutated = true;
            }
            ProfileAction::Remove => {
                if let Some(sm) = meta
                    && sm.is_file()
                {
                    fs::remove_file(&target).with_context(|| {
                        format!("removing stale provisioning profile {}", target.display())
                    })?;
                    any_mutated = true;
                }
            }
        }
    }

    // 5. Badge app icons via bounded reads and atomic writes.
    for badge in &plan.icon_badges {
        let (icon_path, meta) = resolve_confined_staged_path(
            staged_app,
            &staged_canon,
            &badge.rel_path,
            "app icon PNG",
            false,
        )?;
        let Some(sm) = meta else {
            bail!("planned app icon PNG is missing: {}", icon_path.display());
        };
        if !sm.is_file() {
            bail!("refusing non-regular app icon PNG: {}", icon_path.display());
        }
        let perms = sm.permissions();
        let raw = read_bounded_regular_bytes(&icon_path, MAX_ICON_PNG_BYTES, Some(&staged_canon))
            .map_err(|e| {
            e.into_anyhow("app icon PNG", &icon_path, Some(&staged_canon), None)
        })?;
        let badged = xcloom_car::badge::badge_png_bytes(&raw, &badge.label)
            .with_context(|| format!("badging app icon PNG {}", icon_path.display()))?;
        if badged != raw {
            write_staged_file(&icon_path, &badged, Some(perms))?;
            any_mutated = true;
        }
    }

    Ok(ApplyOutcome {
        any_mutated,
        badged_icons: plan.icon_badges.len(),
    })
}

/// Stage 4: Sign `staged_app` and verify code signatures.
///
/// Fails closed if signing material was supplied without a matching [`SideBySidePlan::signing_plan`],
/// and confines every non-empty path in `signing_order` and `entitlements_by_rel` strictly within
/// `staged_app`.
///
/// When the bundle is unchanged under an ad-hoc Verify/Auto plan, verifies every existing
/// signature in [`super::plan::PlannedSigning::signing_order`] to skip redundant re-signing.
/// Otherwise passes the confined entitlement map to [`sign_app_tree_pure`], which computes its
/// depth-sorted signing tiers on disk (deepest nested binaries first, host app last) and verifies
/// every signed item.
pub(crate) fn sign_and_verify_staged_app(
    staged_app: &Path,
    plan: &SideBySidePlan,
    apply: &ApplyOutcome,
    sign: Option<&SigningMaterial>,
) -> Result<usize> {
    let Some(material) = sign else {
        return Ok(0);
    };
    let Some(signing_plan) = plan.signing_plan.as_ref() else {
        bail!("signing requested but SideBySidePlan has no signing_plan");
    };

    let staged_canon = fs::canonicalize(staged_app)
        .with_context(|| format!("canonicalizing staged bundle {}", staged_app.display()))?;

    let mut confined_order = Vec::with_capacity(signing_plan.signing_order.len());
    for item in &signing_plan.signing_order {
        let abs = if item.rel_path.as_os_str().is_empty() {
            staged_app.to_path_buf()
        } else {
            let (resolved, _) = resolve_confined_staged_path(
                staged_app,
                &staged_canon,
                &item.rel_path,
                "signable item",
                false,
            )?;
            resolved
        };
        confined_order.push(abs);
    }

    let mut ent_map: BTreeMap<PathBuf, Dictionary> = BTreeMap::new();
    for (rel, dict) in &signing_plan.entitlements_by_rel {
        let abs = if rel.as_os_str().is_empty() {
            staged_app.to_path_buf()
        } else {
            let (resolved, _) = resolve_confined_staged_path(
                staged_app,
                &staged_canon,
                rel,
                "signed bundle entitlements target",
                false,
            )?;
            resolved
        };
        ent_map.insert(abs, dict.clone());
    }

    if signing_plan.can_skip_if_unchanged_and_valid && !apply.any_mutated {
        let all_already_valid = confined_order.iter().all(|item_abs| {
            verify_signature_pure(item_abs).is_ok_and(|rep| {
                rep.valid
                    && rep.adhoc
                    && (signing_plan.effective_team.is_empty()
                        || rep.team_id == signing_plan.effective_team)
            })
        });
        if all_already_valid {
            return Ok(confined_order.len());
        }
    }

    resign_app_tree_pure(staged_app, &signing_plan.effective_team, &ent_map, material)
}

/// Clone `src_app` FIRST into an isolated RAII staging directory (`<stage_tmp>/staged/<app_name>`)
/// on the same filesystem as `dst_app`, run `pipeline(&staged_app, &planned_dst)` exclusively
/// against that frozen clone (eliminating snapshot -> clone TOCTOU races), and atomically commit
/// the completed bundle to `dst_app` via [`replace_dir_with_staged`].
///
/// Any failure leaves `src_app` and any prior `dst_app` untouched and cleans up the staging
/// directory automatically.
pub(crate) fn run_in_isolated_staging<T, F>(
    src_app: &Path,
    dst_app: &Path,
    pipeline: F,
) -> Result<T>
where
    F: FnOnce(&Path, &Path) -> Result<T>,
{
    let Some(src_sm) = ensure_not_symlink(src_app, "source .app bundle")? else {
        bail!(
            "source .app bundle directory does not exist: {}",
            src_app.display()
        );
    };
    if !src_sm.is_dir() {
        bail!(
            "source .app bundle path is not a directory: {}",
            src_app.display()
        );
    }

    let dst_meta = ensure_not_symlink(dst_app, "destination .app bundle")?;
    if let Some(ref sm) = dst_meta
        && !sm.is_dir()
    {
        bail!(
            "destination .app bundle path exists and is not a directory: {}",
            dst_app.display()
        );
    }

    let src_canon = fs::canonicalize(src_app)
        .with_context(|| format!("canonicalizing source .app {}", src_app.display()))?;
    let planned_dst = normalize_entry_path_nofollow(dst_app)?;
    if let Some(ref sm) = ensure_not_symlink(&planned_dst, "destination .app bundle")?
        && !sm.is_dir()
    {
        bail!(
            "destination .app bundle path exists and is not a directory: {}",
            planned_dst.display()
        );
    }
    if planned_dst != src_canon {
        if planned_dst.starts_with(&src_canon) {
            bail!(
                "refusing destination .app ({}) located inside source .app ({})",
                dst_app.display(),
                src_app.display()
            );
        }
        if src_canon.starts_with(&planned_dst) {
            bail!(
                "refusing destination .app ({}) containing source .app ({})",
                dst_app.display(),
                src_app.display()
            );
        }
    }

    let dst_parent = planned_dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let created_dst_parent = !dst_parent.exists();
    if created_dst_parent {
        fs::create_dir_all(dst_parent)
            .with_context(|| format!("creating destination parent {}", dst_parent.display()))?;
    }

    let stage_tmp = tempfile::Builder::new()
        .prefix(".xcloom-sbs-stage-")
        .tempdir_in(dst_parent)
        .with_context(|| format!("creating staging directory in {}", dst_parent.display()))?;
    let staged_root = stage_tmp.path().join("staged");
    fs::create_dir(&staged_root)
        .with_context(|| format!("creating staging root {}", staged_root.display()))?;
    let app_name = planned_dst
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\'))
        .unwrap_or("App.app");
    let staged_app = staged_root.join(app_name);

    let run = (|| -> Result<T> {
        clone_or_copy_entry(src_app, &staged_app).with_context(|| {
            format!("cloning {} -> {}", src_app.display(), staged_app.display())
        })?;
        pipeline(&staged_app, &planned_dst)
    })();

    let outcome = match run {
        Ok(res) => res,
        Err(err) => {
            drop(stage_tmp);
            if created_dst_parent {
                let _ = fs::remove_dir(dst_parent);
            }
            return Err(err);
        }
    };

    // Re-check destination right before commit via `symlink_metadata` (never dereferencing symlinks).
    let commit_res = (|| -> Result<()> {
        if let Some(sm) = ensure_not_symlink(&planned_dst, "destination .app bundle")?
            && !sm.is_dir()
        {
            bail!(
                "destination .app bundle path exists and is not a directory: {}",
                planned_dst.display()
            );
        }
        replace_dir_with_staged(&staged_app, &planned_dst)
    })();
    if let Err(err) = commit_res {
        drop(stage_tmp);
        if created_dst_parent {
            let _ = fs::remove_dir(dst_parent);
        }
        return Err(err);
    }
    Ok(outcome)
}
