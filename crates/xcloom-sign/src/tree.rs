use crate::blob::{build_detached_code_directory, build_requirements_blob};
use crate::bundle::{
    build_bundle_code_resources_xml, bundle_main_executable, is_code_bundle_dir,
    is_signable_macho_file, resolve_bundle_seal_root, validate_bundle_for_codesign,
    BundleExecutableKind,
};
use crate::der_cms::build_apple_cms_signature;
use crate::macho_sign::sign_macho_file_with_settings;
use crate::material::{PureSignOptions, SignSettings, SigningMaterial};
use crate::slices::{
    default_macho_identifier, existing_signature_identifier, read_embedded_entitlements,
};
use crate::verify;
use anyhow::{bail, Context, Result};
use plist::Dictionary;
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format, PlistFormat};

/// Explicit signing policy for resource-only `.bundle` directories (those without a
/// `CFBundleExecutable`) nested inside a `.framework` bundle during tree signing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum NestedFrameworkResourceBundlePolicy {
    /// Default Apple `codesign` behavior for native and third-party frameworks: resource-only
    /// `.bundle` directories nested inside a `.framework` are NOT independently codesigned; they
    /// are sealed directly as regular resource files inside the enclosing framework's
    /// `_CodeSignature/CodeResources`.
    #[default]
    SealInEnclosingFramework,
    /// Re-sign any resource-only `.bundle` inside a `.framework` that already carries a
    /// `_CodeSignature/CodeResources` directory (preserving previously independently signed
    /// nested bundles during re-signing without name/suffix sniffing), while keeping unsigned
    /// framework-nested resource bundles sealed in their enclosing framework.
    ResignExistingSignedBundles,
    /// Independently sign resource-only `.bundle` directories matching any listed path (either
    /// exact path or path relative to the signed root), while sealing all other framework-nested
    /// resource-only `.bundle`s in their enclosing framework. Fails closed if any listed path does
    /// not match a discovered framework-nested resource-only `.bundle` under the signed root.
    SignListedBundles(BTreeSet<PathBuf>),
}

fn bundle_has_code_signature(bundle_path: &Path) -> bool {
    resolve_bundle_seal_root(bundle_path)
        .ok()
        .is_some_and(|(sr, _)| sr.join("_CodeSignature/CodeResources").is_file())
}

impl NestedFrameworkResourceBundlePolicy {
    pub fn from_listed_bundles(bundles: BTreeSet<PathBuf>) -> Self {
        if bundles.is_empty() {
            Self::SealInEnclosingFramework
        } else {
            Self::SignListedBundles(bundles)
        }
    }

    /// Scope this policy to a nested sub-root (e.g. when incrementally signing one embedded
    /// framework out of an enclosing app tree).
    pub fn scoped_to(&self, sub_root: &Path) -> Self {
        match self {
            Self::SealInEnclosingFramework => Self::SealInEnclosingFramework,
            Self::ResignExistingSignedBundles => Self::ResignExistingSignedBundles,
            Self::SignListedBundles(listed) => Self::from_listed_bundles(
                listed
                    .iter()
                    .filter(|p| p.starts_with(sub_root))
                    .cloned()
                    .collect(),
            ),
        }
    }

    /// Returns `Some(matched_listed_key)` if `bundle_path` should be independently signed, where
    /// `matched_listed_key` is `Some(key)` for [`Self::SignListedBundles`] matches.
    fn match_nested_bundle(&self, root_app: &Path, bundle_path: &Path) -> Option<Option<PathBuf>> {
        match self {
            Self::SealInEnclosingFramework => None,
            Self::ResignExistingSignedBundles => {
                bundle_has_code_signature(bundle_path).then_some(None)
            }
            Self::SignListedBundles(listed) => {
                if listed.contains(bundle_path) {
                    Some(Some(bundle_path.to_path_buf()))
                } else if let Ok(rel) = bundle_path.strip_prefix(root_app)
                    && listed.contains(rel)
                {
                    Some(Some(rel.to_path_buf()))
                } else {
                    None
                }
            }
        }
    }
}

/// Sign a single Apple bundle (`.app`, `.appex`, flat or macOS versioned `.framework`, or `.bundle`)
/// or standalone `.dylib` / Mach-O executable in pure Rust!
pub fn sign_single_item_pure(
    item_path: &Path,
    team_id: &str,
    entitlements: Option<Dictionary>,
    material: &SigningMaterial,
) -> Result<()> {
    sign_single_item_with_settings(
        item_path,
        team_id,
        entitlements,
        material,
        &SignSettings::default(),
    )
}

/// Fast incremental bundle re-sign when ONLY the bundle's main Mach-O executable changed while
/// every resource, Info.plist, and nested code item sealed in `_CodeSignature/CodeResources` is
/// byte-for-byte unchanged. Falls back cleanly to full `sign_single_item_pure` if
/// `_CodeSignature/CodeResources` is missing or the bundle is non-Mach-O.
pub fn sign_single_item_reusing_code_resources_pure(
    item_path: &Path,
    team_id: &str,
    entitlements: Option<Dictionary>,
    material: &SigningMaterial,
) -> Result<()> {
    let validated = validate_bundle_for_codesign(item_path)?;
    let existing_cr_path = validated.seal_root.join("_CodeSignature/CodeResources");
    if !existing_cr_path.is_file() {
        return sign_single_item_pure(item_path, team_id, entitlements, material);
    }
    let Some(exec) = validated.executable else {
        return sign_single_item_pure(item_path, team_id, entitlements, material);
    };
    if !matches!(exec.kind, BundleExecutableKind::MachO) {
        return sign_single_item_pure(item_path, team_id, entitlements, material);
    }
    let cr_xml = fs::read(&existing_cr_path)?;
    let default_stem = item_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("bundle")
        .to_string();
    let ident = if !validated.bundle_id.is_empty() {
        validated.bundle_id
    } else {
        default_stem
    };
    let exec_path = fs::canonicalize(&exec.path).unwrap_or(exec.path);
    sign_macho_file_with_settings(
        &exec_path,
        &PureSignOptions {
            identifier: ident,
            team_id: team_id.to_string(),
            entitlements,
            info_plist_bytes: Some(validated.info_raw),
            code_resources_bytes: Some(cr_xml),
            material: material.clone(),
        },
        &SignSettings::default(),
    )
}

/// Sign a single Apple bundle or Mach-O binary with explicit [`SignSettings`] (such as Hardened Runtime `0x20500`).
pub fn sign_single_item_with_settings(
    item_path: &Path,
    team_id: &str,
    entitlements: Option<Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
) -> Result<()> {
    sign_single_item_with_settings_in_root(
        item_path,
        None,
        team_id,
        entitlements,
        material,
        settings,
    )
}

pub(crate) fn sign_single_item_with_settings_in_root(
    item_path: &Path,
    enclosing_root: Option<&Path>,
    team_id: &str,
    entitlements: Option<Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
) -> Result<()> {
    if item_path.is_file() {
        // Keep the identifier of an existing real signature (codesign
        // `--preserve-metadata=identifier`); otherwise use codesign's default for a bare Mach-O.
        let raw = fs::read(item_path)
            .with_context(|| format!("reading Mach-O {}", item_path.display()))?;
        let ident = existing_signature_identifier(&raw)
            .unwrap_or_else(|| default_macho_identifier(item_path, &raw, material.is_adhoc()));
        return sign_macho_file_with_settings(
            item_path,
            &PureSignOptions {
                identifier: ident,
                team_id: team_id.to_string(),
                entitlements,
                info_plist_bytes: None,
                code_resources_bytes: None,
                material: material.clone(),
            },
            settings,
        );
    }

    let validated = validate_bundle_for_codesign(item_path)?;
    let seal_root = validated.seal_root;
    let is_macos_layout = validated.is_macos_layout;
    let info_raw = validated.info_raw;

    let default_stem = item_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("bundle")
        .to_string();

    let ident = if !validated.bundle_id.is_empty() {
        validated.bundle_id
    } else {
        default_stem
    };

    let cs_dir = seal_root.join("_CodeSignature");
    if cs_dir.exists() {
        fs::remove_dir_all(&cs_dir)?;
    }
    fs::create_dir_all(&cs_dir)?;

    let mut excluded_exec_rels = Vec::new();
    let resolved_exec = validated.executable.map(|exec| {
        excluded_exec_rels.push(exec.rel_path);
        let real_exec = fs::canonicalize(&exec.path).unwrap_or(exec.path);
        if let Ok(canon_root) = fs::canonicalize(&seal_root)
            && let Ok(real_rel) = real_exec.strip_prefix(&canon_root)
        {
            let s = real_rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if !excluded_exec_rels.contains(&s) {
                excluded_exec_rels.push(s);
            }
        }
        (real_exec, exec.kind)
    });
    // For resource-only `.bundle` packages with no `CFBundleExecutable`, Apple `codesign`
    // treats `Info.plist` as the bundle's main executable (sealed by code slot 0 and excluded
    // from `CodeResources` `files` / `files2`).
    if resolved_exec.is_none() {
        excluded_exec_rels.push(validated.info_rel);
    }

    let confinement_root = enclosing_root
        .filter(|root| item_path.starts_with(root))
        .unwrap_or(item_path);
    let cr_xml = build_bundle_code_resources_xml(
        confinement_root,
        &seal_root,
        &excluded_exec_rels,
        is_macos_layout,
    )?;
    fs::write(cs_dir.join("CodeResources"), &cr_xml)?;

    match resolved_exec {
        Some((exec_path, BundleExecutableKind::MachO)) => {
            sign_macho_file_with_settings(
                &exec_path,
                &PureSignOptions {
                    identifier: ident,
                    team_id: team_id.to_string(),
                    entitlements,
                    info_plist_bytes: Some(info_raw),
                    code_resources_bytes: Some(cr_xml),
                    material: material.clone(),
                },
                settings,
            )?;
        }
        other => {
            // Detached `_CodeSignature/{CodeDirectory,CodeRequirements,CodeSignature}` bundle:
            // - `StaticArArchive`: `Format=bundle with generic`, hashing the full `ar` archive.
            // - `None` (resource-only `.bundle`): `Format=bundle`, hashing `Info.plist` as its
            //   single unpaged code slot (`pageSize = 0`, `nCodeSlots = 1`, `codeLimit = info.len()`),
            //   matching Apple `codesign` exactly.
            let code_bytes = match other {
                Some((exec_path, BundleExecutableKind::StaticArArchive)) => fs::read(&exec_path)
                    .with_context(|| {
                        format!(
                            "reading static archive framework binary {}",
                            exec_path.display()
                        )
                    })?,
                _ => info_raw.clone(),
            };
            let req_blob =
                build_requirements_blob(&ident, material.is_adhoc(), material.is_apple_issued());
            let special_hashes = [
                Sha256::digest(&info_raw).into(),
                Sha256::digest(&req_blob).into(),
                Sha256::digest(&cr_xml).into(),
            ];
            let cd = build_detached_code_directory(
                &code_bytes,
                &ident,
                team_id,
                material.is_adhoc(),
                settings.hardened_runtime,
                &special_hashes,
            );
            // Apple `BundleDiskRep` stores detached `_CodeSignature/CodeSignature` as raw CMS
            // SignedData DER bytes (or 0 bytes for ad-hoc), NOT wrapped in `CSMAGIC_BLOBWRAPPER`.
            let sig_bytes = match material {
                SigningMaterial::AdHoc => Vec::new(),
                SigningMaterial::Certificate {
                    certs_der,
                    private_key,
                    ..
                } => build_apple_cms_signature(&cd, certs_der, private_key)?,
            };
            fs::write(cs_dir.join("CodeDirectory"), &cd)?;
            fs::write(cs_dir.join("CodeRequirements"), &req_blob)?;
            fs::write(cs_dir.join("CodeSignature"), &sig_bytes)?;
        }
    }
    Ok(())
}

/// Recursively sign an entire `.app` tree (innermost `.dylib`/`.bundle`/`.framework`/`.appex` outward to root `.app`) in pure Rust!
pub fn sign_app_tree_pure(
    root_app: &Path,
    team_id: &str,
    entitlements_by_bundle: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
) -> Result<usize> {
    sign_app_tree_with_settings(
        root_app,
        team_id,
        entitlements_by_bundle,
        material,
        &SignSettings::default(),
    )
}

/// Recursively re-sign an already-built `.app` tree in pure Rust, independently re-signing any
/// framework-nested resource-only `.bundle` that already carries `_CodeSignature/CodeResources`
/// while keeping unsigned nested resource bundles sealed in their enclosing framework.
pub fn resign_app_tree_pure(
    root_app: &Path,
    team_id: &str,
    entitlements_by_bundle: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
) -> Result<usize> {
    sign_app_tree_with_policy(
        root_app,
        team_id,
        entitlements_by_bundle,
        material,
        &SignSettings::default(),
        &NestedFrameworkResourceBundlePolicy::ResignExistingSignedBundles,
    )
}

/// Recursively sign an entire `.app` tree with explicit [`SignSettings`] (such as macOS Hardened Runtime `0x20500`).
pub fn sign_app_tree_with_settings(
    root_app: &Path,
    team_id: &str,
    entitlements_by_bundle: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
) -> Result<usize> {
    sign_app_tree_with_policy(
        root_app,
        team_id,
        entitlements_by_bundle,
        material,
        settings,
        &NestedFrameworkResourceBundlePolicy::SealInEnclosingFramework,
    )
}

/// Recursively sign an entire `.app` tree with explicit [`SignSettings`] and an explicit
/// [`NestedFrameworkResourceBundlePolicy`] specifying which framework-nested resource-only
/// `.bundle`s (if any) must be signed independently.
pub fn sign_app_tree_with_policy(
    root_app: &Path,
    team_id: &str,
    entitlements_by_bundle: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
    nested_bundle_policy: &NestedFrameworkResourceBundlePolicy,
) -> Result<usize> {
    sign_app_tree_impl(
        root_app,
        team_id,
        entitlements_by_bundle,
        material,
        settings,
        false,
        nested_bundle_policy,
    )
    .map(|r| r.signed_items)
}

/// Outcome of [`sign_app_tree_preserving_entitlements`].
#[derive(Debug, Clone, Default, Serialize)]
pub struct TreeSignReport {
    pub signed_items: usize,
    /// Items with no explicit entitlements that kept the entitlements of their previous signature.
    pub preserved_entitlements: Vec<PathBuf>,
    /// Nested app, extension, XPC and system-extension bundles signed without any entitlements.
    pub nested_bundles_without_entitlements: Vec<PathBuf>,
}

/// Re-sign a whole `.app` tree the way `codesign --preserve-metadata=entitlements` re-signs each
/// item: an item listed in `explicit` gets those entitlements; every other item keeps the
/// entitlements of its current signature (none when it was unsigned or linker-signed). Nested
/// code therefore never silently loses its own entitlements (such as an extension's app group).
/// Use [`resolve_code_item`] to key `explicit` by a nested path or bundle identifier.
pub fn sign_app_tree_preserving_entitlements(
    root_app: &Path,
    team_id: &str,
    explicit: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
) -> Result<TreeSignReport> {
    sign_app_tree_impl(
        root_app,
        team_id,
        explicit,
        material,
        settings,
        true,
        &NestedFrameworkResourceBundlePolicy::ResignExistingSignedBundles,
    )
}

/// Every code item the tree signer signs under `root_app`, the root included: nested code
/// bundles and standalone Mach-O files (bundle main executables are part of their bundle).
pub fn code_items(root_app: &Path) -> Vec<PathBuf> {
    code_items_with_policy(
        root_app,
        &NestedFrameworkResourceBundlePolicy::SealInEnclosingFramework,
    )
}

/// Every code item the tree signer signs under `root_app` under an explicit
/// [`NestedFrameworkResourceBundlePolicy`].
pub fn code_items_with_policy(
    root_app: &Path,
    nested_bundle_policy: &NestedFrameworkResourceBundlePolicy,
) -> Vec<PathBuf> {
    code_items_with_policy_tracked(root_app, nested_bundle_policy).0
}

fn code_items_with_policy_tracked(
    root_app: &Path,
    nested_bundle_policy: &NestedFrameworkResourceBundlePolicy,
) -> (Vec<PathBuf>, BTreeSet<PathBuf>) {
    if root_app.is_file() {
        return (vec![root_app.to_path_buf()], BTreeSet::new());
    }
    let mut items = BTreeMap::new();
    items.insert(root_app.to_path_buf(), ());
    let mut main_executables = BTreeSet::new();
    let mut matched_listed = BTreeSet::new();
    main_executables.extend(bundle_main_executable(root_app));
    discover_nested_signables_tracked(
        root_app,
        nested_bundle_policy,
        &mut items,
        &mut main_executables,
        &mut matched_listed,
    );
    // A bundle's main executable is signed together with its bundle (it carries the bundle's
    // Info.plist / CodeResources hashes), not as a separate standalone item.
    items.retain(|p, _| {
        !p.is_file() || fs::canonicalize(p).map_or(true, |c| !main_executables.contains(&c))
    });
    (items.into_keys().collect(), matched_listed)
}

pub(crate) fn bundle_identifier(bundle: &Path) -> Option<String> {
    let (seal_root, _) = resolve_bundle_seal_root(bundle).ok()?;
    let info = [
        seal_root.join("Info.plist"),
        seal_root.join("Resources/Info.plist"),
    ]
    .into_iter()
    .find(|p| p.is_file())?;
    let (pl, _) = read_plist_preserving_format(&info).ok()?;
    Some(pl.get("CFBundleIdentifier")?.as_string()?.to_string())
}

/// Resolve `key` to one code item of `root_app` (see [`code_items`]): a path relative to the root
/// (`PlugIns/Share.appex`, `Contents/Helpers/agent`; `.` is the root), or the
/// `CFBundleIdentifier` of a bundle in the tree. Errors when nothing or more than one item matches.
pub fn resolve_code_item(root_app: &Path, key: &str) -> Result<PathBuf> {
    use std::path::Component;
    let items = code_items(root_app);
    let rel: PathBuf = Path::new(key)
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect();
    if rel.as_os_str().is_empty() {
        return Ok(root_app.to_path_buf());
    }
    if let Some(p) = items
        .iter()
        .find(|p| p.strip_prefix(root_app).is_ok_and(|r| r == rel))
    {
        return Ok(p.clone());
    }
    let hits: Vec<&PathBuf> = items
        .iter()
        .filter(|p| p.is_dir() && bundle_identifier(p).as_deref() == Some(key))
        .collect();
    match hits.as_slice() {
        [one] => Ok((*one).clone()),
        [] => bail!(
            "'{key}' names no code item in {}: give a nested code path relative to it (for example PlugIns/Share.appex or Contents/Helpers/tool) or the CFBundleIdentifier of a nested bundle",
            root_app.display()
        ),
        many => bail!(
            "bundle identifier '{key}' matches {} bundles in {}; give the nested path instead",
            many.len(),
            root_app.display()
        ),
    }
}

pub(crate) fn sign_app_tree_impl(
    root_app: &Path,
    team_id: &str,
    explicit: &BTreeMap<PathBuf, Dictionary>,
    material: &SigningMaterial,
    settings: &SignSettings,
    preserve_existing: bool,
    nested_bundle_policy: &NestedFrameworkResourceBundlePolicy,
) -> Result<TreeSignReport> {
    let preserved = std::sync::Mutex::new(Vec::new());
    let unentitled = std::sync::Mutex::new(Vec::new());
    let entitlements_for = |p: &PathBuf| -> Option<Dictionary> {
        if let Some(d) = explicit.get(p) {
            return Some(d.clone());
        }
        if !preserve_existing {
            return None;
        }
        let kept = read_embedded_entitlements(p)?;
        preserved.lock().unwrap().push(p.clone());
        Some(kept)
    };
    let sign_one = |p: &PathBuf| -> Result<()> {
        let ent = entitlements_for(p);
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if ent.is_none()
            && p.as_path() != root_app
            && matches!(ext, "app" | "appex" | "xpc" | "systemextension")
        {
            unentitled.lock().unwrap().push(p.clone());
        }
        sign_single_item_with_settings_in_root(p, Some(root_app), team_id, ent, material, settings)
    };

    let (items, matched_listed) = code_items_with_policy_tracked(root_app, nested_bundle_policy);
    if let NestedFrameworkResourceBundlePolicy::SignListedBundles(listed) = nested_bundle_policy {
        let unmatched: Vec<String> = listed
            .iter()
            .filter(|p| !matched_listed.contains(*p))
            .map(|p| p.display().to_string())
            .collect();
        if !unmatched.is_empty() {
            bail!(
                "NestedFrameworkResourceBundlePolicy::SignListedBundles listed unmatched nested framework resource bundle path(s) under {}: [{}]",
                root_app.display(),
                unmatched.join(", ")
            );
        }
    }
    if root_app.is_file() {
        sign_one(&root_app.to_path_buf())?;
        return Ok(TreeSignReport {
            signed_items: 1,
            preserved_entitlements: preserved.into_inner().unwrap(),
            nested_bundles_without_entitlements: Vec::new(),
        });
    }
    if !root_app.is_dir() {
        bail!(
            "signing target does not exist or is neither a regular file nor a bundle directory: {}",
            root_app.display()
        );
    }

    // Validate every bundle directory up front so broken/partial bundles fail cleanly without
    // writing `_CodeSignature` files anywhere in the tree.
    for p in &items {
        if p.is_dir() {
            validate_bundle_for_codesign(p)?;
        }
    }

    let mut tiers: BTreeMap<usize, Vec<PathBuf>> = BTreeMap::new();
    for p in &items {
        tiers
            .entry(p.components().count())
            .or_default()
            .push(p.clone());
    }

    let mut total_signed = 0usize;
    for (_depth, tier_paths) in tiers.into_iter().rev() {
        total_signed += tier_paths.len();
        tier_paths.par_iter().try_for_each(sign_one)?;
    }

    // Self-check: every item we signed, and the whole tree from the root, must verify. This catches
    // nested code that escaped the seal ("a sealed resource is missing or invalid") before any
    // caller ships the bundle.
    items.par_iter().try_for_each(|p| -> Result<()> {
        verify::verify_signature_pure_with_enclosing_root(p, Some(root_app))
            .map(|_| ())
            .with_context(|| format!("post-sign self-check failed for '{}'", p.display()))
    })?;
    let mut preserved_entitlements = preserved.into_inner().unwrap();
    preserved_entitlements.sort();
    let mut nested_bundles_without_entitlements = unentitled.into_inner().unwrap();
    nested_bundles_without_entitlements.sort();
    Ok(TreeSignReport {
        signed_items: total_signed,
        preserved_entitlements,
        nested_bundles_without_entitlements,
    })
}

/// Collect nested code inside `dir`: code bundles (see [`is_code_bundle_dir`]) and Mach-O
/// executables / dylibs / loadable bundles found by magic (plus any `*.dylib`), so extension-less
/// helpers such as `Contents/MacOS/helper` or `Contents/Helpers/cli` are signed too. The main
/// executable of every discovered bundle is recorded in `main_executables`, and any
/// [`NestedFrameworkResourceBundlePolicy::SignListedBundles`] entries matched are recorded in
/// `matched_listed`.
fn discover_nested_signables_tracked(
    dir: &Path,
    nested_bundle_policy: &NestedFrameworkResourceBundlePolicy,
    out: &mut BTreeMap<PathBuf, ()>,
    main_executables: &mut BTreeSet<PathBuf>,
    matched_listed: &mut BTreeSet<PathBuf>,
) {
    let in_framework = dir.extension().and_then(|s| s.to_str()) == Some("framework");
    discover_nested_signables_impl(
        dir,
        dir,
        in_framework,
        nested_bundle_policy,
        out,
        main_executables,
        matched_listed,
    );
}

fn discover_nested_signables_impl(
    root_app: &Path,
    dir: &Path,
    in_framework: bool,
    nested_bundle_policy: &NestedFrameworkResourceBundlePolicy,
    out: &mut BTreeMap<PathBuf, ()>,
    main_executables: &mut BTreeSet<PathBuf>,
    matched_listed: &mut BTreeSet<PathBuf>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(sm) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sm.file_type().is_symlink() {
            continue;
        }
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "_CodeSignature" || name == "SC_Info" || name.starts_with("._") {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if sm.is_file() {
            if ext == "dylib" || is_signable_macho_file(&p) {
                out.insert(p, ());
            }
            continue;
        }
        if ext == "dSYM" {
            continue;
        }
        if is_code_bundle_dir(&p) {
            let main_exec = bundle_main_executable(&p);
            // Resource-only `.bundle` directories nested inside a `.framework` are sealed directly
            // as regular files in the enclosing framework's `_CodeSignature/CodeResources` unless
            // the caller's explicit `NestedFrameworkResourceBundlePolicy` marks them as
            // independently signed bundle targets.
            if in_framework && ext == "bundle" && main_exec.is_none() {
                if let Some(matched_key) = nested_bundle_policy.match_nested_bundle(root_app, &p) {
                    if let Some(key) = matched_key {
                        matched_listed.insert(key);
                    }
                    out.insert(p.clone(), ());
                }
            } else {
                out.insert(p.clone(), ());
                main_executables.extend(main_exec);
            }
        }
        discover_nested_signables_impl(
            root_app,
            &p,
            in_framework || ext == "framework",
            nested_bundle_policy,
            out,
            main_executables,
            matched_listed,
        );
    }
}

pub fn load_entitlements_plist_file(path: &Path) -> Result<Dictionary> {
    let (dict, _) = read_plist_preserving_format(path)?;
    Ok(dict)
}

pub fn write_entitlements_plist_file(path: &Path, dict: &Dictionary) -> Result<()> {
    write_plist_with_format(path, dict, PlistFormat::Xml)
}
