use crate::archive::read_archived_entitlements;
use anyhow::{bail, Context, Result};
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use xcloom_core::edge_tunnel::constant_time_eq_bytes;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format};
pub use xcloom_sign::profile::entitlement_violations;
use xcloom_sign::profile::{
    profile_app_id_matches, select_best_profile, ProfileChannel, ProfileSelectionCriteria,
};
use xcloom_sign::{
    sign_app_tree_pure, verify_signature_pure, ProvisioningProfileMeta, SigningMaterial,
};

const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// One development runtime dylib to embed into `<App>.app/Frameworks/<bundle_filename>` and
/// inject into the main executable via `LC_LOAD_DYLIB`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeDylibInjection {
    pub source: PathBuf,
    pub bundle_filename: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideBySideOptions {
    pub bundle_id_suffix: String,
    pub display_suffix: String,
    pub url_scheme_prefix: String,
    pub badge_icons: bool,
    pub badge_label: String,
    pub team_id: String,
    /// Profile for the main app (and any nested bundle its app ID pattern covers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_path: Option<PathBuf>,
    /// Additional profiles for extensions / Watch apps; each nested bundle gets the most specific
    /// profile (main or extra) whose app ID covers its rewritten bundle ID.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_profile_paths: Vec<PathBuf>,
    /// Policy for Keychain / App Group / iCloud / KVS / Associated Domains entitlements.
    #[serde(default)]
    pub entitlements_policy: EntitlementsPolicy,
    /// URL schemes to prefix even though they look like third-party SDK callback schemes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_scheme_include: Vec<String>,
    /// URL schemes never to prefix.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub url_scheme_exclude: Vec<String>,
    /// Optional legacy single runtime dylib copied to `<App>.app/Frameworks/libXCLoomRuntime.dylib`
    /// and injected via `LC_LOAD_DYLIB` (`@executable_path/Frameworks/libXCLoomRuntime.dylib`).
    /// Prefer [`Self::inject_runtime_dylibs`] for split kernel + optional overlay injection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject_runtime_dylib: Option<PathBuf>,
    /// Ordered list of runtime dylibs copied into `<App>.app/Frameworks/<bundle_filename>` and
    /// injected via `LC_LOAD_DYLIB` (e.g. `[libXCLoomHotKernel.dylib]` under `--no-overlay`, or
    /// `[libXCLoomHotKernel.dylib, libXCLoomDevOverlay.dylib]` by default).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inject_runtime_dylibs: Vec<RuntimeDylibInjection>,
    /// String keys written into the `.dev` `Info.plist`. `xcloom preview` writes only non-secret
    /// keys: `XCLoomHostPubkey`, and in relay mode `XCLoomRelayUrl` and (with `--live`)
    /// `XCLoomPairClaimId`. `XCLoomRelayUrl` must be a device-reachable `https://` URL without a
    /// trailing slash and `XCLoomPairClaimId` must be `pcl_` + 32 lowercase hex digits.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tunnel_pairing_plist: BTreeMap<String, String>,
    /// URL schemes the `.dev` app registers in `CFBundleURLTypes` after the app's own schemes
    /// are prefixed (`xcloom preview` registers `xcloom` so pairing links open the app). Added
    /// once, never prefixed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub register_url_schemes: Vec<String>,
    /// Optional `NSMicrophoneUsageDescription` written into `.dev` `Info.plist` for voice pins.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject_mic_usage_description: Option<String>,
    /// Optional `NSCameraUsageDescription` for scanning the pairing QR code in the `.dev` app.
    /// Written only when the app's `Info.plist` has no non-empty camera description of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inject_camera_usage_description: Option<String>,
}

/// `Info.plist` key naming the relay a `.dev` app exchanges its pairing code with.
pub const PLIST_KEY_RELAY_URL: &str = "XCLoomRelayUrl";
/// `Info.plist` key holding the `.dev` app's pairing claim id (`pcl_` + 32 lowercase hex).
pub const PLIST_KEY_PAIR_CLAIM_ID: &str = "XCLoomPairClaimId";

/// Why `raw` is not a pairing claim id (`pcl_` followed by exactly 32 lowercase hex digits).
pub fn pair_claim_id_problem(raw: &str) -> Option<&'static str> {
    let Some(hex) = raw.strip_prefix("pcl_") else {
        return Some("must start with `pcl_`");
    };
    if hex.len() != 32 {
        return Some("must have exactly 32 hex digits after `pcl_`");
    }
    if !hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Some("must use lowercase hex digits only");
    }
    None
}

impl Default for SideBySideOptions {
    fn default() -> Self {
        Self {
            bundle_id_suffix: ".dev".to_string(),
            display_suffix: " Dev".to_string(),
            url_scheme_prefix: "dev-".to_string(),
            badge_icons: true,
            badge_label: "DEV".to_string(),
            team_id: String::new(),
            profile_path: None,
            extra_profile_paths: Vec::new(),
            entitlements_policy: EntitlementsPolicy::Verify,
            url_scheme_include: Vec::new(),
            url_scheme_exclude: Vec::new(),
            inject_runtime_dylib: None,
            inject_runtime_dylibs: Vec::new(),
            tunnel_pairing_plist: BTreeMap::new(),
            register_url_schemes: Vec::new(),
            inject_mic_usage_description: None,
            inject_camera_usage_description: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideBySideReport {
    pub original_bundle_id: String,
    pub bundle_id: String,
    pub display_name: String,
    pub url_schemes: Vec<String>,
    pub nested_bundle_ids: BTreeMap<String, String>,
    pub badged_icons: usize,
    pub signed_items: usize,
    /// `true` when at least one runtime dylib was embedded in `Frameworks/` and injected via `LC_LOAD_DYLIB`.
    #[serde(default)]
    pub injected_runtime_dylib: bool,
    /// Bundle filenames of runtime dylibs embedded into `Frameworks/` (in injection order).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub injected_runtime_dylib_names: Vec<String>,
    /// URL schemes left unprefixed (third-party SDK callbacks or `url_scheme_exclude`).
    #[serde(default)]
    pub preserved_url_schemes: Vec<String>,
    /// Entitlement edits made by the entitlements policy (`rewrite` / `strip`).
    #[serde(default)]
    pub entitlement_changes: Vec<String>,
    /// Things the caller should know (shared data containers, preserved schemes, missing profiles).
    #[serde(default)]
    pub warnings: Vec<String>,
}

fn find_bundle_info_plist_strict(bundle_dir: &Path) -> Result<Option<PathBuf>> {
    let flat = bundle_dir.join("Info.plist");
    if let Ok(sm) = fs::symlink_metadata(&flat) {
        if sm.file_type().is_symlink() {
            bail!(
                "refusing symlinked Info.plist inside bundle: {}",
                flat.display()
            );
        }
        if sm.is_file() {
            return Ok(Some(flat));
        }
    }
    let contents = bundle_dir.join("Contents");
    if let Ok(csm) = fs::symlink_metadata(&contents) {
        if csm.file_type().is_symlink() {
            bail!(
                "refusing symlinked Contents directory inside bundle: {}",
                contents.display()
            );
        }
        if csm.is_dir() {
            let macos = contents.join("Info.plist");
            if let Ok(sm) = fs::symlink_metadata(&macos) {
                if sm.file_type().is_symlink() {
                    bail!(
                        "refusing symlinked Contents/Info.plist inside bundle: {}",
                        macos.display()
                    );
                }
                if sm.is_file() {
                    return Ok(Some(macos));
                }
            }
        }
    }
    Ok(None)
}

fn same_filesystem_path(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn sanitize_bundle_id_leaf(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    if cleaned.is_empty() {
        let fb: String = fallback
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        if fb.is_empty() {
            "ext".to_string()
        } else {
            fb
        }
    } else {
        cleaned
    }
}

/// Rewrite a child bundle identifier (`PlugIns/*.appex`, `Extensions/*.appex`, `Watch/*.app`, or Watch `.appex`)
/// so that:
/// 1. `<base_root_id>.<rest>` becomes `<new_root_id>.<rest>` idempotently (never `.dev.dev`).
/// 2. Every rewritten bundle ID strictly satisfies `installd`'s `id.starts_with("<required_parent_id>.")`
///    (and since `required_parent_id` equals `new_root_id` or starts with `"<new_root_id>."`, every nested
///    extension and Watch bundle also satisfies `id.starts_with("<new_root_id>.")`).
fn rewrite_nested_bundle_id(
    raw_id: &str,
    base_root_id: &str,
    new_root_id: &str,
    required_parent_id: &str,
    fallback_stem: &str,
) -> String {
    let req_prefix = format!("{required_parent_id}.");
    if raw_id.starts_with(&req_prefix) && raw_id.len() > req_prefix.len() {
        return raw_id.to_string();
    }

    let base_prefix = format!("{base_root_id}.");
    if let Some(rest) = raw_id.strip_prefix(&base_prefix)
        && !rest.is_empty()
    {
        let cand = format!("{new_root_id}.{rest}");
        if cand.starts_with(&req_prefix) && cand.len() > req_prefix.len() {
            return cand;
        }
        return format!("{required_parent_id}.{rest}");
    }

    let leaf_src = raw_id.rsplit('.').next().unwrap_or("");
    let leaf = sanitize_bundle_id_leaf(leaf_src, fallback_stem);
    format!("{required_parent_id}.{leaf}")
}

fn replace_root_id_prefix(val: &str, base_root_id: &str, new_root_id: &str) -> String {
    if val == new_root_id || val.starts_with(&format!("{new_root_id}.")) {
        return val.to_string();
    }
    if val == base_root_id {
        return new_root_id.to_string();
    }
    let base_prefix = format!("{base_root_id}.");
    if let Some(rest) = val.strip_prefix(&base_prefix) {
        return format!("{new_root_id}.{rest}");
    }
    val.to_string()
}

fn ensure_not_symlink(path: &Path, role: &str) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(sm) => {
            if sm.file_type().is_symlink() {
                bail!("refusing symlinked {role}: {}", path.display());
            }
            Ok(Some(sm))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("inspecting {role} metadata: {}", path.display())),
    }
}

fn bundle_embedded_profile_path(bundle_dir: &Path) -> Result<PathBuf> {
    let contents = bundle_dir.join("Contents");
    let target =
        if ensure_not_symlink(&contents, "Contents directory")?.is_some_and(|sm| sm.is_dir()) {
            contents.join("embedded.provisionprofile")
        } else {
            bundle_dir.join("embedded.mobileprovision")
        };
    ensure_not_symlink(&target, "embedded provisioning profile")?;
    Ok(target)
}

fn reject_forbidden_bundle_symlinks(bundle_dir: &Path) -> Result<()> {
    let Some(bsm) = ensure_not_symlink(bundle_dir, "bundle directory")? else {
        bail!("bundle directory does not exist: {}", bundle_dir.display());
    };
    if !bsm.is_dir() {
        bail!("bundle path is not a directory: {}", bundle_dir.display());
    }
    let _ = find_bundle_info_plist_strict(bundle_dir)?;
    let _ = bundle_embedded_profile_path(bundle_dir)?;

    let mut bases = vec![bundle_dir.to_path_buf()];
    let contents = bundle_dir.join("Contents");
    if contents.is_dir() {
        bases.push(contents);
    }
    for base in bases {
        for container_name in ["PlugIns", "Extensions", "Watch"] {
            let container = base.join(container_name);
            let Some(csm) = ensure_not_symlink(&container, container_name)? else {
                continue;
            };
            if !csm.is_dir() {
                continue;
            }
            let mut entries: Vec<PathBuf> = fs::read_dir(&container)?
                .collect::<std::io::Result<Vec<_>>>()?
                .into_iter()
                .map(|e| e.path())
                .collect();
            entries.sort();
            for child in entries {
                let Some(ch_sm) =
                    ensure_not_symlink(&child, &format!("entry inside {container_name}"))?
                else {
                    continue;
                };
                if ch_sm.is_dir() {
                    let ext = child.extension().and_then(|s| s.to_str()).unwrap_or("");
                    if matches!(ext, "appex" | "app") {
                        reject_forbidden_bundle_symlinks(&child)?;
                    }
                }
            }
        }
    }
    Ok(())
}

struct NestedRewriteCtx<'a> {
    root_app: &'a Path,
    base_root_id: &'a str,
    new_root_id: &'a str,
    nested_map: &'a mut BTreeMap<String, String>,
    nested_bundle_dirs: &'a mut Vec<(PathBuf, String)>,
    any_mutated: &'a mut bool,
}

fn rewrite_nested_bundles_under(
    ctx: &mut NestedRewriteCtx<'_>,
    parent_bundle: &Path,
    parent_new_bundle_id: &str,
    is_watch_app_parent: bool,
) -> Result<()> {
    let mut search_bases = vec![parent_bundle.to_path_buf()];
    let contents = parent_bundle.join("Contents");
    if ensure_not_symlink(&contents, "Contents directory")?.is_some_and(|sm| sm.is_dir()) {
        search_bases.push(contents);
    }

    for base in search_bases {
        // 1. `PlugIns/*.appex` and `Extensions/*.appex`
        for container_name in ["PlugIns", "Extensions"] {
            let container = base.join(container_name);
            let Some(csm) = ensure_not_symlink(&container, container_name)? else {
                continue;
            };
            if !csm.is_dir() {
                continue;
            }
            let mut entries: Vec<PathBuf> = fs::read_dir(&container)?
                .collect::<std::io::Result<Vec<_>>>()?
                .into_iter()
                .map(|x| x.path())
                .collect();
            entries.sort();

            for ext_dir in entries {
                let Some(sm) =
                    ensure_not_symlink(&ext_dir, &format!("entry inside {container_name}"))?
                else {
                    continue;
                };
                if !sm.is_dir() {
                    continue;
                }
                if ext_dir.extension().and_then(|s| s.to_str()) != Some("appex") {
                    continue;
                }
                let Some(info_path) = find_bundle_info_plist_strict(&ext_dir)? else {
                    continue;
                };
                let (orig_dict, fmt) = read_plist_preserving_format(&info_path)?;
                let mut dict = orig_dict.clone();

                let stem = ext_dir
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("extension");
                let raw_ext_id = dict
                    .get("CFBundleIdentifier")
                    .and_then(Value::as_string)
                    .unwrap_or("");
                let new_ext_id = rewrite_nested_bundle_id(
                    raw_ext_id,
                    ctx.base_root_id,
                    ctx.new_root_id,
                    parent_new_bundle_id,
                    stem,
                );
                debug_assert!(new_ext_id.starts_with(&format!("{}.", ctx.new_root_id)));
                dict.insert(
                    "CFBundleIdentifier".into(),
                    Value::String(new_ext_id.clone()),
                );

                if let Some(wk_comp) = dict
                    .get("WKCompanionAppBundleIdentifier")
                    .and_then(Value::as_string)
                    .map(str::to_string)
                {
                    let updated = if wk_comp == ctx.base_root_id || wk_comp == ctx.new_root_id {
                        ctx.new_root_id.to_string()
                    } else {
                        replace_root_id_prefix(&wk_comp, ctx.base_root_id, ctx.new_root_id)
                    };
                    dict.insert(
                        "WKCompanionAppBundleIdentifier".into(),
                        Value::String(updated),
                    );
                }

                if let Some(wk_app) = dict
                    .get("WKAppBundleIdentifier")
                    .and_then(Value::as_string)
                    .map(str::to_string)
                {
                    let updated = if is_watch_app_parent {
                        parent_new_bundle_id.to_string()
                    } else {
                        replace_root_id_prefix(&wk_app, ctx.base_root_id, ctx.new_root_id)
                    };
                    dict.insert("WKAppBundleIdentifier".into(), Value::String(updated));
                }

                if let Some(Value::Dictionary(ns_ext)) = dict.get_mut("NSExtension")
                    && let Some(Value::Dictionary(ns_attrs)) =
                        ns_ext.get_mut("NSExtensionAttributes")
                    && let Some(wk_attr) = ns_attrs
                        .get("WKAppBundleIdentifier")
                        .and_then(Value::as_string)
                        .map(str::to_string)
                {
                    let updated = if is_watch_app_parent {
                        parent_new_bundle_id.to_string()
                    } else {
                        replace_root_id_prefix(&wk_attr, ctx.base_root_id, ctx.new_root_id)
                    };
                    ns_attrs.insert("WKAppBundleIdentifier".into(), Value::String(updated));
                }

                if dict != orig_dict {
                    write_plist_with_format(&info_path, &dict, fmt)?;
                    *ctx.any_mutated = true;
                }

                let rel = ext_dir
                    .strip_prefix(ctx.root_app)
                    .unwrap_or(&ext_dir)
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                ctx.nested_map.insert(rel, new_ext_id.clone());
                ctx.nested_bundle_dirs
                    .push((ext_dir.clone(), new_ext_id.clone()));

                // Recurse in case an extension embeds nested plugins
                rewrite_nested_bundles_under(ctx, &ext_dir, &new_ext_id, false)?;
            }
        }

        // 2. `Watch/*.app` (and nested `.appex` inside Watch apps)
        let watch_container = base.join("Watch");
        if let Some(wsm) = ensure_not_symlink(&watch_container, "Watch")?
            && wsm.is_dir()
        {
            let mut watch_entries: Vec<PathBuf> = fs::read_dir(&watch_container)?
                .collect::<std::io::Result<Vec<_>>>()?
                .into_iter()
                .map(|x| x.path())
                .collect();
            watch_entries.sort();

            for watch_app in watch_entries {
                let Some(sm) = ensure_not_symlink(&watch_app, "entry inside Watch")? else {
                    continue;
                };
                if !sm.is_dir() {
                    continue;
                }
                if watch_app.extension().and_then(|s| s.to_str()) != Some("app") {
                    continue;
                }
                let Some(info_path) = find_bundle_info_plist_strict(&watch_app)? else {
                    continue;
                };
                let (orig_dict, fmt) = read_plist_preserving_format(&info_path)?;
                let mut dict = orig_dict.clone();

                let stem = watch_app
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("watchkitapp");
                let raw_watch_id = dict
                    .get("CFBundleIdentifier")
                    .and_then(Value::as_string)
                    .unwrap_or("");
                let new_watch_id = rewrite_nested_bundle_id(
                    raw_watch_id,
                    ctx.base_root_id,
                    ctx.new_root_id,
                    ctx.new_root_id,
                    stem,
                );
                debug_assert!(new_watch_id.starts_with(&format!("{}.", ctx.new_root_id)));
                dict.insert(
                    "CFBundleIdentifier".into(),
                    Value::String(new_watch_id.clone()),
                );
                dict.insert(
                    "WKCompanionAppBundleIdentifier".into(),
                    Value::String(ctx.new_root_id.to_string()),
                );

                if dict != orig_dict {
                    write_plist_with_format(&info_path, &dict, fmt)?;
                    *ctx.any_mutated = true;
                }

                let rel = watch_app
                    .strip_prefix(ctx.root_app)
                    .unwrap_or(&watch_app)
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/");
                ctx.nested_map.insert(rel, new_watch_id.clone());
                ctx.nested_bundle_dirs
                    .push((watch_app.clone(), new_watch_id.clone()));

                rewrite_nested_bundles_under(ctx, &watch_app, &new_watch_id, true)?;
            }
        }
    }

    Ok(())
}

fn collect_signable_bundles(root_canon: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(err).with_context(|| format!("reading bundle directory {}", dir.display()));
        }
    };
    let mut paths: Vec<PathBuf> = entries
        .collect::<std::io::Result<Vec<_>>>()?
        .into_iter()
        .map(|e| e.path())
        .collect();
    paths.sort();
    for p in paths {
        let sm = fs::symlink_metadata(&p)
            .with_context(|| format!("inspecting bundle entry {}", p.display()))?;
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if name == "_CodeSignature" || name == "SC_Info" || name.starts_with("._") {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if sm.file_type().is_symlink() {
            if matches!(ext, "app" | "appex" | "xpc" | "bundle" | "dylib")
                || matches!(name, "Info.plist" | "PlugIns" | "Extensions" | "Watch")
            {
                bail!("refusing symlinked bundle component: {}", p.display());
            }
            if let Ok(resolved) = fs::canonicalize(&p)
                && !resolved.starts_with(root_canon)
            {
                bail!(
                    "symlink inside bundle escapes bundle root ({} -> {})",
                    p.display(),
                    resolved.display()
                );
            }
            continue;
        }
        if sm.is_file() {
            if ext == "dylib" {
                out.push(p);
            }
            continue;
        }
        match ext {
            "app" | "appex" | "xpc" | "bundle" => {
                if find_bundle_info_plist_strict(&p)?.is_some() {
                    out.push(p.clone());
                }
            }
            "framework" => {
                let _ = find_bundle_info_plist_strict(&p)?;
                out.push(p.clone());
            }
            _ => {}
        }
        collect_signable_bundles(root_canon, &p, out)?;
    }
    Ok(())
}

/// How `prepare_side_by_side_app` treats entitlements that name shared data containers
/// ([`SHARED_DATA_ENTITLEMENT_KEYS`]: Keychain groups, App Groups, iCloud containers, KVS,
/// Associated Domains).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum EntitlementsPolicy {
    /// Keep the values; the device-install check then requires every entitlement to be granted
    /// by the bundle's profile and reports each one that is not.
    #[default]
    Verify,
    /// Append the bundle-id suffix to each identifier (`group.com.x` -> `group.com.x.dev`) so the
    /// `.dev` build gets its own data; drops Associated Domains (they cannot be renamed).
    Rewrite,
    /// Remove these entitlements so the `.dev` build has no shared containers at all.
    Strip,
    /// Keep what the bundle's profile grants and drop the rest ([`narrow_entitlements_to_profile`]),
    /// reporting each entitlement removed or narrowed, so an App Group, iCloud container or
    /// WeatherKit entitlement the `.dev` profile lacks never stops the install.
    Auto,
}

impl std::str::FromStr for EntitlementsPolicy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "verify" => Ok(Self::Verify),
            "rewrite" | "suffix" => Ok(Self::Rewrite),
            "strip" | "remove" => Ok(Self::Strip),
            "auto" => Ok(Self::Auto),
            other => {
                bail!(
                    "unknown entitlements policy '{other}' (expected auto | verify | rewrite | strip)"
                )
            }
        }
    }
}

/// Entitlements that point at data shared with the production app.
pub const SHARED_DATA_ENTITLEMENT_KEYS: &[&str] = &[
    "keychain-access-groups",
    "com.apple.security.application-groups",
    "com.apple.developer.icloud-container-identifiers",
    "com.apple.developer.ubiquity-container-identifiers",
    "com.apple.developer.icloud-container-development-container-identifiers",
    "com.apple.developer.ubiquity-kvstore-identifier",
    "com.apple.developer.associated-domains",
];

const ASSOCIATED_DOMAINS_KEY: &str = "com.apple.developer.associated-domains";

fn suffix_identifier(val: &str, suffix: &str) -> String {
    if suffix.is_empty() || val.contains('*') || val.contains("$(") || val.ends_with(suffix) {
        val.to_string()
    } else {
        format!("{val}{suffix}")
    }
}

/// Apply `policy` to the shared-data entitlements in `ent`; returns human-readable change notes.
pub fn apply_shared_data_entitlements_policy(
    ent: &mut Dictionary,
    policy: EntitlementsPolicy,
    bundle_id_suffix: &str,
) -> Vec<String> {
    let mut changes = Vec::new();
    match policy {
        EntitlementsPolicy::Verify | EntitlementsPolicy::Auto => {}
        EntitlementsPolicy::Strip => {
            for key in SHARED_DATA_ENTITLEMENT_KEYS {
                if ent.remove(key).is_some() {
                    changes.push(format!("removed `{key}`"));
                }
            }
        }
        EntitlementsPolicy::Rewrite => {
            for key in SHARED_DATA_ENTITLEMENT_KEYS {
                if *key == ASSOCIATED_DOMAINS_KEY {
                    if ent.remove(key).is_some() {
                        changes.push(format!(
                            "removed `{key}` (domains are bound to the production app ID in apple-app-site-association)"
                        ));
                    }
                    continue;
                }
                let Some(cur) = ent.get_mut(key) else {
                    continue;
                };
                match cur {
                    Value::String(s) => {
                        let new = suffix_identifier(s, bundle_id_suffix);
                        if new != *s {
                            changes.push(format!("`{key}`: {s} -> {new}"));
                            *s = new;
                        }
                    }
                    Value::Array(items) => {
                        for item in items.iter_mut() {
                            if let Value::String(s) = item {
                                let new = suffix_identifier(s, bundle_id_suffix);
                                if new != *s {
                                    changes.push(format!("`{key}`: {s} -> {new}"));
                                    *s = new;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    changes
}

/// Remove macOS App Sandbox and Hardened Runtime entitlements (`com.apple.security.app-sandbox`,
/// `com.apple.security.files.*`, ... per [`xcloom_sign::is_macos_local_entitlement_key`]) from
/// the entitlements of a bundle that is not a macOS bundle. A multiplatform target shares one
/// entitlements file between its iOS and macOS builds; Xcode leaves these keys out of the iOS
/// build and no iOS profile grants them, so keeping them fails the device-install check. A macOS
/// bundle keeps them. Returns human-readable change notes.
pub fn drop_macos_only_entitlements(ent: &mut Dictionary, is_macos_bundle: bool) -> Vec<String> {
    if is_macos_bundle {
        return Vec::new();
    }
    let changes = ent
        .keys()
        .filter(|k| xcloom_sign::is_macos_local_entitlement_key(k))
        .map(|k| format!("removed macOS-only `{k}`"))
        .collect();
    // `retain` keeps the order of the remaining keys; `remove` would swap them.
    ent.retain(|k, _| !xcloom_sign::is_macos_local_entitlement_key(k));
    changes
}

/// [`EntitlementsPolicy::Auto`]: `ent` intersected with what `profile` grants
/// (`resolve_entitlements_intersected_with_profile`, which also sets the profile's application
/// identifier and team), and a note for every entitlement of `ent` that was removed or narrowed.
/// The identifier keys the profile sets are not reported.
pub fn narrow_entitlements_to_profile(
    ent: &Dictionary,
    profile: &ProvisioningProfileMeta,
    team_id: &str,
    bundle_id: &str,
    is_macos_bundle: bool,
) -> (Dictionary, Vec<String>) {
    let narrowed = xcloom_sign::resolve_entitlements_intersected_with_profile(
        ent,
        profile,
        team_id,
        bundle_id,
        is_macos_bundle,
    );
    let changes = xcloom_sign::entitlement_narrowing_notes(ent, &narrowed, &profile.name);
    (narrowed, changes)
}

fn shared_data_entitlement_summary(ent: &Dictionary) -> Vec<String> {
    SHARED_DATA_ENTITLEMENT_KEYS
        .iter()
        .filter_map(|k| {
            let v = ent.get(k)?;
            let vals: Vec<String> = match v {
                Value::String(s) => vec![s.clone()],
                Value::Array(a) => a
                    .iter()
                    .filter_map(|x| x.as_string().map(str::to_string))
                    .collect(),
                _ => Vec::new(),
            };
            Some(format!("{k}=[{}]", vals.join(", ")))
        })
        .collect()
}

/// Name of the third-party SDK that owns `scheme` as its login / callback URL scheme, if any.
/// Such schemes must keep their exact value (the SDK and its server-side app registration expect
/// it), so the side-by-side rewrite leaves them alone unless explicitly included.
pub fn third_party_url_scheme_owner(scheme: &str) -> Option<&'static str> {
    let low = scheme.trim().to_ascii_lowercase();
    let digits_after = |prefix: &str, min: usize| -> bool {
        low.strip_prefix(prefix)
            .is_some_and(|rest| rest.chars().take_while(|c| c.is_ascii_digit()).count() >= min)
    };
    let alnum_run_after = |prefix: &str, min: usize| -> bool {
        low.strip_prefix(prefix).is_some_and(|rest| {
            rest.len() >= min && rest.chars().all(|c| c.is_ascii_alphanumeric())
        })
    };
    if low.starts_with("com.googleusercontent.apps.") {
        Some("Google Sign-In")
    } else if digits_after("fb", 5) {
        Some("Facebook Login")
    } else if alnum_run_after("wx", 16) {
        Some("WeChat")
    } else if digits_after("tencent", 5) {
        Some("QQ / Tencent")
    } else if digits_after("wb", 5) {
        Some("Weibo")
    } else if low.starts_with("db-") {
        Some("Dropbox")
    } else if low.starts_with("msauth.") {
        Some("Microsoft MSAL")
    } else if low.starts_with("twitterkit-") {
        Some("Twitter Kit")
    } else if digits_after("pdk", 5) {
        Some("Pinterest")
    } else if digits_after("vk", 5) {
        Some("VK")
    } else if low.starts_with("line3rdp.") {
        Some("LINE")
    } else if low.starts_with("amzn-") {
        Some("Login with Amazon")
    } else if alnum_run_after("kakao", 16) {
        Some("Kakao")
    } else {
        None
    }
}

/// Bundle URL name of the `CFBundleURLTypes` entry XCLoom adds for its own schemes.
pub const XCLOOM_URL_TYPE_NAME: &str = "dev.xcloom.pairing";

/// Append one `CFBundleURLTypes` entry listing `schemes` that are not registered yet.
fn register_url_schemes(root: &mut Dictionary, schemes: &[String]) -> Result<()> {
    let wanted: Vec<String> = schemes
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    for s in &wanted {
        let ok = s.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if !ok {
            bail!("invalid URL scheme '{s}' to register in CFBundleURLTypes");
        }
    }
    if wanted.is_empty() {
        return Ok(());
    }
    if !root.contains_key("CFBundleURLTypes") {
        root.insert("CFBundleURLTypes".into(), Value::Array(Vec::new()));
    }
    let Some(Value::Array(types)) = root.get_mut("CFBundleURLTypes") else {
        bail!("Info.plist CFBundleURLTypes is not an array");
    };
    let already: Vec<String> = types
        .iter()
        .filter_map(Value::as_dictionary)
        .filter_map(|d| d.get("CFBundleURLSchemes").and_then(Value::as_array))
        .flatten()
        .filter_map(Value::as_string)
        .map(str::to_ascii_lowercase)
        .collect();
    let missing: Vec<Value> = wanted
        .into_iter()
        .filter(|s| !already.contains(s))
        .map(Value::String)
        .collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut entry = Dictionary::new();
    entry.insert(
        "CFBundleURLName".into(),
        Value::String(XCLOOM_URL_TYPE_NAME.into()),
    );
    entry.insert("CFBundleURLSchemes".into(), Value::Array(missing));
    types.push(Value::Dictionary(entry));
    Ok(())
}

fn scheme_listed(list: &[String], scheme: &str) -> bool {
    list.iter().any(|s| s.trim().eq_ignore_ascii_case(scheme))
}

fn load_and_validate_profile(prof_path: &Path, team_id: &str) -> Result<ProvisioningProfileMeta> {
    ensure_not_symlink(prof_path, "provisioning profile")?;
    let pm = ProvisioningProfileMeta::from_file(prof_path)?;
    if pm.is_expired() {
        bail!("provisioning profile {} is expired", prof_path.display());
    }
    if !team_id.is_empty() && !pm.team_id.is_empty() && team_id != pm.team_id {
        bail!(
            "provisioning profile team '{}' does not match requested team_id '{}'",
            pm.team_id,
            team_id
        );
    }
    Ok(pm)
}

/// Most specific profile whose app-id pattern covers `bundle_id` (exact beats wildcard; longer
/// wildcard prefix beats shorter).
fn select_profile_for<'a>(
    profiles: &'a [ProvisioningProfileMeta],
    team_id: &str,
    bundle_id: &str,
) -> Option<&'a ProvisioningProfileMeta> {
    select_best_profile(
        profiles,
        &ProfileSelectionCriteria {
            bundle_id,
            team_id: if team_id.trim().is_empty() {
                None
            } else {
                Some(team_id)
            },
            ..Default::default()
        },
    )
}

fn rewrite_entitlements_for_side_by_side(
    mut ent: Dictionary,
    base_root_id: &str,
    new_root_id: &str,
    bundle_id: &str,
    team_id: &str,
) -> Dictionary {
    for key in ["application-identifier", "com.apple.application-identifier"] {
        if let Some(cur) = ent.get(key).and_then(Value::as_string).map(str::to_string) {
            let team_part = if !team_id.is_empty() {
                team_id
            } else {
                cur.split_once('.').map(|(t, _)| t).unwrap_or("")
            };
            let updated = if !team_part.is_empty() {
                format!("{team_part}.{bundle_id}")
            } else {
                replace_root_id_prefix(&cur, base_root_id, new_root_id)
            };
            ent.insert(key.into(), Value::String(updated));
        }
    }
    if !team_id.is_empty() && ent.contains_key("com.apple.developer.team-identifier") {
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(team_id.to_string()),
        );
    }
    ent
}

fn sync_entitlements_with_profile(
    mut ent: Dictionary,
    prof: &ProvisioningProfileMeta,
    effective_team: &str,
    bundle_id: &str,
) -> Dictionary {
    if ent.is_empty() {
        return prof.synthesized_entitlements(effective_team, bundle_id);
    }
    if !effective_team.is_empty() && !bundle_id.is_empty() {
        ent.insert(
            "application-identifier".into(),
            Value::String(format!("{effective_team}.{bundle_id}")),
        );
        ent.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(effective_team.to_string()),
        );
    }
    if let Some(gta) = prof.entitlements.get("get-task-allow") {
        ent.insert("get-task-allow".into(), gta.clone());
    }
    if let Some(aps) = prof.entitlements.get("aps-environment") {
        ent.insert("aps-environment".into(), aps.clone());
    } else {
        ent.remove("aps-environment");
    }
    if !prof.entitlements.contains_key("beta-reports-active") {
        ent.remove("beta-reports-active");
    }
    ent
}

fn sync_or_clean_bundle_provisioning_profile(
    bundle_dir: &Path,
    bundle_id: &str,
    effective_team: &str,
    explicit_profile: Option<&ProvisioningProfileMeta>,
    bundle_id_changed: bool,
) -> Result<bool> {
    let target = bundle_embedded_profile_path(bundle_dir)?;
    if let Some(pm) = explicit_profile {
        {
            let needs_write = match fs::read(&target) {
                Ok(existing) => existing != pm.raw_bytes,
                Err(_) => true,
            };
            if needs_write {
                fs::write(&target, &pm.raw_bytes).with_context(|| {
                    format!("embedding provisioning profile into {}", target.display())
                })?;
                return Ok(true);
            }
            return Ok(false);
        }
    }

    // Clean up any stale non-matching embedded.mobileprovision when bundle ID was rewritten
    // or when an explicit root-only profile does not cover a nested bundle.
    if (bundle_id_changed || explicit_profile.is_some()) && target.is_file() {
        let stale = match ProvisioningProfileMeta::from_file(&target) {
            Ok(existing_pm) => {
                let check_team = if !effective_team.is_empty() {
                    effective_team
                } else {
                    existing_pm.team_id.as_str()
                };
                !profile_app_id_matches(&existing_pm.app_id_pattern, check_team, bundle_id)
            }
            Err(_) => true,
        };
        if stale {
            fs::remove_file(&target).with_context(|| {
                format!("removing stale provisioning profile {}", target.display())
            })?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Transform `src_app` into an idempotent side-by-side `.dev` bundle at `dst_app`:
/// - Suffixes `CFBundleIdentifier` (default `".dev"`) and `CFBundleDisplayName` / `CFBundleName` (default `" Dev"`) without doubling;
/// - Prefixes `CFBundleURLTypes[*].CFBundleURLSchemes[*]` (default `"dev-"`) without doubling;
/// - Recursively rewrites `PlugIns/*.appex`, `Extensions/*.appex`, `Watch/*.app`, and Watch `.appex` identifiers and companion pointers to satisfy `installd`'s prefix invariant;
/// - Embeds and validates `opts.profile_path` when supplied, and strips stale mismatched `embedded.mobileprovision` files on `.dev` rewrites;
/// - Overlays the `"DEV"` pill badge onto app icons when `opts.badge_icons` is `true`;
/// - Re-signs nested-first via `xcloom_sign` when `sign` is `Some(...)` (always re-signing when explicit non-adhoc `SigningMaterial` or `profile_path` is supplied).
pub fn prepare_side_by_side_app(
    src_app: &Path,
    dst_app: &Path,
    opts: &SideBySideOptions,
    sign: Option<&SigningMaterial>,
) -> Result<SideBySideReport> {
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
    let _ = ensure_not_symlink(dst_app, "destination .app bundle")?;

    // Validate tunnel pairing plist keys/URLs and optional runtime dylib up front before mutating disk.
    for (raw_key, raw_val) in &opts.tunnel_pairing_plist {
        let key = validate_non_empty_no_control(raw_key, "tunnel_pairing_plist key")?;
        let val = validate_non_empty_no_control(raw_val, key)?;
        let is_relay_url = key.eq_ignore_ascii_case(PLIST_KEY_RELAY_URL);
        if key.eq_ignore_ascii_case("XCLoomTunnelUrl") || is_relay_url {
            let _ = validate_ota_https_or_loopback_url(val, key)?;
            if let Some(problem) = itms_services_url_problem(val) {
                bail!(
                    "invalid {key} '{val}': {problem} (physical-device .dev pairing requires a device-reachable https:// tunnel/relay URL, never 127.0.0.1 or localhost)"
                );
            }
            if is_relay_url && val.ends_with('/') {
                bail!("invalid {key} '{val}': the relay base URL must not end with '/'");
            }
        }
        if key.eq_ignore_ascii_case(PLIST_KEY_PAIR_CLAIM_ID)
            && let Some(problem) = pair_claim_id_problem(val)
        {
            bail!("invalid {key} '{val}': {problem}");
        }
    }
    let mut effective_runtime_dylibs: Vec<RuntimeDylibInjection> = Vec::new();
    if !opts.inject_runtime_dylibs.is_empty() {
        effective_runtime_dylibs.extend(opts.inject_runtime_dylibs.iter().cloned());
    } else if let Some(ref rt_src) = opts.inject_runtime_dylib {
        effective_runtime_dylibs.push(RuntimeDylibInjection {
            source: rt_src.clone(),
            bundle_filename: "libXCLoomRuntime.dylib".to_string(),
        });
    }
    for inj in &effective_runtime_dylibs {
        let fname = inj.bundle_filename.trim();
        if fname.is_empty() || fname.contains('/') || fname.contains('\\') || fname.contains("..") {
            bail!(
                "invalid inject_runtime_dylibs bundle_filename '{}'",
                inj.bundle_filename
            );
        }
        let Some(rt_sm) = ensure_not_symlink(&inj.source, "inject_runtime_dylib")? else {
            bail!(
                "inject_runtime_dylib file does not exist: {}",
                inj.source.display()
            );
        };
        if !rt_sm.is_file() {
            bail!(
                "inject_runtime_dylib path is not a regular file: {}",
                inj.source.display()
            );
        }
    }

    // Pre-scan source bundle before cloning so symlinked Info.plist / PlugIns / Extensions / Watch
    // fail closed immediately without mutating anything or cloning symlinks.
    reject_forbidden_bundle_symlinks(src_app)?;

    let loaded_profile = match opts.profile_path {
        Some(ref prof_path) => Some(load_and_validate_profile(prof_path, &opts.team_id)?),
        None => None,
    };

    let effective_team = if !opts.team_id.is_empty() {
        opts.team_id.clone()
    } else if let Some(ref pm) = loaded_profile {
        pm.team_id.clone()
    } else {
        String::new()
    };
    // Main profile first (it wins ties), then per-extension profiles.
    let mut all_profiles: Vec<ProvisioningProfileMeta> = loaded_profile.iter().cloned().collect();
    for extra in &opts.extra_profile_paths {
        let pm = load_and_validate_profile(extra, &effective_team)?;
        if !effective_team.is_empty() && !pm.team_id.is_empty() && pm.team_id != effective_team {
            bail!(
                "extension profile {} belongs to team '{}' but the app is signed for team '{}'",
                extra.display(),
                pm.team_id,
                effective_team
            );
        }
        all_profiles.push(pm);
    }
    let effective_team = if effective_team.is_empty() {
        all_profiles
            .first()
            .map(|pm| pm.team_id.clone())
            .unwrap_or_default()
    } else {
        effective_team
    };
    let mut warnings = Vec::new();

    if !same_filesystem_path(src_app, dst_app) {
        clone_or_copy_entry(src_app, dst_app)
            .with_context(|| format!("cloning {} -> {}", src_app.display(), dst_app.display()))?;
    }
    reject_forbidden_bundle_symlinks(dst_app)?;

    let root_info_path = find_bundle_info_plist_strict(dst_app)?
        .ok_or_else(|| anyhow::anyhow!("missing Info.plist inside bundle {}", dst_app.display()))?;
    let (orig_root_dict, root_fmt) = read_plist_preserving_format(&root_info_path)?;
    let mut root_dict = orig_root_dict.clone();

    let raw_root_id = root_dict
        .get("CFBundleIdentifier")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!(
                "root Info.plist missing non-empty CFBundleIdentifier in {}",
                root_info_path.display()
            )
        })?
        .to_string();

    let (base_root_id, new_root_id) = if !opts.bundle_id_suffix.is_empty()
        && raw_root_id.ends_with(&opts.bundle_id_suffix)
        && raw_root_id.len() > opts.bundle_id_suffix.len()
    {
        let base = &raw_root_id[..raw_root_id.len() - opts.bundle_id_suffix.len()];
        (base.to_string(), raw_root_id.clone())
    } else {
        (
            raw_root_id.clone(),
            format!("{raw_root_id}{}", opts.bundle_id_suffix),
        )
    };

    if let Some(ref pm) = loaded_profile {
        let check_prefix = pm.effective_app_id_prefix(&effective_team);
        if !profile_app_id_matches(&pm.app_id_pattern, &check_prefix, &new_root_id) {
            bail!(
                "provisioning profile app-id '{}' does not match bundle identifier '{}'",
                pm.app_id_pattern,
                if check_prefix.is_empty() {
                    new_root_id.clone()
                } else {
                    format!("{check_prefix}.{new_root_id}")
                }
            );
        }
    }

    root_dict.insert(
        "CFBundleIdentifier".into(),
        Value::String(new_root_id.clone()),
    );

    // Idempotent CFBundleDisplayName & CFBundleName suffixing
    let fallback_name = dst_app
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("App");
    let raw_display = root_dict
        .get("CFBundleDisplayName")
        .and_then(Value::as_string)
        .or_else(|| root_dict.get("CFBundleName").and_then(Value::as_string))
        .unwrap_or(fallback_name)
        .to_string();
    let new_display =
        if !opts.display_suffix.is_empty() && !raw_display.ends_with(&opts.display_suffix) {
            format!("{raw_display}{}", opts.display_suffix)
        } else {
            raw_display
        };
    root_dict.insert(
        "CFBundleDisplayName".into(),
        Value::String(new_display.clone()),
    );

    if let Some(raw_bundle_name) = root_dict
        .get("CFBundleName")
        .and_then(Value::as_string)
        .map(str::to_string)
    {
        let new_bname = if !opts.display_suffix.is_empty()
            && !raw_bundle_name.ends_with(&opts.display_suffix)
        {
            format!("{raw_bundle_name}{}", opts.display_suffix)
        } else {
            raw_bundle_name
        };
        root_dict.insert("CFBundleName".into(), Value::String(new_bname));
    }

    // Idempotent CFBundleURLTypes[*].CFBundleURLSchemes[*] prefixing of the app's OWN schemes.
    // Third-party SDK callback schemes (`fb<appid>`, `com.googleusercontent.apps.*`, ...) keep their
    // exact value unless listed in `url_scheme_include`; `url_scheme_exclude` is never prefixed.
    let mut collected_schemes = Vec::new();
    let mut preserved_url_schemes = Vec::new();
    if let Some(Value::Array(url_types)) = root_dict.get_mut("CFBundleURLTypes") {
        for item in url_types.iter_mut() {
            let Some(type_dict) = item.as_dictionary_mut() else {
                continue;
            };
            let Some(Value::Array(schemes)) = type_dict.get_mut("CFBundleURLSchemes") else {
                continue;
            };
            for scheme_val in schemes.iter_mut() {
                if let Value::String(s) = scheme_val {
                    if !opts.url_scheme_prefix.is_empty()
                        && !s.is_empty()
                        && !s.starts_with(&opts.url_scheme_prefix)
                        && !scheme_listed(&opts.register_url_schemes, s)
                    {
                        let owner = third_party_url_scheme_owner(s);
                        if scheme_listed(&opts.url_scheme_exclude, s) {
                            preserved_url_schemes.push(s.clone());
                        } else if owner.is_some() && !scheme_listed(&opts.url_scheme_include, s) {
                            warnings.push(format!(
                                "kept third-party callback URL scheme `{s}` ({}) unchanged; the .dev app and the production app both register it, so iOS may hand the login callback to either. Pass `--url-scheme-include {s}` to rename it",
                                owner.unwrap_or("third-party SDK")
                            ));
                            preserved_url_schemes.push(s.clone());
                        } else {
                            *s = format!("{}{}", opts.url_scheme_prefix, s);
                        }
                    }
                    collected_schemes.push(s.clone());
                }
            }
        }
    }

    for (raw_key, raw_val) in &opts.tunnel_pairing_plist {
        root_dict.insert(
            raw_key.trim().to_string(),
            Value::String(raw_val.trim().to_string()),
        );
    }
    register_url_schemes(&mut root_dict, &opts.register_url_schemes)?;
    if let Some(ref mic_desc) = opts.inject_mic_usage_description {
        let trimmed = mic_desc.trim();
        if !trimmed.is_empty() {
            root_dict.insert(
                "NSMicrophoneUsageDescription".into(),
                Value::String(trimmed.to_string()),
            );
        }
    }
    if let Some(ref camera_desc) = opts.inject_camera_usage_description {
        let trimmed = camera_desc.trim();
        let app_has_one = root_dict
            .get("NSCameraUsageDescription")
            .and_then(Value::as_string)
            .is_some_and(|s| !s.trim().is_empty());
        if !trimmed.is_empty() && !app_has_one {
            root_dict.insert(
                "NSCameraUsageDescription".into(),
                Value::String(trimmed.to_string()),
            );
        }
    }

    let mut any_mutated = false;
    if root_dict != orig_root_dict {
        write_plist_with_format(&root_info_path, &root_dict, root_fmt)?;
        any_mutated = true;
    }

    let mut injected_runtime_dylib = false;
    let mut injected_runtime_dylib_names: Vec<String> = Vec::new();
    if !effective_runtime_dylibs.is_empty() {
        let exe_name = root_dict
            .get("CFBundleExecutable")
            .and_then(Value::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains(".."))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Info.plist missing valid CFBundleExecutable in {}",
                    root_info_path.display()
                )
            })?
            .to_string();

        let macos_dir = dst_app.join("Contents").join("MacOS");
        let is_macos_bundle =
            ensure_not_symlink(&macos_dir, "Contents/MacOS")?.is_some_and(|sm| sm.is_dir());
        let (fw_dir, main_exe, install_prefix) = if is_macos_bundle {
            (
                dst_app.join("Contents").join("Frameworks"),
                macos_dir.join(&exe_name),
                "@executable_path/../Frameworks",
            )
        } else {
            (
                dst_app.join("Frameworks"),
                dst_app.join(&exe_name),
                "@executable_path/Frameworks",
            )
        };

        let _ = ensure_not_symlink(&fw_dir, "Frameworks directory")?;
        fs::create_dir_all(&fw_dir).with_context(|| format!("creating {}", fw_dir.display()))?;
        let Some(exe_sm) = ensure_not_symlink(&main_exe, "main executable")? else {
            bail!("main executable does not exist: {}", main_exe.display());
        };
        if !exe_sm.is_file() {
            bail!(
                "main executable is not a regular file: {}",
                main_exe.display()
            );
        }

        for inj in &effective_runtime_dylibs {
            let fname = inj.bundle_filename.trim();
            let dst_dylib = fw_dir.join(fname);
            let _ = ensure_not_symlink(&dst_dylib, "embedded runtime dylib")?;
            let rt_bytes = fs::read(&inj.source)
                .with_context(|| format!("reading runtime dylib {}", inj.source.display()))?;
            let needs_copy = match fs::read(&dst_dylib) {
                Ok(existing) => existing != rt_bytes,
                Err(_) => true,
            };
            if needs_copy {
                fs::write(&dst_dylib, &rt_bytes)
                    .with_context(|| format!("copying runtime dylib to {}", dst_dylib.display()))?;
                any_mutated = true;
            }
            let install_name = format!("{install_prefix}/{fname}");
            if xcloom_core::macho::inject_lc_load_dylib_in_place(&main_exe, &install_name)? {
                any_mutated = true;
            }
            injected_runtime_dylib = true;
            injected_runtime_dylib_names.push(fname.to_string());
        }
    }

    let mut nested_bundle_ids = BTreeMap::new();
    let mut nested_bundle_dirs = Vec::new();
    {
        let mut ctx = NestedRewriteCtx {
            root_app: dst_app,
            base_root_id: &base_root_id,
            new_root_id: &new_root_id,
            nested_map: &mut nested_bundle_ids,
            nested_bundle_dirs: &mut nested_bundle_dirs,
            any_mutated: &mut any_mutated,
        };
        rewrite_nested_bundles_under(&mut ctx, dst_app, &new_root_id, false)?;
    }

    let bundle_id_changed = new_root_id != raw_root_id || new_root_id != base_root_id;
    // Which profile (index into `all_profiles`) each bundle is provisioned with.
    let mut bundle_profile_idx: BTreeMap<PathBuf, usize> = BTreeMap::new();
    let pick_idx = |bid: &str| -> Option<usize> {
        let chosen = select_profile_for(&all_profiles, &effective_team, bid)?;
        all_profiles.iter().position(|pm| std::ptr::eq(pm, chosen))
    };
    // The root always uses the explicit main profile (validated against the new root ID above).
    let root_idx = if loaded_profile.is_some() {
        Some(0)
    } else {
        pick_idx(&new_root_id)
    };
    if let Some(i) = root_idx {
        bundle_profile_idx.insert(dst_app.to_path_buf(), i);
    }
    if sync_or_clean_bundle_provisioning_profile(
        dst_app,
        &new_root_id,
        &effective_team,
        root_idx.map(|i| &all_profiles[i]),
        bundle_id_changed || !all_profiles.is_empty(),
    )? {
        any_mutated = true;
    }
    for (nested_dir, nested_bid) in &nested_bundle_dirs {
        let idx = pick_idx(nested_bid);
        if let Some(i) = idx {
            bundle_profile_idx.insert(nested_dir.clone(), i);
        } else if !all_profiles.is_empty() {
            warnings.push(format!(
                "no provisioning profile covers {nested_bid} ({}); devices will refuse to install it until you pass `--extension-profile <profile for {}{nested_bid}>`",
                nested_dir
                    .strip_prefix(dst_app)
                    .unwrap_or(nested_dir)
                    .display(),
                if effective_team.is_empty() {
                    String::new()
                } else {
                    format!("{effective_team}.")
                }
            ));
        }
        if sync_or_clean_bundle_provisioning_profile(
            nested_dir,
            nested_bid,
            &effective_team,
            idx.map(|i| &all_profiles[i]),
            bundle_id_changed || !all_profiles.is_empty(),
        )? {
            any_mutated = true;
        }
    }

    let mut badged_icons = 0usize;
    if opts.badge_icons {
        badged_icons = xcloom_car::badge::badge_app_icons_in_dir(dst_app, &opts.badge_label)?;
        if badged_icons > 0 {
            any_mutated = true;
        }
    }

    let mut all_entitlement_changes: Vec<String> = Vec::new();
    let signed_items = if let Some(material) = sign {
        if let Some(leaf_der) = signing_leaf_certificate(material) {
            let embedded_prof_opt = bundle_embedded_profile_path(dst_app)
                .ok()
                .filter(|p| p.is_file())
                .and_then(|p| ProvisioningProfileMeta::from_file(&p).ok());
            let main_prof = root_idx
                .map(|i| &all_profiles[i])
                .or(embedded_prof_opt.as_ref());
            if let Some(pm) = main_prof
                && !pm.contains_cert_der(leaf_der)
            {
                let leaf_sha256 = hex::encode(Sha256::digest(leaf_der));
                bail!(
                        "signing leaf certificate (sha256={leaf_sha256}) is not listed in main .dev provisioning profile '{}' DeveloperCertificates ({:?}); re-provision or import the matching signing identity before signing",
                        pm.name,
                        pm.cert_sha256s
                    );
            }
        }

        let root_canon = fs::canonicalize(dst_app)
            .with_context(|| format!("canonicalizing bundle root {}", dst_app.display()))?;
        let mut all_signables = vec![dst_app.to_path_buf()];
        collect_signable_bundles(&root_canon, dst_app, &mut all_signables)?;

        // Explicit non-adhoc SigningMaterial (--p12 / --cert) or explicit --profile MUST always
        // run sign_app_tree_pure across nested extensions and the main app, even when no plist/icon
        // bytes changed on disk!
        let all_already_valid = material.is_adhoc()
            && all_profiles.is_empty()
            && matches!(
                opts.entitlements_policy,
                EntitlementsPolicy::Verify | EntitlementsPolicy::Auto
            )
            && !any_mutated
            && all_signables.iter().all(|p| {
                verify_signature_pure(p).is_ok_and(|rep| {
                    rep.valid
                        && rep.adhoc
                        && (effective_team.is_empty() || rep.team_id == effective_team)
                })
            });

        if all_already_valid {
            all_signables.len()
        } else {
            let mut ent_map = BTreeMap::new();
            let root_is_macos = dst_app.join("Contents").join("Info.plist").is_file();
            let mut entitlement_changes_local: Vec<String> = Vec::new();
            let entitlement_changes = &mut entitlement_changes_local;
            for item_path in &all_signables {
                let item_info = find_bundle_info_plist_strict(item_path)?;
                let item_bid = item_info
                    .as_ref()
                    .and_then(|ip| read_plist_preserving_format(ip).ok())
                    .and_then(|(d, _)| {
                        d.get("CFBundleIdentifier")
                            .and_then(Value::as_string)
                            .map(str::to_string)
                    });
                let existing_ent = read_archived_entitlements(item_path);
                let is_app_or_ext = item_path == dst_app
                    || matches!(
                        item_path.extension().and_then(|s| s.to_str()),
                        Some("app" | "appex")
                    );

                let rel_label = item_path
                    .strip_prefix(dst_app)
                    .ok()
                    .filter(|r| !r.as_os_str().is_empty())
                    .map(|r| r.display().to_string())
                    .unwrap_or_else(|| "main app".to_string());
                let mut apply_policy = |mut ent: Dictionary| -> Dictionary {
                    for c in drop_macos_only_entitlements(&mut ent, root_is_macos) {
                        entitlement_changes.push(format!("{rel_label}: {c}"));
                    }
                    for c in apply_shared_data_entitlements_policy(
                        &mut ent,
                        opts.entitlements_policy,
                        &opts.bundle_id_suffix,
                    ) {
                        entitlement_changes.push(format!("{rel_label}: {c}"));
                    }
                    ent
                };
                // Said about what is signed, after `auto` has narrowed it.
                let shared_data_warning = |signed: &Dictionary| -> Option<String> {
                    if !matches!(
                        opts.entitlements_policy,
                        EntitlementsPolicy::Verify | EntitlementsPolicy::Auto
                    ) || opts.bundle_id_suffix.is_empty()
                    {
                        return None;
                    }
                    let shared = shared_data_entitlement_summary(signed);
                    (!shared.is_empty()).then(|| format!(
                        "{rel_label} keeps the production data entitlements {}; if the profile grants them the .dev build shares that Keychain / App Group / iCloud data with the production app (use `--entitlements rewrite` or `--entitlements strip` to separate it)",
                        shared.join(", ")
                    ))
                };
                let item_profile = bundle_profile_idx.get(item_path).map(|&i| &all_profiles[i]);
                if !all_profiles.is_empty() && is_app_or_ext {
                    let bid = item_bid.as_deref().unwrap_or(new_root_id.as_str());
                    let rewritten = if existing_ent.is_empty() {
                        Dictionary::new()
                    } else {
                        rewrite_entitlements_for_side_by_side(
                            existing_ent,
                            &base_root_id,
                            &new_root_id,
                            bid,
                            &effective_team,
                        )
                    };
                    if let Some(pm) = item_profile {
                        // What the bundle asked for, after the side-by-side rewrite; macOS-only
                        // keys have their own note.
                        let mut asked = rewritten.clone();
                        drop_macos_only_entitlements(&mut asked, root_is_macos);
                        let mut synced = apply_policy(sync_entitlements_with_profile(
                            rewritten,
                            pm,
                            &effective_team,
                            bid,
                        ));
                        if opts.entitlements_policy == EntitlementsPolicy::Auto {
                            synced = narrow_entitlements_to_profile(
                                &synced,
                                pm,
                                &effective_team,
                                bid,
                                root_is_macos,
                            )
                            .0;
                            // Compared with what the bundle asked for, so the profile's own
                            // changes (`aps-environment`, `beta-reports-active`) are reported and
                            // an unsigned build, which asked for nothing, gets no notes.
                            all_entitlement_changes.extend(
                                xcloom_sign::entitlement_narrowing_notes(&asked, &synced, &pm.name)
                                    .into_iter()
                                    .map(|c| format!("{rel_label}: {c}")),
                            );
                        }
                        warnings.extend(shared_data_warning(&synced));
                        if !synced.is_empty() {
                            ent_map.insert(item_path.clone(), synced);
                        }
                    } else if !rewritten.is_empty() {
                        let ent = apply_policy(rewritten);
                        warnings.extend(shared_data_warning(&ent));
                        ent_map.insert(item_path.clone(), ent);
                    }
                } else if !existing_ent.is_empty() {
                    let bid = item_bid.as_deref().unwrap_or(new_root_id.as_str());
                    let updated_ent = rewrite_entitlements_for_side_by_side(
                        existing_ent,
                        &base_root_id,
                        &new_root_id,
                        bid,
                        &effective_team,
                    );
                    let ent = apply_policy(updated_ent);
                    warnings.extend(shared_data_warning(&ent));
                    ent_map.insert(item_path.clone(), ent);
                }
            }
            all_entitlement_changes.extend(entitlement_changes_local);
            sign_app_tree_pure(dst_app, &effective_team, &ent_map, material)?
        }
    } else {
        0
    };
    warnings.sort();
    warnings.dedup();

    Ok(SideBySideReport {
        original_bundle_id: base_root_id,
        bundle_id: new_root_id,
        display_name: new_display,
        url_schemes: collected_schemes,
        nested_bundle_ids,
        badged_icons,
        signed_items,
        injected_runtime_dylib,
        injected_runtime_dylib_names,
        preserved_url_schemes,
        entitlement_changes: all_entitlement_changes,
        warnings,
    })
}

// --- Device installability gate (what `installd` checks before an OTA install) ---

/// Result of checking one `.app` / `.appex` bundle for on-device installability.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleInstallCheck {
    /// Path relative to the root `.app` (`""` for the root bundle).
    pub bundle: String,
    pub bundle_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_name: Option<String>,
    /// `development`, `ad-hoc`, `enterprise`, or `app-store`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_kind: Option<String>,
    pub provisioned_devices: usize,
    pub problems: Vec<String>,
}

/// Device-installability verdict for a whole `.app` tree.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallabilityReport {
    pub installable: bool,
    pub bundles: Vec<BundleInstallCheck>,
}

impl InstallabilityReport {
    /// One line per problem, prefixed by the bundle it belongs to.
    pub fn problem_lines(&self) -> Vec<String> {
        self.bundles
            .iter()
            .flat_map(|b| {
                let label = if b.bundle.is_empty() {
                    format!("{} (main app)", b.bundle_id)
                } else {
                    format!("{} ({})", b.bundle, b.bundle_id)
                };
                b.problems.iter().map(move |p| format!("{label}: {p}"))
            })
            .collect()
    }
}

fn check_one_bundle(
    root: &Path,
    bundle: &Path,
    signing_leaf_der: Option<&[u8]>,
) -> Result<BundleInstallCheck> {
    let rel = bundle
        .strip_prefix(root)
        .unwrap_or(bundle)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");
    let bundle_id = find_bundle_info_plist_strict(bundle)?
        .and_then(|ip| read_plist_preserving_format(&ip).ok())
        .and_then(|(d, _)| {
            d.get("CFBundleIdentifier")
                .and_then(Value::as_string)
                .map(str::to_string)
        })
        .unwrap_or_default();
    let mut check = BundleInstallCheck {
        bundle: rel,
        bundle_id: bundle_id.clone(),
        ..BundleInstallCheck::default()
    };

    let sig = verify_signature_pure(bundle);
    let sig_team = match sig {
        Ok(ref rep) if rep.valid && !rep.adhoc => Some(rep.team_id.clone()),
        Ok(ref rep) if rep.adhoc => {
            check.problems.push(
                "ad-hoc signature: devices only install apps signed with an Apple Development or Apple Distribution (Ad Hoc) certificate"
                    .into(),
            );
            None
        }
        Ok(_) => {
            check.problems.push("code signature does not verify".into());
            None
        }
        Err(e) => {
            check.problems.push(format!("not code signed ({e:#})"));
            None
        }
    };

    let prof_path = bundle_embedded_profile_path(bundle)?;
    if !prof_path.is_file() {
        check.problems.push(
            "no embedded.mobileprovision: pass a Development or Ad Hoc profile covering this bundle ID (`--profile` for the app, `--extension-profile` for extensions)"
                .into(),
        );
        return Ok(check);
    }
    let pm = match ProvisioningProfileMeta::from_file(&prof_path) {
        Ok(pm) => pm,
        Err(e) => {
            check
                .problems
                .push(format!("embedded.mobileprovision is unreadable ({e:#})"));
            return Ok(check);
        }
    };
    if !pm.name.is_empty() {
        check.profile_name = Some(pm.name.clone());
    }

    if pm.is_expired() {
        check
            .problems
            .push("provisioning profile is expired".into());
    }
    check.provisioned_devices = pm.provisioned_udids.len();
    let kind = pm.profile_channel.as_str();
    check.profile_kind = Some(kind.to_string());
    if pm.profile_channel == ProfileChannel::AppStore {
        check.problems.push(
            "App Store / TestFlight distribution profile (no ProvisionedDevices): it cannot be installed over the air; use a Development or Ad Hoc profile that lists the device UDID"
                .into(),
        );
    }

    let check_prefix = pm.effective_app_id_prefix(&pm.team_id);
    if !profile_app_id_matches(&pm.app_id_pattern, &check_prefix, &bundle_id) {
        check.problems.push(format!(
            "provisioning profile app ID '{}' does not cover bundle ID '{}.{}'",
            pm.app_id_pattern, check_prefix, bundle_id
        ));
    }
    if let Some(team) = sig_team
        && !team.is_empty()
        && !pm.team_id.is_empty()
        && team != pm.team_id
    {
        check.problems.push(format!(
            "signed for team '{team}' but the profile belongs to team '{}'",
            pm.team_id
        ));
    }
    if let Some(leaf) = signing_leaf_der
        && !pm.contains_cert_der(leaf)
    {
        check.problems.push(
                "the signing certificate is not one of the profile's DeveloperCertificates (regenerate the profile with this certificate, or sign with a certificate it lists)"
                    .into(),
            );
    }
    let ent = read_archived_entitlements(bundle);
    check
        .problems
        .extend(entitlement_violations(&ent, &pm.entitlements));
    Ok(check)
}

/// Check whether `app_dir` (root `.app` plus every nested `.app` / `.appex`) can be installed on a
/// device: non-ad-hoc valid signature, a non-expired Development / Ad Hoc / Enterprise profile per
/// bundle covering its bundle ID and team, the signing certificate listed in the profile (when
/// `signing_leaf_der` is known), and entitlements that are a subset of the profile's.
pub fn check_device_installability(
    app_dir: &Path,
    signing_leaf_der: Option<&[u8]>,
) -> Result<InstallabilityReport> {
    let root_canon = fs::canonicalize(app_dir)
        .with_context(|| format!("canonicalizing bundle root {}", app_dir.display()))?;
    let mut all = Vec::new();
    collect_signable_bundles(&root_canon, app_dir, &mut all)?;
    let mut bundles = vec![check_one_bundle(app_dir, app_dir, signing_leaf_der)?];
    for b in all {
        if matches!(
            b.extension().and_then(|s| s.to_str()),
            Some("app" | "appex")
        ) {
            bundles.push(check_one_bundle(app_dir, &b, signing_leaf_der)?);
        }
    }
    let installable = bundles.iter().all(|b| b.problems.is_empty());
    Ok(InstallabilityReport {
        installable,
        bundles,
    })
}

/// The DER leaf certificate a [`SigningMaterial`] signs with (`None` for ad-hoc).
pub fn signing_leaf_certificate(material: &SigningMaterial) -> Option<&[u8]> {
    match material {
        SigningMaterial::AdHoc => None,
        SigningMaterial::Certificate { certs_der, .. } => certs_der.first().map(Vec::as_slice),
    }
}

/// Why `base_url` cannot back an `itms-services` install link on a device, if it cannot:
/// iOS only fetches OTA manifests over HTTPS from a host the device can reach.
pub fn itms_services_url_problem(base_url: &str) -> Option<String> {
    let u = base_url.trim();
    let Some(rest) = u.strip_prefix("https://") else {
        return Some(format!(
            "`itms-services` needs an HTTPS URL the device can reach, but the OTA base URL is {u} (iOS refuses plain HTTP manifests)"
        ));
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host.to_ascii_lowercase();
    if host == "localhost"
        || host == "::1"
        || host.starts_with("127.")
        || host == "0.0.0.0"
        || host.ends_with(".localhost")
    {
        return Some(format!(
            "`itms-services` URL {u} points at this computer's loopback address, which the device cannot reach"
        ));
    }
    None
}

// --- OTA `itms-services` Manifest, Mobile Glass HTML, & Axum HTTP 206 Server ---

fn validate_non_empty_no_control<'a>(value: &'a str, field_name: &str) -> Result<&'a str> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("OTA {field_name} must not be empty");
    }
    if trimmed.chars().any(|c| c.is_control() || c == '\0') {
        bail!("OTA {field_name} contains forbidden control characters");
    }
    Ok(trimmed)
}

fn validate_ota_https_or_loopback_url<'a>(raw_url: &'a str, field_name: &str) -> Result<&'a str> {
    let u = validate_non_empty_no_control(raw_url, field_name)?;
    if u.bytes()
        .any(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'`' | b'\\'))
    {
        bail!("OTA {field_name} contains unsafe URL characters");
    }
    let after_scheme = if let Some(rest) = u.strip_prefix("https://") {
        rest
    } else if let Some(rest) = u.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        let host_only = authority
            .strip_prefix("[::1]")
            .map(|_| "::1")
            .unwrap_or_else(|| authority.split(':').next().unwrap_or(""));
        if !matches!(host_only, "127.0.0.1" | "localhost" | "::1") {
            bail!("OTA {field_name} must use https:// (http:// allowed only on loopback)");
        }
        rest
    } else {
        bail!("OTA {field_name} must start with https://");
    };

    let authority = after_scheme.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        bail!("OTA {field_name} has invalid or credential-bearing authority");
    }
    Ok(u)
}

fn validate_bundle_id(raw: &str) -> Result<&str> {
    let bid = validate_non_empty_no_control(raw, "bundle_id")?;
    if bid.starts_with('.') || bid.ends_with('.') || bid.contains("..") {
        bail!("OTA bundle_id '{bid}' has invalid dot structure");
    }
    if !bid
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("OTA bundle_id '{bid}' contains invalid characters");
    }
    Ok(bid)
}

/// Generate an Apple `itms-services` OTA installation XML plist (`software-package`).
/// Rejects empty values, control bytes, and URL injection vectors.
pub fn generate_ota_manifest_plist(
    ipa_url: &str,
    bundle_id: &str,
    version: &str,
    title: &str,
) -> Result<Vec<u8>> {
    let clean_url = validate_ota_https_or_loopback_url(ipa_url, "ipa_url")?;
    let clean_bid = validate_bundle_id(bundle_id)?;
    let clean_ver = validate_non_empty_no_control(version, "version")?;
    let clean_title = validate_non_empty_no_control(title, "title")?;

    let mut asset = Dictionary::new();
    asset.insert("kind".into(), Value::String("software-package".into()));
    asset.insert("url".into(), Value::String(clean_url.to_string()));

    let mut metadata = Dictionary::new();
    metadata.insert(
        "bundle-identifier".into(),
        Value::String(clean_bid.to_string()),
    );
    metadata.insert(
        "bundle-version".into(),
        Value::String(clean_ver.to_string()),
    );
    metadata.insert("kind".into(), Value::String("software".into()));
    metadata.insert("title".into(), Value::String(clean_title.to_string()));

    let mut item0 = Dictionary::new();
    item0.insert(
        "assets".into(),
        Value::Array(vec![Value::Dictionary(asset)]),
    );
    item0.insert("metadata".into(), Value::Dictionary(metadata));

    let mut root = Dictionary::new();
    root.insert("items".into(), Value::Array(vec![Value::Dictionary(item0)]));

    let mut xml = Vec::with_capacity(768);
    Value::Dictionary(root)
        .to_writer_xml(&mut xml)
        .context("serializing OTA manifest XML plist")?;
    Ok(xml)
}

#[derive(Debug, Clone, Default)]
pub struct OtaArtifact {
    pub token: String,
    pub ipa_path: PathBuf,
    pub bundle_id: String,
    pub version: String,
    pub title: String,
    /// `CFBundleVersion`, shown next to the version when it differs.
    pub build: Option<String>,
    pub branch: Option<String>,
    pub commit: Option<String>,
    /// Unix time after which the install link stops working, when the server enforces one.
    pub expires_at_unix: Option<u64>,
}

impl OtaArtifact {
    /// Install page for this artifact; the IPA size is read from disk when available, and the
    /// language and in-app browser banner come from the request headers.
    pub async fn install_page(
        &self,
        manifest_https_url: &str,
        page_url: &str,
        request: &HeaderMap,
    ) -> OtaInstallPage {
        let ipa_bytes = tokio::fs::metadata(&self.ipa_path)
            .await
            .ok()
            .map(|m| m.len());
        let mut page = install_page_for_request(request);
        page.title = self.title.clone();
        page.bundle_id = self.bundle_id.clone();
        page.version = self.version.clone();
        page.build = self.build.clone();
        page.branch = self.branch.clone();
        page.commit = self.commit.clone();
        page.ipa_bytes = ipa_bytes;
        page.expires_at_unix = self.expires_at_unix;
        page.manifest_https_url = manifest_https_url.to_string();
        page.page_url = page_url.to_string();
        page
    }
}

/// Request-derived page fields: language from `Accept-Language`, layout from `User-Agent`,
/// and the current time.
pub fn install_page_for_request(request: &HeaderMap) -> OtaInstallPage {
    let header_str = |name: header::HeaderName| request.get(name).and_then(|v| v.to_str().ok());
    OtaInstallPage {
        lang: pick_install_page_lang(header_str(header::ACCEPT_LANGUAGE)),
        client: classify_install_client(header_str(header::USER_AGENT).unwrap_or("")),
        now_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        ..OtaInstallPage::default()
    }
}

/// `200 OK` HTML response for the install page with a fresh CSP nonce, the Worker's headers,
/// and `no-store`.
pub fn install_page_response(mut page: OtaInstallPage) -> Response {
    page.nonce = new_csp_nonce();
    let html = render_ota_install_page_html(&page);
    let mut resp = (StatusCode::OK, html).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    let csp = ota_install_page_csp(&page.nonce, page.same_origin_icon().is_some());
    if let Ok(csp) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, csp);
    }
    resp
}

/// The request prefers an HTML page: some `Accept` media range is `text/html` with a non-zero
/// quality. Requests without `Accept`, with `*/*`, or with `application/json` get JSON.
pub fn request_prefers_html(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|range| {
            let mut parts = range.split(';').map(str::trim);
            let media = parts.next().unwrap_or("");
            let zero_q = parts.any(|p| {
                p.split_once('=').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("q")
                        && v.trim().parse::<f32>().is_ok_and(|q| q <= 0.0)
                })
            });
            media.eq_ignore_ascii_case("text/html") && !zero_q
        })
}

/// HTML status page (passcode form, expired, not found) with its own nonce CSP.
pub fn status_page_response(
    status: StatusCode,
    headers: &HeaderMap,
    kind: OtaStatusKind,
) -> Response {
    let nonce = new_csp_nonce();
    let has_form = matches!(kind, OtaStatusKind::PasscodeRequired { .. });
    let retry_after = match &kind {
        OtaStatusKind::PasscodeRequired {
            notice: PasscodeNotice::LockedOut { retry_after_secs },
            ..
        } => Some(*retry_after_secs),
        _ => None,
    };
    let html = render_ota_status_page_html(&OtaStatusPage {
        lang: pick_install_page_lang(
            headers
                .get(header::ACCEPT_LANGUAGE)
                .and_then(|v| v.to_str().ok()),
        ),
        kind,
        nonce: nonce.clone(),
    });
    let mut builder = axum::http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header(header::VARY, "Accept, Accept-Language")
        .header(header::CACHE_CONTROL, "no-store");
    if let Ok(val) = HeaderValue::from_str(&ota_status_page_csp(&nonce, has_form)) {
        builder = builder.header(header::CONTENT_SECURITY_POLICY, val);
    }
    if let Some(secs) = retry_after {
        builder = builder.header(header::RETRY_AFTER, secs.max(1));
    }
    builder
        .body(Body::from(html))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[derive(Debug, Clone)]
pub struct OtaServeState {
    pub public_base_url: Option<String>,
    pub artifacts: Vec<OtaArtifact>,
}

impl OtaServeState {
    pub fn new(artifacts: Vec<OtaArtifact>, public_base_url: Option<String>) -> Self {
        Self {
            public_base_url,
            artifacts,
        }
    }

    pub fn single(artifact: OtaArtifact, public_base_url: Option<String>) -> Self {
        Self {
            public_base_url,
            artifacts: vec![artifact],
        }
    }

    /// Constant-time capability token lookup across all registered OTA artifacts.
    pub fn lookup_token(&self, candidate: &str) -> Option<&OtaArtifact> {
        if candidate.is_empty() {
            return None;
        }
        let cand_bytes = candidate.as_bytes();
        let mut matched: Option<&OtaArtifact> = None;
        for art in &self.artifacts {
            if !art.token.is_empty() && constant_time_eq_bytes(art.token.as_bytes(), cand_bytes) {
                matched = Some(art);
            }
        }
        matched
    }
}

fn sanitize_host_header(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::HOST)?.to_str().ok()?.trim();
    xcloom_core::sanitize_http_host_header(raw)
}

fn resolve_public_https_base(state: &OtaServeState, headers: &HeaderMap) -> Option<String> {
    if let Some(ref explicit) = state.public_base_url {
        let trimmed = explicit.trim().trim_end_matches('/');
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    let host = sanitize_host_header(headers)?;
    Some(format!("https://{host}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeUnsatisfiable;

/// Parse an RFC 9110 single `Range: bytes=...` header against a representation of `total_len` bytes,
/// returning inclusive `(start, end)` offsets in `0..total_len` or `Err(RangeUnsatisfiable)` (`416`)
/// with zero integer underflow or overflow panics.
pub fn parse_http_byte_range(
    range_header: &str,
    total_len: u64,
) -> std::result::Result<(u64, u64), RangeUnsatisfiable> {
    xcloom_core::parse_single_http_byte_range(range_header, total_len)
        .map_err(|_| RangeUnsatisfiable)
}

fn response_416_unsatisfiable(total_len: u64) -> Response {
    let mut resp = StatusCode::RANGE_NOT_SATISFIABLE.into_response();
    let headers = resp.headers_mut();
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(hv) = HeaderValue::from_str(&format!("bytes */{total_len}")) {
        headers.insert(header::CONTENT_RANGE, hv);
    }
    resp
}

async fn handle_install_page(
    State(state): State<Arc<OtaServeState>>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(art) = state.lookup_token(&token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(base_url) = resolve_public_https_base(&state, &headers) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let manifest_url = format!("{base_url}/manifest/{}/manifest.plist", art.token);
    let page_url = format!("{base_url}/install/{}", art.token);
    install_page_response(art.install_page(&manifest_url, &page_url, &headers).await)
}

async fn handle_manifest_plist(
    State(state): State<Arc<OtaServeState>>,
    AxumPath(token): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(art) = state.lookup_token(&token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(base_url) = resolve_public_https_base(&state, &headers) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let ipa_url = format!("{base_url}/ipa/{}/app.ipa", art.token);
    let Ok(xml_bytes) =
        generate_ota_manifest_plist(&ipa_url, &art.bundle_id, &art.version, &art.title)
    else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };

    let mut resp = (StatusCode::OK, xml_bytes).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml"),
    );
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Stream an `.ipa` file over HTTP with full RFC 9110 `HTTP 206 Partial Content` byte-range support.
pub async fn serve_ipa_file_range(
    ipa_path: &Path,
    method: Method,
    headers: &HeaderMap,
) -> Response {
    let Ok(mut file) = tokio::fs::File::open(ipa_path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(meta) = file.metadata().await else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let total_len = meta.len();

    let range_result: Option<(u64, u64)> = if let Some(raw_hdr) = headers.get(header::RANGE) {
        let Ok(hdr_str) = raw_hdr.to_str() else {
            return response_416_unsatisfiable(total_len);
        };
        match parse_http_byte_range(hdr_str, total_len) {
            Ok(bounds) => Some(bounds),
            Err(RangeUnsatisfiable) => return response_416_unsatisfiable(total_len),
        }
    } else {
        None
    };

    let (status, start, content_len, content_range_hdr) = match range_result {
        Some((s, e)) => (
            StatusCode::PARTIAL_CONTENT,
            s,
            e - s + 1,
            Some(format!("bytes {s}-{e}/{total_len}")),
        ),
        None => (StatusCode::OK, 0, total_len, None),
    };

    let body = if method == Method::HEAD || content_len == 0 {
        Body::empty()
    } else {
        if start > 0 && file.seek(SeekFrom::Start(start)).await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let byte_stream =
            tokio_util::io::ReaderStream::with_capacity(file.take(content_len), STREAM_CHUNK_SIZE);
        Body::from_stream(byte_stream)
    };

    let mut resp = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, content_len.to_string())
        .body(body)
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

    if let Some(cr) = content_range_hdr
        && let Ok(hv) = HeaderValue::from_str(&cr)
    {
        resp.headers_mut().insert(header::CONTENT_RANGE, hv);
    }
    resp
}

async fn handle_ipa_download(
    State(state): State<Arc<OtaServeState>>,
    AxumPath(token): AxumPath<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let Some(art) = state.lookup_token(&token) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    serve_ipa_file_range(&art.ipa_path, method, &headers).await
}

/// Build the Axum OTA distribution router serving:
/// - `GET /install/:token` -> mobile install page (`itms-services://`, in-app browser guard)
/// - `GET /manifest/:token/manifest.plist` -> `application/xml` `itms-services` manifest
/// - `GET|HEAD /ipa/:token/app.ipa` -> RFC 9110 `HTTP 206 Partial Content` streaming `.ipa`
pub fn ota_router(state: Arc<OtaServeState>) -> Router {
    Router::new()
        .route("/install/{token}", get(handle_install_page))
        .route(
            "/manifest/{token}/manifest.plist",
            get(handle_manifest_plist),
        )
        .route(
            "/ipa/{token}/app.ipa",
            get(handle_ipa_download).head(handle_ipa_download),
        )
        .with_state(state)
}

#[path = "ota_install_page.rs"]
mod install_page;
#[cfg(test)]
#[path = "ota_install_page_tests.rs"]
mod install_page_tests;
pub use install_page::{
    classify_install_client, escape_html, format_expiry, format_passcode_lockout, format_size_mb,
    format_utc_date, new_csp_nonce, ota_install_page_csp, ota_status_page_csp,
    percent_encode_url_param, pick_install_page_lang, render_ota_install_page_html,
    render_ota_status_page_html, ExpiryText, InstallClient, InstallPageLang, OtaInstallPage,
    OtaStatusKind, OtaStatusPage, PasscodeNotice, OTA_INSTALL_PAGE_SCRIPT, OTA_INSTALL_PAGE_STYLE,
    OTA_INSTALL_PAGE_TEMPLATE, OTA_STATUS_PAGE_TEMPLATE,
};

#[cfg(test)]
#[path = "ota_test.rs"]
mod tests;
