//! Opt-in physical-device two-layer `.dev` eligibility, flag partitioning, post-link verification,
//! and thin launcher stub builder (default-off).
//!
//! Splits an eligible Debug physical-iOS `.dev` app into:
//! 1. A tiny thin launcher executable (`<App>.app/<App>`) linking only system `libobjc` and
//!    `CoreFoundation` (zero Gen-0 `LC_LOAD_DYLIB`).
//! 2. A code dylib (`<App>.app/<App>.xcloom.dylib`) at the `.app/` bundle root beside the thin
//!    stub (matching Xcode's `<Exec>.debug.dylib` placement so `-rpath @loader_path/Frameworks`
//!    resolves embedded frameworks cleanly), linked with `-dynamiclib`,
//!    `-Wl,-install_name,@executable_path/<App>.xcloom.dylib`, and
//!    `-Wl,-alias,<entry_sym>,_xcloom_app_main`, preserving per-file `.o` CAS sharing across
//!    single-binary and two-layer variants.

use super::keys::{atomic_commit_file_to_cas, MacosDirectBuildOptions};
use super::link::set_exec_permissions;
use super::link::{collect_other_ldflags_input_files, link_setting_args};
use super::tests_build::direct_no_cache_env_enabled;
use super::toolchain::is_xcode_bool_no;
use super::toolchain::run_direct_tool_ctx;
use super::variant::DevLayout;
use super::DirectBuildCtx;
use crate::pbxproj_build::{
    product_link_flags, split_shell_words, unique_cache_tmp_path, PbxProject, ResolvedPbxTarget,
};
use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::cas_entry::PublishMeta;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_clone::clone_or_copy_entry;
use xcloom_core::macho::{
    parse_macho_uuids, scan_macho_archive_or_object_symbols_file, select_primary_macho_uuid,
    XCLOOM_TWO_LAYER_STUB_C,
};

/// Explicit environment opt-in switch for callers constructing [`DevLayout`] (default-off).
pub const XCLOOM_TWO_LAYER_DEV_ENV: &str = "XCLOOM_TWO_LAYER_DEV";

/// Exported Mach-O alias symbol added to the code dylib (`-alias <entry> _xcloom_app_main`).
pub const XCLOOM_TWO_LAYER_ENTRY_ALIAS: &str = "_xcloom_app_main";

/// Default Mach-O C/Swift entry symbol when neither `-e` nor `LD_ENTRY_POINT` is set.
pub const XCLOOM_DEFAULT_ENTRY_SYMBOL: &str = "_main";

/// Undefined external Mach-O symbols that require the main executable image (`MH_EXECUTE`) and
/// trigger fail-closed post-link fallback to a single executable.
pub const EXECUTE_HEADER_UNDEFINED_SYMS: &[&str] =
    &["__mh_execute_header", "__NSGetMachExecuteHeader"];

/// Policy governing two-layer `.dev` app linking. Defaults to [`Self::Disabled`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TwoLayerDevPolicy {
    #[default]
    Disabled,
    Enabled,
}

/// Resolve [`DevLayout`] for CLI / worker callers from [`XCLOOM_TWO_LAYER_DEV_ENV`].
/// Unset or unrecognized values stay [`DevLayout::SingleBinary`].
pub fn resolve_dev_layout_from_env(env_override: Option<&str>) -> DevLayout {
    match env_override.map(str::trim) {
        Some(v)
            if v == "1"
                || v.eq_ignore_ascii_case("true")
                || v.eq_ignore_ascii_case("yes")
                || v.eq_ignore_ascii_case("on") =>
        {
            DevLayout::TwoLayer
        }
        _ => DevLayout::SingleBinary,
    }
}

/// Map `MacosDirectBuildOptions::dev_layout` (the single engine switch) to [`TwoLayerDevPolicy`].
pub const fn two_layer_policy_for_dev_layout(dev_layout: DevLayout) -> TwoLayerDevPolicy {
    match dev_layout {
        DevLayout::SingleBinary => TwoLayerDevPolicy::Disabled,
        DevLayout::TwoLayer => TwoLayerDevPolicy::Enabled,
    }
}

/// Fail-closed static reason why two-layer `.dev` fell back to a single executable before linking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwoLayerFallbackReason {
    PolicyDisabled,
    NonDeviceOrRelease { detail: String },
    NoRuntimeRequested,
    DebugDylibDisabled,
    UninspectableLinkInput { path: String, detail: String },
}

/// Pure zero-I/O input to [`plan_two_layer_link_pure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoLayerEligibilityInput {
    pub policy: TwoLayerDevPolicy,
    pub platform: ApplePlatform,
    pub is_debug: bool,
    pub is_archive: bool,
    pub is_order_profile: bool,
    pub no_runtime: bool,
    pub enable_debug_dylib_setting: Option<String>,
    pub product_name: String,
    pub source_root: Option<PathBuf>,
    pub other_ldflags: Vec<String>,
    pub ld_setting_flags: Vec<String>,
    pub explicit_entry_point: Option<String>,
}

/// Pure link plan produced when two-layer `.dev` is enabled and all static conditions pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoLayerCodeLinkPlan {
    pub code_dylib_rel_path: String,
    pub code_dylib_install_name: String,
    pub entry_symbol: String,
    pub code_dylib_other_ldflags: Vec<String>,
    pub code_dylib_ld_setting_flags: Vec<String>,
    pub code_dylib_extra_ldflags: Vec<String>,
    pub stub_ldflags: Vec<String>,
    pub notes: Vec<String>,
}

/// Result of [`plan_two_layer_link_pure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwoLayerPlan {
    SingleExecutable { reason: TwoLayerFallbackReason },
    TwoLayer(TwoLayerCodeLinkPlan),
}

/// Canonical bundle-relative path for the Gen-0 code dylib (`XCLoomCodeDylibRelPath`).
/// Placed at the `.app/` bundle root beside the thin stub so `-rpath @loader_path/Frameworks`
/// resolves embedded frameworks identically to a single executable.
pub fn code_dylib_rel_path(product_name: &str) -> String {
    format!("{product_name}.xcloom.dylib")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlagAtom {
    Driver(String),
    Linker(String),
}

impl FlagAtom {
    fn as_str(&self) -> &str {
        match self {
            Self::Driver(s) | Self::Linker(s) => s.as_str(),
        }
    }

    fn emit(&self, dst: &mut Vec<String>) {
        match self {
            Self::Driver(s) => dst.push(s.clone()),
            Self::Linker(s) => {
                dst.push("-Xlinker".to_string());
                dst.push(s.clone());
            }
        }
    }
}

fn flatten_flag_atoms(flags: &[String]) -> Vec<FlagAtom> {
    let mut atoms = Vec::with_capacity(flags.len());
    let mut i = 0usize;
    while i < flags.len() {
        let tok = flags[i].as_str();
        if tok == "-Xlinker"
            && let Some(next) = flags.get(i + 1)
        {
            atoms.push(FlagAtom::Linker(next.clone()));
            i += 2;
            continue;
        }
        if let Some(rest) = tok.strip_prefix("-Wl,") {
            for part in rest.split(',') {
                atoms.push(FlagAtom::Linker(part.to_string()));
            }
            i += 1;
            continue;
        }
        atoms.push(FlagAtom::Driver(tok.to_string()));
        i += 1;
    }
    atoms
}

fn push_xlinker_seq(dst: &mut Vec<String>, ld_tokens: &[&str]) {
    for tok in ld_tokens {
        dst.push("-Xlinker".to_string());
        dst.push((*tok).to_string());
    }
}

fn anchor_flag_path(raw: &str, source_root: Option<&Path>) -> String {
    let p = Path::new(raw);
    if p.is_absolute() {
        return raw.to_string();
    }
    match source_root {
        Some(root) => root.join(p).display().to_string(),
        None => raw.to_string(),
    }
}

fn is_response_file_token(tok: &str) -> bool {
    tok.starts_with('@')
        && tok.len() > 1
        && !tok.starts_with("@rpath")
        && !tok.starts_with("@executable_path")
        && !tok.starts_with("@loader_path")
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct PartitionedFlagSlice {
    code_flags: Vec<String>,
    stub_flags: Vec<String>,
    custom_entry: Option<String>,
    has_export_filter: bool,
    stripped_no_exported_symbols: bool,
    response_file: Option<String>,
}

fn partition_flag_slice(flags: &[String], source_root: Option<&Path>) -> PartitionedFlagSlice {
    let atoms = flatten_flag_atoms(flags);
    let mut out = PartitionedFlagSlice::default();
    let mut i = 0usize;
    while i < atoms.len() {
        let tok = atoms[i].as_str();
        if is_response_file_token(tok) {
            if out.response_file.is_none() {
                out.response_file = Some(tok.to_string());
            }
            atoms[i].emit(&mut out.code_flags);
            i += 1;
            continue;
        }
        match tok {
            "-stack_size" | "-pagezero_size" | "-dyld_env" => {
                if let Some(val) = atoms.get(i + 1) {
                    push_xlinker_seq(&mut out.stub_flags, &[tok, val.as_str()]);
                    i += 2;
                    continue;
                }
            }
            "-pie" | "-no_pie" => {
                push_xlinker_seq(&mut out.stub_flags, &[tok]);
                i += 1;
                continue;
            }
            "-no_exported_symbols" => {
                // Executable-only flag: omit from both code dylib (must export `_xcloom_app_main`)
                // and thin stub (exports `xcloom_two_layer_*` for runtime `dlsym`).
                out.stripped_no_exported_symbols = true;
                i += 1;
                continue;
            }
            "-e" | "-entry_point" => {
                if let Some(sym) = atoms.get(i + 1) {
                    let trimmed = sym.as_str().trim();
                    if !trimmed.is_empty() {
                        out.custom_entry = Some(trimmed.to_string());
                    }
                    i += 2;
                    continue;
                }
            }
            "-sectcreate" => {
                if let (Some(seg), Some(sect), Some(file)) =
                    (atoms.get(i + 1), atoms.get(i + 2), atoms.get(i + 3))
                {
                    if seg.as_str() == "__TEXT" && sect.as_str() == "__info_plist" {
                        let anchored = anchor_flag_path(file.as_str(), source_root);
                        push_xlinker_seq(
                            &mut out.stub_flags,
                            &[tok, seg.as_str(), sect.as_str(), anchored.as_str()],
                        );
                    } else {
                        for a in &atoms[i..i + 4] {
                            a.emit(&mut out.code_flags);
                        }
                    }
                    i += 4;
                    continue;
                }
            }
            "-exported_symbols_list" | "-exported_symbol" => {
                out.has_export_filter = true;
                if atoms.get(i + 1).is_some() {
                    atoms[i].emit(&mut out.code_flags);
                    atoms[i + 1].emit(&mut out.code_flags);
                    i += 2;
                    continue;
                }
            }
            "-rpath" | "-install_name" | "-id" | "-dylib_install_name" => {
                if atoms.get(i + 1).is_some() {
                    atoms[i].emit(&mut out.code_flags);
                    atoms[i + 1].emit(&mut out.code_flags);
                    i += 2;
                    continue;
                }
            }
            other => {
                if other.starts_with("-exported_symbols_list=")
                    || other.starts_with("-exported_symbol=")
                {
                    out.has_export_filter = true;
                }
            }
        }
        atoms[i].emit(&mut out.code_flags);
        i += 1;
    }
    out
}

fn has_sancov_order_profile_flag(flags_str: &str) -> bool {
    split_shell_words(flags_str).iter().any(|tok| {
        tok.starts_with("-fsanitize-coverage=") || tok.starts_with("-sanitize-coverage=")
    })
}

/// Pure detector for `order-profile` instrumentation builds (matching Clang
/// `-fsanitize-coverage=...` and Swift `-sanitize-coverage=...` emitted by
/// `xcloom_xray::order_file::sanitizer_coverage_build_flags()`). Plain `ORDER_FILE` /
/// `-order_file` settings on normal Debug builds do not trigger fallback.
pub fn detect_order_profile_pure(build_settings: &BTreeMap<String, String>) -> bool {
    for key in [
        "OTHER_SWIFT_FLAGS",
        "OTHER_CFLAGS",
        "OTHER_CPLUSPLUSFLAGS",
        "OTHER_LDFLAGS",
    ] {
        if build_settings
            .get(key)
            .is_some_and(|raw| has_sancov_order_profile_flag(raw))
        {
            return true;
        }
    }
    false
}

/// Fast zero-I/O static precondition check run before partitioning flags or linking.
pub fn check_two_layer_static_preconditions_pure(
    policy: TwoLayerDevPolicy,
    platform: ApplePlatform,
    is_debug: bool,
    is_archive: bool,
    is_order_profile: bool,
    no_runtime: bool,
    enable_debug_dylib_setting: Option<&str>,
) -> Option<TwoLayerFallbackReason> {
    if policy == TwoLayerDevPolicy::Disabled {
        return Some(TwoLayerFallbackReason::PolicyDisabled);
    }
    if platform != ApplePlatform::Ios {
        return Some(TwoLayerFallbackReason::NonDeviceOrRelease {
            detail: format!("platform {platform:?} is not physical iOS"),
        });
    }
    if !is_debug {
        return Some(TwoLayerFallbackReason::NonDeviceOrRelease {
            detail: "Release configuration".to_string(),
        });
    }
    if is_archive {
        return Some(TwoLayerFallbackReason::NonDeviceOrRelease {
            detail: "Archive build".to_string(),
        });
    }
    if is_order_profile {
        return Some(TwoLayerFallbackReason::NonDeviceOrRelease {
            detail: "order-profile build".to_string(),
        });
    }
    if no_runtime {
        return Some(TwoLayerFallbackReason::NoRuntimeRequested);
    }
    if enable_debug_dylib_setting.is_some_and(is_xcode_bool_no) {
        return Some(TwoLayerFallbackReason::DebugDylibDisabled);
    }
    None
}

/// Pure zero-I/O eligibility and link-plan decision core for two-layer `.dev`.
pub fn plan_two_layer_link_pure(input: &TwoLayerEligibilityInput) -> TwoLayerPlan {
    if let Some(reason) = check_two_layer_static_preconditions_pure(
        input.policy,
        input.platform,
        input.is_debug,
        input.is_archive,
        input.is_order_profile,
        input.no_runtime,
        input.enable_debug_dylib_setting.as_deref(),
    ) {
        return TwoLayerPlan::SingleExecutable { reason };
    }

    let other_part = partition_flag_slice(&input.other_ldflags, input.source_root.as_deref());
    let ld_part = partition_flag_slice(&input.ld_setting_flags, input.source_root.as_deref());

    if let Some(resp) = other_part
        .response_file
        .as_ref()
        .or(ld_part.response_file.as_ref())
    {
        return TwoLayerPlan::SingleExecutable {
            reason: TwoLayerFallbackReason::UninspectableLinkInput {
                path: resp.clone(),
                detail: "linker response file cannot be partitioned for two-layer .dev".to_string(),
            },
        };
    }

    let entry_symbol = other_part
        .custom_entry
        .or(ld_part.custom_entry)
        .or_else(|| {
            input
                .explicit_entry_point
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| XCLOOM_DEFAULT_ENTRY_SYMBOL.to_string());

    let has_export_filter = other_part.has_export_filter || ld_part.has_export_filter;
    let mut code_dylib_extra_ldflags = vec![
        "-Xlinker".to_string(),
        "-alias".to_string(),
        "-Xlinker".to_string(),
        entry_symbol.clone(),
        "-Xlinker".to_string(),
        XCLOOM_TWO_LAYER_ENTRY_ALIAS.to_string(),
    ];
    if has_export_filter {
        code_dylib_extra_ldflags.extend([
            "-Xlinker".to_string(),
            "-exported_symbol".to_string(),
            "-Xlinker".to_string(),
            XCLOOM_TWO_LAYER_ENTRY_ALIAS.to_string(),
        ]);
    }

    let mut stub_ldflags = other_part.stub_flags;
    stub_ldflags.extend(ld_part.stub_flags);

    let mut notes = Vec::new();
    if other_part.stripped_no_exported_symbols || ld_part.stripped_no_exported_symbols {
        notes.push(
            "stripped -no_exported_symbols under two-layer .dev so _xcloom_app_main and thin stub symbols remain visible to dlsym"
                .to_string(),
        );
    }

    let rel_path = code_dylib_rel_path(&input.product_name);
    let code_dylib_install_name = format!("@executable_path/{rel_path}");

    TwoLayerPlan::TwoLayer(TwoLayerCodeLinkPlan {
        code_dylib_rel_path: rel_path,
        code_dylib_install_name,
        entry_symbol,
        code_dylib_other_ldflags: other_part.code_flags,
        code_dylib_ld_setting_flags: ld_part.code_flags,
        code_dylib_extra_ldflags,
        stub_ldflags,
        notes,
    })
}

/// Post-link verification on the linked `<App>.xcloom.dylib`: guarantees `_xcloom_app_main` is
/// dynamically exported (not hidden by `N_PEXT` / symbol filters) and no undefined execute-header
/// symbol remains.
pub(crate) fn verify_two_layer_code_dylib_macho(code_dylib_path: &Path) -> Result<()> {
    let scan = scan_macho_archive_or_object_symbols_file(
        code_dylib_path,
        Some(&[XCLOOM_TWO_LAYER_ENTRY_ALIAS]),
        Some(EXECUTE_HEADER_UNDEFINED_SYMS),
    )?;
    if !scan.undefined_external.is_empty() {
        let syms: Vec<&str> = scan.undefined_external.iter().map(String::as_str).collect();
        bail!(
            "linked two-layer code dylib {} has undefined execute-header symbol(s): {}",
            code_dylib_path.display(),
            syms.join(", ")
        );
    }
    if !scan
        .exported_external
        .contains(XCLOOM_TWO_LAYER_ENTRY_ALIAS)
    {
        bail!(
            "linked two-layer code dylib {} does not export {XCLOOM_TWO_LAYER_ENTRY_ALIAS}",
            code_dylib_path.display()
        );
    }
    Ok(())
}

pub(super) struct ResolveAppTwoLayerSpec<'a> {
    pub(super) target: &'a ResolvedPbxTarget,
    pub(super) proj: &'a PbxProject,
    pub(super) opts: &'a MacosDirectBuildOptions,
    pub(super) is_debug: bool,
    pub(super) ctx: &'a DirectBuildCtx<'a>,
}

/// Resolve the [`TwoLayerPlan`] for an application target. Performs zero `.o`/`.a` disk I/O;
/// code-dylib linking plus [`verify_two_layer_code_dylib_macho`] provide the canonical post-link
/// compatibility verdict.
pub(super) fn resolve_app_two_layer_plan(
    spec: &ResolveAppTwoLayerSpec<'_>,
) -> Result<TwoLayerPlan> {
    let policy = two_layer_policy_for_dev_layout(spec.opts.dev_layout);
    let is_archive = matches!(
        spec.opts.scheme_use,
        Some(crate::xcscheme::SchemeUse::Archive)
    );
    let is_order_profile = detect_order_profile_pure(&spec.target.build_settings);
    let no_runtime = spec.opts.no_runtime;
    let enable_debug_dylib = spec
        .target
        .build_settings
        .get("ENABLE_DEBUG_DYLIB")
        .cloned();

    if let Some(reason) = check_two_layer_static_preconditions_pure(
        policy,
        spec.ctx.tc.platform,
        spec.is_debug,
        is_archive,
        is_order_profile,
        no_runtime,
        enable_debug_dylib.as_deref(),
    ) {
        return Ok(TwoLayerPlan::SingleExecutable { reason });
    }

    let other_ldflags = super::link_settings::other_ldflags(&spec.target.build_settings);
    let ld_setting_flags = link_setting_args(spec.target, spec.ctx.tc, &spec.proj.source_root)?;
    let product_flags = product_link_flags(spec.target, &other_ldflags, spec.ctx.tc.platform);
    let explicit_entry_point = spec
        .target
        .build_settings
        .get("LD_ENTRY_POINT")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(product_flags.entry_point);

    Ok(plan_two_layer_link_pure(&TwoLayerEligibilityInput {
        policy,
        platform: spec.ctx.tc.platform,
        is_debug: spec.is_debug,
        is_archive,
        is_order_profile,
        no_runtime,
        enable_debug_dylib_setting: enable_debug_dylib,
        product_name: spec.target.product_name.clone(),
        source_root: Some(spec.proj.source_root.clone()),
        other_ldflags,
        ld_setting_flags,
        explicit_entry_point,
    }))
}

fn read_primary_macho_uuid(path: &Path) -> Option<String> {
    let uuids = parse_macho_uuids(path).ok()?;
    select_primary_macho_uuid(&uuids).map(|u| u.uuid.clone())
}

pub(super) struct TwoLayerThinStubSpec<'a> {
    pub(super) product_name: &'a str,
    pub(super) triple: &'a str,
    pub(super) source_root: &'a Path,
    pub(super) stub_ldflags: &'a [String],
    pub(super) prev_stub_key: Option<&'a str>,
    pub(super) prev_stub_uuid: Option<&'a str>,
    pub(super) out_path: &'a Path,
}

/// Compile and link the two-layer thin launcher stub (`XCLOOM_TWO_LAYER_STUB_C`) with full CAS
/// caching, warm-build signed-stub preservation (verified by Mach-O `LC_UUID` so an interrupted
/// fallback binary at `out_path` is never mistaken for the stub), and ZERO Gen-0 `LC_LOAD_DYLIB`.
pub(super) fn build_two_layer_thin_stub_cached(
    spec: &TwoLayerThinStubSpec<'_>,
    ctx: &DirectBuildCtx<'_>,
) -> Result<(String, String, bool)> {
    let tc = ctx.tc;
    let tc_domain = ctx.tc_domain()?;
    let mut hasher = Sha256::new();
    hasher.update(b"xcloom-two-layer-stub-v2\0");
    hasher.update(tc_domain);
    hasher.update(spec.triple.as_bytes());
    hasher.update(b"\0");
    hasher.update(spec.product_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(XCLOOM_TWO_LAYER_STUB_C.as_bytes());
    hasher.update(b"\0");
    for flag in spec.stub_ldflags {
        hasher.update(flag.as_bytes());
        hasher.update(b"\0");
    }
    for inp_file in collect_other_ldflags_input_files(spec.stub_ldflags, spec.source_root) {
        let (len, dig) = ctx.stat_cache.hash_file(&inp_file)?;
        hasher.update(len.to_le_bytes());
        hasher.update(dig);
    }
    let stub_key = hex::encode(hasher.finalize());
    let cas_bin = ctx
        .cache_dir
        .join("link")
        .join(&stub_key)
        .join("two-layer-stub.bin");

    // Preserve the already-signed stub on zero-change warm builds only when `out_path` still
    // carries the thin stub's recorded `LC_UUID` (signing preserves `LC_UUID`; an interrupted
    // single-executable fallback binary has a different `LC_UUID`).
    if !direct_no_cache_env_enabled()
        && spec.prev_stub_key == Some(stub_key.as_str())
        && let Some(expected_uuid) = spec.prev_stub_uuid.filter(|u| !u.is_empty())
        && spec.out_path.is_file()
        && read_primary_macho_uuid(spec.out_path).as_deref() == Some(expected_uuid)
    {
        ctx.counters.hit();
        return Ok((stub_key, expected_uuid.to_string(), false));
    }

    if !direct_no_cache_env_enabled() && cas_bin.is_file() {
        ctx.counters.hit();
        let stub_uuid = read_primary_macho_uuid(&cas_bin).unwrap_or_default();
        let identical = spec.out_path.is_file()
            && ctx
                .stat_cache
                .hash_file(spec.out_path)
                .ok()
                .zip(ctx.stat_cache.hash_file(&cas_bin).ok())
                .is_some_and(|(a, b)| a == b);
        if !identical {
            clone_or_copy_entry(&cas_bin, spec.out_path)?;
            set_exec_permissions(spec.out_path)?;
        }
        return Ok((stub_key, stub_uuid, !identical));
    }

    ctx.counters
        .miss_link(format!("two-layer thin stub '{}'", spec.product_name));
    let tmp_dir = unique_cache_tmp_path(&ctx.cache_dir.join("link"), &stub_key, "stubdir");
    fs::create_dir_all(&tmp_dir)?;
    let tmp_canon = fs::canonicalize(&tmp_dir).unwrap_or_else(|_| tmp_dir.clone());
    let src_path = tmp_canon.join("xcloom_two_layer_stub.c");
    fs::write(&src_path, XCLOOM_TWO_LAYER_STUB_C.as_bytes())?;
    let tmp_out = tmp_canon.join(spec.product_name);

    let mut clang_args: Vec<String> = vec![
        "-target".into(),
        spec.triple.to_string(),
        "-isysroot".into(),
        tc.sdk_path.display().to_string(),
        "-O2".into(),
        "-Wall".into(),
        "-Wextra".into(),
        format!("-ffile-prefix-map={}=/xcloom-stub", tmp_canon.display()),
        src_path.display().to_string(),
        "-lobjc".into(),
        "-framework".into(),
        "CoreFoundation".into(),
        "-Xlinker".into(),
        "-rpath".into(),
        "-Xlinker".into(),
        "@executable_path/Frameworks".into(),
        "-Xlinker".into(),
        "-headerpad_max_install_names".into(),
        "-Xlinker".into(),
        "-reproducible".into(),
    ];
    clang_args.extend(spec.stub_ldflags.iter().cloned());
    clang_args.push("-o".into());
    clang_args.push(tmp_out.display().to_string());

    let t0 = std::time::Instant::now();
    let res = run_direct_tool_ctx(
        &tc.clang_bin,
        &clang_args,
        None,
        ctx,
        &format!("clang two-layer stub ({})", spec.product_name),
    );
    let produced = PublishMeta::measured(t0.elapsed().as_millis() as u64, 1);
    if let Err(err) = res {
        let _ = fs::remove_dir_all(&tmp_dir);
        return Err(err);
    }
    set_exec_permissions(&tmp_out)?;
    atomic_commit_file_to_cas(&tmp_out, &cas_bin, produced)?;
    let _ = fs::remove_dir_all(&tmp_dir);

    let stub_uuid = read_primary_macho_uuid(&cas_bin).unwrap_or_default();
    clone_or_copy_entry(&cas_bin, spec.out_path)?;
    set_exec_permissions(spec.out_path)?;
    Ok((stub_key, stub_uuid, true))
}
