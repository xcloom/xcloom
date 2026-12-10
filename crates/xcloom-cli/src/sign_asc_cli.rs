//! Pure-Rust signing, IPA export, SwiftPM bundling, SDK extraction, Linux cross-build,
//! archive stamping, ASC provisioning, and TestFlight upload handlers.

use crate::args::{
    BundleSpmArgs, PackIpaArgs, ProvisionArgs, SignArgs, SignImportKeychainOptions,
    SignListKeychainOptions, SignSub, SigningInputs, StampArchiveArgs, UploadAscArgs,
};
#[cfg(feature = "linux-cross")]
use crate::args::{LinuxBuildArgs, SdkSub};
use crate::devux;
use crate::doctor_cli::{describe_apple_chain, describe_timestamp};
use crate::output::Output;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_asc::{
    AscCertificateType, AscCredentials, AscProfileType, AscUploadClient, ProvisionOptions,
    ProvisionRequest, TestFlightReleaseOptions, WaitForBuildOptions,
};
use xcloom_core::config::{ApplePlatform, ExportMethod};
#[cfg(feature = "linux-cross")]
use xcloom_linux::{
    build_ios_project_headless, extract_sdks_from_xip, LinuxIosBuildOptions, XipExtractOptions,
};
use xcloom_pack::{
    assemble_and_stamp_archive, pack_ipa_from_archive, zip_parallel::pack_directory_to_ipa_zip,
    AssembleArchiveOptions, PackIpaOptions,
};
#[cfg(feature = "linux-cross")]
use xcloom_sign::sdk::{generate_darwin_swift_sdk_bundle, LinuxDarwinSdkOptions};
use xcloom_sign::{
    bundle_spm::{assemble_and_sign_spm_app_with_sdk, BundleSpmOptions},
    load_entitlements_plist_file, verify_signature_pure, SignSettings, SigningMaterial,
};

pub(crate) fn run_pack_ipa_cmd(p: PackIpaArgs, out: Output) -> Result<()> {
    let as_json = out.is_json();
    let PackIpaArgs {
        archive,
        output_ipa,
        team_id,
        signing_identity,
        method,
        internal_only,
        external_groups,
        upload_symbols,
        profile_dirs,
        signing:
            SigningInputs {
                cert,
                key,
                chain,
                p12,
                p12_password_env,
            },
        profile,
        rust_sign,
        no_fallback,
        allow_asc_writes,
    } = p;
    let opts = build_pack_ipa_options_from_cli(
        archive,
        output_ipa,
        team_id,
        signing_identity,
        &method,
        internal_only,
        external_groups,
        upload_symbols,
        profile_dirs,
        no_fallback,
        cert,
        key,
        chain,
        p12,
        &p12_password_env,
        profile,
        rust_sign,
        allow_asc_writes,
        None,
    )?;
    let res = pack_ipa_from_archive(&opts)?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&json!({
            "ok": true,
            "ipa_path": res.ipa_path,
            "ipa_bytes": res.ipa_bytes,
            "md5": res.md5_hex,
            "method": format!("{:?}", res.method),
            "elapsed_ms": res.elapsed_ms,
            "asc_write_calls": res.asc_write_calls,
        }))?);
    } else {
        println!(
            "xcloom pack-ipa: {} ({:.2} MB, md5={}, method={:?}) in {} ms",
            res.ipa_path.display(),
            res.ipa_bytes as f64 / 1e6,
            res.md5_hex,
            res.method,
            res.elapsed_ms
        );
    }

    Ok(())
}

/// `sign list-keychain` result: each Keychain identity with the platforms its certificate can
/// sign for (`channel: distribution` alone does not say that Developer ID is macOS-only).
#[derive(Debug, serde::Serialize)]
pub(crate) struct KeychainListing {
    pub identities_by_team: BTreeMap<String, Vec<ListedIdentity>>,
    pub total_identities: usize,
    pub expired_filtered_count: usize,
}

#[derive(Debug, serde::Serialize)]
pub(crate) struct ListedIdentity {
    #[serde(flatten)]
    pub identity: xcloom_asc::KeychainIdentitySummary,
    pub signs_for: xcloom_asc::IdentityScope,
}

pub(crate) fn execute_sign_list_keychain(
    opts: &SignListKeychainOptions,
) -> Result<KeychainListing> {
    let custom_kc = opts.keychain.clone().or_else(|| {
        std::env::var("XCLOOM_KEYCHAIN_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    });
    let rep =
        xcloom_asc::list_keychain_signing_identities(&xcloom_asc::KeychainDiscoveryOptions {
            custom_keychain_path: custom_kc,
            profile_dirs: (!opts.profile_dirs.is_empty()).then(|| opts.profile_dirs.clone()),
            cache_root: opts.cache_dir.clone(),
            include_expired: opts.include_expired,
            now_unix: None,
        })?;
    Ok(KeychainListing {
        identities_by_team: rep
            .identities_by_team
            .into_iter()
            .map(|(team, ids)| {
                let listed = ids
                    .into_iter()
                    .map(|identity| ListedIdentity {
                        signs_for: xcloom_asc::IdentityScope::of_common_name(&identity.common_name),
                        identity,
                    })
                    .collect();
                (team, listed)
            })
            .collect(),
        total_identities: rep.total_identities,
        expired_filtered_count: rep.expired_filtered_count,
    })
}

fn identity_scope_label(scope: xcloom_asc::IdentityScope) -> &'static str {
    match scope {
        xcloom_asc::IdentityScope::AnyPlatform => "any platform",
        xcloom_asc::IdentityScope::MacOs => "macOS",
        xcloom_asc::IdentityScope::MacOsDeveloperId => "macOS outside the App Store",
        xcloom_asc::IdentityScope::Unknown => "unknown platforms",
    }
}

pub(crate) fn execute_sign_import_keychain(
    opts: &SignImportKeychainOptions,
    is_interactive_tty: bool,
) -> Result<xcloom_asc::KeychainImportResult> {
    let custom_kc = opts.keychain.clone().or_else(|| {
        std::env::var("XCLOOM_KEYCHAIN_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
    });
    let custom_pw = if custom_kc.is_some() {
        opts.keychain_password_env
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(|env_k| std::env::var(env_k).ok())
            .or_else(|| std::env::var("XCLOOM_KEYCHAIN_PASSWORD").ok())
    } else {
        None
    };
    xcloom_asc::import_keychain_identity(&xcloom_asc::KeychainImportOptions {
        team_id: opts.team_id.clone(),
        cert_sha256: opts.cert_sha256.clone(),
        cert_sha1: opts.cert_sha1.clone(),
        cache_root: opts.cache_dir.clone(),
        is_interactive_tty,
        include_distribution: opts.include_distribution,
        custom_keychain_path: custom_kc,
        custom_keychain_password: custom_pw,
        profile_dirs: (!opts.profile_dirs.is_empty()).then(|| opts.profile_dirs.clone()),
        extra_wwdr_certs_der: Vec::new(),
        scan_system_wwdr: false,
    })
}

/// Keychain prompts are GUI dialogs triggered by interactive terminal runs; only stdin needs
/// to be a TTY so users can pipe JSON output (e.g. `xcloom sign import-keychain --json | jq`).
pub(crate) fn keychain_import_is_interactive(stdin_is_tty: bool, _stdout_is_tty: bool) -> bool {
    stdin_is_tty
}

pub(crate) fn run_sign_cmd(s: SignArgs, out: Output) -> Result<()> {
    let SignArgs {
        sub,
        target,
        adhoc,
        signing:
            SigningInputs {
                cert,
                key,
                p12,
                p12_password_env,
                chain,
            },
        entitlements,
        team_id,
        hardened_runtime,
        verify_only,
        json: sub_json,
    } = s;
    match sub {
        Some(SignSub::ListKeychain { opts, json: j }) => {
            let rep = execute_sign_list_keychain(&opts)?;
            return out.emit_or(j || sub_json, &rep, || {
                println!(
                    "xcloom sign list-keychain: {} identity(s) across {} team(s) (expired_filtered={})",
                    rep.total_identities,
                    rep.identities_by_team.len(),
                    rep.expired_filtered_count
                );
                for (tid, items) in &rep.identities_by_team {
                    for listed in items {
                        let id = &listed.identity;
                        println!(
                            "  [{tid}] {} ({:?}, signs for {}) sha256={} key={} imported={} profiles={}",
                            id.common_name,
                            id.channel,
                            identity_scope_label(listed.signs_for),
                            &id.sha256_fingerprint[..id.sha256_fingerprint.len().min(16)],
                            id.has_private_key,
                            id.imported_in_xcloom,
                            id.matching_local_profile_count
                        );
                    }
                }
            });
        }
        Some(SignSub::ImportKeychain { opts, json: j }) => {
            let is_tty = keychain_import_is_interactive(
                std::io::IsTerminal::is_terminal(&std::io::stdin()),
                std::io::IsTerminal::is_terminal(&std::io::stdout()),
            );
            let res = execute_sign_import_keychain(&opts, is_tty)?;
            return out.emit_or(j || sub_json, &res, || {
                println!(
                    "xcloom sign import-keychain: imported {} [team={}, profiles={}, wwdr={}] -> {}",
                    res.common_name,
                    res.team_id,
                    res.imported_profiles_count,
                    res.has_wwdr_chain,
                    res.team_dir.display()
                );
            });
        }
        None => {}
    }
    let target = target.ok_or_else(|| {
        crate::output::CliError::err(
            "usage_error",
            "missing <TARGET> path (pass an .app/Mach-O path, or use `xcloom sign list-keychain` / `xcloom sign import-keychain`)",
        )
    })?;
    let as_json = out.json_with(sub_json);
    let t0 = std::time::Instant::now();
    if verify_only {
        let vr = verify_signature_pure(&target)?;
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&vr)?);
        } else {
            println!(
                "xcloom sign --verify-only: VALID signature structure ({}) [id={}, team={}, adhoc={}, hardened={}, cms={}, der_ent={}, slots={}] in {:.1} ms",
                vr.path,
                vr.identifier,
                if vr.team_id.is_empty() { "-" } else { &vr.team_id },
                vr.adhoc,
                vr.hardened_runtime,
                vr.has_cms,
                vr.has_der_entitlements,
                vr.code_slots_verified,
                t0.elapsed().as_secs_f64() * 1000.0
            );
            println!("  apple_chain: {}", describe_apple_chain(&vr));
            if let Some(ts_line) = describe_timestamp(&vr) {
                println!("  timestamp  : {ts_line}");
            }
        }
    } else {
        // `--adhoc` conflicts with --cert/--key/--p12 at parse time, so it always means ad-hoc.
        let target_bundle_id = read_app_bundle_id(&target);
        let prov_dir = xcloom_asc::default_provisioning_cache_dir();
        let material = resolve_sign_cmd_material(
            adhoc,
            p12.as_deref(),
            cert.as_deref(),
            key.as_deref(),
            &p12_password_env,
            chain.as_deref(),
            (!team_id.trim().is_empty()).then_some(team_id.trim()),
            target_bundle_id.as_deref(),
            Some(&prov_dir),
        )?;
        let team_id = material.resolve_team_id(&team_id)?;
        let mut ent_map = BTreeMap::new();
        for spec in &entitlements {
            // A plain path (even one containing '=') is the target's own entitlements.
            let (item, file) = match spec.split_once('=') {
                Some((k, f)) if !Path::new(spec).is_file() => (
                    xcloom_sign::resolve_code_item(&target, k)?,
                    PathBuf::from(f),
                ),
                _ => (target.clone(), PathBuf::from(spec)),
            };
            let dict = load_entitlements_plist_file(&file)
                .with_context(|| format!("reading entitlements {}", file.display()))?;
            if ent_map.insert(item.clone(), dict).is_some() {
                bail!("--entitlements given twice for {}", item.display());
            }
        }
        let tree = xcloom_sign::sign_app_tree_preserving_entitlements(
            &target,
            &team_id,
            &ent_map,
            &material,
            &SignSettings {
                hardened_runtime,
                runtime_version_packed: None,
            },
        )?;
        let signed_count = tree.signed_items;
        let rel = |p: &PathBuf| signed_item_label(&target, p);
        if !tree.preserved_entitlements.is_empty() {
            eprintln!(
                "xcloom sign: kept the existing entitlements of {}",
                tree.preserved_entitlements
                    .iter()
                    .map(rel)
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if !tree.nested_bundles_without_entitlements.is_empty() {
            eprintln!(
                "xcloom sign: note: signed without entitlements: {} (pass --entitlements ITEM=FILE if they need any)",
                tree.nested_bundles_without_entitlements.iter().map(rel).collect::<Vec<_>>().join(", ")
            );
        }
        let vr = verify_signature_pure(&target)?;
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&json!({
                "signed_items": signed_count,
                "kept_entitlements": tree.preserved_entitlements.iter().map(rel).collect::<Vec<_>>(),
                "signed_without_entitlements": tree.nested_bundles_without_entitlements.iter().map(rel).collect::<Vec<_>>(),
                "elapsed_ms": elapsed_ms,
                "verified": vr,
            }))?);
        } else {
            println!(
                "xcloom sign: signed {} item(s) -> cdhash={} (hardened={}, cms={}, der_ent={}) in {:.1} ms",
                signed_count,
                &vr.cdhash_sha256[..20],
                vr.hardened_runtime,
                vr.has_cms,
                vr.has_der_entitlements,
                elapsed_ms
            );
            println!("  apple_chain: {}", describe_apple_chain(&vr));
            if let Some(ts_line) = describe_timestamp(&vr) {
                println!("  timestamp  : {ts_line}");
            }
        }
    }

    Ok(())
}

pub(crate) fn run_bundle_spm_cmd(b: BundleSpmArgs, out: Output) -> Result<()> {
    let BundleSpmArgs {
        binary,
        out_app,
        out_ipa,
        product_name,
        bundle_id,
        short_version,
        build_number,
        min_os,
        resources,
        entitlements,
        profile,
        team_id,
        cert,
        key,
        p12,
        p12_password_env,
        chain,
        sdk,
        json: sub_json,
    } = b;
    let as_json = out.json_with(sub_json);
    let material = signing_material_from_inputs(
        p12.as_deref(),
        cert.as_deref(),
        key.as_deref(),
        &p12_password_env,
        chain.as_deref(),
    )?;
    let team_id = material.resolve_team_id(&team_id)?;
    let ent_dict = match entitlements {
        Some(ref ep) => Some(load_entitlements_plist_file(ep)?),
        None => None,
    };
    let app_path = assemble_and_sign_spm_app_with_sdk(
        &BundleSpmOptions {
            binary_path: binary,
            app_dir: out_app.clone(),
            product_name,
            bundle_id,
            short_version,
            build_number,
            minimum_os_version: min_os,
            resource_dirs: resources,
            entitlements: ent_dict,
            profile_path: profile,
            team_id,
            material,
        },
        sdk.as_deref(),
    )?;
    let vr = verify_signature_pure(&app_path)?;
    let mut ipa_info = Value::Null;
    if let Some(ref ipa_dest) = out_ipa {
        let stage = tempfile::tempdir()?;
        let payload_dir = stage.path().join("Payload");
        fs::create_dir_all(&payload_dir)?;
        let app_name = app_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("App.app");
        xcloom_core::fs_clone::clone_or_copy_entry(&app_path, &payload_dir.join(app_name))?;
        let zip_info = pack_directory_to_ipa_zip(stage.path(), &["Payload"], ipa_dest)?;
        ipa_info = json!({
            "ipa_path": ipa_dest,
            "ipa_bytes": zip_info.ipa_bytes,
            "entries_count": zip_info.entries_count,
            "md5": zip_info.md5_hex,
            "sha256": zip_info.sha256_hex,
        });
    }
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&json!({
            "app_path": app_path,
            "verified": vr,
            "ipa": ipa_info,
        }))?);
    } else {
        println!(
            "xcloom bundle-spm: assembled & signed {} (cdhash={})",
            app_path.display(),
            &vr.cdhash_sha256[..20]
        );
        if let Some(ref ipa_dest) = out_ipa {
            println!("  packaged IPA: {}", ipa_dest.display());
        }
    }

    Ok(())
}

#[cfg(feature = "linux-cross")]
pub(crate) fn run_sdk_cmd(
    sub: Option<SdkSub>,
    iphoneos_sdk: Option<PathBuf>,
    out_dir: PathBuf,
    deployment_target: String,
    out_ctx: Output,
) -> Result<()> {
    let out = out_dir;
    if let Some(SdkSub::ExtractXip {
        xip,
        out: xip_out,
        deployment_target: xip_dt,
        no_swift_sdk,
        json: sub_json,
    }) = sub
    {
        let as_json = out_ctx.json_with(sub_json);
        eprintln!("{}", xcloom_linux::APPLE_SDK_LICENSE_NOTICE);
        let mut opts = XipExtractOptions::new(&xip, &xip_out);
        opts.ios_deployment_target = xip_dt;
        opts.generate_swift_sdk_bundles = !no_swift_sdk;
        let res = extract_sdks_from_xip(&opts)?;
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&res)?);
        } else {
            println!(
                "xcloom sdk extract-xip: extracted {} SDK(s) ({} files, {} symlinks, {:.2} MB; skipped {:.2} MB) -> {}",
                res.extracted_sdks.len(),
                res.extracted_files,
                res.extracted_symlinks,
                res.extracted_bytes as f64 / 1e6,
                res.skipped_bytes as f64 / 1e6,
                res.output_dir.display()
            );
            for ab in &res.artifact_bundles {
                println!(
                    "  Swift SDK bundle: {} (swift sdk install {})",
                    ab.sdk_id,
                    ab.bundle_path.display()
                );
            }
        }
    } else {
        let sdk_dir = iphoneos_sdk.ok_or_else(|| {
            anyhow::anyhow!("pass `xcloom sdk extract-xip <Xcode.xip> --out <dir>` or `xcloom sdk --iphoneos-sdk <iPhoneOS.sdk> --out <dir>`")
        })?;
        let info = generate_darwin_swift_sdk_bundle(&LinuxDarwinSdkOptions {
            iphoneos_sdk_path: sdk_dir,
            output_dir: out,
            bundle_name: String::new(),
            ios_deployment_target: deployment_target,
        })?;
        println!(
            "xcloom sdk: generated Darwin Swift SDK bundle at {}",
            info.bundle_path.display()
        );
        println!(
            "  Install on Linux: swift sdk install {}",
            info.bundle_path.display()
        );
        println!(
            "  Cross-compile   : swift build --swift-sdk {} -c release",
            info.sdk_id
        );
    }

    Ok(())
}

#[cfg(feature = "linux-cross")]
pub(crate) fn run_linux_build_cmd(l: LinuxBuildArgs, out_ctx: Output) -> Result<()> {
    let LinuxBuildArgs {
        repo,
        out,
        sdk,
        swift_sdk,
        scheme,
        configuration,
        deployment_target,
        bundle_id,
        short_version,
        build_number,
        work_dir,
        object_cache_dir,
        profile,
        entitlements,
        team_id,
        cert,
        key,
        p12,
        p12_password_env,
        chain,
        untrusted,
        sandbox,
        allow_unsupported,
        json: sub_json,
    } = l;
    let as_json = out_ctx.json_with(sub_json);
    let material = signing_material_from_inputs(
        p12.as_deref(),
        cert.as_deref(),
        key.as_deref(),
        &p12_password_env,
        chain.as_deref(),
    )?;
    let mut lopts = LinuxIosBuildOptions::new(&repo, &out);
    lopts.iphoneos_sdk_path = sdk;
    lopts.swift_sdk_id = swift_sdk;
    lopts.scheme_or_target = scheme;
    lopts.configuration = configuration;
    lopts.ios_deployment_target = deployment_target;
    lopts.bundle_id_override = bundle_id;
    lopts.marketing_version_override = short_version;
    lopts.build_number_override = build_number;
    lopts.work_dir = work_dir;
    lopts.object_cache_dir = object_cache_dir;
    lopts.profile_path = profile;
    lopts.entitlements_path = entitlements;
    lopts.team_id = team_id;
    lopts.signing_material = material;
    lopts.allow_untrusted_plugins = !untrusted;
    lopts.sandbox_mode = sandbox.parse()?;
    lopts.allow_unsupported = xcloom_linux::parse_allow_unsupported(&allow_unsupported)?;
    if !as_json {
        eprintln!("{}", xcloom_linux::APPLE_SDK_LICENSE_NOTICE);
    }
    let res = build_ios_project_headless(&lopts)?;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&res)?);
    } else {
        for w in &res.warnings {
            eprintln!("{w}");
        }
        println!(
            "xcloom linux-build: built & signed {} [{}] -> {} ({:.2} MB, compiled={}, cached={}, sandbox={})",
            res.target_name,
            res.bundle_id,
            res.ipa_path.display(),
            res.ipa_bytes as f64 / 1e6,
            res.compiled_objects,
            res.cached_objects,
            res.sandbox
        );
        for d in &res.dsym_paths {
            println!("  dSYM: {}", d.display());
        }
    }

    Ok(())
}

pub(crate) fn run_stamp_archive_cmd(s: StampArchiveArgs, _out: Output) -> Result<()> {
    let StampArchiveArgs {
        archive,
        build_number,
        commit_sha,
        resign_identity,
        assemble_from,
        configuration,
        scheme,
        platform,
        async_dsym,
        skip_resign,
    } = s;
    let mut res = assemble_and_stamp_archive(&AssembleArchiveOptions {
        archive_path: archive,
        build_number: build_number.clone(),
        commit_sha: commit_sha.clone(),
        resign_identity,
        assemble_from_derived_data: assemble_from,
        configuration,
        scheme,
        platform: platform.parse::<ApplePlatform>()?,
        allow_async_dsym: async_dsym,
        skip_resign,
        ..Default::default()
    })?;
    if let Some(h) = res.async_dsym_handle.take() {
        h.join()
            .map_err(|_| anyhow::anyhow!("async dsym thread panicked"))??;
    }
    println!(
        "stamp-archive (rust): stamped {} bundle(s) -> build {} ({})",
        res.stamped_bundles, build_number, commit_sha
    );

    Ok(())
}

pub(crate) struct ResolvedProvisionInputs {
    pub(crate) prov_opts: ProvisionOptions,
    pub(crate) dev_discovery: Option<xcloom_asc::DevProvisionDiscoverySummary>,
    pub(crate) manual_checklist: Vec<xcloom_asc::ManualChecklistItem>,
}

#[derive(Debug, Default)]
pub(crate) struct ProvisionInputParams {
    pub(crate) bundle_ids: Vec<String>,
    pub(crate) dev_for: Option<PathBuf>,
    pub(crate) scheme: Option<String>,
    pub(crate) bundle_id_suffix: Option<String>,
    pub(crate) profile_type: Option<String>,
    pub(crate) cert_type: Option<String>,
    pub(crate) team_id: Option<String>,
    pub(crate) devices: Vec<String>,
    pub(crate) entitlements: Vec<String>,
    pub(crate) revoke_expired: bool,
    pub(crate) revoke_certificates: Vec<String>,
    pub(crate) keys: Vec<PathBuf>,
    pub(crate) p12s: Vec<PathBuf>,
    pub(crate) p12_password: Option<String>,
    pub(crate) p12_password_env: String,
    pub(crate) cache_dir: Option<PathBuf>,
    pub(crate) force_refresh: bool,
    pub(crate) has_asc_api_credentials: bool,
    pub(crate) is_mcp: bool,
}

pub(crate) fn missing_asc_credentials_error(
    dev_discovery: Option<&xcloom_asc::DevProvisionDiscoverySummary>,
) -> anyhow::Error {
    if let Some(disc) = dev_discovery {
        let ids: Vec<&str> = disc
            .targets
            .iter()
            .map(|t| t.dev_bundle_id.as_str())
            .collect();
        anyhow::anyhow!(
            "missing local ~/.appstoreconnect credentials (set ASC_KEY_ID, ASC_ISSUER_ID, and AuthKey_<ID>.p8). Free Apple ID accounts do not have App Store Connect API keys and cannot register [{}] automatically; use a paid Apple Developer Program API key or sign via Xcode Personal Team.",
            ids.join(", ")
        )
    } else {
        anyhow::anyhow!(
            "missing local ~/.appstoreconnect credentials (set ASC_KEY_ID, ASC_ISSUER_ID, and AuthKey_<ID>.p8)"
        )
    }
}

pub(crate) fn resolve_provision_inputs(
    params: ProvisionInputParams,
) -> Result<ResolvedProvisionInputs> {
    let ProvisionInputParams {
        bundle_ids,
        dev_for,
        scheme,
        bundle_id_suffix,
        profile_type,
        cert_type,
        team_id,
        devices,
        entitlements,
        revoke_expired,
        revoke_certificates,
        keys,
        p12s,
        p12_password,
        p12_password_env,
        cache_dir,
        force_refresh,
        has_asc_api_credentials,
        is_mcp,
    } = params;
    let p12_password_env = if p12_password_env.trim().is_empty() {
        "XCLOOM_P12_PASSWORD"
    } else {
        p12_password_env.as_str()
    };
    let cert_type = cert_type.as_deref();
    let clean_bundle_ids: Vec<String> = bundle_ids
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let dev_for_path = dev_for.filter(|p| !p.as_os_str().is_empty());
    let scheme_clean = scheme
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let suffix_clean = bundle_id_suffix
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if clean_bundle_ids.is_empty() && dev_for_path.is_none() {
        let msg = if is_mcp {
            "xcloom_provision requires `dev_for` or `bundle_ids`"
        } else {
            "xcloom provision requires `--bundle-id <IDS>` or `--dev-for <REPO_OR_APP>`"
        };
        return Err(crate::output::CliError::err("usage_error", msg));
    }
    if !clean_bundle_ids.is_empty() && dev_for_path.is_some() {
        let msg = if is_mcp {
            "xcloom_provision cannot combine `bundle_ids` and `dev_for`; pass `dev_for` to discover `.dev` bundle IDs automatically or `bundle_ids` to specify them explicitly"
        } else {
            "`--bundle-id` and `--dev-for` cannot be combined; pass `--dev-for <REPO_OR_APP>` to discover `.dev` bundle IDs automatically or `--bundle-id` to specify them explicitly"
        };
        return Err(crate::output::CliError::err("usage_error", msg));
    }
    if dev_for_path.is_none() && (scheme_clean.is_some() || suffix_clean.is_some()) {
        let msg = if is_mcp {
            "xcloom_provision arguments `scheme` and `bundle_id_suffix` require `dev_for`"
        } else {
            "`--scheme` and `--bundle-id-suffix` are only valid together with `--dev-for <REPO_OR_APP>`"
        };
        return Err(crate::output::CliError::err("usage_error", msg));
    }

    let (eff_bundle_ids, eff_profile_type, eff_team_id, discovered_entitlements, dev_discovery) =
        if let Some(ref target_path) = dev_for_path {
            let suffix = suffix_clean
                .as_deref()
                .unwrap_or(xcloom_worker::DEFAULT_DEV_BUNDLE_ID_SUFFIX);
            let discovery = xcloom_worker::discover_dev_provision_targets(
                target_path,
                scheme_clean.as_deref(),
                suffix,
            )?;
            let ids = discovery.dev_bundle_ids();
            let ents = discovery.entitlements_by_dev_bundle_id();
            let summary = discovery.summary();
            let default_profile_type = if discovery.is_macos {
                "mac-app-development"
            } else {
                "ios-app-development"
            };
            let ptype = profile_type
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default_profile_type.to_string());
            let tid = team_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or(discovery.team_id);
            (ids, ptype, tid, ents, Some(summary))
        } else {
            let ptype = profile_type
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "ios-app-store".to_string());
            (clean_bundle_ids, ptype, team_id, BTreeMap::new(), None)
        };

    let mut prov_opts = build_provision_options(
        eff_bundle_ids,
        &eff_profile_type,
        cert_type,
        eff_team_id,
        devices,
        entitlements,
        revoke_expired,
        revoke_certificates,
        keys,
        p12s,
        p12_password,
        p12_password_env,
        cache_dir,
        force_refresh,
    )?;
    // Discovered entitlements supply defaults; explicit `--entitlements` flags override per bundle ID.
    for (bid, dict) in discovered_entitlements {
        prov_opts
            .entitlements_by_bundle_id
            .entry(bid)
            .or_insert(dict);
    }
    let manual_checklist = if dev_discovery.is_some() {
        let suffix = suffix_clean
            .as_deref()
            .unwrap_or(xcloom_worker::DEFAULT_DEV_BUNDLE_ID_SUFFIX);
        xcloom_asc::compute_dev_manual_checklist(
            &prov_opts.request.bundle_ids,
            &prov_opts.entitlements_by_bundle_id,
            has_asc_api_credentials,
            suffix,
        )
    } else {
        Vec::new()
    };

    Ok(ResolvedProvisionInputs {
        prov_opts,
        dev_discovery,
        manual_checklist,
    })
}

pub(crate) async fn run_provision_cmd(p: ProvisionArgs, out: Output) -> Result<()> {
    let ProvisionArgs {
        bundle_ids,
        dev_for,
        scheme,
        bundle_id_suffix,
        profile_type,
        cert_type,
        team_id,
        devices,
        entitlements,
        revoke_expired,
        revoke_certificates,
        dry_run,
        keys,
        p12s,
        p12_password,
        cache_dir,
        p12_password_env,
        force_refresh,
        json: sub_json,
    } = p;
    let as_json = out.json_with(sub_json);
    let resolved = resolve_provision_inputs(ProvisionInputParams {
        bundle_ids,
        dev_for,
        scheme,
        bundle_id_suffix,
        profile_type,
        cert_type,
        team_id,
        devices,
        entitlements,
        revoke_expired,
        revoke_certificates,
        keys,
        p12s,
        p12_password,
        p12_password_env,
        cache_dir,
        force_refresh,
        has_asc_api_credentials: true,
        is_mcp: false,
    })?;
    let creds = AscCredentials::discover_local()
        .ok_or_else(|| missing_asc_credentials_error(resolved.dev_discovery.as_ref()))?;
    let client = AscUploadClient::new(creds, None, 4)?;
    if dry_run {
        let mut plan = client.plan_signing_assets(&resolved.prov_opts).await?;
        if let Some(ref disc) = resolved.dev_discovery {
            plan.warnings.extend(disc.warnings.iter().cloned());
        }
        plan.dev_discovery = resolved.dev_discovery;
        plan.manual_checklist = resolved.manual_checklist;
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&plan)?);
        } else {
            print!("{}", format_provision_plan(&plan));
        }
        return Ok(());
    }
    let mut assets = client
        .ensure_signing_assets_with_options(&resolved.prov_opts)
        .await?;
    if let Some(ref disc) = resolved.dev_discovery {
        assets.warnings.extend(disc.warnings.iter().cloned());
    }
    assets.dev_discovery = resolved.dev_discovery;
    assets.manual_checklist = resolved.manual_checklist;
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&assets)?);
    } else {
        println!(
            "xcloom provision: {} [team={}, cert={}, cache_hit={}, reused_cert={}]",
            assets.primary_profile_path.display(),
            assets.team_id,
            assets.certificate_id,
            assets.cache_hit,
            assets.reused_existing_cert
        );
        if let Some(ref disc) = assets.dev_discovery {
            println!(
                "  Discovered (.dev): {} ({}, {} target(s))",
                disc.source_path,
                disc.source_kind,
                disc.targets.len()
            );
            for t in &disc.targets {
                println!(
                    "    - [{}] {} -> {}",
                    t.kind, t.original_bundle_id, t.dev_bundle_id
                );
            }
            if !disc.unresolved_targets.is_empty() {
                println!(
                    "  Unresolved targets: {}",
                    disc.unresolved_targets.join(", ")
                );
            }
        }
        println!("  PKCS#12 keystore : {}", assets.p12_path.display());
        if let Some(ref pw_path) = assets.p12_password_path {
            println!(
                "  PKCS#12 password : {} (generated, 0600)",
                pw_path.display()
            );
        }
        println!("  Certificate (.cer): {}", assets.cert_path.display());
        if !assets.key_path.as_os_str().is_empty() {
            println!("  Private key (.pem): {}", assets.key_path.display());
        }
        if !assets.revoked_certificate_ids.is_empty() {
            println!(
                "  Revoked cert IDs : {}",
                assets.revoked_certificate_ids.join(", ")
            );
        }
        for (bid, caps) in &assets.synced_capabilities_by_bundle_id {
            println!("  Synced ASC caps  : {bid} -> {}", caps.join(", "));
        }
        for w in &assets.warnings {
            println!("  Warning          : {w}");
        }
        if !assets.manual_checklist.is_empty() {
            println!("  Manual checklist (cannot be automated via ASC API v1):");
            for item in &assets.manual_checklist {
                println!("    - [{}] {}", item.category, item.title);
                println!("      {}", item.detail);
            }
        }
    }

    Ok(())
}

/// Inspect the partitioned provisioning cache (`~/.cache/xcloom/provisioning/`) for a cached
/// signing identity before falling back to ad-hoc signing in `xcloom sign <App.app>`.
pub(crate) fn try_load_cached_sign_material(
    prov_dir: &Path,
    team_hint: Option<&str>,
    bundle_id: Option<&str>,
) -> Option<SigningMaterial> {
    if !prov_dir.is_dir() {
        return None;
    }
    let team_opt = team_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| {
            std::env::var("ASC_TEAM_ID")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    let bundle_ids: Vec<String> = bundle_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| vec![s.to_string()])
        .unwrap_or_default();
    for channel in [
        xcloom_sign::ProfileChannel::Development,
        xcloom_sign::ProfileChannel::AdHoc,
        xcloom_sign::ProfileChannel::AppStore,
        xcloom_sign::ProfileChannel::Enterprise,
    ] {
        let req = xcloom_asc::LocalSigningResolveRequest {
            cache_root: prov_dir.to_path_buf(),
            team_id: team_opt.clone(),
            channel,
            bundle_ids: bundle_ids.clone(),
            required_device_udid: None,
            entitlements_by_bundle_id: BTreeMap::new(),
            require_refresh_margin: false,
            certificate_type: None,
            now_unix: None,
        };
        if let Ok(bundle) = xcloom_asc::resolve_local_signing_bundle(&req)
            && let Ok(mat) = bundle.load_signing_material(None)
        {
            return Some(mat);
        }
    }
    None
}

fn read_app_bundle_id(target: &Path) -> Option<String> {
    let info_p = if target.join("Info.plist").is_file() {
        target.join("Info.plist")
    } else if target.join("Contents").join("Info.plist").is_file() {
        target.join("Contents").join("Info.plist")
    } else {
        return None;
    };
    let (pl, _) = xcloom_core::plist_ext::read_plist_preserving_format(&info_p).ok()?;
    pl.get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_sign_cmd_material(
    adhoc: bool,
    p12: Option<&Path>,
    cert: Option<&Path>,
    key: Option<&Path>,
    p12_password_env: &str,
    chain: Option<&Path>,
    team_hint: Option<&str>,
    bundle_id: Option<&str>,
    prov_dir: Option<&Path>,
) -> Result<SigningMaterial> {
    if adhoc {
        return Ok(SigningMaterial::AdHoc);
    }
    if p12.is_some() || cert.is_some() || key.is_some() {
        return signing_material_from_inputs(p12, cert, key, p12_password_env, chain);
    }
    if let Some(dir) = prov_dir
        && let Some(cached) = try_load_cached_sign_material(dir, team_hint, bundle_id)
    {
        return Ok(cached);
    }
    Ok(SigningMaterial::AdHoc)
}

/// The signing identity for `sign`, `bundle-spm`, `linux-build` and MCP `xcloom_sign`: a .p12
/// (password from the `p12_password_env` variable), or a certificate and its key, or ad-hoc when
/// none is given. A certificate without its key (or the reverse) is an error, never ad-hoc.
pub(crate) fn signing_material_from_inputs(
    p12: Option<&Path>,
    cert: Option<&Path>,
    key: Option<&Path>,
    p12_password_env: &str,
    chain: Option<&Path>,
) -> Result<SigningMaterial> {
    if let Some(p12_file) = p12 {
        let pw = std::env::var(p12_password_env).unwrap_or_default();
        return SigningMaterial::from_p12_file(p12_file, &pw, chain);
    }
    match (cert, key) {
        (Some(c), Some(k)) => SigningMaterial::from_files(c, k, chain),
        (None, None) => Ok(SigningMaterial::AdHoc),
        (Some(_), None) | (None, Some(_)) => Err(crate::output::CliError::err(
            "usage_error",
            format!(
                "certificate signing needs both a certificate and its private key, but only the {} was given (CLI: --cert and --key; MCP: `cert` and `key`), or a .p12 (--p12 / `p12`); give neither for ad-hoc signing",
                if cert.is_some() { "certificate" } else { "key" }
            ),
        )),
    }
}

/// How `sign` names a signed item in its messages: the path inside `target`, or the target's
/// own name (`App.app`) for the target itself.
pub(crate) fn signed_item_label(target: &Path, item: &Path) -> String {
    match item.strip_prefix(target) {
        Ok(r) if r.as_os_str().is_empty() => target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| target.display().to_string()),
        Ok(r) => r.display().to_string(),
        Err(_) => item.display().to_string(),
    }
}

pub(crate) async fn run_upload_asc_cmd(u: UploadAscArgs, out: Output) -> Result<()> {
    let UploadAscArgs {
        ipa,
        bundle_id,
        short_version,
        build_number,
        platform,
        concurrency,
        wait,
        changelog,
        groups,
        uses_non_exempt_encryption,
        submit_beta_review,
        skip_preflight,
        dry_run,
        json: sub_json,
    } = u;
    let as_json = out.json_with(sub_json);
    // App Store Guideline 2.5.2 zero-leak hard gate CANNOT be bypassed by --skip-preflight. A dry
    // run reports its findings (the app-store preflight includes every XCLOOM-252-* check) in the
    // plan instead of stopping before it.
    if !dry_run {
        devux::enforce_appstore_252_hard_gate(&ipa)?;
    }
    // The preflight also reads the bundle ID and versions the upload is registered under, so it
    // runs even with --skip-preflight; that flag skips its ITMS verdict but never the signing facts
    // that make an upload impossible (ad-hoc or missing signature, no or non-distribution profile).
    let pre = devux::preflight_artifact(&ipa, "app-store")?;
    if !dry_run {
        if skip_preflight {
            devux::require_upload_possible(&pre)?;
        } else {
            devux::require_appstore_preflight_ok(&pre)?;
        }
    }
    let id = UploadIdentity::resolve(&pre, bundle_id, short_version, build_number)?;
    if dry_run {
        let plan = upload_asc_dry_run_plan(
            &ipa,
            &id,
            &platform,
            &pre,
            skip_preflight,
            wait,
            &changelog,
            &groups,
        );
        if as_json {
            crate::emit_json_line(serde_json::to_string_pretty(&plan)?);
        } else {
            print_upload_asc_plan_text(&plan);
        }
        if let Some(msg) = plan["error"]["message"].as_str() {
            return Err(crate::output::CliError::err(UPLOAD_BLOCKED_CODE, msg));
        }
        return Ok(());
    }
    let UploadIdentity {
        bundle_id,
        short_version,
        build_number,
    } = id;
    let creds = AscCredentials::discover_local()
        .ok_or_else(|| anyhow::anyhow!("missing local ~/.appstoreconnect credentials"))?;
    let client = AscUploadClient::new(creds, None, concurrency)?;
    let prep = client
        .prepare_build_upload(&bundle_id, &short_version, &build_number, &platform)
        .await
        .map_err(|err| {
            if xcloom_asc::is_closed_train_error(&err) {
                err.context(xcloom_asc::format_closed_train_hint(&short_version))
            } else {
                err
            }
        })?;
    // Streams slices from disk: memory stays bounded by concurrency x slice size.
    let receipt = client.upload_ipa_file(&prep, &ipa, None).await?;
    let release = testflight_release_options(uses_non_exempt_encryption, submit_beta_review);
    let mut post_summary = None;
    if wait || !changelog.trim().is_empty() || !groups.is_empty() || release.needs_processed_build()
    {
        let summary = client
            .complete_testflight_post_upload(
                &WaitForBuildOptions {
                    build_upload_id: Some(receipt.build_upload_id.clone()),
                    app_id_or_bundle_id: Some(bundle_id.clone()),
                    short_version: Some(short_version.clone()),
                    build_version: Some(build_number.clone()),
                    ..Default::default()
                },
                if changelog.trim().is_empty() {
                    None
                } else {
                    Some(changelog.trim())
                },
                "en-US",
                &groups,
                &release,
            )
            .await?;
        post_summary = Some(summary);
    }
    if as_json {
        crate::emit_json_line(serde_json::to_string_pretty(&json!({
            "upload": {
                "build_upload_id": receipt.build_upload_id,
                "build_upload_file_id": receipt.build_upload_file_id,
                "chunks_uploaded": receipt.chunks_uploaded,
                "bytes_uploaded": receipt.bytes_uploaded,
            },
            "post_upload": post_summary,
        }))?);
    } else {
        println!(
            "UPLOAD SUCCEEDED: buildUploadId={} fileId={} ({} chunks, {:.2} MB)",
            receipt.build_upload_id,
            receipt.build_upload_file_id,
            receipt.chunks_uploaded,
            receipt.bytes_uploaded as f64 / 1e6
        );
        if let Some(ref ps) = post_summary {
            println!(
                "  TestFlight build={} state={} groups={}",
                ps.build.build_id,
                ps.build.processing_state,
                ps.assigned_beta_groups.len()
            );
        }
    }

    Ok(())
}

/// Bundle ID and versions an upload is registered under: read from the `.ipa` (through the
/// preflight report) and checked against the flags given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UploadIdentity {
    pub(crate) bundle_id: String,
    pub(crate) short_version: String,
    pub(crate) build_number: String,
}

impl UploadIdentity {
    pub(crate) fn resolve(
        pre: &devux::PreflightReport,
        bundle_id: Option<String>,
        short_version: Option<String>,
        build_number: Option<String>,
    ) -> Result<Self> {
        let pick = |flag: &str, plist_key: &str, given: Option<String>, in_ipa: &str| {
            let in_ipa = in_ipa.trim();
            match given.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) {
                Some(v) if !in_ipa.is_empty() && v != in_ipa => Err(crate::output::CliError::err(
                    "usage_error",
                    format!(
                        "{flag} {v} does not match the .ipa ({plist_key} = {in_ipa}); App Store Connect registers the build under the values inside the .ipa, so drop {flag} or rebuild the .ipa with {v}"
                    ),
                )),
                Some(v) => Ok(v),
                None if in_ipa.is_empty() => Err(crate::output::CliError::err(
                    "usage_error",
                    format!("{plist_key} could not be read from {}; pass {flag}", pre.target),
                )),
                None => Ok(in_ipa.to_string()),
            }
        };
        Ok(Self {
            bundle_id: pick(
                "--bundle-id",
                "CFBundleIdentifier",
                bundle_id,
                &pre.bundle_id,
            )?,
            short_version: pick(
                "--short-version",
                "CFBundleShortVersionString",
                short_version,
                &pre.short_version,
            )?,
            build_number: pick(
                "--build-number",
                "CFBundleVersion",
                build_number,
                &pre.build_version,
            )?,
        })
    }
}

/// Plan printed by `upload-asc --dry-run` after the App Store gates ran. With `--skip-preflight`
/// the ITMS checks are reported as skipped, and the errors they found are listed as not enforced,
/// except the signing facts that make an upload impossible: those are listed in `upload_blockers`
/// and block the plan whatever `--skip-preflight` says.
#[allow(clippy::too_many_arguments)]
pub(crate) fn upload_asc_dry_run_plan(
    ipa: &Path,
    id: &UploadIdentity,
    platform: &str,
    pre: &devux::PreflightReport,
    skip_preflight: bool,
    wait: bool,
    changelog: &str,
    groups: &[String],
) -> Value {
    let mut external = vec![format!(
        "upload {} to App Store Connect as {} {} ({}) for {platform}",
        ipa.display(),
        id.bundle_id,
        id.short_version,
        id.build_number
    )];
    if !changelog.trim().is_empty() {
        external.push("set the TestFlight \"What to Test\" notes".into());
    }
    if !groups.is_empty() {
        external.push(format!(
            "add the build to TestFlight groups: {}",
            groups.join(", ")
        ));
    }
    let is_252 = |i: &&devux::PreflightIssue| i.code.starts_with("XCLOOM-252-");
    let findings_252: Vec<&devux::PreflightIssue> = pre.issues.iter().filter(is_252).collect();
    let blockers: Vec<&devux::PreflightIssue> = pre
        .issues
        .iter()
        .filter(|i| devux::is_upload_impossible_issue(i))
        .collect();
    let errors: Vec<&devux::PreflightIssue> = pre
        .issues
        .iter()
        .filter(|i| i.severity == "error" && !is_252(i) && !devux::is_upload_impossible_issue(i))
        .collect();
    let warnings: Vec<&devux::PreflightIssue> = pre
        .issues
        .iter()
        .filter(|i| i.severity == "warning" && !is_252(i))
        .collect();
    let itms_blocks = !skip_preflight && !errors.is_empty();
    let mut doc = json!({
        "status": "dry_run",
        "mode": "upload-asc",
        "ipa": ipa,
        "bundle_id": id.bundle_id,
        "short_version": id.short_version,
        "build_number": id.build_number,
        "platform": platform,
        "checks": {
            "guideline_2_5_2": if findings_252.is_empty() { "passed" } else { "failed" },
            "signing": if blockers.is_empty() { "passed" } else { "failed" },
            "itms_preflight": if skip_preflight {
                "skipped"
            } else if errors.is_empty() {
                "passed"
            } else {
                "failed"
            },
        },
        "guideline_2_5_2_findings": findings_252,
        "upload_blockers": blockers,
        "preflight_warnings": warnings,
        "wait_for_processing": wait || !changelog.trim().is_empty() || !groups.is_empty(),
        "would_upload": findings_252.is_empty() && blockers.is_empty() && !itms_blocks,
        "external_changes": external,
    });
    if skip_preflight {
        doc["skipped_preflight_errors"] = json!(errors);
    } else {
        doc["preflight_errors"] = json!(errors);
    }
    let mut reasons = Vec::new();
    if !findings_252.is_empty() {
        reasons.push(format!(
            "{} Guideline 2.5.2 finding(s) in `guideline_2_5_2_findings` (cannot be skipped)",
            findings_252.len()
        ));
    }
    if !blockers.is_empty() {
        reasons.push(format!(
            "{} signing finding(s) in `upload_blockers` that App Store Connect cannot accept (--skip-preflight does not skip these)",
            blockers.len()
        ));
    }
    if itms_blocks {
        reasons.push(format!(
            "{} ITMS preflight error(s) in `preflight_errors` (--skip-preflight skips these)",
            errors.len()
        ));
    }
    let blocked = (!reasons.is_empty())
        .then(|| format!("the upload would be blocked: {}", reasons.join("; ")));
    crate::output::json_status_document(doc, blocked.as_deref().map(|m| (UPLOAD_BLOCKED_CODE, m)))
}

/// Error code of an `upload-asc --dry-run` whose real upload the checks would block.
const UPLOAD_BLOCKED_CODE: &str = "upload_blocked";

fn print_upload_asc_plan_text(plan: &Value) {
    println!("xcloom upload-asc --dry-run: nothing was uploaded");
    println!(
        "  build      {} {} ({}) for {}",
        plan["bundle_id"].as_str().unwrap_or(""),
        plan["short_version"].as_str().unwrap_or(""),
        plan["build_number"].as_str().unwrap_or(""),
        plan["platform"].as_str().unwrap_or("")
    );
    let issue_line = |i: &Value| {
        format!(
            "{} {}",
            i["code"].as_str().unwrap_or(""),
            i["message"].as_str().unwrap_or("")
        )
    };
    let list = |key: &str| plan[key].as_array().cloned().unwrap_or_default();
    let findings_252 = list("guideline_2_5_2_findings");
    if findings_252.is_empty() {
        println!("  Guideline 2.5.2 check: passed");
    } else {
        println!(
            "  Guideline 2.5.2 check: failed ({} finding(s), cannot be skipped):",
            findings_252.len()
        );
        for f in &findings_252 {
            println!("    - {}", issue_line(f));
        }
    }
    let blockers = list("upload_blockers");
    if blockers.is_empty() {
        println!("  signing check: passed");
    } else {
        println!(
            "  signing check: failed ({} finding(s), cannot be skipped):",
            blockers.len()
        );
        for b in &blockers {
            println!("    - {}", issue_line(b));
        }
    }
    let preflight_errors = list("preflight_errors");
    if !preflight_errors.is_empty() {
        println!(
            "  ITMS preflight: failed ({} error(s)):",
            preflight_errors.len()
        );
        for e in &preflight_errors {
            println!("    - {}", issue_line(e));
        }
    }
    match plan["skipped_preflight_errors"].as_array() {
        Some(errs) if errs.is_empty() => {
            println!("  ITMS preflight: skipped (--skip-preflight); it found no errors")
        }
        Some(errs) => {
            println!(
                "  ITMS preflight: skipped (--skip-preflight); not enforced, it found {} error(s) App Store Connect is likely to reject:",
                errs.len()
            );
            for e in errs {
                println!("    - {}", issue_line(e));
            }
        }
        None if preflight_errors.is_empty() => println!("  ITMS preflight: passed"),
        None => {}
    }
    for w in plan["preflight_warnings"].as_array().into_iter().flatten() {
        println!("  warning: {}", issue_line(w));
    }
    let verb = if plan["would_upload"] == json!(false) {
        "would (once the checks above pass)"
    } else {
        "would"
    };
    for c in plan["external_changes"].as_array().into_iter().flatten() {
        println!("  {verb}: {}", c.as_str().unwrap_or(""));
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_provision_options(
    bundle_ids: Vec<String>,
    profile_type: &str,
    cert_type: Option<&str>,
    team_id: Option<String>,
    devices: Vec<String>,
    entitlements_specs: Vec<String>,
    revoke_expired: bool,
    revoke_certificate_ids: Vec<String>,
    keys: Vec<PathBuf>,
    p12s: Vec<PathBuf>,
    explicit_p12_password: Option<String>,
    p12_password_env: &str,
    cache_dir: Option<PathBuf>,
    force_refresh: bool,
) -> Result<ProvisionOptions> {
    let ptype = AscProfileType::parse(profile_type)?;
    let ctype = match cert_type {
        Some(ct) if !ct.trim().is_empty() => Some(AscCertificateType::parse(ct)?),
        _ => None,
    };
    let mut reg_devs = Vec::new();
    for d in devices {
        if let Some((udid, name)) = d.split_once(':') {
            reg_devs.push((udid.trim().to_string(), name.trim().to_string()));
        } else if !d.trim().is_empty() {
            reg_devs.push((d.trim().to_string(), d.trim().to_string()));
        }
    }
    // Empty = xcloom-asc generates a random password per cached .p12 (saved 0600 next to it).
    let p12_pw = explicit_p12_password
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var(p12_password_env)
                .ok()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();

    let clean_bundle_ids: Vec<String> = bundle_ids
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let mut ent_paths = BTreeMap::new();
    let mut ent_dicts = BTreeMap::new();
    for spec in entitlements_specs {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (key_id, path_str) = if let Some((lhs, rhs)) = trimmed.split_once('=') {
            if !lhs.trim().is_empty() && !Path::new(trimmed).is_file() {
                (lhs.trim().to_string(), rhs.trim())
            } else {
                ("*".to_string(), trimmed)
            }
        } else if clean_bundle_ids.len() == 1 {
            (clean_bundle_ids[0].clone(), trimmed)
        } else {
            ("*".to_string(), trimmed)
        };
        let pb = PathBuf::from(path_str);
        let dict = load_entitlements_plist_file(&pb)?;
        ent_paths.insert(key_id.clone(), pb);
        ent_dicts.insert(key_id, dict);
    }

    let candidate_p12_paths: Vec<(PathBuf, String)> =
        p12s.into_iter().map(|p| (p, p12_pw.clone())).collect();

    Ok(ProvisionOptions {
        request: ProvisionRequest {
            bundle_ids: clean_bundle_ids,
            profile_type: ptype,
            certificate_type: ctype,
            team_id: team_id
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            register_devices: reg_devs,
            cache_dir,
            p12_password: p12_pw,
            force_refresh,
        },
        revoke_expired,
        revoke_certificate_ids: revoke_certificate_ids
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        candidate_key_paths: keys,
        candidate_p12_paths,
        entitlements_by_bundle_id: ent_dicts,
        entitlements_paths: ent_paths,
    })
}

/// TestFlight declarations come only from explicit user flags; the default declares nothing.
pub(crate) fn testflight_release_options(
    uses_non_exempt_encryption: Option<bool>,
    submit_beta_review: bool,
) -> TestFlightReleaseOptions {
    TestFlightReleaseOptions {
        uses_non_exempt_encryption,
        submit_beta_review,
    }
}

pub(crate) fn format_provision_plan(plan: &xcloom_asc::ProvisionPlan) -> String {
    let mut out = String::new();
    out.push_str("xcloom provision --dry-run: no changes were made.\n");
    if let Some(ref disc) = plan.dev_discovery {
        out.push_str(&format!(
            "  Discovered (.dev): {} ({}, {} target(s))\n",
            disc.source_path,
            disc.source_kind,
            disc.targets.len()
        ));
        for t in &disc.targets {
            out.push_str(&format!(
                "    - [{}] {} -> {}\n",
                t.kind, t.original_bundle_id, t.dev_bundle_id
            ));
        }
        if !disc.unresolved_targets.is_empty() {
            out.push_str(&format!(
                "  Unresolved targets: {}\n",
                disc.unresolved_targets.join(", ")
            ));
        }
    }
    if plan.cache_hit {
        out.push_str(&format!(
            "  Local cache already satisfies the request ({}); a real run makes no App Store Connect changes.\n",
            plan.certificate
        ));
    } else {
        out.push_str(&format!("  Certificate: {}\n", plan.certificate));
        if plan.changes.is_empty() {
            out.push_str("  No App Store Connect changes needed.\n");
        }
        for c in &plan.changes {
            out.push_str(&format!(
                "  {}{} {} ({})\n",
                if c.only_if_quota_full {
                    "[only if quota is full] "
                } else {
                    ""
                },
                c.action,
                c.target,
                c.detail
            ));
        }
    }
    for w in &plan.warnings {
        out.push_str(&format!("  Warning: {w}\n"));
    }
    if !plan.manual_checklist.is_empty() {
        out.push_str("  Manual checklist (cannot be automated via ASC API v1):\n");
        for item in &plan.manual_checklist {
            out.push_str(&format!("    - [{}] {}\n", item.category, item.title));
            out.push_str(&format!("      {}\n", item.detail));
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_pack_ipa_options_from_cli(
    archive: PathBuf,
    output_ipa: PathBuf,
    team_id: String,
    signing_identity: String,
    method: &str,
    internal_only: bool,
    external_groups: bool,
    upload_symbols: bool,
    profile_dirs: Vec<PathBuf>,
    no_fallback: bool,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    chain: Option<PathBuf>,
    p12: Option<PathBuf>,
    p12_password_env: &str,
    profile: Option<PathBuf>,
    rust_sign: bool,
    allow_asc_writes: bool,
    creds_override: Option<AscCredentials>,
) -> Result<PackIpaOptions> {
    let asc_flags = if allow_asc_writes {
        creds_override
            .or_else(AscCredentials::discover_local)
            .map(|c| {
                vec![
                    "-allowProvisioningUpdates".into(),
                    "-authenticationKeyPath".into(),
                    c.p8_path.to_string_lossy().into_owned(),
                    "-authenticationKeyID".into(),
                    c.key_id,
                    "-authenticationKeyIssuerID".into(),
                    c.issuer_id,
                ]
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let p12_pw = if p12.is_some() {
        std::env::var(p12_password_env).unwrap_or_default()
    } else {
        String::new()
    };
    Ok(PackIpaOptions {
        archive_path: archive,
        output_ipa,
        team_id,
        signing_identity,
        export_method: method.parse::<ExportMethod>()?,
        // --internal-only conflicts with --external-groups and states the default explicitly.
        internal_only: internal_only || !external_groups,
        upload_symbols,
        profile_dirs,
        allow_xcodebuild_fallback: !no_fallback,
        asc_auth_flags: asc_flags,
        cert_path: cert,
        key_path: key,
        cert_chain_path: chain,
        p12_path: p12.clone(),
        p12_password: p12_pw,
        explicit_profile: profile,
        pure_rust_sign: rust_sign || p12.is_some(),
        allow_asc_auto_provision: allow_asc_writes,
        ..Default::default()
    })
}

#[cfg(test)]
#[path = "upload_asc_tests.rs"]
mod upload_asc_tests;

#[cfg(test)]
mod tests {
    use super::{keychain_import_is_interactive, run_bundle_spm_cmd};
    use crate::args::BundleSpmArgs;
    use crate::output::Output;
    use std::fs;
    use xcloom_core::plist_ext::read_plist_preserving_format;

    fn minimal_arm64_macho_for_cli_test() -> Vec<u8> {
        let mut buf = vec![0u8; 0x8000];
        buf[0..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        buf[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes());
        buf[12..16].copy_from_slice(&2u32.to_le_bytes());
        buf[16..20].copy_from_slice(&2u32.to_le_bytes());
        buf[20..24].copy_from_slice(&144u32.to_le_bytes());
        buf[24..28].copy_from_slice(&0x0020_0085u32.to_le_bytes());

        let c0 = 32usize;
        buf[c0..c0 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        buf[c0 + 4..c0 + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[c0 + 8..c0 + 14].copy_from_slice(b"__TEXT");
        buf[c0 + 24..c0 + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes());
        buf[c0 + 32..c0 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c0 + 48..c0 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c0 + 56..c0 + 60].copy_from_slice(&5u32.to_le_bytes());
        buf[c0 + 60..c0 + 64].copy_from_slice(&5u32.to_le_bytes());

        let c1 = 104usize;
        buf[c1..c1 + 4].copy_from_slice(&0x19u32.to_le_bytes());
        buf[c1 + 4..c1 + 8].copy_from_slice(&72u32.to_le_bytes());
        buf[c1 + 8..c1 + 18].copy_from_slice(b"__LINKEDIT");
        buf[c1 + 24..c1 + 32].copy_from_slice(&0x1_0000_4000u64.to_le_bytes());
        buf[c1 + 32..c1 + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c1 + 40..c1 + 48].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c1 + 48..c1 + 56].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[c1 + 56..c1 + 60].copy_from_slice(&1u32.to_le_bytes());
        buf[c1 + 60..c1 + 64].copy_from_slice(&1u32.to_le_bytes());

        buf[0x1000..0x1004].copy_from_slice(&0xd65f_03c0u32.to_le_bytes());
        buf
    }

    #[test]
    fn import_keychain_tty_guard_checks_stdin_only_allowing_piped_stdout() {
        assert!(keychain_import_is_interactive(true, true));
        assert!(
            keychain_import_is_interactive(true, false),
            "piping stdout (e.g. `--json | jq`) from an interactive terminal must be allowed"
        );
        assert!(!keychain_import_is_interactive(false, true));
        assert!(!keychain_import_is_interactive(false, false));
    }

    #[test]
    fn bundle_spm_cli_wires_sdk_flag_into_info_plist_metadata() {
        let td = tempfile::tempdir().unwrap();
        let bin_path = td.path().join("CliSdkDemo");
        fs::write(&bin_path, minimal_arm64_macho_for_cli_test()).unwrap();

        let sdk_dir = td.path().join("iPhoneOS18.2.sdk");
        fs::create_dir_all(&sdk_dir).unwrap();
        fs::write(
            sdk_dir.join("SDKSettings.json"),
            r#"{"CanonicalName":"iphoneos18.2","Version":"18.2","DefaultDeploymentTarget":"17.4","BuildVersion":"22C150"}"#,
        )
        .unwrap();

        let app_dir = td.path().join("CliSdkDemo.app");
        run_bundle_spm_cmd(
            BundleSpmArgs {
                binary: bin_path.clone(),
                out_app: app_dir.clone(),
                out_ipa: None,
                product_name: "CliSdkDemo".to_string(),
                bundle_id: "io.xcloom.fixture.clisdk".to_string(),
                short_version: "1.0.0".to_string(),
                build_number: "1".to_string(),
                min_os: "17.4".to_string(),
                resources: Vec::new(),
                entitlements: None,
                profile: None,
                team_id: String::new(),
                cert: None,
                key: None,
                p12: None,
                p12_password_env: "XCLOOM_P12_PASSWORD".to_string(),
                chain: None,
                sdk: Some(sdk_dir),
                json: false,
            },
            Output::new(false),
        )
        .expect("bundle-spm --sdk must probe SDKSettings.json and sign cleanly");

        let (pl, _) = read_plist_preserving_format(&app_dir.join("Info.plist")).unwrap();
        assert_eq!(
            pl.get("DTSDKName").and_then(|v| v.as_string()),
            Some("iphoneos18.2")
        );
        assert_eq!(
            pl.get("DTSDKBuild").and_then(|v| v.as_string()),
            Some("22C150")
        );

        let missing_err = run_bundle_spm_cmd(
            BundleSpmArgs {
                binary: bin_path,
                out_app: td.path().join("MissingSdk.app"),
                out_ipa: None,
                product_name: "CliSdkDemo".to_string(),
                bundle_id: "io.xcloom.fixture.clisdk".to_string(),
                short_version: "1.0.0".to_string(),
                build_number: "1".to_string(),
                min_os: "17.4".to_string(),
                resources: Vec::new(),
                entitlements: None,
                profile: None,
                team_id: String::new(),
                cert: None,
                key: None,
                p12: None,
                p12_password_env: "XCLOOM_P12_PASSWORD".to_string(),
                chain: None,
                sdk: Some(td.path().join("DoesNotExist.sdk")),
                json: false,
            },
            Output::new(false),
        )
        .expect_err("bundle-spm --sdk with nonexistent dir must fail");
        assert!(
            format!("{missing_err:#}").contains("SDK directory does not exist"),
            "unexpected error: {missing_err:#}"
        );
    }
}

#[cfg(test)]
#[path = "provision_dev_for_tests.rs"]
mod provision_dev_for_tests;
