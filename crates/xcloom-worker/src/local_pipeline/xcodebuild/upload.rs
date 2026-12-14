//! Archive short-version bumping, `AscPackOptions` construction, and unified TestFlight upload
//! with closed-train retry handling.

use crate::local_pipeline::ipa_export::{
    effective_internal_only, pack_ipa_and_record_asc_writes, AscPackOptions,
};
use crate::local_pipeline::options::LocalBuildOptions;
use crate::local_pipeline::remote_policy::resolve_local_allow_asc_auto_provision;
use crate::local_pipeline::support::enforce_worker_testflight_gates;
use crate::scheme_discovery::bundle_info_plist_path;
use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use xcloom_asc::{
    AscCredentials, AscUploadClient, RepackedTestFlightIpa, TestFlightReleaseOptions,
    TestFlightUploadInput,
};
use xcloom_core::config::{ExportMethod, XCLoomRepoConfig};
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format};
use xcloom_pack::PackIpaOptions;

/// Bump `CFBundleShortVersionString` from `old_short` to `new_short` inside an `.xcarchive`
/// (the main `.app`, any nested `.appex`/`.app` bundles under `PlugIns`/`Extensions`/`Watch`
/// matching `old_short`, and root `Info.plist`'s `ApplicationProperties`) so a re-packed IPA
/// stays version-consistent across all embedded bundles.
pub fn bump_archive_short_version(
    archive_path: &Path,
    old_short: &str,
    new_short: &str,
) -> Result<usize> {
    let mut updated = 0usize;
    let apps_dir = archive_path.join("Products/Applications");
    let app_p = fs::read_dir(&apps_dir)
        .with_context(|| format!("reading {}", apps_dir.display()))?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("app"))
        .context("no .app found in archive Products/Applications")?;

    let mut bundle_roots = vec![app_p.clone()];
    for sub in ["PlugIns", "Extensions", "Watch", "Contents/PlugIns"] {
        let dir = app_p.join(sub);
        if let Ok(entries) = fs::read_dir(&dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.is_dir()
                    && matches!(
                        p.extension().and_then(|s| s.to_str()),
                        Some("appex" | "app")
                    )
                {
                    bundle_roots.push(p);
                }
            }
        }
    }

    for (idx, bundle) in bundle_roots.iter().enumerate() {
        let plist_path = bundle_info_plist_path(bundle);
        if !plist_path.is_file() {
            continue;
        }
        let (mut dict, fmt) = read_plist_preserving_format(&plist_path)?;
        let cur = dict
            .get("CFBundleShortVersionString")
            .and_then(|v| v.as_string())
            .unwrap_or("");
        if idx == 0 || cur == old_short {
            dict.insert(
                "CFBundleShortVersionString".into(),
                plist::Value::String(new_short.to_string()),
            );
            write_plist_with_format(&plist_path, &dict, fmt)?;
            updated += 1;
        }
    }

    let root_plist = archive_path.join("Info.plist");
    if root_plist.is_file()
        && let Ok((mut root_dict, fmt)) = read_plist_preserving_format(&root_plist)
        && let Some(plist::Value::Dictionary(props)) = root_dict.get_mut("ApplicationProperties")
    {
        props.insert(
            "CFBundleShortVersionString".into(),
            plist::Value::String(new_short.to_string()),
        );
        let _ = write_plist_with_format(&root_plist, &root_dict, fmt);
    }
    Ok(updated)
}

pub(crate) struct LocalTestflightUploadOutcome {
    pub(crate) post_upload: Option<xcloom_asc::PostUploadSummary>,
    pub(crate) upload_sec: f64,
    pub(crate) auto_bumped_short_version: Option<String>,
    pub(crate) build_num: String,
    pub(crate) ipa_bytes: u64,
    pub(crate) export_sec: f64,
}

pub(crate) enum ClosedTrainRetry<'a> {
    RepackArchive {
        archive_path: &'a Path,
        pack_opts: &'a AscPackOptions,
    },
    PrebuiltIpaUnavailable,
}

pub(crate) struct LocalTestflightUploadRequest<'a> {
    pub(crate) creds: &'a AscCredentials,
    pub(crate) asc_base_url: Option<&'a str>,
    pub(crate) asc_write_log: &'a Arc<Mutex<Vec<String>>>,
    pub(crate) ipa_dest: &'a Path,
    pub(crate) ipa_filename: &'a str,
    pub(crate) asc_platform: &'a str,
    pub(crate) asc_app_target: String,
    pub(crate) short_version: String,
    pub(crate) build_num: String,
    pub(crate) ipa_bytes: u64,
    pub(crate) export_sec: f64,
    pub(crate) md5_hex: Option<String>,
    pub(crate) sha256_hex: Option<String>,
    pub(crate) retry: ClosedTrainRetry<'a>,
    pub(crate) opts: &'a LocalBuildOptions,
}

pub(crate) struct ArchiveUploadMetadata {
    pub(crate) asc_app_target: String,
    pub(crate) short_version: String,
    pub(crate) build_num: String,
}

pub(crate) fn resolve_archive_upload_metadata(
    archive_path: &Path,
    build_num_override: Option<&str>,
    app_id_override: Option<&str>,
) -> Result<ArchiveUploadMetadata> {
    let apps_dir = archive_path.join("Products/Applications");
    let app_p = fs::read_dir(&apps_dir)?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().and_then(|s| s.to_str()) == Some("app"))
        .context("no .app found in archive Products/Applications")?;
    let (pl, _) = read_plist_preserving_format(&bundle_info_plist_path(&app_p))?;
    let bid = pl
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .unwrap_or("")
        .to_string();
    let asc_app_target = app_id_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&bid)
        .to_string();
    let short_version = pl
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_string())
        .unwrap_or("1.0")
        .to_string();
    let build_num = build_num_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            pl.get("CFBundleVersion")
                .and_then(|v| v.as_string())
                .unwrap_or("1")
                .to_string()
        });
    Ok(ArchiveUploadMetadata {
        asc_app_target,
        short_version,
        build_num,
    })
}

pub(crate) async fn upload_local_testflight_with_closed_train_retry(
    req: LocalTestflightUploadRequest<'_>,
) -> Result<LocalTestflightUploadOutcome> {
    let t_up = Instant::now();
    let snapshot_asc_writes = || -> Vec<String> {
        req.asc_write_log
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    };
    let asc = AscUploadClient::new(req.creds.clone(), req.asc_base_url.map(String::from), 16)?
        .with_write_log(req.asc_write_log.clone());
    let release = TestFlightReleaseOptions {
        uses_non_exempt_encryption: req.opts.uses_non_exempt_encryption,
        submit_beta_review: req.opts.submit_beta_review,
    };
    let tf_input = TestFlightUploadInput {
        app_id_or_bundle_id: &req.asc_app_target,
        short_version: &req.short_version,
        build_version: &req.build_num,
        asc_platform: req.asc_platform,
        ipa_path: req.ipa_dest,
        ipa_filename: req.ipa_filename,
        md5_hex: req.md5_hex,
        sha256_hex: req.sha256_hex,
        wait_processing: req.opts.wait_processing,
        whats_new: (!req.opts.changelog.trim().is_empty()).then_some(req.opts.changelog.trim()),
        locale: "en-US",
        beta_groups: &req.opts.groups,
        release: &release,
        auto_bump_closed_train: req.opts.auto_bump_closed_train,
    };

    let outcome = match req.retry {
        ClosedTrainRetry::PrebuiltIpaUnavailable => {
            asc.upload_testflight_with_closed_train_retry(
                tf_input,
                || {},
                None::<fn(&str, &str) -> Result<RepackedTestFlightIpa<(u64, f64)>>>,
            )
            .await
        }
        ClosedTrainRetry::RepackArchive {
            archive_path,
            pack_opts,
        } => {
            asc.upload_testflight_with_closed_train_retry(
                tf_input,
                || {},
                Some(|old_short: &str, next_short: &str| {
                    if !req.opts.quiet {
                        eprintln!(
                            "xcloom (local): warning: App Store Connect marketing version train {old_short} is closed; auto-bumping archive CFBundleShortVersionString to {next_short}, re-signing IPA, and retrying upload once. Update MARKETING_VERSION in your repository to {next_short} so future builds stay in sync."
                        );
                    }
                    bump_archive_short_version(archive_path, old_short, next_short)?;
                    let repacked = pack_ipa_and_record_asc_writes(pack_opts, req.asc_write_log)?;
                    enforce_worker_testflight_gates(
                        req.ipa_dest,
                        Some(archive_path),
                        req.opts.skip_preflight,
                        req.opts.preflight_hook,
                    )?;
                    Ok(RepackedTestFlightIpa {
                        ipa_path: req.ipa_dest.to_path_buf(),
                        md5_hex: Some(repacked.packed.md5_hex),
                        sha256_hex: Some(repacked.packed.sha256_hex),
                        metadata: (
                            repacked.packed.ipa_bytes,
                            repacked.packed.elapsed_ms as f64 / 1000.0,
                        ),
                    })
                }),
            )
            .await
        }
    }
    .map_err(|e| xcloom_asc::attach_asc_write_calls(e, snapshot_asc_writes()))?;

    let (ipa_bytes, export_sec) = outcome
        .repacked_metadata
        .unwrap_or((req.ipa_bytes, req.export_sec));
    Ok(LocalTestflightUploadOutcome {
        post_upload: outcome.post_upload,
        upload_sec: t_up.elapsed().as_secs_f64(),
        auto_bumped_short_version: outcome.auto_bumped_short_version,
        build_num: req.build_num,
        ipa_bytes,
        export_sec,
    })
}

pub(crate) struct LocalPackIpaInput<'a> {
    pub(crate) archive_path: PathBuf,
    pub(crate) output_ipa: PathBuf,
    pub(crate) team_id: String,
    pub(crate) export_method: ExportMethod,
    pub(crate) export_internal: bool,
    pub(crate) export_symbols: bool,
    pub(crate) asc_auth_flags: Vec<String>,
    pub(crate) vcfg: Option<&'a XCLoomRepoConfig>,
    pub(crate) opts: &'a LocalBuildOptions,
}

/// Build `AscPackOptions` for both prebuilt-archive and fresh-archive local `xcodebuild` export
/// paths, forwarding explicit PEM (`--cert`/`--key`/`--cert-chain`), `.p12`, and `.appex`
/// extension provisioning profiles without dropping them.
pub(crate) fn build_local_xcodebuild_pack_ipa_options(
    inp: LocalPackIpaInput<'_>,
) -> AscPackOptions {
    let LocalPackIpaInput {
        archive_path,
        output_ipa,
        team_id,
        export_method,
        export_internal,
        export_symbols,
        asc_auth_flags,
        vcfg,
        opts,
    } = inp;
    let has_explicit_signing =
        opts.p12_path.is_some() || (opts.cert_path.is_some() && opts.key_path.is_some());
    let use_xcode_export = (opts.xcode_export
        || vcfg
            .as_ref()
            .map(|c| c.export.uses_xcode_automatic_export())
            .unwrap_or(false))
        && !has_explicit_signing;
    let signing_identity = if export_method == ExportMethod::Development {
        "Apple Development".into()
    } else {
        "Apple Distribution".into()
    };
    AscPackOptions {
        pack: PackIpaOptions {
            archive_path,
            output_ipa,
            team_id,
            signing_identity,
            export_method,
            internal_only: effective_internal_only(export_internal, &opts.groups),
            upload_symbols: export_symbols,
            profile_dirs: opts.profile_search_dirs.clone(),
            allow_xcodebuild_fallback: !has_explicit_signing,
            asc_auth_flags,
            cert_path: opts.cert_path.clone(),
            key_path: opts.key_path.clone(),
            cert_chain_path: opts.cert_chain_path.clone(),
            p12_path: opts.p12_path.clone(),
            p12_password: opts.p12_password.clone(),
            explicit_profile: opts.explicit_profile.clone(),
            extension_profiles: opts.extension_profiles.clone(),
            pure_rust_sign: has_explicit_signing,
            force_xcodebuild_export: use_xcode_export,
            // Preserve `None` when no explicit `--cache-dir` override is set so `xcloom-pack` keeps
            // searching Xcode-managed profile directories alongside `~/.cache/xcloom/provisioning`.
            provisioning_cache_dir: opts.cache_dir_override.as_ref().and_then(|d| {
                let p = d.join("provisioning");
                xcloom_asc::resolve_provisioning_cache_dir(Some(&p)).or(Some(p))
            }),
            ..Default::default()
        },
        allow_asc_auto_provision: resolve_local_allow_asc_auto_provision(
            opts.allow_asc_writes,
            use_xcode_export,
        ),
        asc_creds_override: opts.asc_creds_override.clone(),
        asc_base_url: None,
    }
}
