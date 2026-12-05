use super::PreflightIssue;
use crate::archive::read_archived_entitlements;
use anyhow::{bail, Result};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use xcloom_core::config::ExportMethod;
use xcloom_core::macho::{
    decode_der_entitlements_to_plist, extract_macho_superblob_metadata, macho_file_build_versions,
    verify_xml_and_der_entitlements_consistency, PLATFORM_IOSSIMULATOR, PLATFORM_TVOSSIMULATOR,
    PLATFORM_WATCHOSSIMULATOR, PLATFORM_XROSSIMULATOR,
};
use xcloom_core::plist_ext::extract_cms_plist;
use xcloom_sign::verify_signature_pure;

const LC_CODE_SIGNATURE: u32 = 0x1d;
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
const CSSLOT_ENTITLEMENTS: u32 = 5;
const CSSLOT_DER_ENTITLEMENTS: u32 = 7;

/// Returns `true` strictly when `bin_path` has one or more `LC_BUILD_VERSION` slices and EVERY
/// slice targets a Simulator platform (`IOSSIMULATOR`, `TVOSSIMULATOR`, `WATCHOSSIMULATOR`, or
/// `XROSSIMULATOR`). Empty or mixed device/simulator binaries return `false` (fail-closed).
pub(crate) fn is_pure_simulator_macho(bin_path: Option<&Path>) -> bool {
    let Some(path) = bin_path else {
        return false;
    };
    let Ok(bvs) = macho_file_build_versions(path) else {
        return false;
    };
    !bvs.is_empty()
        && bvs.iter().all(|bv| {
            matches!(
                bv.platform_id,
                PLATFORM_IOSSIMULATOR
                    | PLATFORM_TVOSSIMULATOR
                    | PLATFORM_WATCHOSSIMULATOR
                    | PLATFORM_XROSSIMULATOR
            )
        })
}

/// True when `verify_signature_pure` failed solely because a simulator binary produced by
/// `xcodebuild CODE_SIGNING_ALLOWED=NO` carries a linker-signed ad-hoc CodeDirectory (or lacks a
/// bundle seal) without `Info.plist` special slot `-1` or `_CodeSignature/CodeResources` slot `-3`.
/// Tampered code pages or digest mismatches still return `false` and remain hard `error`s.
fn is_simulator_linker_seal_omission(err_msg: &str) -> bool {
    let low = err_msg.to_ascii_lowercase();
    low.contains("missing non-zero special slot -1")
        || low.contains("missing non-zero special slot -3")
        || low.contains("missing _codesignature/coderesources")
        || low.contains("missing lc_code_signature")
        || low.contains("lacks lc_code_signature")
        || low.contains("no lc_code_signature")
}

/// Message phrases of `ITMS-90035` findings that mean the bundle carries no certificate signature
/// App Store Connect could accept: ad-hoc, missing, or broken. Written by the checks in this file
/// and read back by [`is_upload_impossible_issue`].
const ADHOC_SIGNATURE_PHRASE: &str = "ad-hoc signature (no signing certificate)";
const NO_VALID_SIGNATURE_PHRASES: &[&str] = &[
    ADHOC_SIGNATURE_PHRASE,
    "signature verification failed",
    "invalid code signature",
    "invalid Mach-O / bundle code signature",
    "lacks valid code signature",
    "is not listed in embedded provisioning profile",
];

/// Code of the finding for an embedded profile that is not an App Store distribution profile.
pub(crate) const NOT_DISTRIBUTION_PROFILE_CODE: &str = "ITMS-90161";

/// Whether an App Store preflight finding makes an upload impossible, so `--skip-preflight` must
/// not skip it: an ad-hoc, missing, or invalid code signature, no embedded provisioning profile, or
/// a profile that is not an App Store distribution profile. App Store Connect rejects such a build
/// before any other check, and no flag on this side changes that.
pub fn is_upload_impossible_issue(issue: &PreflightIssue) -> bool {
    if issue.severity != "error" {
        return false;
    }
    match issue.code.as_str() {
        "ITMS-90174" | NOT_DISTRIBUTION_PROFILE_CODE => true,
        "ITMS-90035" => NO_VALID_SIGNATURE_PHRASES
            .iter()
            .any(|p| issue.message.contains(p)),
        _ => false,
    }
}

/// App Store uploads must embed an App Store distribution profile; development, ad hoc, and
/// enterprise profiles are rejected (`ITMS-90161`). The channel is read from the profile itself
/// (`ProvisionedDevices`, `ProvisionsAllDevices`, `get-task-allow`).
fn check_profile_is_app_store_distribution(
    label: &str,
    prov_path: &Path,
    checks_passed: &mut usize,
    issues: &mut Vec<PreflightIssue>,
) {
    let channel = match xcloom_sign::ProvisioningProfileMeta::from_file(prov_path) {
        Ok(meta) => meta.profile_channel,
        // An unreadable profile is reported by the expiry check.
        Err(_) => return,
    };
    if channel == xcloom_sign::ProfileChannel::AppStore {
        *checks_passed += 1;
        return;
    }
    issues.push(PreflightIssue {
        code: NOT_DISTRIBUTION_PROFILE_CODE.into(),
        severity: "error".into(),
        message: format!(
            "{label}embedded provisioning profile is a {} profile, not an App Store distribution profile; App Store Connect accepts only builds signed with an Apple Distribution certificate and an App Store profile (`xcloom provision --profile-type ios-app-store`)",
            channel.as_str()
        ),
    });
}

/// Signing requirements shared by every device distribution method (`app-store`, `ad-hoc`,
/// `development`, `enterprise`): a certificate signature (not ad-hoc), an embedded provisioning
/// profile, and an `application-identifier` entitlement. A bundle missing any of them installs on
/// no device and App Store Connect rejects it. `label` prefixes messages for nested bundles.
fn push_device_signing_issues(
    label: &str,
    adhoc: bool,
    ent: &plist::Dictionary,
    has_profile: bool,
    checks_passed: &mut usize,
    issues: &mut Vec<PreflightIssue>,
) {
    let before = issues.len();
    if adhoc {
        issues.push(PreflightIssue {
            code: "ITMS-90035".into(),
            severity: "error".into(),
            message: format!(
                "{label}{ADHOC_SIGNATURE_PHRASE}: devices and App Store Connect accept only code signed with an Apple Development or Apple Distribution certificate; `xcloom archive --adhoc-inspect` output is for inspection only"
            ),
        });
    }
    if !has_profile {
        issues.push(PreflightIssue {
            code: "ITMS-90174".into(),
            severity: "error".into(),
            message: format!(
                "{label}no embedded.mobileprovision: device builds must embed a provisioning profile that covers the bundle ID (`xcloom archive` with signing, or `xcloom provision`)"
            ),
        });
    }
    let has_app_id = ent
        .get("application-identifier")
        .and_then(|v| v.as_string())
        .is_some_and(|s| !s.trim().is_empty());
    if !has_app_id {
        issues.push(PreflightIssue {
            code: "ITMS-90046".into(),
            severity: "error".into(),
            message: format!(
                "{label}signature entitlements lack `application-identifier`; sign with the entitlements of a provisioning profile for this bundle ID"
            ),
        });
    }
    if issues.len() == before {
        *checks_passed += 1;
    }
}

/// Whether the device-signing requirements apply: iOS-family bundles built for a device, plus
/// simulator builds checked for `app-store` (deferred under `--simulator-precheck`). Simulator
/// builds checked for other methods already get `XCLOOM-PREFLIGHT-SIMULATOR-BUILD`; macOS bundles
/// may ship without a profile (Developer ID).
fn device_signing_applies(is_macos_bundle: bool, method: ExportMethod, bin: Option<&Path>) -> bool {
    !is_macos_bundle && (method == ExportMethod::AppStore || !is_pure_simulator_macho(bin))
}

/// Verify consistency between the signed binary, its `Info.plist` bundle ID, and the embedded
/// provisioning profile:
/// 1. `application-identifier` (or `com.apple.application-identifier`) matches `<prefix>.<bundle_id>`.
/// 2. CMS signing certificate is present in the provisioning profile's `DeveloperCertificates`.
/// 3. Embedded binary entitlements are a strict subset of the provisioning profile's `Entitlements`.
#[allow(clippy::too_many_arguments)]
fn check_signature_profile_and_entitlements_consistency(
    label: &str,
    bundle_id: &str,
    team_id: &str,
    is_macos_bundle: bool,
    adhoc: bool,
    signer_cert_sha256s: &[String],
    ent: &plist::Dictionary,
    prov_path: &Path,
    checks_passed: &mut usize,
    issues: &mut Vec<PreflightIssue>,
) {
    let bid = bundle_id.trim();
    let tid = team_id.trim();
    let raw_profile_opt = prov_path
        .is_file()
        .then(|| fs::read(prov_path).ok())
        .flatten();
    let raw_profile_dict = raw_profile_opt
        .as_deref()
        .and_then(|raw| extract_cms_plist(raw).ok());
    let profile_meta =
        raw_profile_opt.and_then(|raw| xcloom_sign::ProvisioningProfileMeta::from_bytes(raw).ok());

    let app_id_key = if is_macos_bundle
        || (ent.contains_key("com.apple.application-identifier")
            && !ent.contains_key("application-identifier"))
    {
        "com.apple.application-identifier"
    } else {
        "application-identifier"
    };

    // 1. Verify `application-identifier` matches `<effective_prefix>.<bundle_id>`.
    let eff_prefix = profile_meta
        .as_ref()
        .map(|pm| pm.effective_app_id_prefix(tid))
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| tid.to_string());
    let mut emitted_app_id_mismatch = false;
    if !bid.is_empty()
        && !eff_prefix.is_empty()
        && let Some(actual_app_id) = ent
            .get(app_id_key)
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        let expected_app_id = format!("{eff_prefix}.{bid}");
        if actual_app_id != expected_app_id {
            emitted_app_id_mismatch = true;
            issues.push(PreflightIssue {
                    code: "ITMS-90046".into(),
                    severity: "error".into(),
                    message: format!(
                        "{label}signature entitlement `{app_id_key}` = '{actual_app_id}' does not match expected '{expected_app_id}'"
                    ),
                });
        } else {
            *checks_passed += 1;
        }
    }

    let Some(pm) = profile_meta else {
        return;
    };

    // 2. Verify CMS signing certificate is present in `DeveloperCertificates` (when the profile
    //    declares `DeveloperCertificates`, which every real Apple provisioning profile does).
    let has_dev_certs_field = !pm.cert_sha256s.is_empty()
        || raw_profile_dict
            .as_ref()
            .is_some_and(|d| d.contains_key("DeveloperCertificates"));
    if !adhoc && !signer_cert_sha256s.is_empty() && has_dev_certs_field {
        let mut all_in_profile = true;
        for fp in signer_cert_sha256s {
            if !pm.contains_cert_sha256(fp) {
                all_in_profile = false;
                let prof_name = if pm.name.is_empty() {
                    "embedded.mobileprovision"
                } else {
                    pm.name.as_str()
                };
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "error".into(),
                    message: format!(
                        "{label}signing certificate ({fp}) is not listed in embedded provisioning profile '{prof_name}' DeveloperCertificates"
                    ),
                });
            }
        }
        if all_in_profile {
            *checks_passed += 1;
        }
    }

    // 3. Verify embedded binary entitlements are a strict subset of the profile's `Entitlements`.
    if !pm.entitlements.is_empty() {
        let check_ent: plist::Dictionary = if is_macos_bundle {
            ent.iter()
                .filter(|(k, _)| !xcloom_sign::is_macos_local_entitlement_key(k))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        } else {
            ent.clone()
        };
        let team_opt = (!tid.is_empty()).then_some(tid);
        let violations =
            xcloom_sign::collect_entitlements_subset_violations(&check_ent, &pm, bid, team_opt);
        if violations.is_empty() {
            *checks_passed += 1;
        } else {
            for v in violations {
                if emitted_app_id_mismatch
                    && (v.contains("`application-identifier`")
                        || v.contains("`com.apple.application-identifier`"))
                {
                    continue;
                }
                issues.push(PreflightIssue {
                    code: "ITMS-90046".into(),
                    severity: "error".into(),
                    message: format!("{label}{v}"),
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_bundle_signing_and_profile(
    app_dir: &Path,
    bundle_id: &str,
    is_macos_bundle: bool,
    method: ExportMethod,
    resolved_main_bin: Option<&Path>,
    checks_passed: &mut usize,
    issues: &mut Vec<PreflightIssue>,
) -> String {
    let is_app_store = method == ExportMethod::AppStore;
    let mut main_team_id = String::new();
    let main_superblob_res = resolved_main_bin.map(extract_macho_superblob_metadata);
    let multi_slice_gta = main_superblob_res
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .and_then(|o| o.as_ref())
        .is_some_and(|m| m.any_get_task_allow);
    let main_superblob_err = main_superblob_res
        .as_ref()
        .and_then(|r| r.as_ref().err())
        .map(|e| e.to_string());

    let prov_path = if is_macos_bundle {
        app_dir.join("Contents").join("embedded.provisionprofile")
    } else {
        app_dir.join("embedded.mobileprovision")
    };
    match verify_signature_pure(app_dir) {
        Ok(vr) if vr.valid => {
            *checks_passed += 1;
            main_team_id = vr.team_id.trim().to_string();
            let ent = read_archived_entitlements(app_dir);
            if device_signing_applies(is_macos_bundle, method, resolved_main_bin) {
                push_device_signing_issues(
                    "",
                    vr.adhoc,
                    &ent,
                    prov_path.is_file(),
                    checks_passed,
                    issues,
                );
            }
            if main_team_id.is_empty()
                && let Some(tid) = ent
                    .get("com.apple.developer.team-identifier")
                    .and_then(|v| v.as_string())
            {
                main_team_id = tid.trim().to_string();
            }
            check_signature_profile_and_entitlements_consistency(
                "",
                bundle_id,
                &main_team_id,
                is_macos_bundle,
                vr.adhoc,
                &vr.slice_signer_cert_sha256s,
                &ent,
                &prov_path,
                checks_passed,
                issues,
            );
            if is_app_store && vr.has_cms && !vr.apple_chain_trusted {
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "error".into(),
                    message: format!(
                        "signature is structurally valid but the signing certificate does not chain to an Apple root CA or is outside its validity period: {}",
                        vr.apple_chain_error.as_deref().unwrap_or("unknown reason")
                    ),
                });
            }
            if is_app_store {
                if !vr.has_der_entitlements {
                    issues.push(PreflightIssue {
                        code: "ITMS-90045".into(),
                        severity: "error".into(),
                        message: "App Store bundle lacks ASN.1 DER entitlements slot (0xfade7172)"
                            .into(),
                    });
                } else if let Some(ref der_err) = main_superblob_err {
                    issues.push(PreflightIssue {
                        code: "ITMS-90045".into(),
                        severity: "error".into(),
                        message: format!(
                            "App Store bundle contains invalid or inconsistent DER entitlements (0xfade7172): {der_err}"
                        ),
                    });
                } else {
                    *checks_passed += 1;
                }
                let get_task_allow = multi_slice_gta
                    || ent
                        .get("get-task-allow")
                        .or_else(|| ent.get("com.apple.security.get-task-allow"))
                        .and_then(|v| v.as_boolean())
                        .unwrap_or(false);
                if get_task_allow {
                    issues.push(PreflightIssue {
                        code: "ITMS-90046".into(),
                        severity: "error".into(),
                        message: "App Store submission must not enable `get-task-allow = true`"
                            .into(),
                    });
                } else {
                    *checks_passed += 1;
                }
                if !is_macos_bundle {
                    let beta_active = ent
                        .get("beta-reports-active")
                        .and_then(|v| v.as_boolean())
                        .unwrap_or(false);
                    if !beta_active {
                        issues.push(PreflightIssue {
                            code: "ITMS-90047".into(),
                            severity: "error".into(),
                            message: "iOS App Store / TestFlight bundle is missing `beta-reports-active = true` entitlement".into(),
                        });
                    } else {
                        *checks_passed += 1;
                    }
                }
            }
        }
        Ok(vr) => {
            issues.push(PreflightIssue {
                code: "ITMS-90035".into(),
                severity: "error".into(),
                message: format!("invalid Mach-O / bundle code signature ({:?})", vr),
            });
            if is_app_store && multi_slice_gta {
                issues.push(PreflightIssue {
                    code: "ITMS-90046".into(),
                    severity: "error".into(),
                    message: "App Store submission must not enable `get-task-allow = true`".into(),
                });
            }
        }
        Err(e) => {
            let err_msg = e.to_string();
            let sim_dev_warning = method == ExportMethod::Development
                && !is_macos_bundle
                && is_pure_simulator_macho(resolved_main_bin)
                && is_simulator_linker_seal_omission(&err_msg);
            if sim_dev_warning {
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "warning".into(),
                    message: format!(
                        "simulator bundle uses ad-hoc/linker signature without Info.plist/CodeResources seal (expected for xcodebuild CODE_SIGNING_ALLOWED=NO simulator builds): {err_msg}"
                    ),
                });
            } else {
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "error".into(),
                    message: format!("code signature verification failed: {err_msg}"),
                });
            }
            if is_app_store && multi_slice_gta {
                issues.push(PreflightIssue {
                    code: "ITMS-90046".into(),
                    severity: "error".into(),
                    message: "App Store submission must not enable `get-task-allow = true`".into(),
                });
            }
        }
    }

    if prov_path.is_file() {
        if let Some(exp_err) = check_provisioning_profile_expired(&prov_path) {
            issues.push(PreflightIssue {
                code: "ITMS-90165".into(),
                severity: "error".into(),
                message: exp_err,
            });
        } else {
            *checks_passed += 1;
        }
        if is_app_store {
            check_profile_is_app_store_distribution("", &prov_path, checks_passed, issues);
        }
    }

    main_team_id
}

pub(crate) fn check_framework_signing_appstore(
    fw: &Path,
    fw_disp: &str,
    main_team_id: &str,
    checks_passed: &mut usize,
    issues: &mut Vec<PreflightIssue>,
) {
    match verify_signature_pure(fw) {
        Ok(fvr) if fvr.valid => {
            let before = issues.len();
            if fvr.adhoc {
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "error".into(),
                    message: format!(
                        "embedded framework '{fw_disp}': {ADHOC_SIGNATURE_PHRASE}: App Store frameworks must be signed with an Apple Distribution certificate"
                    ),
                });
            } else if !fvr.apple_chain_trusted {
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "error".into(),
                    message: format!(
                        "embedded framework '{fw_disp}' signature is structurally valid but the signing certificate does not chain to an Apple root CA or is outside its validity period: {}",
                        fvr.apple_chain_error.as_deref().unwrap_or("unknown reason")
                    ),
                });
            }
            let fw_team = fvr.team_id.trim();
            if !main_team_id.is_empty() && fw_team != main_team_id {
                issues.push(PreflightIssue {
                    code: "ITMS-90347".into(),
                    severity: "error".into(),
                    message: format!(
                        "embedded framework '{fw_disp}' TeamIdentifier '{fw_team}' does not match host app TeamIdentifier '{main_team_id}'"
                    ),
                });
            }
            if issues.len() == before {
                *checks_passed += 1;
            }
        }
        Ok(fvr) => {
            issues.push(PreflightIssue {
                code: "ITMS-90035".into(),
                severity: "error".into(),
                message: format!(
                    "embedded framework '{fw_disp}' has invalid code signature ({fvr:?})"
                ),
            });
        }
        Err(e) => {
            issues.push(PreflightIssue {
                code: "ITMS-90035".into(),
                severity: "error".into(),
                message: format!("embedded framework '{fw_disp}' lacks valid code signature: {e}"),
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_appex_signing(
    appex_dir: &Path,
    ext_name: &str,
    ext_bundle_id: &str,
    main_team_id: &str,
    is_macos_bundle: bool,
    method: ExportMethod,
    resolved_ext_bin: Option<&Path>,
    checks_passed: &mut usize,
    issues: &mut Vec<PreflightIssue>,
) {
    let is_app_store = method == ExportMethod::AppStore;
    let ext_profile = if is_macos_bundle {
        appex_dir.join("Contents").join("embedded.provisionprofile")
    } else {
        appex_dir.join("embedded.mobileprovision")
    };
    match verify_signature_pure(appex_dir) {
        Ok(ext_vr) if ext_vr.valid => {
            *checks_passed += 1;
            let ext_ent = read_archived_entitlements(appex_dir);
            let ext_multi_gta = resolved_ext_bin
                .and_then(|eb| extract_macho_superblob_metadata(eb).ok().flatten())
                .is_some_and(|m| m.any_get_task_allow);
            if device_signing_applies(is_macos_bundle, method, resolved_ext_bin) {
                push_device_signing_issues(
                    &format!("appex '{ext_name}': "),
                    ext_vr.adhoc,
                    &ext_ent,
                    ext_profile.is_file(),
                    checks_passed,
                    issues,
                );
            } else if is_app_store && ext_vr.adhoc {
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "error".into(),
                    message: format!(
                        "appex '{ext_name}': {ADHOC_SIGNATURE_PHRASE}: App Store extensions must be signed with an Apple Distribution certificate"
                    ),
                });
            }
            if is_app_store && !ext_vr.adhoc && !ext_vr.apple_chain_trusted {
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "error".into(),
                    message: format!(
                        "appex '{ext_name}' signature is structurally valid but the signing certificate does not chain to an Apple root CA or is outside its validity period: {}",
                        ext_vr.apple_chain_error.as_deref().unwrap_or("unknown reason")
                    ),
                });
            }
            let mut ext_team = ext_vr.team_id.trim().to_string();
            if ext_team.is_empty()
                && let Some(tid) = ext_ent
                    .get("com.apple.developer.team-identifier")
                    .and_then(|v| v.as_string())
            {
                ext_team = tid.trim().to_string();
            }
            if !main_team_id.is_empty() && ext_team != main_team_id {
                issues.push(PreflightIssue {
                    code: "ITMS-90347".into(),
                    severity: "error".into(),
                    message: format!(
                        "appex '{ext_name}' TeamIdentifier '{ext_team}' does not match host app TeamIdentifier '{main_team_id}'"
                    ),
                });
            }
            let effective_ext_team = if !ext_team.is_empty() {
                ext_team.as_str()
            } else {
                main_team_id
            };
            check_signature_profile_and_entitlements_consistency(
                &format!("appex '{ext_name}': "),
                ext_bundle_id,
                effective_ext_team,
                is_macos_bundle,
                ext_vr.adhoc,
                &ext_vr.slice_signer_cert_sha256s,
                &ext_ent,
                &ext_profile,
                checks_passed,
                issues,
            );
            if ext_profile.is_file() {
                if let Some(exp_err) = check_provisioning_profile_expired(&ext_profile) {
                    issues.push(PreflightIssue {
                        code: "ITMS-90165".into(),
                        severity: "error".into(),
                        message: format!("appex '{ext_name}': {exp_err}"),
                    });
                } else {
                    *checks_passed += 1;
                }
                if is_app_store {
                    check_profile_is_app_store_distribution(
                        &format!("appex '{ext_name}': "),
                        &ext_profile,
                        checks_passed,
                        issues,
                    );
                }
            }
            if is_app_store {
                let ext_gta = ext_multi_gta
                    || ext_ent
                        .get("get-task-allow")
                        .or_else(|| ext_ent.get("com.apple.security.get-task-allow"))
                        .and_then(|v| v.as_boolean())
                        .unwrap_or(false);
                if ext_gta {
                    issues.push(PreflightIssue {
                        code: "ITMS-90046".into(),
                        severity: "error".into(),
                        message: format!(
                            "appex '{ext_name}' must not enable `get-task-allow = true` for App Store submission"
                        ),
                    });
                }
            }
        }
        Ok(ext_vr) => {
            issues.push(PreflightIssue {
                code: "ITMS-90035".into(),
                severity: "error".into(),
                message: format!("appex '{ext_name}' has invalid code signature ({ext_vr:?})"),
            });
        }
        Err(e) => {
            let err_msg = e.to_string();
            let sim_dev_warning = method == ExportMethod::Development
                && !is_macos_bundle
                && is_pure_simulator_macho(resolved_ext_bin)
                && is_simulator_linker_seal_omission(&err_msg);
            if sim_dev_warning {
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "warning".into(),
                    message: format!(
                        "appex '{ext_name}' simulator bundle uses ad-hoc/linker signature without Info.plist/CodeResources seal (expected for xcodebuild CODE_SIGNING_ALLOWED=NO simulator builds): {err_msg}"
                    ),
                });
            } else {
                issues.push(PreflightIssue {
                    code: "ITMS-90035".into(),
                    severity: "error".into(),
                    message: format!("appex '{ext_name}' signature verification failed: {err_msg}"),
                });
            }
        }
    }
}

pub(crate) fn check_provisioning_profile_expired(prov_path: &Path) -> Option<String> {
    let raw = match fs::read(prov_path) {
        Ok(b) => b,
        Err(e) => {
            return Some(format!(
                "unreadable embedded provisioning profile '{}': {e}",
                prov_path.file_name().unwrap_or_default().to_string_lossy()
            ));
        }
    };
    let dict = match extract_cms_plist(&raw) {
        Ok(d) => d,
        Err(e) => {
            return Some(format!(
                "malformed embedded provisioning profile '{}': {e}",
                prov_path.file_name().unwrap_or_default().to_string_lossy()
            ));
        }
    };
    let exp_date = dict.get("ExpirationDate")?.as_date()?;
    let exp_sys: std::time::SystemTime = exp_date.into();
    if exp_sys < std::time::SystemTime::now() {
        Some(format!(
            "embedded provisioning profile '{}' has expired",
            prov_path.file_name().unwrap_or_default().to_string_lossy()
        ))
    } else {
        None
    }
}

/// Strict verification that every `0xfade7171` (`CSSLOT_ENTITLEMENTS`) and `0xfade7172`
/// (`CSSLOT_DER_ENTITLEMENTS`) blob across all slices of a signed Mach-O parses cleanly
/// and agrees on `get-task-allow` (so malformed XML/bplist/ASN.1 DER fails closed!).
pub(crate) fn verify_macho_entitlements_blobs_strict(path: &Path) -> Result<()> {
    let mut f = fs::File::open(path)?;
    let file_len = f.metadata()?.len();
    if file_len < 28 {
        bail!("Mach-O shorter than 28-byte header");
    }
    let mut hdr0 = [0u8; 8];
    f.read_exact(&mut hdr0)?;
    let magic_be = u32::from_be_bytes([hdr0[0], hdr0[1], hdr0[2], hdr0[3]]);
    let mut slices: Vec<(u64, u64)> = Vec::new();
    match magic_be {
        0xFEED_FACE | 0xCEFA_EDFE | 0xFEED_FACF | 0xCFFA_EDFE => {
            slices.push((0, file_len));
        }
        0xCAFE_BABE | 0xBEBA_FECA => {
            let be = magic_be == 0xCAFE_BABE;
            let nfat = if be {
                u32::from_be_bytes([hdr0[4], hdr0[5], hdr0[6], hdr0[7]])
            } else {
                u32::from_le_bytes([hdr0[4], hdr0[5], hdr0[6], hdr0[7]])
            } as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid FAT nfat_arch {nfat}");
            }
            let hdr_end = 8u64.saturating_add((nfat as u64) * 20);
            if hdr_end > file_len {
                bail!("truncated FAT32 header table");
            }
            let mut tbl = vec![0u8; nfat * 20];
            f.read_exact(&mut tbl)?;
            for i in 0..nfat {
                let off = if be {
                    u32::from_be_bytes(tbl[i * 20 + 8..i * 20 + 12].try_into().unwrap()) as u64
                } else {
                    u32::from_le_bytes(tbl[i * 20 + 8..i * 20 + 12].try_into().unwrap()) as u64
                };
                let sz = if be {
                    u32::from_be_bytes(tbl[i * 20 + 12..i * 20 + 16].try_into().unwrap()) as u64
                } else {
                    u32::from_le_bytes(tbl[i * 20 + 12..i * 20 + 16].try_into().unwrap()) as u64
                };
                let slice_end = off
                    .checked_add(sz)
                    .ok_or_else(|| anyhow::anyhow!("FAT slice {i} offset+size overflow"))?;
                if sz < 28 || off < hdr_end || slice_end > file_len {
                    bail!(
                        "FAT slice {i} range {off}..{slice_end} out of bounds for {file_len}-byte file"
                    );
                }
                slices.push((off, sz));
            }
        }
        0xCAFE_BABF | 0xBFBA_FECA => {
            let be = magic_be == 0xCAFE_BABF;
            let nfat = if be {
                u32::from_be_bytes([hdr0[4], hdr0[5], hdr0[6], hdr0[7]])
            } else {
                u32::from_le_bytes([hdr0[4], hdr0[5], hdr0[6], hdr0[7]])
            } as usize;
            if nfat == 0 || nfat > 64 {
                bail!("invalid FAT64 nfat_arch {nfat}");
            }
            let hdr_end = 8u64.saturating_add((nfat as u64) * 32);
            if hdr_end > file_len {
                bail!("truncated FAT64 header table");
            }
            let mut tbl = vec![0u8; nfat * 32];
            f.read_exact(&mut tbl)?;
            for i in 0..nfat {
                let off = if be {
                    u64::from_be_bytes(tbl[i * 32 + 8..i * 32 + 16].try_into().unwrap())
                } else {
                    u64::from_le_bytes(tbl[i * 32 + 8..i * 32 + 16].try_into().unwrap())
                };
                let sz = if be {
                    u64::from_be_bytes(tbl[i * 32 + 16..i * 32 + 24].try_into().unwrap())
                } else {
                    u64::from_le_bytes(tbl[i * 32 + 16..i * 32 + 24].try_into().unwrap())
                };
                let slice_end = off
                    .checked_add(sz)
                    .ok_or_else(|| anyhow::anyhow!("FAT64 slice {i} offset+size overflow"))?;
                if sz < 28 || off < hdr_end || slice_end > file_len {
                    bail!(
                        "FAT64 slice {i} range {off}..{slice_end} out of bounds for {file_len}-byte file"
                    );
                }
                slices.push((off, sz));
            }
        }
        other => bail!("unrecognized Mach-O magic {other:#x}"),
    }

    for (slice_off, slice_sz) in slices {
        f.seek(SeekFrom::Start(slice_off))?;
        let mut shdr = [0u8; 32];
        f.read_exact(&mut shdr[..28])?;
        let sm = u32::from_be_bytes([shdr[0], shdr[1], shdr[2], shdr[3]]);
        let (is_64, be) = match sm {
            0xFEED_FACF => (true, true),
            0xCFFA_EDFE => (true, false),
            0xFEED_FACE => (false, true),
            0xCEFA_EDFE => (false, false),
            other => bail!("invalid slice magic {other:#x}"),
        };
        let hdr_sz = if is_64 {
            f.read_exact(&mut shdr[28..32])?;
            32u64
        } else {
            28u64
        };
        let rd32 = |b: &[u8], o: usize| -> u32 {
            let arr: [u8; 4] = b[o..o + 4].try_into().unwrap();
            if be {
                u32::from_be_bytes(arr)
            } else {
                u32::from_le_bytes(arr)
            }
        };
        let ncmds = rd32(&shdr, 16) as usize;
        let sizeofcmds = rd32(&shdr, 20) as usize;
        if sizeofcmds > 16 * 1024 * 1024
            || hdr_sz
                .checked_add(sizeofcmds as u64)
                .is_none_or(|e| e > slice_sz)
        {
            bail!("invalid sizeofcmds {sizeofcmds}");
        }
        let mut cmds = vec![0u8; sizeofcmds];
        f.read_exact(&mut cmds)?;
        let mut off = 0usize;
        let mut cs_loc: Option<(u64, u64)> = None;
        for _ in 0..ncmds {
            if off.checked_add(8).is_none_or(|e| e > cmds.len()) {
                bail!("truncated load command");
            }
            let cmd = rd32(&cmds, off);
            let cmdsize = rd32(&cmds, off + 4) as usize;
            let cmd_end = off
                .checked_add(cmdsize)
                .ok_or_else(|| anyhow::anyhow!("load command size overflow"))?;
            if cmdsize < 8 || cmd_end > cmds.len() {
                bail!("invalid load command size {cmdsize}");
            }
            if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
                cs_loc = Some((rd32(&cmds, off + 8) as u64, rd32(&cmds, off + 12) as u64));
                break;
            }
            off = cmd_end;
        }
        let Some((cs_off, cs_sz)) = cs_loc else {
            continue;
        };
        if cs_sz == 0 {
            continue;
        }
        if !(12..=64 * 1024 * 1024).contains(&cs_sz)
            || cs_off.checked_add(cs_sz).is_none_or(|e| e > slice_sz)
        {
            bail!("invalid LC_CODE_SIGNATURE range");
        }
        let abs_cs_off = slice_off
            .checked_add(cs_off)
            .ok_or_else(|| anyhow::anyhow!("LC_CODE_SIGNATURE file offset overflow"))?;
        if abs_cs_off.checked_add(cs_sz).is_none_or(|e| e > file_len) {
            bail!("LC_CODE_SIGNATURE exceeds Mach-O file bounds");
        }
        f.seek(SeekFrom::Start(abs_cs_off))?;
        let mut sb = vec![0u8; cs_sz as usize];
        f.read_exact(&mut sb)?;
        let sb_magic = u32::from_be_bytes([sb[0], sb[1], sb[2], sb[3]]);
        if sb_magic != CSMAGIC_EMBEDDED_SIGNATURE {
            bail!("invalid CS_SuperBlob magic {sb_magic:#x}");
        }
        let decl_len = (u32::from_be_bytes([sb[4], sb[5], sb[6], sb[7]]) as usize).min(sb.len());
        let count = u32::from_be_bytes([sb[8], sb[9], sb[10], sb[11]]) as usize;
        if decl_len < 12 || count > 256 || 12 + count * 8 > decl_len {
            bail!("malformed CS_SuperBlob index");
        }
        let mut xml_ent_dict: Option<plist::Dictionary> = None;
        let mut der_ent_dict: Option<plist::Dictionary> = None;
        for idx in 0..count {
            let ioff = 12 + idx * 8;
            let stype = u32::from_be_bytes(sb[ioff..ioff + 4].try_into().unwrap());
            let soff = u32::from_be_bytes(sb[ioff + 4..ioff + 8].try_into().unwrap()) as usize;
            if soff.checked_add(8).is_none_or(|e| e > decl_len) {
                bail!("CS_Blob header out of bounds");
            }
            let bmagic = u32::from_be_bytes(sb[soff..soff + 4].try_into().unwrap());
            let slen = u32::from_be_bytes(sb[soff + 4..soff + 8].try_into().unwrap()) as usize;
            let bend = soff
                .checked_add(slen)
                .ok_or_else(|| anyhow::anyhow!("CS_Blob length overflow"))?;
            if slen < 8 || bend > decl_len {
                bail!("CS_Blob payload out of bounds");
            }
            if stype == CSSLOT_ENTITLEMENTS || bmagic == CSMAGIC_EMBEDDED_ENTITLEMENTS {
                if bmagic != CSMAGIC_EMBEDDED_ENTITLEMENTS {
                    bail!("invalid CSSLOT_ENTITLEMENTS magic {bmagic:#x}");
                }
                if slen > 8 {
                    let raw_ent = &sb[soff + 8..bend];
                    let trimmed = if raw_ent.starts_with(b"bplist") {
                        raw_ent
                    } else {
                        let end = raw_ent.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);
                        &raw_ent[..end]
                    };
                    if !trimmed.is_empty() {
                        match plist::Value::from_reader(std::io::Cursor::new(trimmed)) {
                            Ok(plist::Value::Dictionary(d)) => xml_ent_dict = Some(d),
                            Ok(_) => bail!("embedded entitlements plist root is not a Dictionary"),
                            Err(e) => bail!("corrupt embedded Mach-O entitlements plist: {e}"),
                        }
                    }
                }
            } else if stype == CSSLOT_DER_ENTITLEMENTS
                || bmagic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
            {
                if bmagic != CSMAGIC_EMBEDDED_DER_ENTITLEMENTS {
                    bail!("invalid CSSLOT_DER_ENTITLEMENTS magic {bmagic:#x}");
                }
                if slen <= 8 {
                    bail!("empty CSSLOT_DER_ENTITLEMENTS (0xfade7172) payload");
                }
                let d = decode_der_entitlements_to_plist(&sb[soff + 8..bend])
                    .map_err(|e| anyhow::anyhow!("corrupt DER entitlements (0xfade7172): {e}"))?;
                der_ent_dict = Some(d);
            }
        }
        if let (Some(xml_d), Some(der_d)) = (&xml_ent_dict, &der_ent_dict) {
            verify_xml_and_der_entitlements_consistency(xml_d, der_d)?;
        }
    }
    Ok(())
}
