//! Pure-Rust Apple code signing, CMS/CodeDirectory generation, Mach-O signature writing,
//! provisioning profile inspection, and offline signature verification.
//!
//! Owns: Mach-O and bundle code signing (`LC_CODE_SIGNATURE`, `CodeDirectory`, `CodeResources`,
//! CMS signatures, entitlements policy, provisioning profile matching, and macOS Keychain fallback).
//! Does not own: App Store Connect API network calls (`xcloom-asc`) or `.ipa`/`.xcarchive`
//! assembly (`xcloom-pack`).
//! Depends on: `xcloom-core`.

pub mod apple_ca;
mod blob;
mod bundle;
pub mod der_cms;
pub mod entitlements_policy;
mod hash;
pub mod keychain_local;
mod macho_sign;
mod material;
pub mod profile;
pub mod sdk;
mod seal;
mod slices;
mod tree;
mod verify;

pub use bundle::{is_signable_macho_file, is_static_ar_archive_file};
pub use entitlements_policy::{
    apply_shared_data_entitlements_policy, drop_macos_only_entitlements,
    is_high_risk_entitlement_key, replace_root_id_prefix, signed_entitlements_for,
    BundleEntitlements, BundleEntitlementsInput, CompiledEntitlements, EntitlementsPolicy,
    HIGH_RISK_ENTITLEMENT_KEYS, SHARED_DATA_ENTITLEMENT_KEYS,
};
pub use keychain_local::{
    classify_codesign_keychain_error, default_local_profile_dirs,
    discover_local_keychain_signing_plan, discover_local_keychain_signing_plan_for_channel,
    enrich_identities_with_public_certs, find_base_bundle_profile_fallback_hint,
    format_dev_suffix_profile_mismatch_error, format_keychain_fallback_notice,
    is_ios_device_identity_common_name, is_keychain_fallback_disabled_by_env,
    is_macos_default_keychain_locked, load_profiles_with_paths, match_local_keychain_signing,
    match_local_keychain_signing_with_channel, parse_security_find_identity_all_output,
    parse_security_find_identity_output, prepare_macos_codesign_bundle_plans,
    probe_macos_keychain_codesigning_identities, probe_macos_keychain_dev_identities,
    read_bundle_embedded_entitlements, run_codesign_bounded, sign_app_tree_with_macos_codesign,
    sign_app_tree_with_macos_codesign_with_extensions, sign_codesign_bundle_plans,
    sign_macho_file_with_macos_codesign, CodesignBundlePlan, CodesignPlanRequest,
    DiscoveredProfile, LocalKeychainIdentity, LocalKeychainMatch, LocalKeychainSigningPlan,
    DEFAULT_CODESIGN_TIMEOUT, DEFAULT_SECURITY_TIMEOUT,
};
pub use macho_sign::{
    sign_macho_bytes, sign_macho_bytes_with_settings, sign_macho_file, sign_macho_file_pure,
    sign_macho_file_with_settings,
};
pub use material::{
    PureSignOptions, ResolvedSigning, SignSettings, SignatureVerifyReport, SigningMaterial,
    SigningNeeds, CS_RUNTIME,
};
pub use profile::{
    bundle_id_pattern_matches, collect_entitlements_subset_violations, entitlement_narrowing_notes,
    entitlement_pattern_allows, entitlement_value_allowed, entitlement_violations,
    expand_app_identifier_prefix, expand_entitlements_app_identifier_prefix,
    is_macos_local_entitlement_key, profile_app_id_matches,
    profile_matches_cert_and_bundle_checked, resolve_entitlements_intersected_with_profile,
    select_best_profile, strip_raw_wildcard_entitlements, ungranted_entitlements,
    validate_entitlements_subset, ProfileChannel, ProfileSelectionCriteria,
    ProvisioningProfileMeta,
};
pub use slices::{has_real_code_signature, read_embedded_entitlements};
pub use tree::{
    code_items, code_items_with_policy, load_entitlements_plist_file, resign_app_tree_pure,
    resolve_code_item, sign_app_tree_preserving_entitlements, sign_app_tree_pure,
    sign_app_tree_with_policy, sign_app_tree_with_settings, sign_single_item_pure,
    sign_single_item_reusing_code_resources_pure, sign_single_item_with_settings,
    write_entitlements_plist_file, NestedFrameworkResourceBundlePolicy, TreeSignReport,
};
pub use verify::{verify_error_kind, verify_signature_pure, VerifyError, VerifyErrorKind};

#[cfg(test)]
mod tests;
