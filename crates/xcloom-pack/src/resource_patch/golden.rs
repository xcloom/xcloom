//! Deterministic producer-generated golden fixture suite for `manifest.json` and the C-1
//! non-hot-reloadable classifier (`XCL-REL-046`).
//!
//! All expected outcomes are written explicitly by hand (never computed by calling the classifier
//! under test) and verified byte-for-byte against the committed fixture
//! `crates/xcloom-pack/tests/fixtures/resource_patch_golden.json` so Rust and `B3`'s Swift
//! `XCLoomResourceRouter` Codable decoder cannot drift.

use crate::resource_patch::allowlist::{
    HotResourceTarget, NonHotReloadableReason, ResourceChangeInput, ResourceHotDecision,
};
use crate::resource_patch::types::{
    LocalizedPatchScope, LocalizedTableFormat, ResourceEntryKind, ResourcePatchEntry,
    ResourcePatchErrorKind, ResourcePatchManifest, ResourceTombstone,
    ALL_RESOURCE_PATCH_ERROR_KINDS, MAX_LOCALIZED_KEY_BYTES, MAX_RESOURCE_PATCH_ENTRIES,
    MAX_RESOURCE_PATCH_FILES, MAX_RESOURCE_PATCH_FILE_BYTES, MAX_RESOURCE_PATCH_LAYERS,
    MAX_RESOURCE_PATCH_MANIFEST_BYTES, MAX_RESOURCE_PATCH_TOMBSTONES, MAX_RESOURCE_STACK_BYTES,
    RESOURCE_PATCH_SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Canonical baseline UUID used in golden fixtures (`8-4-4-4-12` uppercase ASCII hex).
pub const GOLDEN_BASELINE_CODE_UUID: &str = "11111111-2222-3333-4444-AABBCCDDEEFF";

/// Shared C-1 wire constants exported to Swift so cross-language parity checks catch drift.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenResourcePatchConstants {
    pub schema_version: u32,
    pub max_manifest_bytes: usize,
    pub max_entries: usize,
    pub max_tombstones: usize,
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_localized_key_bytes: usize,
    pub max_layers: usize,
    pub max_stack_bytes: u64,
}

/// Golden wire JSON decode + validation test case (covers both valid and negative fixtures).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenResourceManifestCase {
    pub name: String,
    pub raw_json: String,
    pub expect_valid: bool,
    /// Exact expected validation error kind for negative fixtures (enforces non-vacuity across
    /// Rust and Swift decoders).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_error: Option<ResourcePatchErrorKind>,
}

/// Golden allowlist classification test case (expected outcome hardcoded independently).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldenAllowlistCase {
    pub name: String,
    pub input: ResourceChangeInput,
    pub expected: ResourceHotDecision,
}

/// Complete cross-language golden suite generated straight from the canonical Rust producer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePatchGoldenSuite {
    pub constants: GoldenResourcePatchConstants,
    pub error_kinds: Vec<ResourcePatchErrorKind>,
    pub manifests: Vec<GoldenResourceManifestCase>,
    pub allowlist: Vec<GoldenAllowlistCase>,
}

fn digest_of(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn valid_multi_bundle_manifest() -> ResourcePatchManifest {
    let mut bundle_cars = BTreeMap::new();
    bundle_cars.insert(
        "refereekit.RefereeKit.resources".to_string(),
        "bundles/refereekit/Assets.car".to_string(),
    );

    let mut file_sha256 = BTreeMap::new();
    file_sha256.insert("Assets.car".to_string(), digest_of('a'));
    file_sha256.insert("Info.plist".to_string(), digest_of('1'));
    file_sha256.insert("bundles/refereekit/Assets.car".to_string(), digest_of('b'));
    file_sha256.insert("bundles/refereekit/Info.plist".to_string(), digest_of('2'));
    file_sha256.insert("en.lproj/Localizable.strings".to_string(), digest_of('c'));
    file_sha256.insert(
        "zh-Hans.lproj/Localizable.stringsdict".to_string(),
        digest_of('d'),
    );

    let mut file_sizes = BTreeMap::new();
    file_sizes.insert("Assets.car".to_string(), 4096);
    file_sizes.insert("Info.plist".to_string(), 320);
    file_sizes.insert("bundles/refereekit/Assets.car".to_string(), 2048);
    file_sizes.insert("bundles/refereekit/Info.plist".to_string(), 320);
    file_sizes.insert("en.lproj/Localizable.strings".to_string(), 128);
    file_sizes.insert("zh-Hans.lproj/Localizable.stringsdict".to_string(), 512);

    ResourcePatchManifest {
        schema_version: RESOURCE_PATCH_SCHEMA_VERSION,
        generation: 2,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID.to_string(),
        updated: vec![
            ResourcePatchEntry {
                source_bundle_id: "dev.xcloom.app".to_string(),
                compiled_name: "HeroIcon".to_string(),
                kind: ResourceEntryKind::ImageAsset,
                artifact_rel_path: "Assets.car".to_string(),
            },
            ResourcePatchEntry {
                source_bundle_id: "dev.xcloom.app".to_string(),
                compiled_name: "BrandBg".to_string(),
                kind: ResourceEntryKind::ColorAsset,
                artifact_rel_path: "Assets.car".to_string(),
            },
            ResourcePatchEntry {
                source_bundle_id: "refereekit.RefereeKit.resources".to_string(),
                compiled_name: "SpmBadge".to_string(),
                kind: ResourceEntryKind::ImageAsset,
                artifact_rel_path: "bundles/refereekit/Assets.car".to_string(),
            },
            ResourcePatchEntry {
                source_bundle_id: "dev.xcloom.app".to_string(),
                compiled_name: "Hello\nhttps://xcloom.dev/welcome".to_string(),
                kind: ResourceEntryKind::LocalizedStrings {
                    locale: "en".to_string(),
                    table: "Localizable".to_string(),
                    format: LocalizedTableFormat::Strings,
                    scope: LocalizedPatchScope::Key,
                },
                artifact_rel_path: "en.lproj/Localizable.strings".to_string(),
            },
            ResourcePatchEntry {
                source_bundle_id: "dev.xcloom.app".to_string(),
                compiled_name: "items_count".to_string(),
                kind: ResourceEntryKind::LocalizedStrings {
                    locale: "zh-Hans".to_string(),
                    table: "Localizable".to_string(),
                    format: LocalizedTableFormat::Stringsdict,
                    scope: LocalizedPatchScope::Key,
                },
                artifact_rel_path: "zh-Hans.lproj/Localizable.stringsdict".to_string(),
            },
        ],
        deleted: vec![ResourceTombstone {
            source_bundle_id: "dev.xcloom.app".to_string(),
            compiled_name: "removable_tip".to_string(),
            kind: ResourceEntryKind::LocalizedStrings {
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                format: LocalizedTableFormat::Strings,
                scope: LocalizedPatchScope::Key,
            },
        }],
        patch_car_rel_path: Some("Assets.car".to_string()),
        bundle_patch_car_rel_paths: bundle_cars,
        lproj_rel_paths: vec![
            "en.lproj/Localizable.strings".to_string(),
            "zh-Hans.lproj/Localizable.stringsdict".to_string(),
        ],
        bundle_info_plist_rel_paths: vec![
            "Info.plist".to_string(),
            "bundles/refereekit/Info.plist".to_string(),
        ],
        file_sha256,
        file_sizes,
    }
}

fn valid_manifest_case(name: &str, m: &ResourcePatchManifest) -> GoldenResourceManifestCase {
    let raw_json = serde_json::to_string_pretty(m).expect("serialize golden manifest");
    GoldenResourceManifestCase {
        name: name.to_string(),
        raw_json,
        expect_valid: true,
        expected_error: None,
    }
}

fn invalid_manifest_case(
    name: &str,
    m: &ResourcePatchManifest,
    expected_error: ResourcePatchErrorKind,
) -> GoldenResourceManifestCase {
    let raw_json = serde_json::to_string_pretty(m).expect("serialize golden manifest");
    GoldenResourceManifestCase {
        name: name.to_string(),
        raw_json,
        expect_valid: false,
        expected_error: Some(expected_error),
    }
}

fn input(rel_path: &str) -> ResourceChangeInput {
    ResourceChangeInput {
        rel_path: rel_path.to_string(),
        source_bundle_id: "dev.xcloom.app".to_string(),
        compiled_name_override: None,
        is_app_extension_target: false,
        global_accent_color_name: None,
        widget_background_color_name: None,
        app_icon_name: None,
        launch_storyboard_name: None,
        launch_image_name: None,
        launch_color_name: None,
        companion_strings_tables: Vec::new(),
        baseline_locales: None,
        xcstrings_locales: None,
        string_catalog_generate_symbols: false,
        touches_source_language: None,
        is_deletion: false,
    }
}

fn hot_case(
    name: &str,
    inp: ResourceChangeInput,
    target: HotResourceTarget,
) -> GoldenAllowlistCase {
    let source_bundle_id = inp.source_bundle_id.clone();
    let is_deletion = inp.is_deletion;
    GoldenAllowlistCase {
        name: name.to_string(),
        input: inp,
        expected: ResourceHotDecision::HotReloadable {
            source_bundle_id,
            target,
            is_deletion,
        },
    }
}

fn blocked_case(
    name: &str,
    inp: ResourceChangeInput,
    reason: NonHotReloadableReason,
) -> GoldenAllowlistCase {
    GoldenAllowlistCase {
        name: name.to_string(),
        input: inp,
        expected: ResourceHotDecision::RequiresFullRebuild {
            reason,
            detail: String::new(),
        },
    }
}

/// Build the deterministic golden vector suite with independently hardcoded expectations.
pub fn build_resource_patch_golden_suite() -> ResourcePatchGoldenSuite {
    let valid_full = valid_multi_bundle_manifest();

    let tombstone_only = ResourcePatchManifest {
        schema_version: RESOURCE_PATCH_SCHEMA_VERSION,
        generation: 3,
        baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID.to_string(),
        updated: Vec::new(),
        deleted: vec![ResourceTombstone {
            source_bundle_id: "dev.xcloom.app".to_string(),
            compiled_name: "HeroIcon".to_string(),
            kind: ResourceEntryKind::ImageAsset,
        }],
        patch_car_rel_path: None,
        bundle_patch_car_rel_paths: BTreeMap::new(),
        lproj_rel_paths: Vec::new(),
        bundle_info_plist_rel_paths: Vec::new(),
        file_sha256: BTreeMap::new(),
        file_sizes: BTreeMap::new(),
    };

    let mut bad_schema = valid_full.clone();
    bad_schema.schema_version = 99;

    let mut bad_gen_zero = valid_full.clone();
    bad_gen_zero.generation = 0;

    let mut bad_uuid = valid_full.clone();
    bad_uuid.baseline_code_uuid = "11111111-2222-3333-4444-aabbccddeeff".to_string();

    let mut bad_traversal = valid_full.clone();
    bad_traversal.patch_car_rel_path = Some("../escape/Assets.car".to_string());
    bad_traversal
        .file_sha256
        .insert("../escape/Assets.car".to_string(), digest_of('e'));
    bad_traversal
        .file_sizes
        .insert("../escape/Assets.car".to_string(), 64);

    let mut bad_uppercase_sha = valid_full.clone();
    bad_uppercase_sha
        .file_sha256
        .insert("Assets.car".to_string(), digest_of('A'));

    let mut bad_missing_digest = valid_full.clone();
    bad_missing_digest.file_sha256.remove("Assets.car");

    let mut bad_missing_size = valid_full.clone();
    bad_missing_size.file_sizes.remove("Assets.car");

    let mut bad_dup_updated = valid_full.clone();
    bad_dup_updated.updated.push(valid_full.updated[0].clone());

    let mut bad_dup_deleted = valid_full.clone();
    bad_dup_deleted.deleted.push(valid_full.deleted[0].clone());

    let mut bad_conflict_key = valid_full.clone();
    bad_conflict_key.deleted.push(ResourceTombstone {
        source_bundle_id: "dev.xcloom.app".to_string(),
        compiled_name: "HeroIcon".to_string(),
        kind: ResourceEntryKind::ImageAsset,
    });

    let mut bad_bundle_id = valid_full.clone();
    bad_bundle_id.updated[0].source_bundle_id = "bad/../bundle".to_string();

    let mut bad_asset_traversal = valid_full.clone();
    bad_asset_traversal.updated[0].compiled_name = "../EscapeIcon".to_string();

    let mut bad_lproj_mismatch = valid_full.clone();
    bad_lproj_mismatch.updated[3].artifact_rel_path =
        "zh-Hans.lproj/Localizable.stringsdict".to_string();

    let mut bad_unregistered_car = valid_full.clone();
    // Host entry (`dev.xcloom.app`, NOT in `bundle_patch_car_rel_paths`) points at a secondary
    // bundle's registered `.car` (`bundles/refereekit/Assets.car`), passing all digest/referenced
    // checks and exercising the exact unregistered-`.car` branch.
    bad_unregistered_car.updated[0].artifact_rel_path = "bundles/refereekit/Assets.car".to_string();

    let mut bad_cross_bundle_car = valid_full.clone();
    // SPM bundle entry pointing at Host `Assets.car` instead of its own `bundles/refereekit/Assets.car`.
    bad_cross_bundle_car.updated[2].artifact_rel_path = "Assets.car".to_string();

    let mut bad_unreferenced_file = valid_full.clone();
    bad_unreferenced_file
        .file_sha256
        .insert("orphan.bin".to_string(), digest_of('e'));
    bad_unreferenced_file
        .file_sizes
        .insert("orphan.bin".to_string(), 16);

    let mut bad_apfs_collision = valid_full.clone();
    bad_apfs_collision
        .lproj_rel_paths
        .push("EN.lproj/Localizable.strings".to_string());
    bad_apfs_collision
        .file_sha256
        .insert("EN.lproj/Localizable.strings".to_string(), digest_of('9'));
    bad_apfs_collision
        .file_sizes
        .insert("EN.lproj/Localizable.strings".to_string(), 64);

    let mut bad_oversize_file = valid_full.clone();
    bad_oversize_file
        .file_sizes
        .insert("Assets.car".to_string(), MAX_RESOURCE_PATCH_FILE_BYTES + 1);

    let valid_table_scope = {
        let mut sha = BTreeMap::new();
        sha.insert(
            "es-419.lproj/Localizable.strings".to_string(),
            digest_of('7'),
        );
        sha.insert("Info.plist".to_string(), digest_of('8'));
        let mut sizes = BTreeMap::new();
        sizes.insert("es-419.lproj/Localizable.strings".to_string(), 96);
        sizes.insert("Info.plist".to_string(), 320);
        ResourcePatchManifest {
            schema_version: RESOURCE_PATCH_SCHEMA_VERSION,
            generation: 4,
            baseline_code_uuid: GOLDEN_BASELINE_CODE_UUID.to_string(),
            updated: vec![ResourcePatchEntry {
                source_bundle_id: "dev.xcloom.app".to_string(),
                compiled_name: "Localizable".to_string(),
                kind: ResourceEntryKind::LocalizedStrings {
                    locale: "es-419".to_string(),
                    table: "Localizable".to_string(),
                    format: LocalizedTableFormat::Strings,
                    scope: LocalizedPatchScope::Table,
                },
                artifact_rel_path: "es-419.lproj/Localizable.strings".to_string(),
            }],
            deleted: vec![ResourceTombstone {
                source_bundle_id: "dev.xcloom.app".to_string(),
                compiled_name: "Other".to_string(),
                kind: ResourceEntryKind::LocalizedStrings {
                    locale: "en".to_string(),
                    table: "Other".to_string(),
                    format: LocalizedTableFormat::Strings,
                    scope: LocalizedPatchScope::Table,
                },
            }],
            patch_car_rel_path: None,
            bundle_patch_car_rel_paths: BTreeMap::new(),
            lproj_rel_paths: vec!["es-419.lproj/Localizable.strings".to_string()],
            bundle_info_plist_rel_paths: vec!["Info.plist".to_string()],
            file_sha256: sha,
            file_sizes: sizes,
        }
    };

    let mut bad_table_name_mismatch = valid_table_scope.clone();
    bad_table_name_mismatch.updated[0].compiled_name = "WrongTableName".to_string();

    let mut bad_table_dup = valid_table_scope.clone();
    bad_table_dup
        .updated
        .push(valid_table_scope.updated[0].clone());

    let mut bad_table_conflict = valid_table_scope.clone();
    bad_table_conflict.deleted.push(ResourceTombstone {
        source_bundle_id: "dev.xcloom.app".to_string(),
        compiled_name: "Localizable".to_string(),
        kind: ResourceEntryKind::LocalizedStrings {
            locale: "es-419".to_string(),
            table: "Localizable".to_string(),
            format: LocalizedTableFormat::Strings,
            scope: LocalizedPatchScope::Table,
        },
    });

    let manifests = vec![
        valid_manifest_case("valid_multi_bundle_with_tombstone", &valid_full),
        valid_manifest_case("valid_tombstone_only_generation", &tombstone_only),
        valid_manifest_case("valid_table_scope_and_tombstone", &valid_table_scope),
        invalid_manifest_case(
            "reject_table_scope_compiled_name_mismatch",
            &bad_table_name_mismatch,
            ResourcePatchErrorKind::InvalidSchema,
        ),
        invalid_manifest_case(
            "reject_table_scope_duplicate_key",
            &bad_table_dup,
            ResourcePatchErrorKind::DuplicateKey,
        ),
        invalid_manifest_case(
            "reject_table_scope_conflicting_updated_and_deleted",
            &bad_table_conflict,
            ResourcePatchErrorKind::ConflictingUpdatedAndDeletedKey,
        ),
        invalid_manifest_case(
            "reject_unsupported_schema_version",
            &bad_schema,
            ResourcePatchErrorKind::UnsupportedSchemaVersion,
        ),
        invalid_manifest_case(
            "reject_generation_zero",
            &bad_gen_zero,
            ResourcePatchErrorKind::InvalidGeneration,
        ),
        invalid_manifest_case(
            "reject_lowercase_baseline_code_uuid",
            &bad_uuid,
            ResourcePatchErrorKind::InvalidBaselineCodeUuid,
        ),
        invalid_manifest_case(
            "reject_path_traversal_car",
            &bad_traversal,
            ResourcePatchErrorKind::InvalidRelPath,
        ),
        invalid_manifest_case(
            "reject_uppercase_sha256",
            &bad_uppercase_sha,
            ResourcePatchErrorKind::InvalidSha256,
        ),
        invalid_manifest_case(
            "reject_missing_file_digest",
            &bad_missing_digest,
            ResourcePatchErrorKind::MissingFileDigest,
        ),
        invalid_manifest_case(
            "reject_missing_file_size",
            &bad_missing_size,
            ResourcePatchErrorKind::MissingFileSize,
        ),
        invalid_manifest_case(
            "reject_duplicate_updated_key",
            &bad_dup_updated,
            ResourcePatchErrorKind::DuplicateKey,
        ),
        invalid_manifest_case(
            "reject_duplicate_deleted_key",
            &bad_dup_deleted,
            ResourcePatchErrorKind::DuplicateKey,
        ),
        invalid_manifest_case(
            "reject_same_key_updated_and_deleted",
            &bad_conflict_key,
            ResourcePatchErrorKind::ConflictingUpdatedAndDeletedKey,
        ),
        invalid_manifest_case(
            "reject_invalid_source_bundle_id",
            &bad_bundle_id,
            ResourcePatchErrorKind::InvalidSourceBundleId,
        ),
        invalid_manifest_case(
            "reject_asset_compiled_name_traversal",
            &bad_asset_traversal,
            ResourcePatchErrorKind::InvalidCompiledName,
        ),
        invalid_manifest_case(
            "reject_lproj_locale_table_mismatch",
            &bad_lproj_mismatch,
            ResourcePatchErrorKind::LprojArtifactMismatch,
        ),
        invalid_manifest_case(
            "reject_unregistered_car_reference",
            &bad_unregistered_car,
            ResourcePatchErrorKind::UnregisteredCarArtifact,
        ),
        invalid_manifest_case(
            "reject_cross_bundle_car_mismatch",
            &bad_cross_bundle_car,
            ResourcePatchErrorKind::CrossBundleCarMismatch,
        ),
        invalid_manifest_case(
            "reject_unreferenced_extra_file_sha256",
            &bad_unreferenced_file,
            ResourcePatchErrorKind::UnreferencedFileDigest,
        ),
        invalid_manifest_case(
            "reject_apfs_case_folded_path_collision",
            &bad_apfs_collision,
            ResourcePatchErrorKind::CaseFoldedPathCollision,
        ),
        invalid_manifest_case(
            "reject_oversize_file_bytes",
            &bad_oversize_file,
            ResourcePatchErrorKind::FileSizeTooLarge,
        ),
    ];

    let default_baseline_locales = Some(vec!["en".to_string(), "zh-Hans".to_string()]);

    let mut allow_en_strings = input("en.lproj/Localizable.strings");
    allow_en_strings.baseline_locales = default_baseline_locales.clone();

    let mut allow_zh_stringsdict = input("zh-Hans.lproj/Localizable.stringsdict");
    allow_zh_stringsdict.baseline_locales = default_baseline_locales.clone();

    let mut xcstrings_sym_source = input("Localizable.xcstrings");
    xcstrings_sym_source.string_catalog_generate_symbols = true;
    xcstrings_sym_source.touches_source_language = Some(true);
    xcstrings_sym_source.baseline_locales = default_baseline_locales.clone();
    xcstrings_sym_source.xcstrings_locales = default_baseline_locales.clone();

    let mut xcstrings_sym_translation_only = input("Localizable.xcstrings");
    xcstrings_sym_translation_only.string_catalog_generate_symbols = true;
    xcstrings_sym_translation_only.touches_source_language = Some(false);
    xcstrings_sym_translation_only.baseline_locales = default_baseline_locales.clone();
    xcstrings_sym_translation_only.xcstrings_locales = default_baseline_locales.clone();

    let mut xcstrings_sym_deleted = input("Localizable.xcstrings");
    xcstrings_sym_deleted.string_catalog_generate_symbols = true;
    xcstrings_sym_deleted.touches_source_language = Some(false);
    xcstrings_sym_deleted.baseline_locales = default_baseline_locales.clone();
    xcstrings_sym_deleted.is_deletion = true;

    let mut xcstrings_new_locale = input("Localizable.xcstrings");
    xcstrings_new_locale.baseline_locales = default_baseline_locales.clone();
    xcstrings_new_locale.xcstrings_locales = Some(vec![
        "en".to_string(),
        "zh-Hans".to_string(),
        "fr".to_string(),
    ]);

    let mut xcstrings_missing_locales = input("Localizable.xcstrings");
    xcstrings_missing_locales.baseline_locales = default_baseline_locales.clone();

    let mut appex_img = input("Assets.xcassets/WidgetHero.imageset/hero.png");
    appex_img.is_app_extension_target = true;

    let mut launch_img = input("Assets.xcassets/SplashLogo.imageset/logo.png");
    launch_img.launch_image_name = Some("SplashLogo".to_string());

    let mut new_locale_lproj = input("fr.lproj/Localizable.strings");
    new_locale_lproj.baseline_locales = default_baseline_locales;

    let mut xcstrings_deleted_no_symbols = input("Localizable.xcstrings");
    xcstrings_deleted_no_symbols.is_deletion = true;
    xcstrings_deleted_no_symbols.baseline_locales = Some(vec!["en".to_string()]);

    let allowlist = vec![
        hot_case(
            "allow_imageset",
            input("Assets.xcassets/HeroIcon.imageset/hero.png"),
            HotResourceTarget::ImageAsset {
                compiled_name: "HeroIcon".to_string(),
            },
        ),
        hot_case(
            "allow_colorset",
            input("Assets.xcassets/BrandBg.colorset/Contents.json"),
            HotResourceTarget::ColorAsset {
                compiled_name: "BrandBg".to_string(),
            },
        ),
        hot_case(
            "allow_lproj_strings",
            allow_en_strings,
            HotResourceTarget::LocalizedTable {
                locale: "en".to_string(),
                table: "Localizable".to_string(),
                format: LocalizedTableFormat::Strings,
            },
        ),
        hot_case(
            "allow_lproj_stringsdict",
            allow_zh_stringsdict,
            HotResourceTarget::LocalizedTable {
                locale: "zh-Hans".to_string(),
                table: "Localizable".to_string(),
                format: LocalizedTableFormat::Stringsdict,
            },
        ),
        hot_case(
            "allow_xcstrings_translation_only_with_symbols",
            xcstrings_sym_translation_only,
            HotResourceTarget::StringCatalog {
                table: "Localizable".to_string(),
            },
        ),
        blocked_case(
            "block_accent_color",
            input("Assets.xcassets/AccentColor.colorset/Contents.json"),
            NonHotReloadableReason::AccentColor,
        ),
        blocked_case(
            "block_app_icon",
            input("Assets.xcassets/AppIcon.appiconset/icon.png"),
            NonHotReloadableReason::AppIcon,
        ),
        blocked_case(
            "block_widget_background",
            input("Assets.xcassets/WidgetBackground.colorset/Contents.json"),
            NonHotReloadableReason::WidgetBackgroundColor,
        ),
        blocked_case(
            "block_launch_screen_storyboard",
            input("Base.lproj/LaunchScreen.storyboard"),
            NonHotReloadableReason::LaunchScreen,
        ),
        blocked_case(
            "block_launch_screen_strings",
            input("en.lproj/LaunchScreen.strings"),
            NonHotReloadableReason::LaunchScreen,
        ),
        blocked_case(
            "block_launch_image_name",
            launch_img,
            NonHotReloadableReason::LaunchScreen,
        ),
        blocked_case(
            "block_xib",
            input("Views/ProfileCard.xib"),
            NonHotReloadableReason::InterfaceBuilder,
        ),
        blocked_case(
            "block_main_storyboard_companion_strings",
            input("en.lproj/Main.strings"),
            NonHotReloadableReason::InterfaceBuilder,
        ),
        blocked_case(
            "block_appex_target",
            appex_img,
            NonHotReloadableReason::AppExtensionResource,
        ),
        blocked_case(
            "block_dataset",
            input("Assets.xcassets/ModelWeights.dataset/weights.bin"),
            NonHotReloadableReason::DataAsset,
        ),
        blocked_case(
            "block_infoplist_strings",
            input("en.lproj/InfoPlist.strings"),
            NonHotReloadableReason::InfoPlistStrings,
        ),
        blocked_case(
            "block_appshortcuts_xcstrings",
            input("AppShortcuts.xcstrings"),
            NonHotReloadableReason::InfoPlistStrings,
        ),
        blocked_case(
            "block_settings_bundle",
            input("Settings.bundle/Root.plist"),
            NonHotReloadableReason::SettingsBundle,
        ),
        blocked_case(
            "block_xcstrings_source_lang_with_symbols",
            xcstrings_sym_source,
            NonHotReloadableReason::StringCatalogSourceLanguageSymbols,
        ),
        blocked_case(
            "block_xcstrings_delete_with_symbols",
            xcstrings_sym_deleted,
            NonHotReloadableReason::StringCatalogSourceLanguageSymbols,
        ),
        blocked_case(
            "block_xcstrings_delete_without_symbols",
            xcstrings_deleted_no_symbols,
            NonHotReloadableReason::UnsupportedResourceKind,
        ),
        blocked_case(
            "block_specialized_imagestack_ancestor",
            input("Assets.xcassets/Hero.imagestack/Layer.imagestacklayer/Content.imageset/a.png"),
            NonHotReloadableReason::UnsupportedResourceKind,
        ),
        blocked_case(
            "block_lproj_missing_baseline_locales",
            input("en.lproj/Localizable.strings"),
            NonHotReloadableReason::NewLocaleNotInBaseline,
        ),
        blocked_case(
            "block_new_locale_not_in_baseline",
            new_locale_lproj,
            NonHotReloadableReason::NewLocaleNotInBaseline,
        ),
        blocked_case(
            "block_xcstrings_new_locale_not_in_baseline",
            xcstrings_new_locale,
            NonHotReloadableReason::NewLocaleNotInBaseline,
        ),
        blocked_case(
            "block_xcstrings_missing_locales_fail_closed",
            xcstrings_missing_locales,
            NonHotReloadableReason::NewLocaleNotInBaseline,
        ),
    ];

    ResourcePatchGoldenSuite {
        constants: GoldenResourcePatchConstants {
            schema_version: RESOURCE_PATCH_SCHEMA_VERSION,
            max_manifest_bytes: MAX_RESOURCE_PATCH_MANIFEST_BYTES,
            max_entries: MAX_RESOURCE_PATCH_ENTRIES,
            max_tombstones: MAX_RESOURCE_PATCH_TOMBSTONES,
            max_files: MAX_RESOURCE_PATCH_FILES,
            max_file_bytes: MAX_RESOURCE_PATCH_FILE_BYTES,
            max_localized_key_bytes: MAX_LOCALIZED_KEY_BYTES,
            max_layers: MAX_RESOURCE_PATCH_LAYERS,
            max_stack_bytes: MAX_RESOURCE_STACK_BYTES,
        },
        error_kinds: ALL_RESOURCE_PATCH_ERROR_KINDS.to_vec(),
        manifests,
        allowlist,
    }
}

/// Deterministic pretty JSON serialization of [`build_resource_patch_golden_suite`].
pub fn resource_patch_golden_suite_json() -> String {
    serde_json::to_string_pretty(&build_resource_patch_golden_suite())
        .expect("serialize resource patch golden suite")
}
