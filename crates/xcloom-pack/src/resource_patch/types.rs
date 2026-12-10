//! Wire schema types, strict path/digest validators, and bounded-size checks for incremental
//! C-1 resource patches (`manifest.json`).
//!
//! Shared between the host incremental packager (`xcloom-pack`, `xcloom-direct`) and the device
//! `XCLoomResourceRouter` runtime (`B3`), which consumes the producer-generated golden vector
//! suite committed at `crates/xcloom-pack/tests/fixtures/resource_patch_golden.json`
//! (`XCL-REL-046`).

use crate::generation_store::types::{
    validate_canonical_uuid as validate_store_canonical_uuid,
    validate_sha256_hex as validate_store_sha256_hex,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Current wire schema version for resource-patch `manifest.json`.
pub const RESOURCE_PATCH_SCHEMA_VERSION: u32 = 1;

/// Maximum serialized byte size accepted for `manifest.json` (`1 MiB`).
pub const MAX_RESOURCE_PATCH_MANIFEST_BYTES: usize = 1024 * 1024;

/// Maximum number of updated resource entries permitted in one resource patch manifest.
pub const MAX_RESOURCE_PATCH_ENTRIES: usize = 4096;

/// Maximum number of deleted tombstones permitted in one resource patch manifest.
pub const MAX_RESOURCE_PATCH_TOMBSTONES: usize = 4096;

/// Maximum number of staged payload files referenced in `file_sha256`.
pub const MAX_RESOURCE_PATCH_FILES: usize = 512;

/// Maximum size of any single staged `.car`, `.lproj`, or `Info.plist` file (`128 MiB`).
pub const MAX_RESOURCE_PATCH_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum number of non-superseded active overlay layers retained by the device resource router.
pub const MAX_RESOURCE_PATCH_LAYERS: usize = 64;

/// Maximum cumulative wire bytes across all active resource overlay layers (`128 MiB`).
pub const MAX_RESOURCE_STACK_BYTES: u64 = 128 * 1024 * 1024;

/// Maximum UTF-8 byte length of a logical `source_bundle_id`.
pub const MAX_SOURCE_BUNDLE_ID_BYTES: usize = 256;

/// Maximum UTF-8 byte length of an asset catalog `compiled_name`.
pub const MAX_COMPILED_NAME_BYTES: usize = 512;

/// Maximum UTF-8 byte length of a localized string key (`"Hello\nWorld"`, URLs, format strings).
pub const MAX_LOCALIZED_KEY_BYTES: usize = 4096;

/// Maximum UTF-8 byte length of a staged relative file path inside a resource patch directory.
pub const MAX_REL_PATH_BYTES: usize = 512;

/// Machine-readable error kind mirrored in golden fixtures so Rust and Swift validators verify
/// exact failure reasons (non-vacuous negative vectors; `XCL-REL-046`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourcePatchErrorKind {
    UnsupportedSchemaVersion,
    InvalidGeneration,
    InvalidSha256,
    InvalidBaselineCodeUuid,
    InvalidSourceBundleId,
    InvalidCompiledName,
    InvalidLocalizedKey,
    InvalidRelPath,
    InvalidLocale,
    InvalidTable,
    DuplicateKey,
    ConflictingUpdatedAndDeletedKey,
    MissingFileDigest,
    MissingFileSize,
    FileSizeTooLarge,
    UnreferencedFileDigest,
    CaseFoldedPathCollision,
    UnregisteredCarArtifact,
    CrossBundleCarMismatch,
    LprojArtifactMismatch,
    ResourceStackFull,
    InvalidSchema,
}

/// Complete canonical list of [`ResourcePatchErrorKind`] variants exported into golden fixtures
/// so Swift `CaseIterable` parity tests catch any missing or extra error kind.
pub const ALL_RESOURCE_PATCH_ERROR_KINDS: &[ResourcePatchErrorKind] = &[
    ResourcePatchErrorKind::UnsupportedSchemaVersion,
    ResourcePatchErrorKind::InvalidGeneration,
    ResourcePatchErrorKind::InvalidSha256,
    ResourcePatchErrorKind::InvalidBaselineCodeUuid,
    ResourcePatchErrorKind::InvalidSourceBundleId,
    ResourcePatchErrorKind::InvalidCompiledName,
    ResourcePatchErrorKind::InvalidLocalizedKey,
    ResourcePatchErrorKind::InvalidRelPath,
    ResourcePatchErrorKind::InvalidLocale,
    ResourcePatchErrorKind::InvalidTable,
    ResourcePatchErrorKind::DuplicateKey,
    ResourcePatchErrorKind::ConflictingUpdatedAndDeletedKey,
    ResourcePatchErrorKind::MissingFileDigest,
    ResourcePatchErrorKind::MissingFileSize,
    ResourcePatchErrorKind::FileSizeTooLarge,
    ResourcePatchErrorKind::UnreferencedFileDigest,
    ResourcePatchErrorKind::CaseFoldedPathCollision,
    ResourcePatchErrorKind::UnregisteredCarArtifact,
    ResourcePatchErrorKind::CrossBundleCarMismatch,
    ResourcePatchErrorKind::LprojArtifactMismatch,
    ResourcePatchErrorKind::ResourceStackFull,
    ResourcePatchErrorKind::InvalidSchema,
];

/// Pure validation errors for resource-patch wire types and manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourcePatchError {
    UnsupportedSchemaVersion(u32),
    InvalidGeneration(u64),
    InvalidSha256(String),
    InvalidBaselineCodeUuid(String),
    InvalidSourceBundleId(String),
    InvalidCompiledName(String),
    InvalidLocalizedKey(String),
    InvalidRelPath(String),
    InvalidLocale(String),
    InvalidTable(String),
    DuplicateKey(String),
    ConflictingUpdatedAndDeletedKey(String),
    MissingFileDigest(String),
    MissingFileSize(String),
    FileSizeTooLarge {
        rel_path: String,
        size: u64,
    },
    UnreferencedFileDigest(String),
    CaseFoldedPathCollision(String),
    UnregisteredCarArtifact(String),
    CrossBundleCarMismatch {
        source_bundle_id: String,
        artifact_rel_path: String,
        expected_car: String,
    },
    LprojArtifactMismatch(String),
    ResourceStackFull(String),
    InvalidSchema(String),
}

impl ResourcePatchError {
    pub const fn kind(&self) -> ResourcePatchErrorKind {
        match self {
            Self::UnsupportedSchemaVersion(_) => ResourcePatchErrorKind::UnsupportedSchemaVersion,
            Self::InvalidGeneration(_) => ResourcePatchErrorKind::InvalidGeneration,
            Self::InvalidSha256(_) => ResourcePatchErrorKind::InvalidSha256,
            Self::InvalidBaselineCodeUuid(_) => ResourcePatchErrorKind::InvalidBaselineCodeUuid,
            Self::InvalidSourceBundleId(_) => ResourcePatchErrorKind::InvalidSourceBundleId,
            Self::InvalidCompiledName(_) => ResourcePatchErrorKind::InvalidCompiledName,
            Self::InvalidLocalizedKey(_) => ResourcePatchErrorKind::InvalidLocalizedKey,
            Self::InvalidRelPath(_) => ResourcePatchErrorKind::InvalidRelPath,
            Self::InvalidLocale(_) => ResourcePatchErrorKind::InvalidLocale,
            Self::InvalidTable(_) => ResourcePatchErrorKind::InvalidTable,
            Self::DuplicateKey(_) => ResourcePatchErrorKind::DuplicateKey,
            Self::ConflictingUpdatedAndDeletedKey(_) => {
                ResourcePatchErrorKind::ConflictingUpdatedAndDeletedKey
            }
            Self::MissingFileDigest(_) => ResourcePatchErrorKind::MissingFileDigest,
            Self::MissingFileSize(_) => ResourcePatchErrorKind::MissingFileSize,
            Self::FileSizeTooLarge { .. } => ResourcePatchErrorKind::FileSizeTooLarge,
            Self::UnreferencedFileDigest(_) => ResourcePatchErrorKind::UnreferencedFileDigest,
            Self::CaseFoldedPathCollision(_) => ResourcePatchErrorKind::CaseFoldedPathCollision,
            Self::UnregisteredCarArtifact(_) => ResourcePatchErrorKind::UnregisteredCarArtifact,
            Self::CrossBundleCarMismatch { .. } => ResourcePatchErrorKind::CrossBundleCarMismatch,
            Self::LprojArtifactMismatch(_) => ResourcePatchErrorKind::LprojArtifactMismatch,
            Self::ResourceStackFull(_) => ResourcePatchErrorKind::ResourceStackFull,
            Self::InvalidSchema(_) => ResourcePatchErrorKind::InvalidSchema,
        }
    }
}

impl fmt::Display for ResourcePatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedSchemaVersion(v) => write!(
                f,
                "unsupported schema_version {v} (expected {RESOURCE_PATCH_SCHEMA_VERSION})"
            ),
            Self::InvalidGeneration(g) => write!(
                f,
                "invalid generation {g} (must be >= 1; Gen-0 is the app bundle baseline)"
            ),
            Self::InvalidSha256(s) => write!(f, "invalid sha256 digest: '{s}'"),
            Self::InvalidBaselineCodeUuid(s) => write!(f, "invalid baseline_code_uuid: '{s}'"),
            Self::InvalidSourceBundleId(s) => write!(f, "invalid source_bundle_id: '{s}'"),
            Self::InvalidCompiledName(s) => write!(f, "invalid compiled_name: '{s}'"),
            Self::InvalidLocalizedKey(s) => write!(f, "invalid localized string key: '{s}'"),
            Self::InvalidRelPath(s) => write!(f, "invalid relative path: '{s}'"),
            Self::InvalidLocale(s) => write!(f, "invalid locale identifier: '{s}'"),
            Self::InvalidTable(s) => write!(f, "invalid localization table name: '{s}'"),
            Self::DuplicateKey(s) => write!(f, "duplicate resource patch key: '{s}'"),
            Self::ConflictingUpdatedAndDeletedKey(s) => {
                write!(f, "key appears in both updated and deleted: '{s}'")
            }
            Self::MissingFileDigest(s) => {
                write!(
                    f,
                    "referenced resource file missing from file_sha256: '{s}'"
                )
            }
            Self::MissingFileSize(s) => {
                write!(f, "file_sizes missing entry for '{s}'")
            }
            Self::FileSizeTooLarge { rel_path, size } => write!(
                f,
                "file '{rel_path}' size {size} exceeds cap {MAX_RESOURCE_PATCH_FILE_BYTES}"
            ),
            Self::UnreferencedFileDigest(s) => {
                write!(f, "unreferenced file present in file_sha256: '{s}'")
            }
            Self::CaseFoldedPathCollision(s) => {
                write!(f, "case-folded APFS path collision in manifest: '{s}'")
            }
            Self::UnregisteredCarArtifact(msg) => {
                write!(f, "unregistered .car artifact reference: {msg}")
            }
            Self::CrossBundleCarMismatch {
                source_bundle_id,
                artifact_rel_path,
                expected_car,
            } => write!(
                f,
                "asset entry for '{source_bundle_id}' artifact '{artifact_rel_path}' does not match bundle .car '{expected_car}'"
            ),
            Self::LprojArtifactMismatch(msg) => {
                write!(f, "localized strings artifact mismatch: {msg}")
            }
            Self::ResourceStackFull(msg) => {
                write!(f, "resource overlay stack full: {msg}")
            }
            Self::InvalidSchema(msg) => write!(f, "invalid resource patch manifest: {msg}"),
        }
    }
}

impl std::error::Error for ResourcePatchError {}

/// Validate 64 lowercase hexadecimal ASCII characters.
pub fn validate_sha256_hex(raw: &str) -> Result<(), ResourcePatchError> {
    validate_store_sha256_hex(raw).map_err(|_| ResourcePatchError::InvalidSha256(raw.to_string()))
}

/// Validate canonical 36-byte uppercase ASCII `LC_UUID` (`8-4-4-4-12`), matching `A1`/`A2`.
pub fn validate_baseline_code_uuid(raw: &str) -> Result<(), ResourcePatchError> {
    validate_store_canonical_uuid(raw)
        .map_err(|_| ResourcePatchError::InvalidBaselineCodeUuid(raw.to_string()))
}

/// Validate a logical `source_bundle_id` (e.g. `com.example.App`, `mykit.MyKit.resources`).
pub fn validate_source_bundle_id(raw: &str) -> Result<(), ResourcePatchError> {
    if raw.is_empty()
        || raw.len() > MAX_SOURCE_BUNDLE_ID_BYTES
        || raw.contains("..")
        || !raw
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'/' && b != b'\\')
    {
        return Err(ResourcePatchError::InvalidSourceBundleId(raw.to_string()));
    }
    Ok(())
}

/// Validate a compiled asset catalog name (`HeroIcon`, `Nested/SubIcon`).
///
/// Rejects empty strings, overlong strings, NUL/control characters, backslashes, leading/trailing
/// slashes, empty path segments (`//`), and `.` or `..` segments.
pub fn validate_compiled_asset_name(raw: &str) -> Result<(), ResourcePatchError> {
    if raw.is_empty()
        || raw.len() > MAX_COMPILED_NAME_BYTES
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ResourcePatchError::InvalidCompiledName(raw.to_string()));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ResourcePatchError::InvalidCompiledName(raw.to_string()));
        }
    }
    Ok(())
}

/// Validate a localization string key (permits newlines, URLs, slashes, dots, format specifiers,
/// and arbitrary UTF-8; rejects only empty strings, NUL bytes, and strings `> MAX_LOCALIZED_KEY_BYTES`).
pub fn validate_localized_key(raw: &str) -> Result<(), ResourcePatchError> {
    if raw.is_empty() || raw.len() > MAX_LOCALIZED_KEY_BYTES || raw.as_bytes().contains(&0) {
        return Err(ResourcePatchError::InvalidLocalizedKey(raw.to_string()));
    }
    Ok(())
}

/// Validate a single safe bundle path component (locale like `en`, `zh-Hans`, or table like `Localizable`).
pub fn validate_bundle_leaf_component(
    raw: &str,
    on_err: impl FnOnce(String) -> ResourcePatchError,
) -> Result<(), ResourcePatchError> {
    if raw.is_empty()
        || raw.len() > 128
        || raw == "."
        || raw == ".."
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(on_err(raw.to_string()));
    }
    Ok(())
}

/// Validate a relative POSIX path inside a staged resource patch directory (path-traversal safe).
pub fn validate_safe_rel_path(raw: &str) -> Result<(), ResourcePatchError> {
    if raw.is_empty()
        || raw.len() > MAX_REL_PATH_BYTES
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.contains(':')
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(ResourcePatchError::InvalidRelPath(raw.to_string()));
    }
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(ResourcePatchError::InvalidRelPath(raw.to_string()));
        }
    }
    Ok(())
}

/// Canonical two-part lookup key `(source_bundle_id, compiled_name)` shared by host symbols and
/// device runtime routing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ResourceRoutingKey {
    pub source_bundle_id: String,
    pub compiled_name: String,
}

impl ResourceRoutingKey {
    pub fn new(source_bundle_id: impl Into<String>, compiled_name: impl Into<String>) -> Self {
        Self {
            source_bundle_id: source_bundle_id.into(),
            compiled_name: compiled_name.into(),
        }
    }

    pub fn validate_asset(&self) -> Result<(), ResourcePatchError> {
        validate_source_bundle_id(&self.source_bundle_id)?;
        validate_compiled_asset_name(&self.compiled_name)?;
        Ok(())
    }
}

/// On-disk localization file format inside `<locale>.lproj/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalizedTableFormat {
    Strings,
    Stringsdict,
}

impl LocalizedTableFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Strings => "strings",
            Self::Stringsdict => "stringsdict",
        }
    }
}

/// Explicit granularity of a [`ResourceEntryKind::LocalizedStrings`] entry so key-level updates
/// and whole-table updates are never ambiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalizedPatchScope {
    /// `compiled_name` is a single localized string key inside `(locale, table)`.
    Key,
    /// `compiled_name` equals `table` and represents the entire `(locale, table, format)` table.
    Table,
}

/// Resource kind for an updated or tombstoned manifest entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResourceEntryKind {
    ImageAsset,
    ColorAsset,
    LocalizedStrings {
        locale: String,
        table: String,
        format: LocalizedTableFormat,
        scope: LocalizedPatchScope,
    },
}

impl ResourceEntryKind {
    pub fn validate(&self) -> Result<(), ResourcePatchError> {
        match self {
            Self::ImageAsset | Self::ColorAsset => Ok(()),
            Self::LocalizedStrings { locale, table, .. } => {
                validate_bundle_leaf_component(locale, ResourcePatchError::InvalidLocale)?;
                validate_bundle_leaf_component(table, ResourcePatchError::InvalidTable)?;
                Ok(())
            }
        }
    }

    /// Validate `compiled_name` according to the entry's exact kind and scope.
    pub fn validate_entry_name(&self, compiled_name: &str) -> Result<(), ResourcePatchError> {
        match self {
            Self::ImageAsset | Self::ColorAsset => validate_compiled_asset_name(compiled_name),
            Self::LocalizedStrings {
                table,
                scope: LocalizedPatchScope::Table,
                ..
            } => {
                if compiled_name != table {
                    return Err(ResourcePatchError::InvalidSchema(format!(
                        "table-scoped localized entry compiled_name '{compiled_name}' must equal table '{table}'"
                    )));
                }
                Ok(())
            }
            Self::LocalizedStrings {
                scope: LocalizedPatchScope::Key,
                ..
            } => validate_localized_key(compiled_name),
        }
    }
}

/// Updated resource entry recorded in `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePatchEntry {
    pub source_bundle_id: String,
    pub compiled_name: String,
    #[serde(flatten)]
    pub kind: ResourceEntryKind,
    /// Relative path inside the staged resource patch directory to the `.car` or `.lproj/...` file
    /// supplying this updated resource.
    pub artifact_rel_path: String,
}

impl ResourcePatchEntry {
    pub fn routing_key(&self) -> ResourceRoutingKey {
        ResourceRoutingKey::new(&self.source_bundle_id, &self.compiled_name)
    }

    fn identity_tuple(&self) -> (String, String, ResourceEntryKind) {
        (
            self.source_bundle_id.clone(),
            self.compiled_name.clone(),
            self.kind.clone(),
        )
    }
}

/// Tombstone entry instructing the runtime router to ignore any prior generation's override for
/// `(source_bundle_id, compiled_name, kind)` and fall back to the baseline app/SPM bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceTombstone {
    pub source_bundle_id: String,
    pub compiled_name: String,
    #[serde(flatten)]
    pub kind: ResourceEntryKind,
}

impl ResourceTombstone {
    pub fn routing_key(&self) -> ResourceRoutingKey {
        ResourceRoutingKey::new(&self.source_bundle_id, &self.compiled_name)
    }

    fn identity_tuple(&self) -> (String, String, ResourceEntryKind) {
        (
            self.source_bundle_id.clone(),
            self.compiled_name.clone(),
            self.kind.clone(),
        )
    }
}

fn is_car_rel_path(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|leaf| leaf.to_ascii_lowercase().ends_with(".car"))
}

fn is_info_plist_rel_path(path: &str) -> bool {
    path.rsplit('/')
        .next()
        .is_some_and(|leaf| leaf.eq_ignore_ascii_case("Info.plist"))
}

fn is_lproj_strings_rel_path(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() < 2 {
        return false;
    }
    let parent = parts[parts.len() - 2];
    let leaf = parts[parts.len() - 1];
    let leaf_lower = leaf.to_ascii_lowercase();
    parent.to_ascii_lowercase().ends_with(".lproj")
        && (leaf_lower.ends_with(".strings") || leaf_lower.ends_with(".stringsdict"))
}

fn lproj_path_matches(path: &str, locale: &str, table: &str, format: LocalizedTableFormat) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    if parts.len() < 2 {
        return false;
    }
    let parent = parts[parts.len() - 2];
    let leaf = parts[parts.len() - 1];
    let expected_parent = format!("{locale}.lproj");
    let expected_leaf = format!("{table}.{}", format.extension());
    parent.eq_ignore_ascii_case(&expected_parent) && leaf.eq_ignore_ascii_case(&expected_leaf)
}

/// Complete validated incremental resource-patch manifest (`manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourcePatchManifest {
    pub schema_version: u32,
    pub generation: u64,
    /// Canonical uppercase `LC_UUID` (`8-4-4-4-12`) of the baseline app code image this resource
    /// patch targets. Prevents stale resource generations from applying after a rebuild/reinstall.
    pub baseline_code_uuid: String,
    #[serde(default)]
    pub updated: Vec<ResourcePatchEntry>,
    #[serde(default)]
    pub deleted: Vec<ResourceTombstone>,
    /// Relative path to the primary (host-bundle) incremental patch `.car`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch_car_rel_path: Option<String>,
    /// Additional per-`source_bundle_id` incremental patch `.car` relative paths (e.g. SPM
    /// `Bundle.module` or framework bundles patched in the same generation).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bundle_patch_car_rel_paths: BTreeMap<String, String>,
    /// Relative paths to staged `.lproj/<Table>.(strings|stringsdict)` payload files.
    #[serde(default)]
    pub lproj_rel_paths: Vec<String>,
    /// Relative paths to generation-stamped `Info.plist` descriptors staged alongside patch bundles.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundle_info_plist_rel_paths: Vec<String>,
    /// Lowercase hex SHA-256 digest for every staged payload file (`rel_path -> sha256`).
    pub file_sha256: BTreeMap<String, String>,
    /// Exact byte size for every staged payload file (`rel_path -> bytes`).
    pub file_sizes: BTreeMap<String, u64>,
}

impl ResourcePatchManifest {
    /// Validate schema version, generation, `baseline_code_uuid`, bounds, path confinement,
    /// APFS case-folded uniqueness, SHA-256/size parity, exact bundle `.car` bindings,
    /// zero unreferenced files, and updated/deleted disjointness.
    pub fn validate(&self) -> Result<(), ResourcePatchError> {
        if self.schema_version != RESOURCE_PATCH_SCHEMA_VERSION {
            return Err(ResourcePatchError::UnsupportedSchemaVersion(
                self.schema_version,
            ));
        }
        if self.generation == 0 {
            return Err(ResourcePatchError::InvalidGeneration(self.generation));
        }
        validate_baseline_code_uuid(&self.baseline_code_uuid)?;
        if self.updated.len() > MAX_RESOURCE_PATCH_ENTRIES {
            return Err(ResourcePatchError::InvalidSchema(format!(
                "updated count {} exceeds cap {MAX_RESOURCE_PATCH_ENTRIES}",
                self.updated.len()
            )));
        }
        if self.deleted.len() > MAX_RESOURCE_PATCH_TOMBSTONES {
            return Err(ResourcePatchError::InvalidSchema(format!(
                "deleted count {} exceeds cap {MAX_RESOURCE_PATCH_TOMBSTONES}",
                self.deleted.len()
            )));
        }
        if self.file_sha256.len() > MAX_RESOURCE_PATCH_FILES {
            return Err(ResourcePatchError::InvalidSchema(format!(
                "file_sha256 count {} exceeds cap {MAX_RESOURCE_PATCH_FILES}",
                self.file_sha256.len()
            )));
        }

        // Validate every digest/size entry with strict 1:1 key parity and APFS case-fold uniqueness.
        let mut folded_paths = BTreeSet::new();
        for (rel, sha) in &self.file_sha256 {
            validate_safe_rel_path(rel)?;
            if !folded_paths.insert(rel.to_ascii_lowercase()) {
                return Err(ResourcePatchError::CaseFoldedPathCollision(rel.clone()));
            }
            validate_sha256_hex(sha)?;
            let Some(&size) = self.file_sizes.get(rel) else {
                return Err(ResourcePatchError::MissingFileSize(rel.clone()));
            };
            if size > MAX_RESOURCE_PATCH_FILE_BYTES {
                return Err(ResourcePatchError::FileSizeTooLarge {
                    rel_path: rel.clone(),
                    size,
                });
            }
        }
        for rel in self.file_sizes.keys() {
            validate_safe_rel_path(rel)?;
            if !self.file_sha256.contains_key(rel) {
                return Err(ResourcePatchError::MissingFileDigest(rel.clone()));
            }
        }

        // Collect the exact set of manifest-referenced payload files so unreferenced files fail closed.
        let mut referenced_files: BTreeSet<&str> = BTreeSet::new();

        // Validate `.car` relative paths and prevent primary/secondary `.car` path aliasing.
        let mut secondary_car_paths: BTreeSet<&str> = BTreeSet::new();
        if let Some(car) = &self.patch_car_rel_path {
            validate_safe_rel_path(car)?;
            if !is_car_rel_path(car) {
                return Err(ResourcePatchError::InvalidSchema(format!(
                    "patch_car_rel_path '{car}' must end with .car"
                )));
            }
            if !self.file_sha256.contains_key(car) {
                return Err(ResourcePatchError::MissingFileDigest(car.clone()));
            }
            referenced_files.insert(car.as_str());
        }
        for (bundle_id, car) in &self.bundle_patch_car_rel_paths {
            validate_source_bundle_id(bundle_id)?;
            validate_safe_rel_path(car)?;
            if !is_car_rel_path(car) {
                return Err(ResourcePatchError::InvalidSchema(format!(
                    "bundle_patch_car_rel_paths['{bundle_id}'] = '{car}' must end with .car"
                )));
            }
            if self.patch_car_rel_path.as_deref() == Some(car.as_str()) {
                return Err(ResourcePatchError::InvalidSchema(format!(
                    "bundle_patch_car_rel_paths['{bundle_id}'] aliases host patch_car_rel_path '{car}'"
                )));
            }
            if !secondary_car_paths.insert(car.as_str()) {
                return Err(ResourcePatchError::InvalidSchema(format!(
                    "multiple bundles share secondary .car path '{car}'"
                )));
            }
            if !self.file_sha256.contains_key(car) {
                return Err(ResourcePatchError::MissingFileDigest(car.clone()));
            }
            referenced_files.insert(car.as_str());
        }

        // Validate `.lproj` relative paths (strictly deduplicated & digest-covered).
        let mut lproj_set = BTreeSet::new();
        for lproj in &self.lproj_rel_paths {
            validate_safe_rel_path(lproj)?;
            if !is_lproj_strings_rel_path(lproj) {
                return Err(ResourcePatchError::InvalidSchema(format!(
                    "lproj_rel_paths entry '{lproj}' must be <...>/<locale>.lproj/<Table>.(strings|stringsdict)"
                )));
            }
            if !lproj_set.insert(lproj.as_str()) {
                return Err(ResourcePatchError::InvalidSchema(format!(
                    "duplicate lproj_rel_paths entry '{lproj}'"
                )));
            }
            if !self.file_sha256.contains_key(lproj) {
                return Err(ResourcePatchError::MissingFileDigest(lproj.clone()));
            }
            referenced_files.insert(lproj.as_str());
        }

        // Validate generation-stamped `Info.plist` paths.
        let mut plist_set = BTreeSet::new();
        for plist_rel in &self.bundle_info_plist_rel_paths {
            validate_safe_rel_path(plist_rel)?;
            if !is_info_plist_rel_path(plist_rel) {
                return Err(ResourcePatchError::InvalidSchema(format!(
                    "bundle_info_plist_rel_paths entry '{plist_rel}' must end with Info.plist"
                )));
            }
            if !plist_set.insert(plist_rel.as_str()) {
                return Err(ResourcePatchError::InvalidSchema(format!(
                    "duplicate bundle_info_plist_rel_paths entry '{plist_rel}'"
                )));
            }
            if !self.file_sha256.contains_key(plist_rel) {
                return Err(ResourcePatchError::MissingFileDigest(plist_rel.clone()));
            }
            referenced_files.insert(plist_rel.as_str());
        }

        // Reject any unreferenced extra entry in `file_sha256`.
        for rel in self.file_sha256.keys() {
            if !referenced_files.contains(rel.as_str()) {
                return Err(ResourcePatchError::UnreferencedFileDigest(rel.clone()));
            }
        }

        // Validate updated entries, exact bundle `.car` bindings, format parity, and uniqueness.
        let mut updated_keys = BTreeSet::new();
        for entry in &self.updated {
            validate_source_bundle_id(&entry.source_bundle_id)?;
            entry.kind.validate()?;
            entry.kind.validate_entry_name(&entry.compiled_name)?;
            validate_safe_rel_path(&entry.artifact_rel_path)?;
            if !self.file_sha256.contains_key(&entry.artifact_rel_path) {
                return Err(ResourcePatchError::MissingFileDigest(
                    entry.artifact_rel_path.clone(),
                ));
            }
            match &entry.kind {
                ResourceEntryKind::ImageAsset | ResourceEntryKind::ColorAsset => {
                    if !is_car_rel_path(&entry.artifact_rel_path) {
                        return Err(ResourcePatchError::InvalidSchema(format!(
                            "asset entry '{}' must reference a .car file, got '{}'",
                            entry.compiled_name, entry.artifact_rel_path
                        )));
                    }
                    // Strict exact bundle binding: if `bundle_patch_car_rel_paths` lists
                    // `source_bundle_id`, `artifact_rel_path` MUST match that exact entry (never
                    // short-circuiting onto host `patch_car_rel_path`).
                    if let Some(expected_bundle_car) =
                        self.bundle_patch_car_rel_paths.get(&entry.source_bundle_id)
                    {
                        if expected_bundle_car != &entry.artifact_rel_path {
                            return Err(ResourcePatchError::CrossBundleCarMismatch {
                                source_bundle_id: entry.source_bundle_id.clone(),
                                artifact_rel_path: entry.artifact_rel_path.clone(),
                                expected_car: expected_bundle_car.clone(),
                            });
                        }
                    } else if self.patch_car_rel_path.as_deref()
                        != Some(entry.artifact_rel_path.as_str())
                    {
                        return Err(ResourcePatchError::UnregisteredCarArtifact(format!(
                            "({}, {}) artifact '{}' is not registered in patch_car_rel_path or bundle_patch_car_rel_paths",
                            entry.source_bundle_id, entry.compiled_name, entry.artifact_rel_path
                        )));
                    }
                }
                ResourceEntryKind::LocalizedStrings {
                    locale,
                    table,
                    format,
                    ..
                } => {
                    if !lproj_set.contains(entry.artifact_rel_path.as_str()) {
                        return Err(ResourcePatchError::LprojArtifactMismatch(format!(
                            "localized strings entry ({}, {}) artifact '{}' is not listed in lproj_rel_paths",
                            entry.source_bundle_id, entry.compiled_name, entry.artifact_rel_path
                        )));
                    }
                    if !lproj_path_matches(&entry.artifact_rel_path, locale, table, *format) {
                        return Err(ResourcePatchError::LprojArtifactMismatch(format!(
                            "localized strings artifact '{}' does not match locale '{locale}', table '{table}', format '{format:?}'",
                            entry.artifact_rel_path
                        )));
                    }
                }
            }
            let ident = entry.identity_tuple();
            if !updated_keys.insert(ident) {
                return Err(ResourcePatchError::DuplicateKey(format!(
                    "{}::{}",
                    entry.source_bundle_id, entry.compiled_name
                )));
            }
        }

        // Validate deleted tombstones & disjointness from updated.
        let mut deleted_keys = BTreeSet::new();
        for tomb in &self.deleted {
            validate_source_bundle_id(&tomb.source_bundle_id)?;
            tomb.kind.validate()?;
            tomb.kind.validate_entry_name(&tomb.compiled_name)?;
            let ident = tomb.identity_tuple();
            if !deleted_keys.insert(ident.clone()) {
                return Err(ResourcePatchError::DuplicateKey(format!(
                    "{}::{}",
                    tomb.source_bundle_id, tomb.compiled_name
                )));
            }
            if updated_keys.contains(&ident) {
                return Err(ResourcePatchError::ConflictingUpdatedAndDeletedKey(
                    format!("{}::{}", tomb.source_bundle_id, tomb.compiled_name),
                ));
            }
        }

        Ok(())
    }

    /// Decode and strictly validate `manifest.json` bytes with bounded input size.
    pub fn parse_and_validate_json(bytes: &[u8]) -> Result<Self, ResourcePatchError> {
        if bytes.len() > MAX_RESOURCE_PATCH_MANIFEST_BYTES {
            return Err(ResourcePatchError::InvalidSchema(format!(
                "manifest byte length {} exceeds cap {MAX_RESOURCE_PATCH_MANIFEST_BYTES}",
                bytes.len()
            )));
        }
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|e| ResourcePatchError::InvalidSchema(format!("JSON decode error: {e}")))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validate and serialize deterministically to pretty UTF-8 JSON bytes within size cap.
    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, ResourcePatchError> {
        self.validate()?;
        let bytes = serde_json::to_vec_pretty(self)
            .map_err(|e| ResourcePatchError::InvalidSchema(format!("JSON encode error: {e}")))?;
        if bytes.len() > MAX_RESOURCE_PATCH_MANIFEST_BYTES {
            return Err(ResourcePatchError::InvalidSchema(format!(
                "serialized manifest length {} exceeds cap {MAX_RESOURCE_PATCH_MANIFEST_BYTES}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }
}
