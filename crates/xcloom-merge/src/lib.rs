//! Semantic 3-way merge engine for Xcode `.pbxproj`, `Localizable.xcstrings`,
//! and SQL/GRDB/SwiftData migration collision guards.

pub mod merge_pbxproj;
pub mod merge_xcstrings;
pub mod migration_guard;
pub mod pbxproj;

pub use merge_pbxproj::{
    deterministic_pbx_id, merge_pbxproj_3way, normalize_path, normalize_repo_url,
    resolve_pbxproj_conflict_sides, verify_pbxproj_integrity, verify_pbxproj_integrity_detailed,
    verify_pbxproj_integrity_differential, ConflictKind, ConflictResolutionPair,
    ConflictSideFallback, IntegrityCheckResult, IntegrityViolation, MergeError, MergeOutcome,
    MergeResult, MergeStats, SemanticConflict,
};
pub use merge_xcstrings::{
    merge_xcstrings_3way, XcstringsConflict, XcstringsConflictKind, XcstringsError,
    XcstringsMergeOutcome, XcstringsMergeResult, XcstringsMergeStats,
};
pub use migration_guard::{
    detect_migration_collisions, detect_migration_collisions_in_memory,
    extract_grdb_register_migrations, extract_swiftdata_versions, parse_sql_migration_prefix,
    MigrationCollision, MigrationFileInput, MigrationReport, SqlMigrationEntry, SqlMigrationSource,
    SwiftDataVersion, SwiftDataVersionEntry,
};
pub use pbxproj::{
    parse_pbxproj, serialize_pbxproj, ArrayItem, DictEntry, PbxAggregateTarget, PbxBuildFile,
    PbxDocument, PbxFileReference, PbxFrameworksBuildPhase, PbxGraph, PbxGroup, PbxNativeTarget,
    PbxObject, PbxParseError, PbxProject, PbxResourcesBuildPhase, PbxSourcesBuildPhase, PbxValue,
    PbxVariantGroup, XcBuildConfiguration, XcConfigurationList, XcRemoteSwiftPackageReference,
    XcSwiftPackageProductDependency,
};
