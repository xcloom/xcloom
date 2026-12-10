// XCLoom C-1 Device-Side Resource Hot-Router (`libXCLoomHotKernel.dylib`)
//
// Strictly validates incremental resource-patch v1 manifests (`manifest.json`), decodes & verifies
// `XCLRP1` / `XCLRL1` bundles, persists active generations inside A2's Application Support store
// (never `Library/Caches`), exports `@_cdecl` C-ABI bundle resolvers matching `B2`, and installs
// re-entrant ObjC IMP hooks (without `method_exchangeImplementations`) on UIKit & `NSBundle`.

#if DEBUG || XCLOOM_RESOURCE_ROUTER_STANDALONE
import Foundation
import ObjectiveC.runtime
import Darwin
import MachO
#if canImport(CryptoKit)
import CryptoKit
#elseif canImport(CommonCrypto)
import CommonCrypto
#endif
#if canImport(UIKit) && !os(watchOS)
import UIKit
#endif

// MARK: - Wire Schema Constants & Error Taxonomy (1:1 with `xcloom_pack::resource_patch::types`)

public enum XCLoomResourcePatchConstants {
    public static let schemaVersion: UInt32 = 1
    public static let maxManifestBytes: Int = 1024 * 1024
    public static let maxEntries: Int = 4096
    public static let maxTombstones: Int = 4096
    public static let maxFiles: Int = 512
    public static let maxFileBytes: UInt64 = 128 * 1024 * 1024
    public static let maxSourceBundleIdBytes: Int = 256
    public static let maxCompiledNameBytes: Int = 512
    public static let maxLocalizedKeyBytes: Int = 4096
    public static let maxRelPathBytes: Int = 512
    public static let maxBundleBytes: Int = 128 * 1024 * 1024
    public static let maxActiveLayers: Int = 64
    public static let bundleMagic: [UInt8] = Array("XCLRP1\0\0".utf8)
    public static let layerRefStackMagic: [UInt8] = Array("XCLRL1\0\0".utf8)
}

public enum XCLoomResourcePatchErrorKind: String, CaseIterable, Codable, Equatable, Sendable {
    case unsupportedSchemaVersion = "unsupported_schema_version"
    case invalidGeneration = "invalid_generation"
    case invalidSha256 = "invalid_sha256"
    case invalidBaselineCodeUuid = "invalid_baseline_code_uuid"
    case invalidSourceBundleId = "invalid_source_bundle_id"
    case invalidCompiledName = "invalid_compiled_name"
    case invalidLocalizedKey = "invalid_localized_key"
    case invalidRelPath = "invalid_rel_path"
    case invalidLocale = "invalid_locale"
    case invalidTable = "invalid_table"
    case duplicateKey = "duplicate_key"
    case conflictingUpdatedAndDeletedKey = "conflicting_updated_and_deleted_key"
    case missingFileDigest = "missing_file_digest"
    case missingFileSize = "missing_file_size"
    case fileSizeTooLarge = "file_size_too_large"
    case unreferencedFileDigest = "unreferenced_file_digest"
    case caseFoldedPathCollision = "case_folded_path_collision"
    case unregisteredCarArtifact = "unregistered_car_artifact"
    case crossBundleCarMismatch = "cross_bundle_car_mismatch"
    case lprojArtifactMismatch = "lproj_artifact_mismatch"
    case resourceStackFull = "resource_stack_full"
    case invalidSchema = "invalid_schema"
}

public struct XCLoomResourcePatchValidationError: Error, Equatable, Sendable, CustomStringConvertible {
    public let kind: XCLoomResourcePatchErrorKind
    public let message: String

    public init(_ kind: XCLoomResourcePatchErrorKind, _ message: String) {
        self.kind = kind
        self.message = message
    }

    public var description: String {
        "\(kind.rawValue): \(message)"
    }
}

public enum XCLoomLocalizedTableFormat: String, Codable, Hashable, Sendable {
    case strings
    case stringsdict

    public var fileExtension: String {
        switch self {
        case .strings: return "strings"
        case .stringsdict: return "stringsdict"
        }
    }
}

public enum XCLoomLocalizedPatchScope: String, Codable, Hashable, Sendable {
    case key
    case table
}

public enum XCLoomResourceEntryKind: Hashable, Sendable {
    case imageAsset
    case colorAsset
    case localizedStrings(
        locale: String,
        table: String,
        format: XCLoomLocalizedTableFormat,
        scope: XCLoomLocalizedPatchScope
    )

    public var assetKindTag: Int32 {
        switch self {
        case .imageAsset: return 1
        case .colorAsset: return 2
        case .localizedStrings: return 3
        }
    }

    func validate() throws {
        switch self {
        case .imageAsset, .colorAsset:
            return
        case .localizedStrings(let locale, let table, _, _):
            try XCLoomResourcePatchValidators.validateBundleLeafComponent(
                locale,
                errorKind: .invalidLocale
            )
            try XCLoomResourcePatchValidators.validateBundleLeafComponent(
                table,
                errorKind: .invalidTable
            )
        }
    }

    func validateEntryName(_ compiledName: String) throws {
        switch self {
        case .imageAsset, .colorAsset:
            try XCLoomResourcePatchValidators.validateCompiledAssetName(compiledName)
        case .localizedStrings(_, let table, _, .table):
            if compiledName != table {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "table-scoped localized entry compiled_name '\(compiledName)' must equal table '\(table)'"
                )
            }
        case .localizedStrings(_, _, _, .key):
            try XCLoomResourcePatchValidators.validateLocalizedKey(compiledName)
        }
    }
}

public struct XCLoomResourcePatchEntry: Equatable, Sendable {
    public let sourceBundleId: String
    public let compiledName: String
    public let kind: XCLoomResourceEntryKind
    public let artifactRelPath: String

    fileprivate var identity: XCLoomResourceEntryIdentity {
        XCLoomResourceEntryIdentity(
            sourceBundleId: sourceBundleId,
            compiledName: compiledName,
            kind: kind
        )
    }
}

public struct XCLoomResourceTombstone: Equatable, Sendable {
    public let sourceBundleId: String
    public let compiledName: String
    public let kind: XCLoomResourceEntryKind

    fileprivate var identity: XCLoomResourceEntryIdentity {
        XCLoomResourceEntryIdentity(
            sourceBundleId: sourceBundleId,
            compiledName: compiledName,
            kind: kind
        )
    }
}

private struct XCLoomResourceEntryIdentity: Hashable, Sendable {
    let sourceBundleId: String
    let compiledName: String
    let kind: XCLoomResourceEntryKind
}

public struct XCLoomResourcePatchManifest: Equatable, Sendable {
    public let schemaVersion: UInt32
    public let generation: UInt64
    public let baselineCodeUuid: String
    public let updated: [XCLoomResourcePatchEntry]
    public let deleted: [XCLoomResourceTombstone]
    public let patchCarRelPath: String?
    public let bundlePatchCarRelPaths: [String: String]
    public let lprojRelPaths: [String]
    public let bundleInfoPlistRelPaths: [String]
    public let fileSha256: [String: String]
    public let fileSizes: [String: UInt64]

    public static func parseAndValidate(jsonData: Data) throws -> XCLoomResourcePatchManifest {
        if jsonData.count > XCLoomResourcePatchConstants.maxManifestBytes {
            throw XCLoomResourcePatchValidationError(
                .invalidSchema,
                "manifest byte length \(jsonData.count) exceeds cap \(XCLoomResourcePatchConstants.maxManifestBytes)"
            )
        }
        let rawObj: Any
        do {
            rawObj = try JSONSerialization.jsonObject(with: jsonData, options: [])
        } catch {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "JSON decode error: \(error)")
        }
        guard let root = rawObj as? [String: Any] else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "manifest root must be a JSON object")
        }

        let schemaVersion = try decodeExactUInt32(root, key: "schema_version")
        let generation = try decodeExactUInt64(root, key: "generation")
        let baselineCodeUuid = try decodeRequiredString(root, key: "baseline_code_uuid")

        let updatedRaw = try decodeOptionalArray(root, key: "updated")
        var updated: [XCLoomResourcePatchEntry] = []
        updated.reserveCapacity(updatedRaw.count)
        for item in updatedRaw {
            guard let dict = item as? [String: Any] else {
                throw XCLoomResourcePatchValidationError(.invalidSchema, "updated entry must be a JSON object")
            }
            let bid = try decodeRequiredString(dict, key: "source_bundle_id")
            let name = try decodeRequiredString(dict, key: "compiled_name")
            let kind = try decodeEntryKind(dict)
            let rel = try decodeRequiredString(dict, key: "artifact_rel_path")
            updated.append(XCLoomResourcePatchEntry(
                sourceBundleId: bid,
                compiledName: name,
                kind: kind,
                artifactRelPath: rel
            ))
        }

        let deletedRaw = try decodeOptionalArray(root, key: "deleted")
        var deleted: [XCLoomResourceTombstone] = []
        deleted.reserveCapacity(deletedRaw.count)
        for item in deletedRaw {
            guard let dict = item as? [String: Any] else {
                throw XCLoomResourcePatchValidationError(.invalidSchema, "deleted entry must be a JSON object")
            }
            let bid = try decodeRequiredString(dict, key: "source_bundle_id")
            let name = try decodeRequiredString(dict, key: "compiled_name")
            let kind = try decodeEntryKind(dict)
            deleted.append(XCLoomResourceTombstone(
                sourceBundleId: bid,
                compiledName: name,
                kind: kind
            ))
        }

        let patchCarRelPath = try decodeOptionalString(root, key: "patch_car_rel_path")
        let bundlePatchCarRelPaths = try decodeOptionalStringMap(root, key: "bundle_patch_car_rel_paths")
        let lprojRelPaths = try decodeOptionalStringArray(root, key: "lproj_rel_paths")
        let bundleInfoPlistRelPaths = try decodeOptionalStringArray(root, key: "bundle_info_plist_rel_paths")
        let fileSha256 = try decodeRequiredStringMap(root, key: "file_sha256")
        let fileSizes = try decodeRequiredUInt64Map(root, key: "file_sizes")

        let manifest = XCLoomResourcePatchManifest(
            schemaVersion: schemaVersion,
            generation: generation,
            baselineCodeUuid: baselineCodeUuid,
            updated: updated,
            deleted: deleted,
            patchCarRelPath: patchCarRelPath,
            bundlePatchCarRelPaths: bundlePatchCarRelPaths,
            lprojRelPaths: lprojRelPaths,
            bundleInfoPlistRelPaths: bundleInfoPlistRelPaths,
            fileSha256: fileSha256,
            fileSizes: fileSizes
        )
        try manifest.validate()
        return manifest
    }

    public func validate() throws {
        if schemaVersion != XCLoomResourcePatchConstants.schemaVersion {
            throw XCLoomResourcePatchValidationError(
                .unsupportedSchemaVersion,
                "unsupported schema_version \(schemaVersion)"
            )
        }
        if generation == 0 {
            throw XCLoomResourcePatchValidationError(
                .invalidGeneration,
                "invalid generation 0 (must be >= 1)"
            )
        }
        try XCLoomResourcePatchValidators.validateBaselineCodeUuid(baselineCodeUuid)

        if updated.count > XCLoomResourcePatchConstants.maxEntries {
            throw XCLoomResourcePatchValidationError(
                .invalidSchema,
                "updated count \(updated.count) exceeds cap \(XCLoomResourcePatchConstants.maxEntries)"
            )
        }
        if deleted.count > XCLoomResourcePatchConstants.maxTombstones {
            throw XCLoomResourcePatchValidationError(
                .invalidSchema,
                "deleted count \(deleted.count) exceeds cap \(XCLoomResourcePatchConstants.maxTombstones)"
            )
        }
        if fileSha256.count > XCLoomResourcePatchConstants.maxFiles {
            throw XCLoomResourcePatchValidationError(
                .invalidSchema,
                "file_sha256 count \(fileSha256.count) exceeds cap \(XCLoomResourcePatchConstants.maxFiles)"
            )
        }

        // Validate every digest/size entry with deterministic sorted order matching Rust BTreeMap.
        var foldedPaths = Set<String>()
        for rel in fileSha256.keys.sorted() {
            let sha = fileSha256[rel]!
            try XCLoomResourcePatchValidators.validateSafeRelPath(rel)
            let folded = rel.lowercased()
            if !foldedPaths.insert(folded).inserted {
                throw XCLoomResourcePatchValidationError(
                    .caseFoldedPathCollision,
                    "case-folded APFS path collision in manifest: '\(rel)'"
                )
            }
            try XCLoomResourcePatchValidators.validateSha256Hex(sha)
            guard let size = fileSizes[rel] else {
                throw XCLoomResourcePatchValidationError(
                    .missingFileSize,
                    "file_sizes missing entry for '\(rel)'"
                )
            }
            if size > XCLoomResourcePatchConstants.maxFileBytes {
                throw XCLoomResourcePatchValidationError(
                    .fileSizeTooLarge,
                    "file '\(rel)' size \(size) exceeds cap \(XCLoomResourcePatchConstants.maxFileBytes)"
                )
            }
        }
        for rel in fileSizes.keys.sorted() {
            try XCLoomResourcePatchValidators.validateSafeRelPath(rel)
            if fileSha256[rel] == nil {
                throw XCLoomResourcePatchValidationError(
                    .missingFileDigest,
                    "referenced resource file missing from file_sha256: '\(rel)'"
                )
            }
        }

        var referencedFiles = Set<String>()
        var secondaryCarPaths = Set<String>()
        if let car = patchCarRelPath {
            try XCLoomResourcePatchValidators.validateSafeRelPath(car)
            if !XCLoomResourcePatchValidators.isCarRelPath(car) {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "patch_car_rel_path '\(car)' must end with .car"
                )
            }
            if fileSha256[car] == nil {
                throw XCLoomResourcePatchValidationError(.missingFileDigest, car)
            }
            referencedFiles.insert(car)
        }
        for bundleId in bundlePatchCarRelPaths.keys.sorted() {
            let car = bundlePatchCarRelPaths[bundleId]!
            try XCLoomResourcePatchValidators.validateSourceBundleId(bundleId)
            try XCLoomResourcePatchValidators.validateSafeRelPath(car)
            if !XCLoomResourcePatchValidators.isCarRelPath(car) {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "bundle_patch_car_rel_paths['\(bundleId)'] = '\(car)' must end with .car"
                )
            }
            if patchCarRelPath == car {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "bundle_patch_car_rel_paths['\(bundleId)'] aliases host patch_car_rel_path '\(car)'"
                )
            }
            if !secondaryCarPaths.insert(car).inserted {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "multiple bundles share secondary .car path '\(car)'"
                )
            }
            if fileSha256[car] == nil {
                throw XCLoomResourcePatchValidationError(.missingFileDigest, car)
            }
            referencedFiles.insert(car)
        }

        var lprojSet = Set<String>()
        for lproj in lprojRelPaths {
            try XCLoomResourcePatchValidators.validateSafeRelPath(lproj)
            if !XCLoomResourcePatchValidators.isLprojStringsRelPath(lproj) {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "lproj_rel_paths entry '\(lproj)' must be <...>/<locale>.lproj/<Table>.(strings|stringsdict)"
                )
            }
            if !lprojSet.insert(lproj).inserted {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "duplicate lproj_rel_paths entry '\(lproj)'"
                )
            }
            if fileSha256[lproj] == nil {
                throw XCLoomResourcePatchValidationError(.missingFileDigest, lproj)
            }
            referencedFiles.insert(lproj)
        }

        var plistSet = Set<String>()
        for plistRel in bundleInfoPlistRelPaths {
            try XCLoomResourcePatchValidators.validateSafeRelPath(plistRel)
            if !XCLoomResourcePatchValidators.isInfoPlistRelPath(plistRel) {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "bundle_info_plist_rel_paths entry '\(plistRel)' must end with Info.plist"
                )
            }
            if !plistSet.insert(plistRel).inserted {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "duplicate bundle_info_plist_rel_paths entry '\(plistRel)'"
                )
            }
            if fileSha256[plistRel] == nil {
                throw XCLoomResourcePatchValidationError(.missingFileDigest, plistRel)
            }
            referencedFiles.insert(plistRel)
        }

        for rel in fileSha256.keys.sorted() {
            if !referencedFiles.contains(rel) {
                throw XCLoomResourcePatchValidationError(.unreferencedFileDigest, rel)
            }
        }

        var updatedKeys = Set<XCLoomResourceEntryIdentity>()
        for entry in updated {
            try XCLoomResourcePatchValidators.validateSourceBundleId(entry.sourceBundleId)
            try entry.kind.validate()
            try entry.kind.validateEntryName(entry.compiledName)
            try XCLoomResourcePatchValidators.validateSafeRelPath(entry.artifactRelPath)
            if fileSha256[entry.artifactRelPath] == nil {
                throw XCLoomResourcePatchValidationError(.missingFileDigest, entry.artifactRelPath)
            }
            switch entry.kind {
            case .imageAsset, .colorAsset:
                if !XCLoomResourcePatchValidators.isCarRelPath(entry.artifactRelPath) {
                    throw XCLoomResourcePatchValidationError(
                        .invalidSchema,
                        "asset entry '\(entry.compiledName)' must reference a .car file, got '\(entry.artifactRelPath)'"
                    )
                }
                if let expectedBundleCar = bundlePatchCarRelPaths[entry.sourceBundleId] {
                    if expectedBundleCar != entry.artifactRelPath {
                        throw XCLoomResourcePatchValidationError(
                            .crossBundleCarMismatch,
                            "asset entry for '\(entry.sourceBundleId)' artifact '\(entry.artifactRelPath)' does not match '\(expectedBundleCar)'"
                        )
                    }
                } else if patchCarRelPath != entry.artifactRelPath {
                    throw XCLoomResourcePatchValidationError(
                        .unregisteredCarArtifact,
                        "(\(entry.sourceBundleId), \(entry.compiledName)) artifact '\(entry.artifactRelPath)' is not registered"
                    )
                }
            case .localizedStrings(let locale, let table, let format, _):
                if !lprojSet.contains(entry.artifactRelPath) {
                    throw XCLoomResourcePatchValidationError(
                        .lprojArtifactMismatch,
                        "localized entry (\(entry.sourceBundleId), \(entry.compiledName)) artifact '\(entry.artifactRelPath)' not listed in lproj_rel_paths"
                    )
                }
                if !XCLoomResourcePatchValidators.lprojPathMatches(
                    entry.artifactRelPath,
                    locale: locale,
                    table: table,
                    format: format
                ) {
                    throw XCLoomResourcePatchValidationError(
                        .lprojArtifactMismatch,
                        "localized artifact '\(entry.artifactRelPath)' does not match locale '\(locale)', table '\(table)', format '\(format.rawValue)'"
                    )
                }
            }
            if !updatedKeys.insert(entry.identity).inserted {
                throw XCLoomResourcePatchValidationError(
                    .duplicateKey,
                    "\(entry.sourceBundleId)::\(entry.compiledName)"
                )
            }
        }

        var deletedKeys = Set<XCLoomResourceEntryIdentity>()
        for tomb in deleted {
            try XCLoomResourcePatchValidators.validateSourceBundleId(tomb.sourceBundleId)
            try tomb.kind.validate()
            try tomb.kind.validateEntryName(tomb.compiledName)
            let ident = tomb.identity
            if !deletedKeys.insert(ident).inserted {
                throw XCLoomResourcePatchValidationError(
                    .duplicateKey,
                    "\(tomb.sourceBundleId)::\(tomb.compiledName)"
                )
            }
            if updatedKeys.contains(ident) {
                throw XCLoomResourcePatchValidationError(
                    .conflictingUpdatedAndDeletedKey,
                    "\(tomb.sourceBundleId)::\(tomb.compiledName)"
                )
            }
        }
    }

    // MARK: Strict JSON Decoding Helpers

    private static func isJsonBool(_ obj: Any) -> Bool {
        guard let num = obj as? NSNumber else { return false }
        return CFGetTypeID(num) == CFBooleanGetTypeID()
    }

    private static func decodeExactUInt32(_ dict: [String: Any], key: String) throws -> UInt32 {
        let u64 = try decodeExactUInt64(dict, key: key)
        guard u64 <= UInt64(UInt32.max) else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "field '\(key)' out of UInt32 range")
        }
        return UInt32(u64)
    }

    static func decodeExactUInt64Value(_ raw: Any, field: String) throws -> UInt64 {
        guard !isJsonBool(raw), let num = raw as? NSNumber else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "missing or invalid UInt64 field '\(field)'")
        }
        if CFNumberIsFloatType(num) || (raw is NSDecimalNumber) {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "field '\(field)' must be an integer, not a float")
        }
        if num.compare(NSNumber(value: 0)) == .orderedAscending {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "field '\(field)' must be a non-negative integer")
        }
        return num.uint64Value
    }

    private static func decodeExactUInt64(_ dict: [String: Any], key: String) throws -> UInt64 {
        guard let raw = dict[key] else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "missing or invalid UInt64 field '\(key)'")
        }
        return try decodeExactUInt64Value(raw, field: key)
    }

    private static func decodeRequiredString(_ dict: [String: Any], key: String) throws -> String {
        guard let str = dict[key] as? String else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "missing or non-string field '\(key)'")
        }
        return str
    }

    private static func decodeOptionalString(_ dict: [String: Any], key: String) throws -> String? {
        guard let raw = dict[key], !(raw is NSNull) else { return nil }
        guard let str = raw as? String else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "field '\(key)' must be a string or null")
        }
        return str
    }

    private static func decodeOptionalArray(_ dict: [String: Any], key: String) throws -> [Any] {
        guard let raw = dict[key], !(raw is NSNull) else { return [] }
        guard let arr = raw as? [Any] else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "field '\(key)' must be an array")
        }
        return arr
    }

    private static func decodeOptionalStringArray(_ dict: [String: Any], key: String) throws -> [String] {
        guard let raw = dict[key], !(raw is NSNull) else { return [] }
        guard let arr = raw as? [String] else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "field '\(key)' must be a string array")
        }
        return arr
    }

    private static func decodeOptionalStringMap(_ dict: [String: Any], key: String) throws -> [String: String] {
        guard let raw = dict[key], !(raw is NSNull) else { return [:] }
        guard let map = raw as? [String: String] else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "field '\(key)' must be a string map")
        }
        return map
    }

    private static func decodeRequiredStringMap(_ dict: [String: Any], key: String) throws -> [String: String] {
        guard let map = dict[key] as? [String: String] else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "missing or invalid string map '\(key)'")
        }
        return map
    }

    private static func decodeRequiredUInt64Map(_ dict: [String: Any], key: String) throws -> [String: UInt64] {
        guard let rawMap = dict[key] as? [String: Any] else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "missing or invalid integer map '\(key)'")
        }
        var out: [String: UInt64] = [:]
        out.reserveCapacity(rawMap.count)
        for (k, v) in rawMap {
            out[k] = try decodeExactUInt64Value(v, field: "file_sizes['\(k)']")
        }
        return out
    }

    private static func decodeEntryKind(_ dict: [String: Any]) throws -> XCLoomResourceEntryKind {
        let kindStr = try decodeRequiredString(dict, key: "kind")
        switch kindStr {
        case "image_asset":
            return .imageAsset
        case "color_asset":
            return .colorAsset
        case "localized_strings":
            let locale = try decodeRequiredString(dict, key: "locale")
            let table = try decodeRequiredString(dict, key: "table")
            let fmtStr = try decodeRequiredString(dict, key: "format")
            guard let fmt = XCLoomLocalizedTableFormat(rawValue: fmtStr) else {
                throw XCLoomResourcePatchValidationError(.invalidSchema, "unsupported format '\(fmtStr)'")
            }
            let scopeStr = try decodeRequiredString(dict, key: "scope")
            guard let scope = XCLoomLocalizedPatchScope(rawValue: scopeStr) else {
                throw XCLoomResourcePatchValidationError(.invalidSchema, "unsupported scope '\(scopeStr)'")
            }
            return .localizedStrings(locale: locale, table: table, format: fmt, scope: scope)
        default:
            throw XCLoomResourcePatchValidationError(.invalidSchema, "unsupported resource kind '\(kindStr)'")
        }
    }
}

// MARK: - Pure Validators (1:1 with `crates/xcloom-pack/src/resource_patch/types.rs`)

public enum XCLoomResourcePatchValidators {
    public static func validateSha256Hex(_ raw: String) throws {
        let bytes = Array(raw.utf8)
        guard bytes.count == 64 else {
            throw XCLoomResourcePatchValidationError(.invalidSha256, raw)
        }
        for b in bytes {
            let isDigit = (b >= 0x30 && b <= 0x39)
            let isLowerHex = (b >= 0x61 && b <= 0x66)
            if !isDigit && !isLowerHex {
                throw XCLoomResourcePatchValidationError(.invalidSha256, raw)
            }
        }
    }

    public static func validateBaselineCodeUuid(_ raw: String) throws {
        let bytes = Array(raw.utf8)
        guard bytes.count == 36 else {
            throw XCLoomResourcePatchValidationError(.invalidBaselineCodeUuid, raw)
        }
        for (idx, b) in bytes.enumerated() {
            if idx == 8 || idx == 13 || idx == 18 || idx == 23 {
                if b != 0x2d {
                    throw XCLoomResourcePatchValidationError(.invalidBaselineCodeUuid, raw)
                }
            } else {
                let isDigit = (b >= 0x30 && b <= 0x39)
                let isUpperHex = (b >= 0x41 && b <= 0x46)
                if !isDigit && !isUpperHex {
                    throw XCLoomResourcePatchValidationError(.invalidBaselineCodeUuid, raw)
                }
            }
        }
    }

    public static func validateSourceBundleId(_ raw: String) throws {
        let bytes = Array(raw.utf8)
        if bytes.isEmpty
            || bytes.count > XCLoomResourcePatchConstants.maxSourceBundleIdBytes
            || raw.contains("..") {
            throw XCLoomResourcePatchValidationError(.invalidSourceBundleId, raw)
        }
        for b in bytes {
            if b < 0x21 || b > 0x7e || b == 0x2f || b == 0x5c {
                throw XCLoomResourcePatchValidationError(.invalidSourceBundleId, raw)
            }
        }
    }

    public static func validateCompiledAssetName(_ raw: String) throws {
        let bytes = Array(raw.utf8)
        if bytes.isEmpty
            || bytes.count > XCLoomResourcePatchConstants.maxCompiledNameBytes
            || bytes.first == 0x2f
            || bytes.last == 0x2f {
            throw XCLoomResourcePatchValidationError(.invalidCompiledName, raw)
        }
        for b in bytes {
            if b == 0x5c || b < 0x20 || b == 0x7f {
                throw XCLoomResourcePatchValidationError(.invalidCompiledName, raw)
            }
        }
        for seg in raw.split(separator: "/", omittingEmptySubsequences: false) {
            if seg.isEmpty || seg == "." || seg == ".." {
                throw XCLoomResourcePatchValidationError(.invalidCompiledName, raw)
            }
        }
    }

    public static func validateLocalizedKey(_ raw: String) throws {
        let bytes = Array(raw.utf8)
        if bytes.isEmpty
            || bytes.count > XCLoomResourcePatchConstants.maxLocalizedKeyBytes
            || bytes.contains(0) {
            throw XCLoomResourcePatchValidationError(.invalidLocalizedKey, raw)
        }
    }

    public static func validateBundleLeafComponent(
        _ raw: String,
        errorKind: XCLoomResourcePatchErrorKind
    ) throws {
        let bytes = Array(raw.utf8)
        if bytes.isEmpty
            || bytes.count > 128
            || raw == "."
            || raw == ".."
            || raw.contains("..") {
            throw XCLoomResourcePatchValidationError(errorKind, raw)
        }
        for b in bytes {
            if b == 0x2f || b == 0x5c || b < 0x20 || b == 0x7f {
                throw XCLoomResourcePatchValidationError(errorKind, raw)
            }
        }
    }

    public static func validateSafeRelPath(_ raw: String) throws {
        let bytes = Array(raw.utf8)
        if bytes.isEmpty
            || bytes.count > XCLoomResourcePatchConstants.maxRelPathBytes
            || bytes.first == 0x2f
            || bytes.last == 0x2f {
            throw XCLoomResourcePatchValidationError(.invalidRelPath, raw)
        }
        for b in bytes {
            if b == 0x5c || b == 0x3a || b < 0x20 || b == 0x7f {
                throw XCLoomResourcePatchValidationError(.invalidRelPath, raw)
            }
        }
        for seg in raw.split(separator: "/", omittingEmptySubsequences: false) {
            if seg.isEmpty || seg == "." || seg == ".." {
                throw XCLoomResourcePatchValidationError(.invalidRelPath, raw)
            }
        }
    }

    public static func isCarRelPath(_ path: String) -> Bool {
        guard let leaf = path.split(separator: "/").last else { return false }
        return leaf.lowercased().hasSuffix(".car")
    }

    public static func isInfoPlistRelPath(_ path: String) -> Bool {
        guard let leaf = path.split(separator: "/").last else { return false }
        return leaf.lowercased() == "info.plist"
    }

    public static func isLprojStringsRelPath(_ path: String) -> Bool {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return false }
        let parent = parts[parts.count - 2].lowercased()
        let leaf = parts[parts.count - 1].lowercased()
        return parent.hasSuffix(".lproj")
            && (leaf.hasSuffix(".strings") || leaf.hasSuffix(".stringsdict"))
    }

    public static func lprojPathMatches(
        _ path: String,
        locale: String,
        table: String,
        format: XCLoomLocalizedTableFormat
    ) -> Bool {
        let parts = path.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return false }
        let parent = String(parts[parts.count - 2])
        let leaf = String(parts[parts.count - 1])
        let expectedParent = "\(locale).lproj"
        let expectedLeaf = "\(table).\(format.fileExtension)"
        return parent.lowercased() == expectedParent.lowercased()
            && leaf.lowercased() == expectedLeaf.lowercased()
    }
}

// MARK: - Standalone SHA-256 & Host LC_UUID Helpers

public func xcloomResourceSha256Hex(_ data: Data) -> String {
    #if canImport(CryptoKit)
    let digest = SHA256.hash(data: data)
    return digest.map { String(format: "%02x", $0) }.joined()
    #elseif canImport(CommonCrypto)
    var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
    data.withUnsafeBytes { ptr in
        _ = CC_SHA256(ptr.baseAddress, CC_LONG(data.count), &hash)
    }
    return hash.map { String(format: "%02x", $0) }.joined()
    #else
    return ""
    #endif
}

private func xcloomMachHeaderInfo(_ rawPtr: UnsafeRawPointer) -> (filetype: UInt32, ncmds: UInt32, sizeofcmds: UInt64, headerSize: Int)? {
    guard UInt(bitPattern: rawPtr) % UInt(MemoryLayout<UInt32>.alignment) == 0 else {
        return nil
    }
    let magic = rawPtr.load(as: UInt32.self)
    if magic == MH_MAGIC_64 {
        guard UInt(bitPattern: rawPtr) % UInt(MemoryLayout<mach_header_64>.alignment) == 0 else {
            return nil
        }
        let h64 = rawPtr.assumingMemoryBound(to: mach_header_64.self).pointee
        return (h64.filetype, h64.ncmds, UInt64(h64.sizeofcmds), MemoryLayout<mach_header_64>.size)
    } else if magic == MH_MAGIC {
        guard UInt(bitPattern: rawPtr) % UInt(MemoryLayout<mach_header>.alignment) == 0 else {
            return nil
        }
        let h32 = rawPtr.assumingMemoryBound(to: mach_header.self).pointee
        return (h32.filetype, h32.ncmds, UInt64(h32.sizeofcmds), MemoryLayout<mach_header>.size)
    }
    return nil
}

private func xcloomResourceExtractMachOUUID(_ rawPtr: UnsafeRawPointer) -> String? {
    guard let info = xcloomMachHeaderInfo(rawPtr) else { return nil }
    let cmdsBase = rawPtr.advanced(by: info.headerSize)
    let minLoadCmdSize = UInt64(MemoryLayout<load_command>.size)
    let uuidCmdSize = UInt64(MemoryLayout<uuid_command>.size)
    var offset: UInt64 = 0
    for _ in 0..<info.ncmds {
        guard offset <= info.sizeofcmds, info.sizeofcmds - offset >= minLoadCmdSize else { break }
        let cmdPtr = cmdsBase.advanced(by: Int(offset))
        let lc = cmdPtr.assumingMemoryBound(to: load_command.self).pointee
        let cmdSize = UInt64(lc.cmdsize)
        guard cmdSize >= minLoadCmdSize, cmdSize <= info.sizeofcmds - offset else { break }
        if lc.cmd == UInt32(LC_UUID) && cmdSize >= uuidCmdSize {
            let uc = cmdPtr.assumingMemoryBound(to: uuid_command.self).pointee
            return UUID(uuid: uc.uuid).uuidString.uppercased()
        }
        offset += cmdSize
    }
    return nil
}

private func xcloomMachHeaderLinksDebugDylib(_ rawPtr: UnsafeRawPointer, expectedName: String) -> Bool {
    guard !expectedName.isEmpty, let info = xcloomMachHeaderInfo(rawPtr) else {
        return false
    }
    let rpathRef = "@rpath/\(expectedName)"
    let execRef = "@executable_path/\(expectedName)"
    let loaderRef = "@loader_path/\(expectedName)"
    let cmdsBase = rawPtr.advanced(by: info.headerSize)
    let minLoadCmdSize = UInt64(MemoryLayout<load_command>.size)
    let dylibCmdSize = UInt64(MemoryLayout<dylib_command>.size)
    var offset: UInt64 = 0
    for _ in 0..<info.ncmds {
        guard offset <= info.sizeofcmds, info.sizeofcmds - offset >= minLoadCmdSize else { break }
        let cmdPtr = cmdsBase.advanced(by: Int(offset))
        let lc = cmdPtr.assumingMemoryBound(to: load_command.self).pointee
        let cmdSize = UInt64(lc.cmdsize)
        guard cmdSize >= minLoadCmdSize, cmdSize <= info.sizeofcmds - offset else { break }
        // Match LC_LOAD_DYLIB, LC_LAZY_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LOAD_UPWARD_DYLIB.
        if (lc.cmd == 0x0000_000c || lc.cmd == 0x0000_0020 || lc.cmd == 0x8000_0018
            || lc.cmd == 0x8000_001f || lc.cmd == 0x8000_0023),
           cmdSize >= dylibCmdSize {
            let dc = cmdPtr.assumingMemoryBound(to: dylib_command.self).pointee
            let nameOff = UInt64(dc.dylib.name.offset)
            if nameOff >= dylibCmdSize && nameOff < cmdSize {
                let maxLen = Int(cmdSize - nameOff)
                let strBase = cmdPtr.advanced(by: Int(nameOff)).assumingMemoryBound(to: UInt8.self)
                var actualLen = 0
                while actualLen < maxLen && strBase[actualLen] != 0 {
                    actualLen += 1
                }
                let buf = UnsafeBufferPointer(start: strBase, count: actualLen)
                if let loadPath = String(bytes: buf, encoding: .utf8),
                   loadPath == expectedName || loadPath == rpathRef || loadPath == execRef || loadPath == loaderRef {
                    return true
                }
            }
        }
        offset += cmdSize
    }
    return false
}

private func xcloomResourceStripPrivatePrefix(_ path: String) -> String {
    if path.hasPrefix("/private/var/") || path.hasPrefix("/private/tmp/") || path.hasPrefix("/private/etc/") {
        return String(path.dropFirst("/private".count))
    }
    return path
}

/// Canonical Swift resolver for the host app's active Mach-O `LC_UUID`, shared by both the
/// hot-agent kernel (`XCLoomColdLaunchBranchConfig.currentHostMachOUUID`) and standalone
/// `XCLoomResourceRouter`. Handles two-layer `.dev` active code dylibs, `branch_runtime.c`
/// `xcloom_branch_host_uuid`, Xcode `ENABLE_DEBUG_DYLIB = YES` `<Exec>.debug.dylib` (verified
/// via `LC_LOAD_DYLIB`), and `DYLD_INSERT_LIBRARIES` where dyld image index 0 is the injected
/// hot-agent dylib rather than the host `MH_EXECUTE`.
public func xcloomResolveHostMachOUUID() -> String? {
    let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
    typealias HostUuidFn = @convention(c) () -> UnsafePointer<CChar>?
    if let sym = dlsym(rtldDefault, "xcloom_two_layer_active_code_path"),
       let cPath = unsafeBitCast(sym, to: HostUuidFn.self)() {
        let activePath = String(cString: cPath).trimmingCharacters(in: .whitespacesAndNewlines)
        if !activePath.isEmpty {
            let targetNorm = xcloomResourceStripPrivatePrefix(activePath)
            let imgCount = _dyld_image_count()
            for dIdx in 0..<imgCount {
                guard let dHdr = _dyld_get_image_header(dIdx),
                      let info = xcloomMachHeaderInfo(UnsafeRawPointer(dHdr)),
                      info.filetype == UInt32(MH_DYLIB),
                      let dName = _dyld_get_image_name(dIdx) else { continue }
                if xcloomResourceStripPrivatePrefix(String(cString: dName)) == targetNorm,
                   let codeUuid = xcloomResourceExtractMachOUUID(UnsafeRawPointer(dHdr)) {
                    return codeUuid
                }
            }
        }
    }
    if let sym = dlsym(rtldDefault, "xcloom_branch_host_uuid"),
       let cStr = unsafeBitCast(sym, to: HostUuidFn.self)() {
        let s = String(cString: cStr).trimmingCharacters(in: .whitespacesAndNewlines)
        if !s.isEmpty {
            return s.uppercased()
        }
    }
    // Scan loaded dyld images for `MH_EXECUTE` instead of assuming index 0: under
    // `DYLD_INSERT_LIBRARIES` (on both `dyld_sim` and macOS `dyld`), image 0 is the injected
    // dylib while the host executable sits at a later index.
    let imgCount = _dyld_image_count()
    for idx in 0..<imgCount {
        guard let header = _dyld_get_image_header(idx) else { continue }
        let rawPtr = UnsafeRawPointer(header)
        guard let info = xcloomMachHeaderInfo(rawPtr),
              info.filetype == UInt32(MH_EXECUTE) else { continue }
        if let cName = _dyld_get_image_name(idx) {
            let execPath = String(cString: cName)
            let execName = (execPath as NSString).lastPathComponent
            if !execName.isEmpty && !execName.hasSuffix(".debug.dylib") {
                let expectedName = "\(execName).debug.dylib"
                if xcloomMachHeaderLinksDebugDylib(rawPtr, expectedName: expectedName) {
                    let targetNorm = xcloomResourceStripPrivatePrefix("\(execPath).debug.dylib")
                    for dIdx in 0..<imgCount {
                        guard let dHdr = _dyld_get_image_header(dIdx),
                              let dInfo = xcloomMachHeaderInfo(UnsafeRawPointer(dHdr)),
                              dInfo.filetype == UInt32(MH_DYLIB),
                              let dName = _dyld_get_image_name(dIdx) else { continue }
                        if xcloomResourceStripPrivatePrefix(String(cString: dName)) == targetNorm,
                           let dbgUuid = xcloomResourceExtractMachOUUID(UnsafeRawPointer(dHdr)) {
                            return dbgUuid
                        }
                    }
                }
            }
        }
        return xcloomResourceExtractMachOUUID(rawPtr)
    }
    return nil
}

public func xcloomResourceRouterHostMachOUUID() -> String {
    xcloomResolveHostMachOUUID() ?? ""
}

// MARK: - Wire Codec (`XCLRP1` Single Patch & `XCLRL1` CAS Layer-Ref Stack)

public struct XCLoomDecodedResourcePatchBundle: Sendable {
    public let manifest: XCLoomResourcePatchManifest
    public let manifestJsonData: Data
    public let files: [String: Data]
}

public struct XCLoomResourceLayerRef: Equatable, Sendable {
    public let sha256: String
    public let wireBytes: Int
    public let generation: UInt64

    public init(sha256: String, wireBytes: Int, generation: UInt64) {
        self.sha256 = sha256
        self.wireBytes = wireBytes
        self.generation = generation
    }
}

public struct XCLoomDecodedLayerRefStack: Equatable, Sendable {
    public let baselineCodeUuid: String
    public let layers: [XCLoomResourceLayerRef]
}

public enum XCLoomResourcePatchWireCodec {
    private static func hasMagic(_ data: Data, _ magic: [UInt8]) -> Bool {
        guard data.count >= magic.count else { return false }
        return data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return false
            }
            for i in 0..<magic.count where base[i] != magic[i] {
                return false
            }
            return true
        }
    }

    public static func looksLikeResourcePatchBundle(_ data: Data) -> Bool {
        hasMagic(data, XCLoomResourcePatchConstants.bundleMagic)
    }

    public static func looksLikeResourceLayerRefStack(_ data: Data) -> Bool {
        hasMagic(data, XCLoomResourcePatchConstants.layerRefStackMagic)
    }

    private static func readUInt32BE(_ data: Data, offset: inout Int) throws -> UInt32 {
        guard offset >= 0, offset + 4 <= data.count else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "truncated UInt32 in resource patch bundle")
        }
        let v: UInt32 = data.withUnsafeBytes { raw in
            let p = raw.baseAddress!.assumingMemoryBound(to: UInt8.self).advanced(by: offset)
            return (UInt32(p[0]) << 24)
                | (UInt32(p[1]) << 16)
                | (UInt32(p[2]) << 8)
                | UInt32(p[3])
        }
        offset += 4
        return v
    }

    private static func readUInt64BE(_ data: Data, offset: inout Int) throws -> UInt64 {
        guard offset >= 0, offset + 8 <= data.count else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "truncated UInt64 in resource patch bundle")
        }
        let v: UInt64 = data.withUnsafeBytes { raw in
            let p = raw.baseAddress!.assumingMemoryBound(to: UInt8.self).advanced(by: offset)
            var acc: UInt64 = 0
            for i in 0..<8 {
                acc = (acc << 8) | UInt64(p[i])
            }
            return acc
        }
        offset += 8
        return v
    }

    private static func sliceData(_ data: Data, offset: Int, length: Int) -> Data {
        let lo = data.index(data.startIndex, offsetBy: offset)
        let hi = data.index(lo, offsetBy: length)
        return data.subdata(in: lo..<hi)
    }

    private static func appendUInt32BE(_ out: inout Data, _ value: UInt32) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
    }

    private static func appendUInt64BE(_ out: inout Data, _ value: UInt64) {
        var be = value.bigEndian
        withUnsafeBytes(of: &be) { out.append(contentsOf: $0) }
    }

    public static func decodeAndVerifyBundle(_ data: Data) throws -> XCLoomDecodedResourcePatchBundle {
        if data.count > XCLoomResourcePatchConstants.maxBundleBytes {
            throw XCLoomResourcePatchValidationError(
                .fileSizeTooLarge,
                "resource patch bundle size \(data.count) exceeds cap \(XCLoomResourcePatchConstants.maxBundleBytes)"
            )
        }
        let magicLen = XCLoomResourcePatchConstants.bundleMagic.count
        guard data.count >= magicLen + 4 else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "resource patch bundle truncated")
        }
        guard looksLikeResourcePatchBundle(data) else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "invalid resource patch bundle magic")
        }

        var cursor = magicLen
        let entryCount = Int(try readUInt32BE(data, offset: &cursor))
        let maxEntries = XCLoomResourcePatchConstants.maxFiles + 1
        guard entryCount >= 1 && entryCount <= maxEntries else {
            throw XCLoomResourcePatchValidationError(
                .invalidSchema,
                "resource patch bundle entry count \(entryCount) outside 1...\(maxEntries)"
            )
        }

        var rawEntries: [(String, Data)] = []
        rawEntries.reserveCapacity(entryCount)
        var foldedPaths = Set<String>()

        for idx in 0..<entryCount {
            let pathLen = Int(try readUInt32BE(data, offset: &cursor))
            if pathLen == 0 || pathLen > XCLoomResourcePatchConstants.maxRelPathBytes {
                throw XCLoomResourcePatchValidationError(.invalidRelPath, "invalid path length \(pathLen)")
            }
            guard cursor + pathLen <= data.count else {
                throw XCLoomResourcePatchValidationError(.invalidSchema, "truncated path at entry \(idx)")
            }
            let pathData = sliceData(data, offset: cursor, length: pathLen)
            guard let rel = String(data: pathData, encoding: .utf8) else {
                throw XCLoomResourcePatchValidationError(.invalidRelPath, "non-UTF-8 path at entry \(idx)")
            }
            cursor += pathLen
            try XCLoomResourcePatchValidators.validateSafeRelPath(rel)
            if !foldedPaths.insert(rel.lowercased()).inserted {
                throw XCLoomResourcePatchValidationError(.caseFoldedPathCollision, rel)
            }

            let dataLenU64 = try readUInt64BE(data, offset: &cursor)
            let cap = (idx == 0)
                ? UInt64(XCLoomResourcePatchConstants.maxManifestBytes)
                : XCLoomResourcePatchConstants.maxFileBytes
            if dataLenU64 > cap {
                throw XCLoomResourcePatchValidationError(.fileSizeTooLarge, "\(rel): \(dataLenU64)")
            }
            let dataLen = Int(dataLenU64)
            guard dataLen <= data.count - cursor else {
                throw XCLoomResourcePatchValidationError(.invalidSchema, "truncated payload for '\(rel)'")
            }
            let slice = sliceData(data, offset: cursor, length: dataLen)
            cursor += dataLen
            rawEntries.append((rel, slice))
        }

        if cursor != data.count {
            throw XCLoomResourcePatchValidationError(
                .invalidSchema,
                "resource patch bundle contains \(data.count - cursor) trailing byte(s)"
            )
        }
        guard rawEntries[0].0 == "manifest.json" else {
            throw XCLoomResourcePatchValidationError(
                .invalidSchema,
                "bundle entry 0 must be 'manifest.json', got '\(rawEntries[0].0)'"
            )
        }

        let manifestJsonData = rawEntries[0].1
        let manifest = try XCLoomResourcePatchManifest.parseAndValidate(jsonData: manifestJsonData)
        if rawEntries.count - 1 != manifest.fileSha256.count {
            throw XCLoomResourcePatchValidationError(
                .invalidSchema,
                "bundle file count \(rawEntries.count - 1) != manifest file_sha256 count \(manifest.fileSha256.count)"
            )
        }

        var files: [String: Data] = [:]
        files.reserveCapacity(rawEntries.count - 1)
        for (rel, payload) in rawEntries.dropFirst() {
            guard let expectedSha = manifest.fileSha256[rel] else {
                throw XCLoomResourcePatchValidationError(.unreferencedFileDigest, rel)
            }
            guard let expectedSize = manifest.fileSizes[rel] else {
                throw XCLoomResourcePatchValidationError(.missingFileSize, rel)
            }
            if UInt64(payload.count) != expectedSize {
                throw XCLoomResourcePatchValidationError(
                    .invalidSchema,
                    "file '\(rel)' size \(payload.count) != expected \(expectedSize)"
                )
            }
            let actualSha = xcloomResourceSha256Hex(payload)
            if actualSha != expectedSha {
                throw XCLoomResourcePatchValidationError(
                    .invalidSha256,
                    "file '\(rel)' sha256 mismatch: expected \(expectedSha), got \(actualSha)"
                )
            }
            files[rel] = payload
        }

        return XCLoomDecodedResourcePatchBundle(
            manifest: manifest,
            manifestJsonData: manifestJsonData,
            files: files
        )
    }

    public static func encodeDirectoryToBundle(dirURL: URL) throws -> Data {
        let fm = FileManager.default
        let manifestURL = dirURL.appendingPathComponent("manifest.json", isDirectory: false)
        guard let manifestData = readRegularBounded(at: manifestURL, maxBytes: XCLoomResourcePatchConstants.maxManifestBytes) else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "cannot read manifest.json at \(manifestURL.path)")
        }
        let manifest = try XCLoomResourcePatchManifest.parseAndValidate(jsonData: manifestData)

        let sortedRels = manifest.fileSha256.keys.sorted()
        var out = Data()
        out.append(contentsOf: XCLoomResourcePatchConstants.bundleMagic)
        appendUInt32BE(&out, UInt32(1 + sortedRels.count))

        func pushEntry(_ rel: String, _ payload: Data) throws {
            let relBytes = Array(rel.utf8)
            appendUInt32BE(&out, UInt32(relBytes.count))
            out.append(contentsOf: relBytes)
            appendUInt64BE(&out, UInt64(payload.count))
            out.append(payload)
            if out.count > XCLoomResourcePatchConstants.maxBundleBytes {
                throw XCLoomResourcePatchValidationError(.fileSizeTooLarge, "encoded bundle exceeds cap")
            }
        }

        try pushEntry("manifest.json", manifestData)
        for rel in sortedRels {
            let full = dirURL.appendingPathComponent(rel, isDirectory: false)
            guard fm.fileExists(atPath: full.path),
                  let bytes = readRegularBounded(at: full, maxBytes: Int(XCLoomResourcePatchConstants.maxFileBytes)) else {
                throw XCLoomResourcePatchValidationError(.missingFileDigest, "missing or unreadable staged file '\(rel)'")
            }
            guard let expectedSize = manifest.fileSizes[rel], UInt64(bytes.count) == expectedSize else {
                throw XCLoomResourcePatchValidationError(.invalidSchema, "size mismatch for '\(rel)'")
            }
            guard let expectedSha = manifest.fileSha256[rel], xcloomResourceSha256Hex(bytes) == expectedSha else {
                throw XCLoomResourcePatchValidationError(.invalidSha256, "sha256 mismatch for '\(rel)'")
            }
            try pushEntry(rel, bytes)
        }
        return out
    }

    /// Encode a lightweight `XCLRL1` CAS layer-reference stack persisted in `store/objects/<sha>`
    /// (referencing immutable directories under `store/res_layers/<layer_sha>/`).
    public static func encodeLayerRefStack(
        baselineCodeUuid: String,
        layers: [XCLoomResourceLayerRef]
    ) throws -> Data {
        try XCLoomResourcePatchValidators.validateBaselineCodeUuid(baselineCodeUuid)
        guard !layers.isEmpty else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "resource layer ref stack must be non-empty")
        }
        guard layers.count <= XCLoomResourcePatchConstants.maxActiveLayers else {
            throw XCLoomResourcePatchValidationError(
                .resourceStackFull,
                "resource layer stack count \(layers.count) exceeds limit \(XCLoomResourcePatchConstants.maxActiveLayers)"
            )
        }
        var totalWireBytes = 0
        var layerDicts: [[String: Any]] = []
        layerDicts.reserveCapacity(layers.count)
        for ref in layers {
            try XCLoomResourcePatchValidators.validateSha256Hex(ref.sha256)
            guard ref.wireBytes > 0, ref.wireBytes <= XCLoomResourcePatchConstants.maxBundleBytes else {
                throw XCLoomResourcePatchValidationError(.fileSizeTooLarge, "layer wire_bytes \(ref.wireBytes) out of bounds")
            }
            totalWireBytes += ref.wireBytes
            if totalWireBytes > XCLoomResourcePatchConstants.maxBundleBytes {
                throw XCLoomResourcePatchValidationError(
                    .resourceStackFull,
                    "cumulative resource stack size \(totalWireBytes) exceeds limit \(XCLoomResourcePatchConstants.maxBundleBytes)"
                )
            }
            layerDicts.append([
                "sha256": ref.sha256,
                "wire_bytes": ref.wireBytes,
                "generation": ref.generation
            ])
        }
        let body: [String: Any] = [
            "schema_version": Int(XCLoomResourcePatchConstants.schemaVersion),
            "baseline_code_uuid": baselineCodeUuid,
            "layers": layerDicts
        ]
        let jsonData = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
        var out = Data(capacity: XCLoomResourcePatchConstants.layerRefStackMagic.count + jsonData.count)
        out.append(contentsOf: XCLoomResourcePatchConstants.layerRefStackMagic)
        out.append(jsonData)
        return out
    }

    public static func decodeLayerRefStack(_ data: Data) throws -> XCLoomDecodedLayerRefStack {
        guard data.count <= XCLoomResourcePatchConstants.maxManifestBytes else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "resource layer ref stack exceeds manifest cap")
        }
        let magicLen = XCLoomResourcePatchConstants.layerRefStackMagic.count
        guard data.count > magicLen, looksLikeResourceLayerRefStack(data) else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "invalid resource layer ref stack magic")
        }
        let jsonData = sliceData(data, offset: magicLen, length: data.count - magicLen)
        guard let root = (try? JSONSerialization.jsonObject(with: jsonData)) as? [String: Any] else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "resource layer ref stack is not a JSON object")
        }
        guard let rawVer = root["schema_version"],
              let verU64 = try? XCLoomResourcePatchManifest.decodeExactUInt64Value(rawVer, field: "schema_version"),
              verU64 == UInt64(XCLoomResourcePatchConstants.schemaVersion) else {
            throw XCLoomResourcePatchValidationError(.unsupportedSchemaVersion, "unsupported layer ref stack schema_version")
        }
        guard let uuid = root["baseline_code_uuid"] as? String else {
            throw XCLoomResourcePatchValidationError(.invalidBaselineCodeUuid, "missing baseline_code_uuid in layer ref stack")
        }
        try XCLoomResourcePatchValidators.validateBaselineCodeUuid(uuid)
        guard let rawLayers = root["layers"] as? [[String: Any]],
              !rawLayers.isEmpty,
              rawLayers.count <= XCLoomResourcePatchConstants.maxActiveLayers else {
            throw XCLoomResourcePatchValidationError(.invalidSchema, "invalid layers array in layer ref stack")
        }
        var totalWireBytes = 0
        var refs: [XCLoomResourceLayerRef] = []
        refs.reserveCapacity(rawLayers.count)
        for item in rawLayers {
            guard let sha = item["sha256"] as? String else {
                throw XCLoomResourcePatchValidationError(.invalidSha256, "missing layer sha256")
            }
            try XCLoomResourcePatchValidators.validateSha256Hex(sha)
            guard let rawWb = item["wire_bytes"],
                  let wbU64 = try? XCLoomResourcePatchManifest.decodeExactUInt64Value(rawWb, field: "wire_bytes"),
                  wbU64 > 0,
                  wbU64 <= UInt64(XCLoomResourcePatchConstants.maxBundleBytes) else {
                throw XCLoomResourcePatchValidationError(.fileSizeTooLarge, "invalid layer wire_bytes")
            }
            guard let rawGen = item["generation"],
                  let genU64 = try? XCLoomResourcePatchManifest.decodeExactUInt64Value(rawGen, field: "generation"),
                  genU64 >= 1 else {
                throw XCLoomResourcePatchValidationError(.invalidGeneration, "invalid layer generation")
            }
            let wb = Int(wbU64)
            totalWireBytes += wb
            if totalWireBytes > XCLoomResourcePatchConstants.maxBundleBytes {
                throw XCLoomResourcePatchValidationError(.resourceStackFull, "layer ref stack exceeds size cap")
            }
            refs.append(XCLoomResourceLayerRef(sha256: sha, wireBytes: wb, generation: genU64))
        }
        return XCLoomDecodedLayerRefStack(baselineCodeUuid: uuid, layers: refs)
    }

    /// Extract all referenced CAS layer SHA-256 digests from a persisted `XCLRL1` layer-ref stack
    /// so A2 GC pins every live `store/res_layers/<sha>/` directory without re-decoding assets.
    public static func extractLayerShasFromPersistedObject(_ data: Data) -> Set<String> {
        if looksLikeResourceLayerRefStack(data),
           let decoded = try? decodeLayerRefStack(data) {
            return Set(decoded.layers.map { $0.sha256 })
        }
        return []
    }

    private static func readRegularBounded(at url: URL, maxBytes: Int) -> Data? {
        var st = stat()
        guard lstat(url.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size >= 0,
              st.st_size <= off_t(maxBytes) else {
            return nil
        }
        return try? Data(contentsOf: url, options: [.mappedIfSafe])
    }
}

#endif
