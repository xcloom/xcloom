//! Request contract table for the App Store Connect endpoints this crate calls.
//!
//! Every constraint below was checked by hand against Apple's public App Store Connect API
//! reference (https://developer.apple.com/documentation/appstoreconnectapi) on 2026-11-19,
//! using the documentation JSON under
//! `https://developer.apple.com/tutorials/data/documentation/appstoreconnectapi/<page>.json`.
//! The `doc` field of each entry names the reference page. This is a small hand-written
//! subset (resource `type`, required members, enum values, query keys and `limit` maxima),
//! not a copy of Apple's OpenAPI specification.
//!
//! Test mock servers wrap their routers with [`enforce`], which rejects any non-conforming
//! `/v1/*` request with a 4xx JSON:API error. A request to a `/v1/*` endpoint that is not in
//! the table is rejected too, so new endpoints must be added here (after checking the docs).

use axum::body::Body;
use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

/// Apple reference page root used in `doc` fields.
pub(crate) const DOC_ROOT: &str = "https://developer.apple.com/documentation/appstoreconnectapi/";

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Str,
    /// Integer with an inclusive minimum.
    Int {
        min: i64,
    },
    Bool,
    Enum(&'static [&'static str]),
    /// `Checksums` object: `{ file?: {hash?, algorithm?}, composite?: {hash?, algorithm?} }`.
    Checksums,
    /// `[CapabilitySetting]` array.
    CapabilitySettings,
}

#[derive(Clone, Copy)]
pub(crate) struct Attr {
    pub name: &'static str,
    pub required: bool,
    pub kind: Kind,
}

#[derive(Clone, Copy)]
pub(crate) struct Rel {
    pub name: &'static str,
    pub required: bool,
    pub type_: &'static str,
    pub to_many: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum Body_ {
    None,
    Object {
        type_: &'static str,
        requires_id: bool,
        attributes_required: bool,
        attributes: &'static [Attr],
        relationships_required: bool,
        relationships: &'static [Rel],
    },
    /// Linkage request: `{"data": [{"type": type_, "id": ...}, ...]}`.
    Linkages {
        type_: &'static str,
    },
}

#[derive(Clone, Copy)]
pub(crate) struct Query {
    pub key: &'static str,
    /// Allowed comma-separated values; empty means any non-empty string.
    pub values: &'static [&'static str],
}

pub(crate) struct Endpoint {
    pub method: &'static str,
    /// Path pattern, `{id}` matches one path segment.
    pub path: &'static str,
    pub doc: &'static str,
    pub body: Body_,
    pub query: &'static [Query],
    pub limit_max: Option<u32>,
}

// ---- Enumerations (docs: platform, bundleidplatform, certificatetype, capabilitytype, checksumalgorithm) ----

pub(crate) const PLATFORM: &[&str] = &["IOS", "MAC_OS", "TV_OS", "VISION_OS"];
pub(crate) const BUNDLE_ID_PLATFORM: &[&str] = &["IOS", "MAC_OS", "UNIVERSAL"];
pub(crate) const CERTIFICATE_TYPE: &[&str] = &[
    "APPLE_PAY",
    "APPLE_PAY_MERCHANT_IDENTITY",
    "APPLE_PAY_PSP_IDENTITY",
    "APPLE_PAY_RSA",
    "DEVELOPER_ID_KEXT",
    "DEVELOPER_ID_KEXT_G2",
    "DEVELOPER_ID_APPLICATION",
    "DEVELOPER_ID_APPLICATION_G2",
    "DEVELOPMENT",
    "DISTRIBUTION",
    "IDENTITY_ACCESS",
    "IOS_DEVELOPMENT",
    "IOS_DISTRIBUTION",
    "MAC_APP_DISTRIBUTION",
    "MAC_INSTALLER_DISTRIBUTION",
    "MAC_APP_DEVELOPMENT",
    "PASS_TYPE_ID",
    "PASS_TYPE_ID_WITH_NFC",
];
pub(crate) const PROFILE_TYPE: &[&str] = &[
    "IOS_APP_DEVELOPMENT",
    "IOS_APP_STORE",
    "IOS_APP_ADHOC",
    "IOS_APP_INHOUSE",
    "MAC_APP_DEVELOPMENT",
    "MAC_APP_STORE",
    "MAC_APP_DIRECT",
    "TVOS_APP_DEVELOPMENT",
    "TVOS_APP_STORE",
    "TVOS_APP_ADHOC",
    "TVOS_APP_INHOUSE",
    "MAC_CATALYST_APP_DEVELOPMENT",
    "MAC_CATALYST_APP_STORE",
    "MAC_CATALYST_APP_DIRECT",
];
pub(crate) const CAPABILITY_TYPE: &[&str] = &[
    "ICLOUD",
    "IN_APP_PURCHASE",
    "GAME_CENTER",
    "PUSH_NOTIFICATIONS",
    "WALLET",
    "INTER_APP_AUDIO",
    "MAPS",
    "ASSOCIATED_DOMAINS",
    "PERSONAL_VPN",
    "APP_GROUPS",
    "HEALTHKIT",
    "HOMEKIT",
    "WIRELESS_ACCESSORY_CONFIGURATION",
    "APPLE_PAY",
    "DATA_PROTECTION",
    "SIRIKIT",
    "NETWORK_EXTENSIONS",
    "MULTIPATH",
    "HOT_SPOT",
    "NFC_TAG_READING",
    "CLASSKIT",
    "AUTOFILL_CREDENTIAL_PROVIDER",
    "ACCESS_WIFI_INFORMATION",
    "NETWORK_CUSTOM_PROTOCOL",
    "COREMEDIA_HLS_LOW_LATENCY",
    "SYSTEM_EXTENSION_INSTALL",
    "USER_MANAGEMENT",
    "APPLE_ID_AUTH",
];
/// `CapabilitySetting.key` (doc: capabilitysetting).
pub(crate) const CAPABILITY_SETTING_KEY: &[&str] = &[
    "ICLOUD_VERSION",
    "DATA_PROTECTION_PERMISSION_LEVEL",
    "APPLE_ID_AUTH_APP_CONSENT",
];
/// `CapabilityOption.key` (doc: capabilityoption).
pub(crate) const CAPABILITY_OPTION_KEY: &[&str] = &[
    "XCODE_5",
    "XCODE_6",
    "COMPLETE_PROTECTION",
    "PROTECTED_UNLESS_OPEN",
    "PROTECTED_UNTIL_FIRST_USER_AUTH",
    "PRIMARY_APP_CONSENT",
];
pub(crate) const CHECKSUM_ALGORITHM: &[&str] = &["MD5", "SHA_256"];
pub(crate) const BUILD_UPLOAD_ASSET_TYPE: &[&str] = &["ASSET", "ASSET_DESCRIPTION", "ASSET_SPI"];
pub(crate) const BUILD_UPLOAD_UTI: &[&str] = &[
    "com.apple.binary-property-list",
    "com.apple.ipa",
    "com.apple.pkg",
    "com.apple.xml-property-list",
    "com.pkware.zip-archive",
];

const fn a(name: &'static str, required: bool, kind: Kind) -> Attr {
    Attr {
        name,
        required,
        kind,
    }
}
const fn r(name: &'static str, required: bool, type_: &'static str, to_many: bool) -> Rel {
    Rel {
        name,
        required,
        type_,
        to_many,
    }
}
const fn q(key: &'static str, values: &'static [&'static str]) -> Query {
    Query { key, values }
}

pub(crate) static ENDPOINTS: &[Endpoint] = &[
    // ---------------- Build uploads ----------------
    Endpoint {
        method: "POST",
        path: "/v1/buildUploads",
        doc: "builduploadcreaterequest",
        body: Body_::Object {
            type_: "buildUploads",
            requires_id: false,
            attributes_required: true,
            attributes: &[
                a("cfBundleShortVersionString", true, Kind::Str),
                a("cfBundleVersion", true, Kind::Str),
                a("platform", true, Kind::Enum(PLATFORM)),
            ],
            relationships_required: true,
            relationships: &[r("app", true, "apps", false)],
        },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "GET",
        path: "/v1/buildUploads/{id}",
        doc: "get-v1-builduploads-_id_",
        body: Body_::None,
        query: &[q(
            "include",
            &["build", "assetFile", "assetDescriptionFile", "assetSpiFile"],
        )],
        limit_max: None,
    },
    Endpoint {
        method: "POST",
        path: "/v1/buildUploadFiles",
        doc: "builduploadfilecreaterequest",
        body: Body_::Object {
            type_: "buildUploadFiles",
            requires_id: false,
            attributes_required: true,
            attributes: &[
                a("assetType", true, Kind::Enum(BUILD_UPLOAD_ASSET_TYPE)),
                a("fileName", true, Kind::Str),
                a("fileSize", true, Kind::Int { min: 1 }),
                a("uti", true, Kind::Enum(BUILD_UPLOAD_UTI)),
            ],
            relationships_required: true,
            relationships: &[r("buildUpload", true, "buildUploads", false)],
        },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "PATCH",
        path: "/v1/buildUploadFiles/{id}",
        doc: "builduploadfileupdaterequest",
        body: Body_::Object {
            type_: "buildUploadFiles",
            requires_id: true,
            attributes_required: false,
            attributes: &[
                a("sourceFileChecksums", false, Kind::Checksums),
                a("uploaded", false, Kind::Bool),
            ],
            relationships_required: false,
            relationships: &[],
        },
        query: &[],
        limit_max: None,
    },
    // ---------------- Apps / builds ----------------
    Endpoint {
        method: "GET",
        path: "/v1/apps",
        doc: "get-v1-apps",
        body: Body_::None,
        query: &[q("filter[bundleId]", &[]), q("cursor", &[])],
        limit_max: Some(200),
    },
    Endpoint {
        method: "GET",
        path: "/v1/builds",
        doc: "get-v1-builds",
        body: Body_::None,
        query: &[
            q("filter[app]", &[]),
            q("filter[version]", &[]),
            q("filter[preReleaseVersion.version]", &[]),
            q(
                "sort",
                &[
                    "version",
                    "-version",
                    "uploadedDate",
                    "-uploadedDate",
                    "preReleaseVersion",
                    "-preReleaseVersion",
                ],
            ),
            q("cursor", &[]),
        ],
        limit_max: Some(200),
    },
    Endpoint {
        method: "GET",
        path: "/v1/builds/{id}",
        doc: "get-v1-builds-_id_",
        body: Body_::None,
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "PATCH",
        path: "/v1/builds/{id}",
        doc: "buildupdaterequest",
        body: Body_::Object {
            type_: "builds",
            requires_id: true,
            attributes_required: false,
            attributes: &[
                a("expired", false, Kind::Bool),
                a("usesNonExemptEncryption", false, Kind::Bool),
            ],
            relationships_required: false,
            relationships: &[],
        },
        query: &[],
        limit_max: None,
    },
    // ---------------- TestFlight ----------------
    Endpoint {
        method: "GET",
        path: "/v1/betaBuildLocalizations",
        doc: "get-v1-betabuildlocalizations",
        body: Body_::None,
        query: &[
            q("filter[build]", &[]),
            q("filter[locale]", &[]),
            q("cursor", &[]),
        ],
        limit_max: Some(200),
    },
    Endpoint {
        method: "POST",
        path: "/v1/betaBuildLocalizations",
        doc: "betabuildlocalizationcreaterequest",
        body: Body_::Object {
            type_: "betaBuildLocalizations",
            requires_id: false,
            attributes_required: true,
            attributes: &[
                a("locale", true, Kind::Str),
                a("whatsNew", false, Kind::Str),
            ],
            relationships_required: true,
            relationships: &[r("build", true, "builds", false)],
        },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "PATCH",
        path: "/v1/betaBuildLocalizations/{id}",
        doc: "betabuildlocalizationupdaterequest",
        body: Body_::Object {
            type_: "betaBuildLocalizations",
            requires_id: true,
            attributes_required: false,
            attributes: &[a("whatsNew", false, Kind::Str)],
            relationships_required: false,
            relationships: &[],
        },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "GET",
        path: "/v1/betaGroups",
        doc: "get-v1-betagroups",
        body: Body_::None,
        query: &[q("filter[app]", &[]), q("cursor", &[])],
        limit_max: Some(200),
    },
    Endpoint {
        method: "POST",
        path: "/v1/betaGroups/{id}/relationships/builds",
        doc: "betagroupbuildslinkagesrequest",
        body: Body_::Linkages { type_: "builds" },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "POST",
        path: "/v1/betaAppReviewSubmissions",
        doc: "betaappreviewsubmissioncreaterequest",
        body: Body_::Object {
            type_: "betaAppReviewSubmissions",
            requires_id: false,
            attributes_required: false,
            attributes: &[],
            relationships_required: true,
            relationships: &[r("build", true, "builds", false)],
        },
        query: &[],
        limit_max: None,
    },
    // ---------------- Provisioning ----------------
    Endpoint {
        method: "GET",
        path: "/v1/certificates",
        doc: "get-v1-certificates",
        body: Body_::None,
        query: &[
            q("filter[certificateType]", CERTIFICATE_TYPE),
            q("cursor", &[]),
        ],
        limit_max: Some(200),
    },
    Endpoint {
        method: "POST",
        path: "/v1/certificates",
        doc: "certificatecreaterequest",
        body: Body_::Object {
            type_: "certificates",
            requires_id: false,
            attributes_required: true,
            attributes: &[
                a("certificateType", true, Kind::Enum(CERTIFICATE_TYPE)),
                a("csrContent", true, Kind::Str),
            ],
            relationships_required: false,
            relationships: &[],
        },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "DELETE",
        path: "/v1/certificates/{id}",
        doc: "delete-v1-certificates-_id_",
        body: Body_::None,
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "GET",
        path: "/v1/bundleIds",
        doc: "get-v1-bundleids",
        body: Body_::None,
        query: &[
            q("filter[identifier]", &[]),
            q("filter[platform]", BUNDLE_ID_PLATFORM),
            q("cursor", &[]),
        ],
        limit_max: Some(200),
    },
    Endpoint {
        method: "POST",
        path: "/v1/bundleIds",
        doc: "bundleidcreaterequest",
        body: Body_::Object {
            type_: "bundleIds",
            requires_id: false,
            attributes_required: true,
            attributes: &[
                a("identifier", true, Kind::Str),
                a("name", true, Kind::Str),
                a("platform", true, Kind::Enum(BUNDLE_ID_PLATFORM)),
                a("seedId", false, Kind::Str),
            ],
            relationships_required: false,
            relationships: &[],
        },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "GET",
        path: "/v1/bundleIds/{id}/bundleIdCapabilities",
        doc: "get-v1-bundleids-_id_-bundleidcapabilities",
        body: Body_::None,
        query: &[q("cursor", &[])],
        // Apple's live ASC API v1 rejects `limit` on this nested relationship endpoint with
        // HTTP 400 PARAMETER_ERROR.ILLEGAL even though the generated OpenAPI doc lists it.
        limit_max: None,
    },
    Endpoint {
        method: "POST",
        path: "/v1/bundleIdCapabilities",
        doc: "bundleidcapabilitycreaterequest",
        body: Body_::Object {
            type_: "bundleIdCapabilities",
            requires_id: false,
            attributes_required: true,
            attributes: &[
                a("capabilityType", true, Kind::Enum(CAPABILITY_TYPE)),
                a("settings", false, Kind::CapabilitySettings),
            ],
            relationships_required: true,
            relationships: &[r("bundleId", true, "bundleIds", false)],
        },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "GET",
        path: "/v1/devices",
        doc: "get-v1-devices",
        body: Body_::None,
        query: &[
            q("filter[platform]", BUNDLE_ID_PLATFORM),
            q("filter[status]", &["ENABLED", "DISABLED"]),
            q("filter[udid]", &[]),
            q("cursor", &[]),
        ],
        limit_max: Some(200),
    },
    Endpoint {
        method: "POST",
        path: "/v1/devices",
        doc: "devicecreaterequest",
        body: Body_::Object {
            type_: "devices",
            requires_id: false,
            attributes_required: true,
            attributes: &[
                a("name", true, Kind::Str),
                a("platform", true, Kind::Enum(BUNDLE_ID_PLATFORM)),
                a("udid", true, Kind::Str),
            ],
            relationships_required: false,
            relationships: &[],
        },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "GET",
        path: "/v1/profiles",
        doc: "get-v1-profiles",
        body: Body_::None,
        query: &[
            q("filter[profileType]", PROFILE_TYPE),
            q("filter[name]", &[]),
            q("filter[profileState]", &["ACTIVE", "INVALID"]),
            q("cursor", &[]),
        ],
        limit_max: Some(200),
    },
    Endpoint {
        method: "POST",
        path: "/v1/profiles",
        doc: "profilecreaterequest",
        body: Body_::Object {
            type_: "profiles",
            requires_id: false,
            attributes_required: true,
            attributes: &[
                a("name", true, Kind::Str),
                a("profileType", true, Kind::Enum(PROFILE_TYPE)),
            ],
            relationships_required: true,
            relationships: &[
                r("bundleId", true, "bundleIds", false),
                r("certificates", true, "certificates", true),
                r("devices", false, "devices", true),
            ],
        },
        query: &[],
        limit_max: None,
    },
    Endpoint {
        method: "DELETE",
        path: "/v1/profiles/{id}",
        doc: "delete-v1-profiles-_id_",
        body: Body_::None,
        query: &[],
        limit_max: None,
    },
];

fn path_matches(pattern: &str, path: &str) -> bool {
    let ps: Vec<&str> = pattern.trim_matches('/').split('/').collect();
    let xs: Vec<&str> = path.trim_matches('/').split('/').collect();
    ps.len() == xs.len()
        && ps
            .iter()
            .zip(xs.iter())
            .all(|(p, x)| (*p == "{id}" && !x.is_empty()) || p == x)
}

pub(crate) fn find_endpoint(method: &str, path: &str) -> Option<&'static Endpoint> {
    ENDPOINTS
        .iter()
        .find(|e| e.method.eq_ignore_ascii_case(method) && path_matches(e.path, path))
}

fn check_value(where_: &str, kind: Kind, v: &Value, errs: &mut Vec<String>) {
    match kind {
        Kind::Str => {
            if !v.is_string() {
                errs.push(format!("{where_} must be a string"));
            }
        }
        Kind::Int { min } => match v.as_i64() {
            Some(n) if n >= min => {}
            _ => errs.push(format!("{where_} must be an integer >= {min}")),
        },
        Kind::Bool => {
            if !v.is_boolean() {
                errs.push(format!("{where_} must be a boolean"));
            }
        }
        Kind::Enum(allowed) => match v.as_str() {
            Some(s) if allowed.contains(&s) => {}
            other => errs.push(format!("{where_} = {other:?} is not one of {allowed:?}")),
        },
        Kind::Checksums => {
            let Some(obj) = v.as_object() else {
                errs.push(format!("{where_} must be an object"));
                return;
            };
            for (k, part) in obj {
                if k != "file" && k != "composite" {
                    errs.push(format!("{where_}.{k} is not a documented member"));
                    continue;
                }
                let Some(p) = part.as_object() else {
                    errs.push(format!("{where_}.{k} must be an object"));
                    continue;
                };
                for (pk, pv) in p {
                    match pk.as_str() {
                        "hash" => check_value(&format!("{where_}.{k}.hash"), Kind::Str, pv, errs),
                        "algorithm" => check_value(
                            &format!("{where_}.{k}.algorithm"),
                            Kind::Enum(CHECKSUM_ALGORITHM),
                            pv,
                            errs,
                        ),
                        other => {
                            errs.push(format!("{where_}.{k}.{other} is not a documented member"))
                        }
                    }
                }
            }
        }
        Kind::CapabilitySettings => {
            let Some(arr) = v.as_array() else {
                errs.push(format!("{where_} must be an array"));
                return;
            };
            for (i, s) in arr.iter().enumerate() {
                if let Some(k) = s.get("key") {
                    check_value(
                        &format!("{where_}[{i}].key"),
                        Kind::Enum(CAPABILITY_SETTING_KEY),
                        k,
                        errs,
                    );
                }
                if let Some(opts) = s.get("options").and_then(|o| o.as_array()) {
                    for (j, o) in opts.iter().enumerate() {
                        if let Some(k) = o.get("key") {
                            check_value(
                                &format!("{where_}[{i}].options[{j}].key"),
                                Kind::Enum(CAPABILITY_OPTION_KEY),
                                k,
                                errs,
                            );
                        }
                    }
                }
            }
        }
    }
}

fn check_linkage(where_: &str, v: &Value, type_: &str, errs: &mut Vec<String>) {
    if v["type"].as_str() != Some(type_) {
        errs.push(format!(
            "{where_}.type must be \"{type_}\" (got {})",
            v["type"]
        ));
    }
    if v["id"].as_str().map(|s| s.is_empty()).unwrap_or(true) {
        errs.push(format!("{where_}.id must be a non-empty string"));
    }
}

/// Validate a request against the contract table. Returns the list of violations.
pub(crate) fn validate(
    method: &str,
    path: &str,
    query: &[(String, String)],
    body: &[u8],
) -> Vec<String> {
    let mut errs = Vec::new();
    let Some(ep) = find_endpoint(method, path) else {
        errs.push(format!(
            "{method} {path} is not in the contract table (check Apple docs, then add it)"
        ));
        return errs;
    };
    for (k, v) in query {
        if k == "limit" {
            match (v.parse::<u32>(), ep.limit_max) {
                (Ok(n), Some(max)) if n >= 1 && n <= max => {}
                _ => errs.push(format!(
                    "query limit={v} not allowed (max {:?})",
                    ep.limit_max
                )),
            }
            continue;
        }
        let Some(qd) = ep.query.iter().find(|qd| qd.key == k) else {
            errs.push(format!(
                "query parameter {k} not in contract for {method} {}",
                ep.path
            ));
            continue;
        };
        if v.is_empty() {
            errs.push(format!("query parameter {k} is empty"));
        }
        if !qd.values.is_empty() {
            for part in v.split(',') {
                if !qd.values.contains(&part) {
                    errs.push(format!("query {k}={part} is not one of {:?}", qd.values));
                }
            }
        }
    }

    match ep.body {
        Body_::None => {
            if !body.is_empty() {
                errs.push(format!("{method} {path} must not carry a request body"));
            }
        }
        Body_::Linkages { type_ } => {
            let Ok(v) = serde_json::from_slice::<Value>(body) else {
                errs.push("request body is not JSON".into());
                return errs;
            };
            match v["data"].as_array() {
                Some(arr) if !arr.is_empty() => {
                    for (i, it) in arr.iter().enumerate() {
                        check_linkage(&format!("data[{i}]"), it, type_, &mut errs);
                    }
                }
                _ => errs.push("data must be a non-empty array of linkages".into()),
            }
        }
        Body_::Object {
            type_,
            requires_id,
            attributes_required,
            attributes,
            relationships_required,
            relationships,
        } => {
            let Ok(v) = serde_json::from_slice::<Value>(body) else {
                errs.push("request body is not JSON".into());
                return errs;
            };
            let data = &v["data"];
            if !data.is_object() {
                errs.push("data must be an object".into());
                return errs;
            }
            if data["type"].as_str() != Some(type_) {
                errs.push(format!(
                    "data.type must be \"{type_}\" (got {})",
                    data["type"]
                ));
            }
            if requires_id {
                let id_ok = data["id"].as_str().map(|s| !s.is_empty()).unwrap_or(false);
                let path_id = path.trim_matches('/').split('/').nth(2).unwrap_or("");
                if !id_ok {
                    errs.push("data.id is required".into());
                } else if data["id"].as_str() != Some(path_id) {
                    errs.push(format!("data.id must equal the path id {path_id}"));
                }
            }
            match data.get("attributes") {
                None if attributes_required => errs.push("data.attributes is required".into()),
                None => {}
                Some(attrs) => {
                    let Some(obj) = attrs.as_object() else {
                        errs.push("data.attributes must be an object".into());
                        return errs;
                    };
                    for spec in attributes {
                        match obj.get(spec.name) {
                            None if spec.required => {
                                errs.push(format!("data.attributes.{} is required", spec.name))
                            }
                            None => {}
                            Some(val) => check_value(
                                &format!("data.attributes.{}", spec.name),
                                spec.kind,
                                val,
                                &mut errs,
                            ),
                        }
                    }
                    for k in obj.keys() {
                        if !attributes.iter().any(|s| s.name == k) {
                            errs.push(format!("data.attributes.{k} is not a documented attribute"));
                        }
                    }
                }
            }
            match data.get("relationships") {
                None if relationships_required => {
                    errs.push("data.relationships is required".into())
                }
                None => {}
                Some(rels) => {
                    let Some(obj) = rels.as_object() else {
                        errs.push("data.relationships must be an object".into());
                        return errs;
                    };
                    for spec in relationships {
                        match obj.get(spec.name) {
                            None if spec.required => {
                                errs.push(format!("data.relationships.{} is required", spec.name))
                            }
                            None => {}
                            Some(rv) => {
                                let where_ = format!("data.relationships.{}.data", spec.name);
                                if spec.to_many {
                                    match rv["data"].as_array() {
                                        Some(arr) => {
                                            for (i, it) in arr.iter().enumerate() {
                                                check_linkage(
                                                    &format!("{where_}[{i}]"),
                                                    it,
                                                    spec.type_,
                                                    &mut errs,
                                                );
                                            }
                                        }
                                        None => errs.push(format!("{where_} must be an array")),
                                    }
                                } else {
                                    check_linkage(&where_, &rv["data"], spec.type_, &mut errs);
                                }
                            }
                        }
                    }
                    for k in obj.keys() {
                        if !relationships.iter().any(|s| s.name == k) {
                            errs.push(format!(
                                "data.relationships.{k} is not a documented relationship"
                            ));
                        }
                    }
                }
            }
        }
    }
    errs
}

fn parse_query(raw: Option<&str>) -> Vec<(String, String)> {
    let Some(raw) = raw else { return Vec::new() };
    raw.split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (pct_decode(k), pct_decode(v))
        })
        .collect()
}

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(byte) = h {
                    out.push(byte);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn reject(status: StatusCode, code: &str, detail: String) -> Response {
    (
        status,
        axum::Json(json!({
            "errors": [{
                "status": status.as_u16().to_string(),
                "code": code,
                "title": "Request rejected by the xcloom ASC contract table",
                "detail": detail,
            }]
        })),
    )
        .into_response()
}

/// Axum middleware for test mock servers: validates every `/v1/*` request against
/// [`ENDPOINTS`] and rejects violations with a JSON:API 4xx error (as App Store Connect does).
pub(crate) async fn enforce(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if !path.starts_with("/v1/") {
        return next.run(req).await;
    }
    let method = req.method().clone();
    let auth_ok = req
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .map(|s| s.starts_with("Bearer ") && s.len() > "Bearer ".len())
        .unwrap_or(false);
    if !auth_ok {
        return reject(
            StatusCode::UNAUTHORIZED,
            "NOT_AUTHORIZED",
            "missing Bearer token".into(),
        );
    }
    let query = parse_query(req.uri().query());
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, 64 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return reject(
                StatusCode::BAD_REQUEST,
                "PARAMETER_ERROR.INVALID",
                e.to_string(),
            )
        }
    };
    let errs = validate(method.as_str(), &path, &query, &bytes);
    if !errs.is_empty() {
        let status = if find_endpoint(method.as_str(), &path).is_none() {
            StatusCode::NOT_FOUND
        } else if method == Method::GET || method == Method::DELETE {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        return reject(status, "ENTITY_ERROR", errs.join("; "));
    }
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(v: Value) -> Vec<u8> {
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn contract_table_documents_every_entry_and_rejects_unknown_endpoints() {
        for ep in ENDPOINTS {
            assert!(
                !ep.doc.is_empty(),
                "{} {} lacks a doc page",
                ep.method,
                ep.path
            );
            assert!(ep.path.starts_with("/v1/"));
        }
        assert!(DOC_ROOT.starts_with("https://developer.apple.com/"));
        assert!(!validate("POST", "/v1/notARealResource", &[], b"{}").is_empty());
    }

    #[test]
    fn contract_rejects_build_asset_type_and_accepts_documented_build_upload_file() {
        let bad = body(json!({"data": {"type": "buildUploadFiles",
            "attributes": {"fileName": "A.ipa", "fileSize": 10, "assetType": "BUILD", "uti": "com.apple.ipa"},
            "relationships": {"buildUpload": {"data": {"type": "buildUploads", "id": "BU"}}}}}));
        let errs = validate("POST", "/v1/buildUploadFiles", &[], &bad);
        assert!(errs.iter().any(|e| e.contains("assetType")), "{errs:?}");

        let good = body(json!({"data": {"type": "buildUploadFiles",
            "attributes": {"fileName": "A.ipa", "fileSize": 10, "assetType": "ASSET", "uti": "com.apple.ipa"},
            "relationships": {"buildUpload": {"data": {"type": "buildUploads", "id": "BU"}}}}}));
        assert!(validate("POST", "/v1/buildUploadFiles", &[], &good).is_empty());

        let bad_uti = body(json!({"data": {"type": "buildUploadFiles",
            "attributes": {"fileName": "A.ipa", "fileSize": 10, "assetType": "ASSET", "uti": "public.data"},
            "relationships": {"buildUpload": {"data": {"type": "buildUploads", "id": "BU"}}}}}));
        assert!(!validate("POST", "/v1/buildUploadFiles", &[], &bad_uti).is_empty());
    }

    #[test]
    fn contract_checks_required_members_unknown_attributes_query_and_limits() {
        let missing = body(
            json!({"data": {"type": "certificates", "attributes": {"certificateType": "IOS_DISTRIBUTION"}}}),
        );
        assert!(validate("POST", "/v1/certificates", &[], &missing)
            .iter()
            .any(|e| e.contains("csrContent")));
        let unknown = body(json!({"data": {"type": "bundleIdCapabilities",
            "attributes": {"capabilityType": "SIGN_IN_WITH_APPLE"},
            "relationships": {"bundleId": {"data": {"type": "bundleIds", "id": "B"}}}}}));
        assert!(!validate("POST", "/v1/bundleIdCapabilities", &[], &unknown).is_empty());
        let wrong_id = body(
            json!({"data": {"type": "builds", "id": "OTHER", "attributes": {"usesNonExemptEncryption": false}}}),
        );
        assert!(!validate("PATCH", "/v1/builds/B1", &[], &wrong_id).is_empty());
        assert!(!validate(
            "GET",
            "/v1/certificates",
            &[("limit".into(), "500".into())],
            b""
        )
        .is_empty());
        assert!(validate(
            "GET",
            "/v1/certificates",
            &[("limit".into(), "200".into())],
            b""
        )
        .is_empty());
        assert!(!validate(
            "GET",
            "/v1/buildUploads/X",
            &[("include".into(), "nope".into())],
            b""
        )
        .is_empty());
        assert_eq!(pct_decode("filter%5Bapp%5D"), "filter[app]");
    }

    #[test]
    fn contract_rejects_limit_on_bundle_id_capabilities_relationship() {
        let errs = validate(
            "GET",
            "/v1/bundleIds/BID123/bundleIdCapabilities",
            &[("limit".into(), "200".into())],
            b"",
        );
        assert!(
            errs.iter().any(|e| e.contains("limit")),
            "expected contract error rejecting `limit` on bundleIdCapabilities, got {errs:?}"
        );
        assert!(validate("GET", "/v1/bundleIds/BID123/bundleIdCapabilities", &[], b"").is_empty());
        assert!(validate(
            "GET",
            "/v1/bundleIds/BID123/bundleIdCapabilities",
            &[("cursor".into(), "page2".into())],
            b""
        )
        .is_empty());
    }
}
