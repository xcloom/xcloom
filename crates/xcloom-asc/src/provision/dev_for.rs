//! Pure `.dev` side-by-side provisioning metadata, manual checklist generation, and annual Apple
//! device-quota warnings shared between `--dry-run` plans and live `xcloom provision --dev-for`
//! executions.

use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One setup item that Apple's App Store Connect API v1 cannot automate for a `.dev` side-by-side
/// build (for example creating/associating App Groups or iCloud Containers in Apple Developer
/// Portal, updating server-side AASA or Sign in with Apple `aud` allowlists, configuring APNs
/// topics, or signing with a Free Apple ID account).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManualChecklistItem {
    pub category: String,
    pub title: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundle_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entitlement_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identifiers: Vec<String>,
}

/// Summary of one target discovered by `xcloom provision --dev-for <repo-or-app>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevProvisionTargetSummary {
    pub kind: String,
    pub original_bundle_id: String,
    pub dev_bundle_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entitlement_keys: Vec<String>,
}

/// Summary of all targets discovered from a repository or `.app` bundle for `--dev-for`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevProvisionDiscoverySummary {
    pub source_kind: String,
    pub source_path: String,
    pub suffix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub targets: Vec<DevProvisionTargetSummary>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved_targets: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

fn non_empty_plist_value(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Boolean(b)) => *b,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(Value::Array(arr)) => !arr.is_empty(),
        Some(Value::Dictionary(d)) => !d.is_empty(),
        _ => false,
    }
}

fn extract_string_values(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_string()]
            }
        }
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_string)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    }
}

fn suffix_container_id(raw: &str, suffix: &str) -> String {
    if suffix.is_empty() || raw.contains('*') || raw.contains("$(") || raw.ends_with(suffix) {
        raw.to_string()
    } else {
        format!("{raw}{suffix}")
    }
}

/// Compute the structured manual-action checklist for capabilities and account constraints that
/// Apple's App Store Connect API v1 cannot automate during `xcloom provision --dev-for`.
pub fn compute_dev_manual_checklist(
    dev_bundle_ids: &[String],
    entitlements_by_bundle_id: &BTreeMap<String, Dictionary>,
    has_asc_api_credentials: bool,
    bundle_id_suffix: &str,
) -> Vec<ManualChecklistItem> {
    let mut items = Vec::new();

    let mut app_group_bundles = BTreeSet::new();
    let mut app_group_ids = BTreeSet::new();
    let mut icloud_bundles = BTreeSet::new();
    let mut icloud_keys = BTreeSet::new();
    let mut icloud_ids = BTreeSet::new();
    let mut aasa_bundles = BTreeSet::new();
    let mut aasa_domains = BTreeSet::new();
    let mut siwa_bundles = BTreeSet::new();
    let mut push_bundles = BTreeSet::new();
    let mut push_keys = BTreeSet::new();

    for (bid, ent) in entitlements_by_bundle_id {
        if non_empty_plist_value(ent.get("com.apple.security.application-groups")) {
            app_group_bundles.insert(bid.clone());
            for g in extract_string_values(ent.get("com.apple.security.application-groups")) {
                app_group_ids.insert(g);
            }
        }

        let mut has_icloud = false;
        for key in [
            "com.apple.developer.icloud-container-identifiers",
            "icloud-container-identifiers",
            "com.apple.developer.ubiquity-kvstore-identifier",
            "com.apple.developer.icloud-services",
        ] {
            if non_empty_plist_value(ent.get(key)) {
                has_icloud = true;
                icloud_keys.insert(key.to_string());
                if key != "com.apple.developer.icloud-services" {
                    for cid in extract_string_values(ent.get(key)) {
                        icloud_ids.insert(cid);
                    }
                }
            }
        }
        if has_icloud {
            icloud_bundles.insert(bid.clone());
        }

        if non_empty_plist_value(ent.get("com.apple.developer.associated-domains")) {
            aasa_bundles.insert(bid.clone());
            for dom in extract_string_values(ent.get("com.apple.developer.associated-domains")) {
                aasa_domains.insert(dom);
            }
        }

        if non_empty_plist_value(ent.get("com.apple.developer.applesignin")) {
            siwa_bundles.insert(bid.clone());
        }

        let mut has_push = false;
        for key in ["aps-environment", "com.apple.developer.aps-environment"] {
            if non_empty_plist_value(ent.get(key)) {
                has_push = true;
                push_keys.insert(key.to_string());
            }
        }
        if has_push {
            push_bundles.insert(bid.clone());
        }
    }

    if !app_group_bundles.is_empty() {
        let bundles: Vec<String> = app_group_bundles.into_iter().collect();
        let raw_ids: Vec<String> = app_group_ids.into_iter().collect();
        let dev_ids: Vec<String> = raw_ids
            .iter()
            .map(|id| suffix_container_id(id, bundle_id_suffix))
            .collect();
        let detail = if dev_ids.is_empty() {
            format!(
                "ASC API v1 enables the APP_GROUPS capability on {}, but cannot create or assign App Group containers. Create and associate the App Group(s) in Apple Developer Portal -> Identifiers -> App Groups, then re-run `xcloom provision --force-refresh`.",
                bundles.join(", ")
            )
        } else {
            format!(
                "ASC API v1 enables the APP_GROUPS capability on {}, but cannot create or assign App Group containers. In Apple Developer Portal, create/assign App Group(s) [{}] (or suffixed [{}] for `xcloom preview --entitlements rewrite`) to these App IDs, then refresh the .dev profiles.",
                bundles.join(", "),
                raw_ids.join(", "),
                dev_ids.join(", ")
            )
        };
        items.push(ManualChecklistItem {
            category: "app_groups".to_string(),
            title: "Associate App Groups in Apple Developer Portal".to_string(),
            detail,
            bundle_ids: bundles,
            entitlement_keys: vec!["com.apple.security.application-groups".to_string()],
            identifiers: raw_ids,
        });
    }

    if !icloud_bundles.is_empty() {
        let bundles: Vec<String> = icloud_bundles.into_iter().collect();
        let keys: Vec<String> = icloud_keys.into_iter().collect();
        let raw_ids: Vec<String> = icloud_ids.into_iter().collect();
        let dev_ids: Vec<String> = raw_ids
            .iter()
            .map(|id| suffix_container_id(id, bundle_id_suffix))
            .collect();
        let detail = if dev_ids.is_empty() {
            format!(
                "ASC API v1 enables the ICLOUD capability on {}, but cannot create or assign iCloud Containers or CloudKit schemas. Assign iCloud containers in Apple Developer Portal and refresh the .dev profiles.",
                bundles.join(", ")
            )
        } else {
            format!(
                "ASC API v1 enables the ICLOUD capability on {}, but cannot create or assign iCloud Containers or CloudKit schemas. In Apple Developer Portal, create/assign container(s) [{}] (or suffixed [{}] for `xcloom preview --entitlements rewrite`) to these App IDs, then refresh the .dev profiles.",
                bundles.join(", "),
                raw_ids.join(", "),
                dev_ids.join(", ")
            )
        };
        items.push(ManualChecklistItem {
            category: "icloud_containers".to_string(),
            title: "Create and assign iCloud Containers in Apple Developer Portal".to_string(),
            detail,
            bundle_ids: bundles,
            entitlement_keys: keys,
            identifiers: raw_ids,
        });
    }

    if !aasa_bundles.is_empty() {
        let bundles: Vec<String> = aasa_bundles.into_iter().collect();
        let domains: Vec<String> = aasa_domains.into_iter().collect();
        items.push(ManualChecklistItem {
            category: "associated_domains".to_string(),
            title: "Update server apple-app-site-association (AASA) for .dev bundle IDs".to_string(),
            detail: format!(
                "ASC API v1 enables ASSOCIATED_DOMAINS on {}, but Universal Links / webcredentials require hosting `<TEAM_ID>.<dev_bundle_id>` in `/.well-known/apple-app-site-association` for domain(s) [{}].",
                bundles.join(", "),
                domains.join(", ")
            ),
            bundle_ids: bundles,
            entitlement_keys: vec!["com.apple.developer.associated-domains".to_string()],
            identifiers: domains,
        });
    }

    if !siwa_bundles.is_empty() {
        let bundles: Vec<String> = siwa_bundles.into_iter().collect();
        items.push(ManualChecklistItem {
            category: "sign_in_with_apple".to_string(),
            title: "Allow .dev bundle IDs in Sign in with Apple server config (`aud`)".to_string(),
            detail: format!(
                "ASC API v1 enables APPLE_ID_AUTH on {}, but your auth backend must accept these `.dev` bundle IDs in the Sign in with Apple identity-token `aud` allowlist (and Services ID grouping in Developer Portal if sharing user identifiers).",
                bundles.join(", ")
            ),
            bundle_ids: bundles,
            entitlement_keys: vec!["com.apple.developer.applesignin".to_string()],
            identifiers: Vec::new(),
        });
    }

    if !push_bundles.is_empty() {
        let bundles: Vec<String> = push_bundles.into_iter().collect();
        let keys: Vec<String> = push_keys.into_iter().collect();
        items.push(ManualChecklistItem {
            category: "push_notifications".to_string(),
            title: "Configure APNs topic / push certificate for .dev bundle IDs".to_string(),
            detail: format!(
                "ASC API v1 enables PUSH_NOTIFICATIONS on {}, but push delivery targets the sandbox APNs environment with topic(s) [{}]. Token-based `.p8` APNs keys cover the team once your backend sends to the `.dev` topic; legacy certificate-based push requires generating a `.dev` APNs certificate in Apple Developer Portal.",
                bundles.join(", "),
                bundles.join(", ")
            ),
            bundle_ids: bundles,
            entitlement_keys: keys,
            identifiers: Vec::new(),
        });
    }

    let all_dev_bundles: Vec<String> = dev_bundle_ids.to_vec();
    let free_detail = if has_asc_api_credentials {
        format!(
            "App Store Connect API keys (`AuthKey_<ID>.p8`) are only available to paid Apple Developer Program memberships. Contributors using a Free Apple ID account cannot run `xcloom provision --dev-for` and must sign [{}] via Xcode Personal Team (7-day profiles, without Push, App Groups, iCloud, Associated Domains, or Sign in with Apple).",
            all_dev_bundles.join(", ")
        )
    } else {
        format!(
            "No App Store Connect API credentials found. Free Apple ID accounts do not provide ASC API keys (`AuthKey_<ID>.p8`), so `xcloom provision --dev-for` cannot register [{}] automatically. Enroll in the Apple Developer Program for ASC API provisioning, or sign via Xcode Personal Team (7-day profiles, limited capabilities).",
            all_dev_bundles.join(", ")
        )
    };
    items.push(ManualChecklistItem {
        category: "free_apple_id_account".to_string(),
        title: "Free Apple ID accounts (no ASC API Key)".to_string(),
        detail: free_detail,
        bundle_ids: all_dev_bundles,
        entitlement_keys: Vec::new(),
        identifiers: Vec::new(),
    });

    items
}

/// Format the explicit irreversible annual Apple Developer device-quota warning emitted whenever
/// new UDID(s) are planned or registered via `POST /v1/devices`.
pub fn format_device_quota_warning(new_device_udids: &[String], dry_run: bool) -> String {
    let verb = if dry_run {
        "Would register"
    } else {
        "Registered"
    };
    format!(
        "Irreversible annual Apple device quota: {verb} {} new device UDID(s) [{}]. Apple Developer accounts cap registrations at 100 devices per device family per membership year; disabling a device later does not reclaim its slot until membership renewal.",
        new_device_udids.len(),
        new_device_udids.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checklist_covers_all_non_automatable_capabilities_and_free_apple_id() {
        let mut main_ent = Dictionary::new();
        main_ent.insert(
            "com.apple.security.application-groups".into(),
            Value::Array(vec![Value::String("group.com.acme.app".into())]),
        );
        main_ent.insert(
            "com.apple.developer.icloud-container-identifiers".into(),
            Value::Array(vec![Value::String("iCloud.com.acme.app".into())]),
        );
        main_ent.insert(
            "com.apple.developer.associated-domains".into(),
            Value::Array(vec![Value::String("applinks:acme.example".into())]),
        );
        main_ent.insert(
            "com.apple.developer.applesignin".into(),
            Value::Array(vec![Value::String("Default".into())]),
        );
        main_ent.insert(
            "aps-environment".into(),
            Value::String("development".into()),
        );

        let mut ext_ent = Dictionary::new();
        ext_ent.insert(
            "com.apple.security.application-groups".into(),
            Value::Array(vec![Value::String("group.com.acme.app".into())]),
        );

        let mut map = BTreeMap::new();
        map.insert("com.acme.app.dev".to_string(), main_ent);
        map.insert("com.acme.app.dev.widgets".to_string(), ext_ent);
        let ids = vec![
            "com.acme.app.dev".to_string(),
            "com.acme.app.dev.widgets".to_string(),
        ];

        let with_creds = compute_dev_manual_checklist(&ids, &map, true, ".dev");
        let cats: Vec<&str> = with_creds.iter().map(|i| i.category.as_str()).collect();
        assert_eq!(
            cats,
            vec![
                "app_groups",
                "icloud_containers",
                "associated_domains",
                "sign_in_with_apple",
                "push_notifications",
                "free_apple_id_account",
            ]
        );
        assert_eq!(with_creds[0].bundle_ids, ids);
        assert!(with_creds[0].detail.contains("group.com.acme.app.dev"));
        assert!(with_creds[1].detail.contains("iCloud.com.acme.app.dev"));
        assert!(with_creds[2].detail.contains("applinks:acme.example"));
        assert!(with_creds[3].detail.contains("aud"));
        assert!(with_creds[4].detail.contains("com.acme.app.dev"));
        assert!(with_creds[5].detail.contains("Personal Team"));

        let no_creds = compute_dev_manual_checklist(&ids, &BTreeMap::new(), false, ".dev");
        assert_eq!(no_creds.len(), 1);
        assert_eq!(no_creds[0].category, "free_apple_id_account");
        assert!(no_creds[0]
            .detail
            .contains("No App Store Connect API credentials found"));
    }

    #[test]
    fn device_quota_warning_distinguishes_dry_run_and_live() {
        let udids = vec!["00008140-000A1B2C3D4E5F99".to_string()];
        let dry = format_device_quota_warning(&udids, true);
        assert!(dry.contains("Would register 1 new device"));
        assert!(dry.contains("100 devices"));
        assert!(dry.contains("00008140-000A1B2C3D4E5F99"));
        let live = format_device_quota_warning(&udids, false);
        assert!(live.contains("Registered 1 new device"));
    }
}
