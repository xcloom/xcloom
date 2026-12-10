use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use xcloom_core::config::ExportMethod;
use xcloom_core::plist_ext::extract_cms_plist;

/// Distribution / signing channel of a provisioning profile, inferred from its embedded CMS plist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileChannel {
    Development,
    AdHoc,
    AppStore,
    Enterprise,
}

impl ProfileChannel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::AdHoc => "ad-hoc",
            Self::AppStore => "app-store",
            Self::Enterprise => "enterprise",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "development"
            | "dev"
            | "ios-app-development"
            | "mac-app-development"
            | "tvos-app-development" => Ok(Self::Development),
            "ad-hoc" | "adhoc" | "ios-app-adhoc" | "tvos-app-adhoc" => Ok(Self::AdHoc),
            "app-store" | "appstore" | "ios-app-store" | "mac-app-store" | "tvos-app-store" => {
                Ok(Self::AppStore)
            }
            "enterprise" | "in-house" | "inhouse" => Ok(Self::Enterprise),
            other => bail!("unsupported provisioning profile channel '{other}'"),
        }
    }

    pub fn from_export_method(method: ExportMethod) -> Self {
        match method {
            ExportMethod::Development => Self::Development,
            ExportMethod::AdHoc => Self::AdHoc,
            ExportMethod::AppStore => Self::AppStore,
            ExportMethod::Enterprise => Self::Enterprise,
        }
    }
}

/// Full parsed metadata from an Apple `.mobileprovision` / `.provisionprofile` CMS envelope.
#[derive(Debug, Clone)]
pub struct ProvisioningProfileMeta {
    pub raw_bytes: Vec<u8>,
    pub uuid: String,
    pub name: String,
    pub team_id: String,
    /// `ApplicationIdentifierPrefix[0]` (without trailing dot). May differ from `team_id` for
    /// legacy App IDs created before single-Team prefixes; never assume `app_id_prefix == team_id`.
    pub app_id_prefix: String,
    /// Raw `Entitlements.application-identifier` (or `com.apple.application-identifier`), e.g.
    /// `ABCDE12345.com.example.*` or `LEGACY1234.com.example.app`.
    pub app_id_pattern: String,
    /// Bundle ID pattern with `<app_id_prefix>.` stripped (e.g. `com.example.*` or `*`).
    pub bundle_id_pattern: String,
    pub creation_unix: Option<i64>,
    /// `ExpirationDate` in Unix seconds (`0` only when absent from minimal synthetic test fixtures).
    pub expiration_unix: i64,
    /// Lowercase 64-char hex SHA-256 of each DER certificate in `DeveloperCertificates`.
    pub cert_sha256s: Vec<String>,
    /// Device UDIDs listed in `ProvisionedDevices`.
    pub provisioned_udids: Vec<String>,
    /// `ProvisionsAllDevices` (`true` for Enterprise / In-House profiles).
    pub provisions_all_devices: bool,
    pub profile_channel: ProfileChannel,
    pub entitlements: Dictionary,
}

fn system_time_to_unix(ts: SystemTime) -> i64 {
    match ts.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

fn unix_now_secs() -> i64 {
    system_time_to_unix(SystemTime::now())
}

fn strip_bundle_id_pattern(app_id_pattern: &str, app_id_prefix: &str, team_id: &str) -> String {
    let raw = app_id_pattern.trim();
    if raw.is_empty() {
        return String::new();
    }
    if !app_id_prefix.is_empty() {
        let p = format!("{app_id_prefix}.");
        if let Some(rest) = raw.strip_prefix(&p) {
            return rest.to_string();
        }
    }
    if !team_id.is_empty() {
        let p = format!("{team_id}.");
        if let Some(rest) = raw.strip_prefix(&p) {
            return rest.to_string();
        }
    }
    if let Some((_, rest)) = raw.split_once('.') {
        return rest.to_string();
    }
    raw.to_string()
}

impl ProvisioningProfileMeta {
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read(path)
            .with_context(|| format!("reading provisioning profile {}", path.display()))?;
        Self::from_bytes(raw).with_context(|| format!("parsing CMS plist in {}", path.display()))
    }

    pub fn from_bytes(raw: Vec<u8>) -> Result<Self> {
        let pl =
            extract_cms_plist(&raw).context("extracting CMS plist from provisioning profile")?;
        let ent = pl
            .get("Entitlements")
            .and_then(Value::as_dictionary)
            .cloned()
            .unwrap_or_default();

        let uuid = pl
            .get("UUID")
            .and_then(Value::as_string)
            .unwrap_or("")
            .trim()
            .to_string();
        let name = pl
            .get("Name")
            .and_then(Value::as_string)
            .unwrap_or("")
            .trim()
            .to_string();
        let team_id = pl
            .get("TeamIdentifier")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_string)
            .unwrap_or("")
            .trim()
            .to_string();

        let app_id_pattern = ent
            .get("application-identifier")
            .or_else(|| ent.get("com.apple.application-identifier"))
            .and_then(Value::as_string)
            .unwrap_or("")
            .trim()
            .to_string();

        let explicit_prefix = pl
            .get("ApplicationIdentifierPrefix")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_string)
            .map(|s| s.trim().trim_end_matches('.').to_string())
            .filter(|s| !s.is_empty());

        let app_id_prefix = explicit_prefix
            .or_else(|| {
                app_id_pattern
                    .split_once('.')
                    .map(|(p, _)| p.trim().to_string())
                    .filter(|s| !s.is_empty() && s != "*")
            })
            .unwrap_or_else(|| team_id.clone());

        let bundle_id_pattern = strip_bundle_id_pattern(&app_id_pattern, &app_id_prefix, &team_id);

        let creation_unix = pl
            .get("CreationDate")
            .and_then(Value::as_date)
            .map(|d| system_time_to_unix(SystemTime::from(d)));
        let expiration_unix = pl
            .get("ExpirationDate")
            .and_then(Value::as_date)
            .map(|d| system_time_to_unix(SystemTime::from(d)))
            .unwrap_or(0);

        let mut cert_sha256s = Vec::new();
        if let Some(arr) = pl.get("DeveloperCertificates").and_then(Value::as_array) {
            for item in arr {
                if let Some(der) = item.as_data() {
                    let fp = hex::encode(Sha256::digest(der));
                    if !cert_sha256s.contains(&fp) {
                        cert_sha256s.push(fp);
                    }
                }
            }
        }

        let provisioned_udids: Vec<String> = pl
            .get("ProvisionedDevices")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_string)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        let provisions_all_devices = pl
            .get("ProvisionsAllDevices")
            .and_then(Value::as_boolean)
            .unwrap_or(false);

        let has_devices_key = pl.contains_key("ProvisionedDevices");
        let has_devices = !provisioned_udids.is_empty() || has_devices_key;
        let get_task_allow = ent
            .get("get-task-allow")
            .or_else(|| ent.get("com.apple.security.get-task-allow"))
            .and_then(Value::as_boolean)
            .unwrap_or(false);

        let profile_channel = if provisions_all_devices {
            ProfileChannel::Enterprise
        } else if has_devices && get_task_allow {
            ProfileChannel::Development
        } else if has_devices {
            ProfileChannel::AdHoc
        } else {
            ProfileChannel::AppStore
        };

        Ok(Self {
            raw_bytes: raw,
            uuid,
            name,
            team_id,
            app_id_prefix,
            app_id_pattern,
            bundle_id_pattern,
            creation_unix,
            expiration_unix,
            cert_sha256s,
            provisioned_udids,
            provisions_all_devices,
            profile_channel,
            entitlements: ent,
        })
    }

    /// Bundle ID pattern without the App ID / Team prefix (e.g. `com.example.*` or `com.example.app`).
    pub fn bundle_id_without_team(&self) -> Option<String> {
        if !self.bundle_id_pattern.is_empty() {
            return Some(self.bundle_id_pattern.clone());
        }
        let prefix = format!("{}.", self.team_id);
        if !self.team_id.is_empty()
            && let Some(rest) = self.app_id_pattern.strip_prefix(&prefix)
        {
            return Some(rest.to_string());
        }
        self.app_id_pattern
            .split_once('.')
            .map(|(_, r)| r.to_string())
    }

    /// Effective App ID prefix (without trailing dot): preserves distinct legacy
    /// `ApplicationIdentifierPrefix` when it differs from `team_id`; otherwise falls back to
    /// `fallback_team` or `self.team_id`.
    pub fn effective_app_id_prefix(&self, fallback_team: &str) -> String {
        let own_prefix = self.app_id_prefix.trim().trim_end_matches('.');
        let own_team = self.team_id.trim();
        let fallback = fallback_team.trim();
        if !own_prefix.is_empty() && own_prefix != own_team {
            return own_prefix.to_string();
        }
        if !fallback.is_empty() {
            return fallback.to_string();
        }
        if !own_prefix.is_empty() {
            return own_prefix.to_string();
        }
        own_team.to_string()
    }

    /// Synthesize bundle entitlements from this profile, resolving wildcard `application-identifier`
    /// using the profile's `app_id_prefix` (preserving legacy prefixes != `team_id`) and expanding
    /// any `$(AppIdentifierPrefix)` placeholders.
    pub fn synthesized_entitlements(&self, team_id: &str, bundle_id: &str) -> Dictionary {
        let mut out = expand_entitlements_app_identifier_prefix(&self.entitlements, self);
        let eff_team = if !team_id.trim().is_empty() {
            team_id.trim()
        } else {
            self.team_id.trim()
        };
        let eff_prefix = self.effective_app_id_prefix(eff_team);
        let app_id_key = if self
            .entitlements
            .contains_key("com.apple.application-identifier")
            && !self.entitlements.contains_key("application-identifier")
        {
            "com.apple.application-identifier"
        } else {
            "application-identifier"
        };
        if !eff_prefix.is_empty() && !bundle_id.trim().is_empty() {
            out.insert(
                app_id_key.into(),
                Value::String(format!("{eff_prefix}.{}", bundle_id.trim())),
            );
        }
        if !eff_team.is_empty() && !bundle_id.trim().is_empty() {
            out.insert(
                "com.apple.developer.team-identifier".into(),
                Value::String(eff_team.to_string()),
            );
        }
        out
    }

    pub fn is_expired_at(&self, now_unix: i64) -> bool {
        self.expiration_unix > 0 && self.expiration_unix <= now_unix
    }

    pub fn is_expired(&self) -> bool {
        self.is_expired_at(unix_now_secs())
    }

    /// Remaining seconds until `ExpirationDate` (`None` if no expiration date was present).
    pub fn remaining_secs_at(&self, now_unix: i64) -> Option<i64> {
        if self.expiration_unix <= 0 {
            None
        } else {
            Some(self.expiration_unix - now_unix)
        }
    }

    pub fn contains_cert_sha256(&self, cert_sha256_hex: &str) -> bool {
        let target = cert_sha256_hex.trim();
        !target.is_empty()
            && self
                .cert_sha256s
                .iter()
                .any(|fp| fp.eq_ignore_ascii_case(target))
    }

    pub fn contains_cert_der(&self, cert_der: &[u8]) -> bool {
        if cert_der.is_empty() {
            return false;
        }
        let fp = hex::encode(Sha256::digest(cert_der));
        self.contains_cert_sha256(&fp)
    }

    pub fn contains_device_udid(&self, udid: &str) -> bool {
        if self.provisions_all_devices {
            return true;
        }
        let target = udid.trim();
        !target.is_empty()
            && self
                .provisioned_udids
                .iter()
                .any(|u| u.eq_ignore_ascii_case(target))
    }

    pub fn matches_bundle_id(&self, bundle_id: &str) -> bool {
        bundle_id_pattern_matches(&self.bundle_id_pattern, bundle_id)
    }

    /// Deterministic SHA-256 hash of the provisioned device set (case-normalized & sorted).
    pub fn devices_hash_sha256(&self) -> String {
        let mut h = Sha256::new();
        h.update(if self.provisions_all_devices {
            b"all:1\n"
        } else {
            b"all:0\n"
        });
        let mut sorted: Vec<String> = self
            .provisioned_udids
            .iter()
            .map(|u| u.trim().to_ascii_uppercase())
            .collect();
        sorted.sort();
        sorted.dedup();
        for u in sorted {
            h.update(u.as_bytes());
            h.update(b"\n");
        }
        hex::encode(h.finalize())
    }
}

/// Match a bundle ID pattern (without Team/AppID prefix, e.g. `com.example.app`, `com.example.*`,
/// or `*`) against a concrete bundle ID.
pub fn bundle_id_pattern_matches(pattern: &str, bundle_id: &str) -> bool {
    let pat = pattern.trim();
    let bid = bundle_id.trim();
    if pat.is_empty() || bid.is_empty() {
        return false;
    }
    if pat == "*" || pat == bid {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return bid.starts_with(prefix);
    }
    false
}

/// Match a full profile `application-identifier` pattern (e.g. `PREFIX.com.example.*`) against
/// `(app_id_prefix, bundle_id)`.
pub fn profile_app_id_matches(app_id_pattern: &str, app_id_prefix: &str, bundle_id: &str) -> bool {
    let pat = app_id_pattern.trim();
    let bid = bundle_id.trim();
    if pat.is_empty() || bid.is_empty() {
        return false;
    }
    let full_id = if !app_id_prefix.trim().is_empty() {
        format!("{}.{bid}", app_id_prefix.trim().trim_end_matches('.'))
    } else {
        bid.to_string()
    };
    if pat == "*" || full_id == pat {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix('*') {
        return full_id.starts_with(prefix);
    }
    false
}

/// Criteria for canonical profile selection via [`select_best_profile`].
#[derive(Debug, Clone, Default)]
pub struct ProfileSelectionCriteria<'a> {
    pub bundle_id: &'a str,
    /// When `Some` and non-empty, requires `profile.team_id == team_id` (empty profile team fails).
    pub team_id: Option<&'a str>,
    /// Optional channel filter (`Development | AdHoc | AppStore | Enterprise`).
    pub channel: Option<ProfileChannel>,
    /// Optional signing certificate SHA-256 (hex) that must be listed in `DeveloperCertificates`.
    pub cert_sha256: Option<&'a str>,
    /// Optional device UDIDs that must all be present in `ProvisionedDevices` (unless Enterprise).
    pub required_udids: &'a [&'a str],
    /// Reference Unix timestamp (`None` uses current wall clock).
    pub now_unix: Option<i64>,
    /// Minimum remaining lifetime in seconds required for a match (default `0`: strictly unexpired).
    pub min_remaining_secs: i64,
}

fn bundle_pattern_specificity(pattern: &str, bundle_id: &str) -> Option<(u8, usize)> {
    let pat = pattern.trim();
    let bid = bundle_id.trim();
    if pat.is_empty() || bid.is_empty() {
        return None;
    }
    if pat == bid {
        return Some((2, usize::MAX));
    }
    if pat == "*" {
        return Some((0, 0));
    }
    if let Some(prefix) = pat.strip_suffix('*')
        && bid.starts_with(prefix)
    {
        return Some((1, prefix.len()));
    }
    None
}

/// Canonical provisioning profile selector: enforces Team ID, expiry (+ optional margin),
/// channel, signing certificate membership, device UDID membership, and bundle ID specificity
/// (exact beats longer wildcard beats `*`, then newest creation, latest expiration, UUID).
pub fn select_best_profile<'a>(
    profiles: &'a [ProvisioningProfileMeta],
    criteria: &ProfileSelectionCriteria<'_>,
) -> Option<&'a ProvisioningProfileMeta> {
    let now = criteria.now_unix.unwrap_or_else(unix_now_secs);
    let wanted_team = criteria.team_id.map(str::trim).filter(|s| !s.is_empty());
    let wanted_cert = criteria
        .cert_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty());

    type RankKey = (u8, usize, i64, i64);
    let mut ranked: Vec<(RankKey, &'a ProvisioningProfileMeta)> = Vec::new();

    for pm in profiles {
        if pm.expiration_unix > 0
            && pm.expiration_unix <= now.saturating_add(criteria.min_remaining_secs)
        {
            continue;
        }
        if let Some(team) = wanted_team
            && (pm.team_id.is_empty() || pm.team_id != team)
        {
            continue;
        }
        if let Some(ch) = criteria.channel
            && pm.profile_channel != ch
        {
            continue;
        }
        if let Some(cert_fp) = wanted_cert
            && !pm.contains_cert_sha256(cert_fp)
        {
            continue;
        }
        if !criteria.required_udids.is_empty()
            && !criteria
                .required_udids
                .iter()
                .all(|u| pm.contains_device_udid(u))
        {
            continue;
        }
        let Some((tier, prefix_len)) =
            bundle_pattern_specificity(&pm.bundle_id_pattern, criteria.bundle_id)
        else {
            continue;
        };
        ranked.push((
            (
                tier,
                prefix_len,
                pm.creation_unix.unwrap_or(i64::MIN),
                pm.expiration_unix,
            ),
            pm,
        ));
    }

    ranked.sort_by(|(ka, pa), (kb, pb)| {
        kb.cmp(ka)
            .then_with(|| pa.uuid.cmp(&pb.uuid))
            .then_with(|| pa.name.cmp(&pb.name))
    });
    ranked.into_iter().next().map(|(_, pm)| pm)
}

/// Expand `$(AppIdentifierPrefix)` / `${AppIdentifierPrefix}` using `profile.app_id_prefix`
/// (with trailing dot), falling back to `profile.team_id` only if `app_id_prefix` is empty.
/// Never blindly substitutes `team_id` when a legacy App ID prefix is present.
pub fn expand_app_identifier_prefix(value: &str, profile: &ProvisioningProfileMeta) -> String {
    let prefix = if !profile.app_id_prefix.trim().is_empty() {
        profile.app_id_prefix.trim().trim_end_matches('.')
    } else {
        profile.team_id.trim()
    };
    if prefix.is_empty() {
        return value.to_string();
    }
    let with_dot = format!("{prefix}.");
    value
        .replace("$(AppIdentifierPrefix)", &with_dot)
        .replace("${AppIdentifierPrefix}", &with_dot)
}

/// Recursively expand `$(AppIdentifierPrefix)` / `${AppIdentifierPrefix}` across all string and
/// array values of an entitlements dictionary using `profile.app_id_prefix`.
pub fn expand_entitlements_app_identifier_prefix(
    entitlements: &Dictionary,
    profile: &ProvisioningProfileMeta,
) -> Dictionary {
    fn expand_val(v: &Value, profile: &ProvisioningProfileMeta) -> Value {
        match v {
            Value::String(s) => Value::String(expand_app_identifier_prefix(s, profile)),
            Value::Array(items) => {
                Value::Array(items.iter().map(|it| expand_val(it, profile)).collect())
            }
            Value::Dictionary(dict) => {
                Value::Dictionary(expand_entitlements_app_identifier_prefix(dict, profile))
            }
            other => other.clone(),
        }
    }
    let mut out = Dictionary::new();
    for (k, v) in entitlements {
        out.insert(k.clone(), expand_val(v, profile));
    }
    out
}

/// Match a single entitlement string pattern (`"*"`, exact, or trailing-`*` prefix).
pub fn entitlement_pattern_allows(pattern: &str, val: &str) -> bool {
    if pattern == "*" || pattern == val {
        return true;
    }
    pattern
        .strip_suffix('*')
        .is_some_and(|prefix| val.starts_with(prefix))
}

/// Return `true` when `prof` (from a provisioning profile's `Entitlements`) grants `app`.
pub fn entitlement_value_allowed(app: &Value, prof: &Value) -> bool {
    match (app, prof) {
        (_, Value::String(p)) if p == "*" => true,
        (Value::Boolean(a), Value::Boolean(p)) => !*a || *p,
        (Value::String(a), Value::String(p)) => entitlement_pattern_allows(p, a),
        (Value::String(a), Value::Array(ps)) => ps
            .iter()
            .filter_map(Value::as_string)
            .any(|p| entitlement_pattern_allows(p, a)),
        (Value::Array(items), Value::Array(ps)) => items.iter().all(|it| match it {
            Value::String(a) => ps
                .iter()
                .filter_map(Value::as_string)
                .any(|p| entitlement_pattern_allows(p, a)),
            other => ps.contains(other),
        }),
        (Value::Array(items), Value::String(p)) => items.iter().all(|it| {
            it.as_string()
                .is_some_and(|a| entitlement_pattern_allows(p, a))
        }),
        (a, p) => a == p,
    }
}

fn plist_value_brief(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Boolean(b) => b.to_string(),
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(plist_value_brief)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Value::Integer(i) => i.to_string(),
        other => format!("{other:?}"),
    }
}

/// `(key, problem)` for every entitlement in `app_ent` that `profile_ent` does not grant (what
/// `installd` rejects with "The executable was signed with invalid entitlements").
pub fn ungranted_entitlements(
    app_ent: &Dictionary,
    profile_ent: &Dictionary,
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (key, val) in app_ent {
        match profile_ent.get(key) {
            None => out.push((
                key.clone(),
                format!(
                    "entitlement `{key}` = {} is not in the provisioning profile",
                    plist_value_brief(val)
                ),
            )),
            Some(p) if !entitlement_value_allowed(val, p) => out.push((
                key.clone(),
                format!(
                    "entitlement `{key}` = {} is not granted by the provisioning profile (profile allows {})",
                    plist_value_brief(val),
                    plist_value_brief(p)
                ),
            )),
            Some(_) => {}
        }
    }
    out
}

/// The problem lines of [`ungranted_entitlements`].
pub fn entitlement_violations(app_ent: &Dictionary, profile_ent: &Dictionary) -> Vec<String> {
    ungranted_entitlements(app_ent, profile_ent)
        .into_iter()
        .map(|(_, problem)| problem)
        .collect()
}

/// Collect all build-time entitlement & profile compatibility violations for `explicit_entitlements`
/// against `profile`, `expected_bundle_id`, and `expected_team_id`.
///
/// Catches mismatched `team_id`, `application-identifier` (honoring `profile.app_id_prefix`),
/// `aps-environment`, `com.apple.developer.associated-domains`, iCloud containers, app groups,
/// keychain access groups, and `get-task-allow` before signing/install.
pub fn collect_entitlements_subset_violations(
    explicit_entitlements: &Dictionary,
    profile: &ProvisioningProfileMeta,
    expected_bundle_id: &str,
    expected_team_id: Option<&str>,
) -> Vec<String> {
    let mut violations = Vec::new();
    let exp_team = expected_team_id.map(str::trim).filter(|s| !s.is_empty());
    let exp_bundle = expected_bundle_id.trim();

    if let Some(team) = exp_team {
        if profile.team_id.is_empty() {
            violations.push(format!(
                "provisioning profile '{}' has no TeamIdentifier, expected team '{team}'",
                profile.name
            ));
        } else if profile.team_id != team {
            violations.push(format!(
                "provisioning profile team '{}' does not match expected team '{team}'",
                profile.team_id
            ));
        }
    }

    let expanded = expand_entitlements_app_identifier_prefix(explicit_entitlements, profile);

    if let Some(ent_team) = expanded
        .get("com.apple.developer.team-identifier")
        .and_then(Value::as_string)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(team) = exp_team
            && ent_team != team
        {
            violations.push(format!(
                    "entitlement `com.apple.developer.team-identifier` = '{ent_team}' does not match expected team '{team}'"
                ));
        }
        if !profile.team_id.is_empty() && ent_team != profile.team_id {
            violations.push(format!(
                "entitlement `com.apple.developer.team-identifier` = '{ent_team}' does not match profile team '{}'",
                profile.team_id
            ));
        }
    }

    let eff_prefix = profile.effective_app_id_prefix(exp_team.unwrap_or(""));
    if !exp_bundle.is_empty() {
        if !profile.matches_bundle_id(exp_bundle) {
            violations.push(format!(
                "provisioning profile app-id '{}' (bundle pattern '{}') does not cover bundle ID '{exp_bundle}'",
                profile.app_id_pattern, profile.bundle_id_pattern
            ));
        }
        let expected_full_app_id = if eff_prefix.is_empty() {
            exp_bundle.to_string()
        } else {
            format!("{eff_prefix}.{exp_bundle}")
        };
        for key in ["application-identifier", "com.apple.application-identifier"] {
            if let Some(val) = expanded.get(key).and_then(Value::as_string)
                && val != expected_full_app_id
            {
                violations.push(format!(
                        "entitlement `{key}` = '{val}' does not match expected '{expected_full_app_id}'"
                    ));
            }
        }
    }

    for (key, val) in &expanded {
        if key == "com.apple.developer.team-identifier" {
            if let Some(p) = profile.entitlements.get(key)
                && !entitlement_value_allowed(val, p)
            {
                violations.push(format!(
                        "entitlement `{key}` = {} is not granted by the provisioning profile (profile allows {})",
                        plist_value_brief(val),
                        plist_value_brief(p)
                    ));
            }
            continue;
        }
        if (key == "get-task-allow" || key == "com.apple.security.get-task-allow")
            && val.as_boolean() == Some(false)
            && !profile.entitlements.contains_key(key)
        {
            continue;
        }
        match profile.entitlements.get(key) {
            None => violations.push(format!(
                "entitlement `{key}` = {} is not in the provisioning profile",
                plist_value_brief(val)
            )),
            Some(p) if !entitlement_value_allowed(val, p) => violations.push(format!(
                "entitlement `{key}` = {} is not granted by the provisioning profile (profile allows {})",
                plist_value_brief(val),
                plist_value_brief(p)
            )),
            Some(_) => {}
        }
    }

    violations
}

/// Validate that `explicit_entitlements` (after expanding `$(AppIdentifierPrefix)` from
/// `profile.app_id_prefix`) is a strict subset of `profile`'s granted entitlements for
/// `expected_bundle_id` and `expected_team_id`. Returns the expanded dictionary on success.
pub fn validate_entitlements_subset(
    explicit_entitlements: &Dictionary,
    profile: &ProvisioningProfileMeta,
    expected_bundle_id: &str,
    expected_team_id: Option<&str>,
) -> Result<Dictionary> {
    let violations = collect_entitlements_subset_violations(
        explicit_entitlements,
        profile,
        expected_bundle_id,
        expected_team_id,
    );
    if !violations.is_empty() {
        bail!(
            "entitlements subset validation failed against profile '{}' ({}):\n  - {}",
            profile.name,
            profile.uuid,
            violations.join("\n  - ")
        );
    }
    Ok(expand_entitlements_app_identifier_prefix(
        explicit_entitlements,
        profile,
    ))
}

/// Check whether a raw `.mobileprovision` / `.provisionprofile` CMS buffer:
/// 1) Is unexpired at `now_unix` with at least `min_remaining_secs` remaining
/// 2) Covers `bundle_id` (honoring `ApplicationIdentifierPrefix`)
/// 3) Embeds `cert_der` inside `DeveloperCertificates`
/// 4) Includes every UDID in `required_udids` (unless `ProvisionsAllDevices`)
/// 5) Matches `expected_team_id` when supplied
///
/// Returns `Some(team_id)` when all checks pass.
pub fn profile_matches_cert_and_bundle_checked(
    profile_bytes: &[u8],
    cert_der: &[u8],
    bundle_id: &str,
    required_udids: &[&str],
    expected_team_id: Option<&str>,
    now_unix: Option<i64>,
    min_remaining_secs: i64,
) -> Option<String> {
    let meta = ProvisioningProfileMeta::from_bytes(profile_bytes.to_vec()).ok()?;
    let now = now_unix.unwrap_or_else(unix_now_secs);
    if meta.expiration_unix > 0 && meta.expiration_unix <= now.saturating_add(min_remaining_secs) {
        return None;
    }
    if let Some(team) = expected_team_id.map(str::trim).filter(|s| !s.is_empty())
        && (meta.team_id.is_empty() || meta.team_id != team)
    {
        return None;
    }
    if !meta.matches_bundle_id(bundle_id) {
        return None;
    }
    if !meta.contains_cert_der(cert_der) {
        return None;
    }
    if !required_udids.iter().all(|u| meta.contains_device_udid(u)) {
        return None;
    }
    Some(meta.team_id)
}

fn is_raw_wildcard_entitlement_str(key: &str, s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed == "*" {
        return true;
    }
    if key != "keychain-access-groups" && trimmed.ends_with(".*") {
        return true;
    }
    false
}

/// Strip raw wildcard entitlement values (`"*"`, or non-keychain `".*"` suffix wildcards) from a
/// plist value. Returns `None` when the entire value is stripped.
fn sanitize_entitlement_value_no_wildcards(key: &str, val: &Value) -> Option<Value> {
    match val {
        Value::String(s) => (!is_raw_wildcard_entitlement_str(key, s)).then(|| val.clone()),
        Value::Array(items) => {
            let mut filtered = Vec::with_capacity(items.len());
            for item in items {
                if let Some(clean) = sanitize_entitlement_value_no_wildcards(key, item)
                    && !filtered.contains(&clean)
                {
                    filtered.push(clean);
                }
            }
            (!filtered.is_empty()).then_some(Value::Array(filtered))
        }
        Value::Dictionary(dict) => {
            let mut out = Dictionary::new();
            for (k, v) in dict {
                if let Some(clean) = sanitize_entitlement_value_no_wildcards(k, v) {
                    out.insert(k.clone(), clean);
                }
            }
            (!out.is_empty()).then_some(Value::Dictionary(out))
        }
        _ => Some(val.clone()),
    }
}

/// Remove raw `"*"` wildcard entries from an entitlements dictionary so they are never embedded
/// into a signed binary.
pub fn strip_raw_wildcard_entitlements(ent: &Dictionary) -> Dictionary {
    let mut out = Dictionary::new();
    for (k, v) in ent {
        if let Some(clean) = sanitize_entitlement_value_no_wildcards(k, v) {
            out.insert(k.clone(), clean);
        }
    }
    out
}

/// macOS local sandbox and Hardened Runtime entitlements that Apple does not list in a
/// `.provisionprofile` and that must be preserved when signing macOS bundles.
pub fn is_macos_local_entitlement_key(key: &str) -> bool {
    key == "com.apple.security.app-sandbox"
        || key.starts_with("com.apple.security.cs.")
        || key.starts_with("com.apple.security.files.")
        || key.starts_with("com.apple.security.network.")
        || key.starts_with("com.apple.security.device.")
        || key.starts_with("com.apple.security.personal-information.")
        || key.starts_with("com.apple.security.automation.")
        || key.starts_with("com.apple.security.temporary-exception.")
        || key == "com.apple.security.print"
}

/// Keychain access groups Apple defines for every team (`com.apple.token` is the CryptoTokenKit
/// group a development profile grants). They carry no team prefix and are kept as written.
const APPLE_SYSTEM_KEYCHAIN_GROUPS: &[&str] = &["com.apple.token"];

fn normalize_keychain_groups_for_bundle(
    groups: &[Value],
    eff_prefix: &str,
    bundle_id: &str,
    profile: &ProvisioningProfileMeta,
) -> Option<Value> {
    // A profile without the key grants no group to list: the app's own group needs no entry,
    // and one written anyway fails `entitlement_violations` and `installd`.
    let prof_groups = profile.entitlements.get("keychain-access-groups")?;
    let concrete_default = (!eff_prefix.is_empty() && !bundle_id.is_empty())
        .then(|| format!("{eff_prefix}.{bundle_id}"));
    let group_prefix = (!eff_prefix.is_empty()).then(|| format!("{eff_prefix}."));
    let mut out: Vec<Value> = Vec::new();
    for item in groups {
        let Some(raw) = item.as_string().map(str::trim) else {
            continue;
        };
        if raw.is_empty() {
            continue;
        }
        let expanded = expand_app_identifier_prefix(raw, profile);
        let candidate = if expanded == "*"
            || group_prefix
                .as_deref()
                .is_some_and(|gp| expanded == format!("{gp}*"))
        {
            match concrete_default {
                Some(ref def) => def.clone(),
                None => continue,
            }
        } else if APPLE_SYSTEM_KEYCHAIN_GROUPS.contains(&expanded.as_str()) {
            expanded
        } else if let Some(ref gp) = group_prefix {
            if expanded.starts_with(gp) {
                expanded
            } else if let Some((_, rest)) = expanded.split_once('.') {
                if rest == "*" {
                    match concrete_default {
                        Some(ref def) => def.clone(),
                        None => continue,
                    }
                } else {
                    format!("{gp}{rest}")
                }
            } else {
                expanded
            }
        } else {
            expanded
        };
        if candidate == "*" || candidate.ends_with(".*") {
            continue;
        }
        let candidate_val = Value::String(candidate);
        if !entitlement_value_allowed(&candidate_val, prof_groups) {
            continue;
        }
        if !out.contains(&candidate_val) {
            out.push(candidate_val);
        }
    }
    (!out.is_empty()).then_some(Value::Array(out))
}

/// Keys the profile always sets for the signed bundle; changes to them are not reported.
pub(crate) fn is_identity_entitlement(key: &str) -> bool {
    matches!(
        key,
        "application-identifier"
            | "com.apple.application-identifier"
            | "com.apple.developer.team-identifier"
            | "get-task-allow"
            | "com.apple.security.get-task-allow"
    )
}

fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Boolean(b) => Some(b.to_string()),
        Value::Integer(i) => Some(i.to_string()),
        _ => None,
    }
}

/// A note for every difference between `before`, the entitlements the bundle was built with, and
/// `after`, what it is signed with under profile `profile_name`: a key removed, a list narrowed,
/// a value changed (`aps-environment` from `production` to `development`), or a key the profile
/// added (`beta-reports-active`). The identity keys the profile sets, and values that only had a
/// build-setting placeholder (`$(...)`) expanded, are not reported. A bundle built without
/// entitlements (an unsigned build) gets no notes: everything it is signed with comes from the
/// profile, and nothing it asked for was taken away.
pub fn entitlement_narrowing_notes(
    before: &Dictionary,
    after: &Dictionary,
    profile_name: &str,
) -> Vec<String> {
    if before.is_empty() {
        return Vec::new();
    }
    let mut notes = Vec::new();
    for (key, was) in before {
        if is_identity_entitlement(key) {
            continue;
        }
        match after.get(key) {
            None => notes.push(format!(
                "removed `{key}` (profile '{profile_name}' does not grant it)"
            )),
            Some(now) if now != was && !was.as_string().is_some_and(|s| s.contains("$(")) => {
                notes.push(match (scalar_text(was), scalar_text(now)) {
                    (Some(a), Some(b)) => format!(
                        "changed `{key}` from `{a}` to `{b}` (profile '{profile_name}' grants only that)"
                    ),
                    _ => format!("narrowed `{key}` to what profile '{profile_name}' grants"),
                })
            }
            Some(_) => {}
        }
    }
    for key in after.keys() {
        if !before.contains_key(key) && !is_identity_entitlement(key) {
            notes.push(format!("added `{key}` (profile '{profile_name}' sets it)"));
        }
    }
    notes
}

/// Resolve the final entitlements dictionary for signing a bundle against `profile`:
/// - Preserves the target's real `compiled_entitlements` (e.g. App Groups, Associated Domains,
///   iCloud, Push, Keychain Groups) intersected with what `profile.entitlements` grants.
/// - Rewrites `$(AppIdentifierPrefix)` using `profile.effective_app_id_prefix(team_id)`.
/// - Sets authoritative concrete `application-identifier` / `com.apple.application-identifier`
///   and `com.apple.developer.team-identifier`.
/// - Guarantees raw `"*"` wildcard entitlements from wildcard provisioning profiles are NEVER
///   emitted into signed binary entitlements.
/// - Gives a bundle that lists no `keychain-access-groups` the profile's groups (a `TEAM.*` one
///   as the bundle's own group); a bundle whose groups the profile does not grant gets none.
pub fn resolve_entitlements_intersected_with_profile(
    compiled_entitlements: &Dictionary,
    profile: &ProvisioningProfileMeta,
    team_id: &str,
    bundle_id: &str,
    is_macos_bundle: bool,
) -> Dictionary {
    let eff_team = if !team_id.trim().is_empty() {
        team_id.trim()
    } else {
        profile.team_id.trim()
    };
    let eff_prefix = profile.effective_app_id_prefix(eff_team);
    let bid = bundle_id.trim();
    let app_id_key = if is_macos_bundle
        || (profile
            .entitlements
            .contains_key("com.apple.application-identifier")
            && !profile.entitlements.contains_key("application-identifier"))
    {
        "com.apple.application-identifier"
    } else {
        "application-identifier"
    };
    let task_allow_key = if is_macos_bundle {
        "com.apple.security.get-task-allow"
    } else {
        "get-task-allow"
    };

    let expanded_compiled =
        expand_entitlements_app_identifier_prefix(compiled_entitlements, profile);
    let expanded_profile =
        expand_entitlements_app_identifier_prefix(&profile.entitlements, profile);
    let mut out = Dictionary::new();

    // 1. Intersect the target's real compiled entitlements with what the profile allows.
    for (key, val) in &expanded_compiled {
        if key == "application-identifier"
            || key == "com.apple.application-identifier"
            || key == "com.apple.developer.team-identifier"
        {
            continue;
        }
        if key == "keychain-access-groups" {
            if let Some(items) = val.as_array()
                && let Some(norm) =
                    normalize_keychain_groups_for_bundle(items, &eff_prefix, bid, profile)
            {
                out.insert(key.clone(), norm);
            }
            continue;
        }
        let Some(clean_val) = sanitize_entitlement_value_no_wildcards(key, val) else {
            continue;
        };
        if let Some(prof_val) = expanded_profile.get(key) {
            if entitlement_value_allowed(&clean_val, prof_val) {
                out.insert(key.clone(), clean_val);
            } else if let Value::Array(items) = clean_val {
                let allowed: Vec<Value> = items
                    .into_iter()
                    .filter(|it| entitlement_value_allowed(it, prof_val))
                    .collect();
                if !allowed.is_empty() {
                    out.insert(key.clone(), Value::Array(allowed));
                }
            } else if key == "aps-environment"
                || key == "com.apple.developer.icloud-container-environment"
            {
                if let Some(clean_prof) = sanitize_entitlement_value_no_wildcards(key, prof_val) {
                    out.insert(key.clone(), clean_prof);
                }
            } else if key == "get-task-allow" || key == "com.apple.security.get-task-allow" {
                if clean_val.as_boolean() == Some(false) {
                    out.insert(task_allow_key.into(), Value::Boolean(false));
                } else if let Some(b) = prof_val.as_boolean() {
                    out.insert(task_allow_key.into(), Value::Boolean(b));
                }
            }
        } else if (key == "get-task-allow" || key == "com.apple.security.get-task-allow")
            && clean_val.as_boolean() == Some(false)
        {
            out.insert(task_allow_key.into(), Value::Boolean(false));
        } else if is_macos_bundle && is_macos_local_entitlement_key(key) {
            out.insert(key.clone(), clean_val);
        }
    }

    // 2. Baseline profile-required entitlements (never copying raw `"*"` wildcards).
    if !out.contains_key(task_allow_key)
        && let Some(gta) = expanded_profile
            .get(task_allow_key)
            .or_else(|| expanded_profile.get("get-task-allow"))
            .or_else(|| expanded_profile.get("com.apple.security.get-task-allow"))
            .and_then(Value::as_boolean)
    {
        out.insert(task_allow_key.into(), Value::Boolean(gta));
    }
    if !is_macos_bundle
        && !out.contains_key("beta-reports-active")
        && expanded_profile
            .get("beta-reports-active")
            .and_then(Value::as_boolean)
            == Some(true)
    {
        out.insert("beta-reports-active".into(), Value::Boolean(true));
    }
    // Only a bundle that lists no keychain group gets the profile's; one whose groups the
    // profile does not grant loses them rather than getting an unrelated group in their place.
    if !expanded_compiled.contains_key("keychain-access-groups")
        && !out.contains_key("keychain-access-groups")
        && let Some(items) = expanded_profile
            .get("keychain-access-groups")
            .and_then(Value::as_array)
        && let Some(norm) = normalize_keychain_groups_for_bundle(items, &eff_prefix, bid, profile)
    {
        out.insert("keychain-access-groups".into(), norm);
    }

    // When the binary had no compiled entitlements at all (e.g. CODE_SIGNING_ALLOWED=NO),
    // carry over concrete, non-wildcard profile entitlements while strictly dropping wildcards.
    if compiled_entitlements.is_empty() {
        for (key, val) in &expanded_profile {
            if out.contains_key(key)
                || key == "application-identifier"
                || key == "com.apple.application-identifier"
                || key == "com.apple.developer.team-identifier"
                || key == "keychain-access-groups"
                || key == "get-task-allow"
                || key == "com.apple.security.get-task-allow"
            {
                continue;
            }
            if let Some(clean) = sanitize_entitlement_value_no_wildcards(key, val) {
                out.insert(key.clone(), clean);
            }
        }
    }

    // 3. Authoritative concrete application-identifier and team-identifier.
    if !eff_prefix.is_empty() && !bid.is_empty() {
        out.insert(
            app_id_key.into(),
            Value::String(format!("{eff_prefix}.{bid}")),
        );
    }
    if !eff_team.is_empty() && !bid.is_empty() {
        out.insert(
            "com.apple.developer.team-identifier".into(),
            Value::String(eff_team.to_string()),
        );
    }

    strip_raw_wildcard_entitlements(&out)
}
