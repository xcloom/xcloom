//! Zero-leak Keychain shadow manifest model and TSV codec.

use super::context::ScrubContext;
use super::keys::is_keychain_shadow_token;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// On-device raw Keychain item input.
///
/// Deliberately does not implement `Serialize` so raw Keychain secret bytes cannot
/// be serialized into a capsule payload by accident.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawKeychainItem {
    pub service: String,
    pub account: String,
    pub access_group: Option<String>,
    pub secret_bytes: Vec<u8>,
}

/// Zero-leak Keychain shadow entry stored inside an `XCLR` capsule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychainShadowEntry {
    pub service: String,
    pub account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_group: Option<String>,
    pub shadow_value: String,
}

/// Zero-leak Virtual Keychain Shadow manifest keyed with a per-capsule random CSPRNG salt.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeychainShadowManifest {
    pub entries: Vec<KeychainShadowEntry>,
}

fn validate_tsv_field(label: &str, value: &str) -> Result<()> {
    if value
        .bytes()
        .any(|b| matches!(b, b'\t' | b'\r' | b'\n' | 0))
    {
        bail!("keychain shadow {label} contains disallowed control character");
    }
    Ok(())
}

impl KeychainShadowManifest {
    /// Build a zero-leak shadow manifest from raw on-device Keychain items using a fresh CSPRNG salt.
    pub fn from_raw_items(items: &[RawKeychainItem]) -> Self {
        let ctx = ScrubContext::new_random();
        Self::from_raw_items_with_context(items, &ctx)
    }

    /// Build a zero-leak shadow manifest using an explicit per-capsule `ScrubContext`.
    pub fn from_raw_items_with_context(items: &[RawKeychainItem], ctx: &ScrubContext) -> Self {
        let mut entries: Vec<KeychainShadowEntry> = items
            .iter()
            .map(|item| KeychainShadowEntry {
                service: item.service.clone(),
                account: item.account.clone(),
                access_group: item.access_group.clone(),
                shadow_value: ctx.keychain_shadow_token(
                    &item.service,
                    &item.account,
                    item.access_group.as_deref(),
                    &item.secret_bytes,
                ),
            })
            .collect();
        entries.sort_by(|a, b| {
            (&a.service, &a.account, &a.access_group).cmp(&(
                &b.service,
                &b.account,
                &b.access_group,
            ))
        });
        Self { entries }
    }

    /// Return a scrubbed clone in which every entry's `shadow_value` is guaranteed to be a
    /// canonical `XCLOOM_KC_SHADOW_<hex>` token. Already-shadowed entries are preserved; any raw
    /// plaintext value is HMAC-SHA256 scrubbed with `ctx`'s per-capsule random salt.
    pub fn scrubbed_with(&self, ctx: &ScrubContext) -> Self {
        let entries = self
            .entries
            .iter()
            .map(|entry| {
                let shadow_value = if is_keychain_shadow_token(&entry.shadow_value) {
                    entry.shadow_value.clone()
                } else {
                    ctx.keychain_shadow_token(
                        &entry.service,
                        &entry.account,
                        entry.access_group.as_deref(),
                        entry.shadow_value.as_bytes(),
                    )
                };
                KeychainShadowEntry {
                    service: entry.service.clone(),
                    account: entry.account.clone(),
                    access_group: entry.access_group.clone(),
                    shadow_value,
                }
            })
            .collect();
        Self { entries }
    }

    /// Look up the shadow token for `(service, account, access_group)`.
    pub fn lookup(&self, service: &str, account: &str, access_group: Option<&str>) -> Option<&str> {
        if let Some(hit) = self.entries.iter().find(|e| {
            e.service == service
                && e.account == account
                && e.access_group.as_deref() == access_group
        }) {
            return Some(hit.shadow_value.as_str());
        }
        if access_group.is_none() {
            return self
                .entries
                .iter()
                .find(|e| e.service == service && e.account == account)
                .map(|e| e.shadow_value.as_str());
        }
        None
    }

    /// Encode manifest into the `service\taccount\taccess_group\tshadow_value\n` format
    /// consumed by `xcloom_repro_lookup_keychain_shadow` in `XCLOOM_REPRO_SHIM_C`.
    pub fn to_tsv(&self) -> Result<String> {
        let mut out = String::new();
        for entry in &self.entries {
            validate_tsv_field("service", &entry.service)?;
            validate_tsv_field("account", &entry.account)?;
            if let Some(ag) = entry.access_group.as_deref() {
                validate_tsv_field("access_group", ag)?;
            }
            validate_tsv_field("shadow_value", &entry.shadow_value)?;
            out.push_str(&entry.service);
            out.push('\t');
            out.push_str(&entry.account);
            out.push('\t');
            out.push_str(entry.access_group.as_deref().unwrap_or(""));
            out.push('\t');
            out.push_str(&entry.shadow_value);
            out.push('\n');
        }
        Ok(out)
    }

    /// Parse manifest from `service\taccount\taccess_group\tshadow_value\n` lines.
    pub fn from_tsv(tsv: &str) -> Result<Self> {
        let mut entries = Vec::new();
        for (line_idx, line) in tsv.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() != 4 {
                bail!(
                    "malformed keychain shadow TSV line {}: expected 4 fields, found {}",
                    line_idx + 1,
                    parts.len()
                );
            }
            entries.push(KeychainShadowEntry {
                service: parts[0].to_string(),
                account: parts[1].to_string(),
                access_group: if parts[2].is_empty() {
                    None
                } else {
                    Some(parts[2].to_string())
                },
                shadow_value: parts[3].to_string(),
            });
        }
        Ok(Self { entries })
    }
}
