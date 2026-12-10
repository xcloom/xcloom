//! `xcloom preview --install-mode side-by-side|in-place` and the entitlement decision table that
//! decides, before anything is signed, whether a `.dev` build may be installed. The audit it
//! reads ([`super::compat_audit`]) computes each bundle's signed entitlements with the function
//! the signers call, so a build this table passes is one the device-install check accepts.
//!
//! | install mode | `--entitlements` | blocks when | passes with |
//! | --- | --- | --- | --- |
//! | `side-by-side` | `auto` | a high-risk entitlement is dropped or narrowed, a `GoogleService-Info.plist` names another bundle ID, a bundle has no profile, or a signed entitlement is not granted (`XCLOOM-PREVIEW-ENTITLEMENT-LOSS`) | other dropped entitlements as notes |
//! | `side-by-side` | `rewrite` | a high-risk entitlement (such as a suffixed container) is not granted after the rewrite, a bundle has no profile, or a signed entitlement is not granted | the rewrite summary |
//! | `side-by-side` | `strip` | a bundle has no profile, or a signed entitlement is not granted | the stripped entitlements (shared data, then whatever the profile lacks), also shown in the `.dev` overlay |
//! | `side-by-side` | `verify` | a bundle has no profile, or an entitlement it keeps is not granted | findings as notes |
//! | `in-place` | `verify` | a matched profile (app or extension) is not a Development profile, a bundle has no profile, or an entitlement is not granted (`XCLOOM-PREVIEW-IN-PLACE-PROFILE`); the shared-container warning was not confirmed (`XCLOOM-PREVIEW-IN-PLACE-UNCONFIRMED`) | the shared-container warning |
//! | `in-place` | `auto` / `rewrite` / `strip` | always (`XCLOOM-PREVIEW-IN-PLACE-ENTITLEMENTS`): in place keeps the app's entitlements | - |
//!
//! [`decide_preview_install`] is a pure function of the mode, the policy, the audit and the
//! confirmation; the CLI supplies the inputs and prints the outcome.

use super::compat_audit::{describe_finding, CompatAudit, CompatFinding};
use super::overlay_files::OverlayFile;
use super::{EntitlementsPolicy, SideBySideOptions};
use serde::{Deserialize, Serialize};

pub const CODE_ENTITLEMENT_LOSS: &str = "XCLOOM-PREVIEW-ENTITLEMENT-LOSS";
pub const CODE_IN_PLACE_UNCONFIRMED: &str = "XCLOOM-PREVIEW-IN-PLACE-UNCONFIRMED";
pub const CODE_IN_PLACE_PROFILE: &str = "XCLOOM-PREVIEW-IN-PLACE-PROFILE";
pub const CODE_IN_PLACE_ENTITLEMENTS: &str = "XCLOOM-PREVIEW-IN-PLACE-ENTITLEMENTS";

/// `Info.plist` key listing the entitlements `--entitlements strip` removed, read by the `.dev`
/// overlay's status page.
pub const PLIST_KEY_STRIPPED_ENTITLEMENTS: &str = "XCLoomStrippedEntitlements";

/// How the `.dev` build is installed next to (or over) the app.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallMode {
    /// A separate app: `.dev` bundle ID suffix, prefixed URL schemes, its own data.
    #[default]
    SideBySide,
    /// Replaces the installed app: original bundle ID, URL schemes and entitlements, same data.
    InPlace,
}

impl std::str::FromStr for InstallMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> anyhow::Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "side-by-side" => Ok(Self::SideBySide),
            "in-place" => Ok(Self::InPlace),
            other => {
                anyhow::bail!("unknown install mode '{other}' (expected side-by-side | in-place)")
            }
        }
    }
}

impl InstallMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SideBySide => "side-by-side",
            Self::InPlace => "in-place",
        }
    }

    /// `--entitlements` when none is given: `auto` side by side, `verify` in place.
    pub fn default_entitlements_policy(self) -> EntitlementsPolicy {
        match self {
            Self::SideBySide => EntitlementsPolicy::Auto,
            Self::InPlace => EntitlementsPolicy::Verify,
        }
    }
}

/// What the warning an `in-place` install must confirm says, one item per line.
pub const IN_PLACE_WARNING: &[&str] = &[
    "The .dev build replaces the installed app under its own bundle ID: it uses the same data container, Keychain items, App Groups and iCloud containers.",
    "It is signed with a Development profile: aps-environment and CloudKit switch to the development environment.",
    "A schema migration the .dev build runs on that data (Core Data, SwiftData, GRDB, SQLite) cannot be undone; reinstalling the App Store or TestFlight version afterwards may not open the migrated store.",
    "Whether iOS lets a build signed by your team replace an App Store or TestFlight install has not been verified; back up the device first.",
    "It still contains the .dev runtime; never upload it to App Store Connect.",
];

/// How a preview bundle differs from the side-by-side defaults. Carried with the re-sign context
/// so a later repackage (`409 needs_full_ota`, a full rebuild) produces the same kind of bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewPackaging {
    pub install_mode: InstallMode,
    /// `--no-badge`: no `"DEV"` icon badge and no `" Dev"` display-name suffix.
    pub no_badge: bool,
    /// `.xcloom.json` `preview.overlay_files` (side by side only).
    pub overlay_files: Vec<OverlayFile>,
    /// `bundle: key` entries `--entitlements strip` removes, written as
    /// [`PLIST_KEY_STRIPPED_ENTITLEMENTS`].
    pub stripped_entitlements: Vec<String>,
}

impl PreviewPackaging {
    /// Apply the preset to side-by-side options built for the preview.
    pub fn apply(&self, opts: &mut SideBySideOptions) {
        if self.install_mode == InstallMode::InPlace {
            opts.bundle_id_suffix.clear();
            opts.url_scheme_prefix.clear();
        } else {
            opts.overlay_files = self.overlay_files.clone();
        }
        if self.no_badge {
            opts.badge_icons = false;
            opts.display_suffix.clear();
        }
        opts.stripped_entitlements = self.stripped_entitlements.clone();
    }
}

/// Inputs of [`decide_preview_install`].
#[derive(Debug, Clone, Copy)]
pub struct InstallGateInput<'a> {
    pub mode: InstallMode,
    pub policy: EntitlementsPolicy,
    /// The audit, with each bundle's profile channel (`in-place` needs Development for all).
    pub audit: &'a CompatAudit,
    /// `--yes-share-container`, or the interactive confirmation of [`IN_PLACE_WARNING`].
    pub in_place_confirmed: bool,
}

/// The outcome of [`decide_preview_install`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum InstallGate {
    Pass { notes: Vec<String> },
    Block { code: String, reason: String },
}

/// Whether `finding` stops the install under `mode` + `policy` (the decision table above).
pub fn finding_blocks(
    mode: InstallMode,
    policy: EntitlementsPolicy,
    finding: &CompatFinding,
) -> bool {
    use EntitlementsPolicy as P;
    match (mode, finding) {
        // The device refuses both, whatever the policy.
        (_, CompatFinding::MissingProfile | CompatFinding::UngrantedEntitlement { .. }) => true,
        (
            _,
            CompatFinding::ThirdPartyLoginCallback { .. }
            | CompatFinding::EntitlementLoss { .. }
            | CompatFinding::ThirdPartyCrashReporter { .. }
            | CompatFinding::AntiTamperOrRasp { .. }
            | CompatFinding::RuntimeCompatScanIncomplete { .. },
        ) => false,
        (InstallMode::InPlace, _) => false,
        (InstallMode::SideBySide, CompatFinding::HighRiskEntitlementLoss { .. }) => {
            matches!(policy, P::Auto | P::Rewrite)
        }
        (InstallMode::SideBySide, CompatFinding::GoogleServiceBundleIdMismatch { .. }) => {
            policy == P::Auto
        }
    }
}

fn blocking_lines(input: &InstallGateInput<'_>) -> Vec<String> {
    input
        .audit
        .findings()
        .filter(|(_, f)| finding_blocks(input.mode, input.policy, f))
        .map(|(b, f)| format!("{}: {}", b.label(), describe_finding(f)))
        .collect()
}

fn note_lines(input: &InstallGateInput<'_>) -> Vec<String> {
    let mut notes: Vec<String> = input
        .audit
        .findings()
        .filter(|(_, f)| !finding_blocks(input.mode, input.policy, f))
        .map(|(b, f)| format!("{}: {}", b.label(), describe_finding(f)))
        .collect();
    match input.policy {
        EntitlementsPolicy::Rewrite => notes.extend(input.audit.bundles.iter().flat_map(|b| {
            b.rewrites
                .iter()
                .map(move |r| format!("{}: {r}", b.label()))
        })),
        EntitlementsPolicy::Strip => notes.extend(
            input
                .audit
                .stripped_entitlements()
                .into_iter()
                .map(|s| format!("stripped {s}")),
        ),
        _ => {}
    }
    notes
}

/// Decide whether the preview may be packaged (the table in the module documentation). Pure.
pub fn decide_preview_install(input: &InstallGateInput<'_>) -> InstallGate {
    let block = |code: &str, reason: String| InstallGate::Block {
        code: code.to_string(),
        reason,
    };
    if input.mode == InstallMode::InPlace {
        if input.policy != EntitlementsPolicy::Verify {
            return block(
                CODE_IN_PLACE_ENTITLEMENTS,
                format!(
                    "--install-mode in-place keeps the app's entitlements unchanged; --entitlements {} does not apply (use verify)",
                    input.policy.as_str()
                ),
            );
        }
        let mut why: Vec<String> = input
            .audit
            .non_development_profiles()
            .into_iter()
            .map(|b| format!("{b} is not a Development profile"))
            .collect();
        why.extend(blocking_lines(input));
        if !why.is_empty() {
            return block(
                CODE_IN_PLACE_PROFILE,
                format!(
                    "--install-mode in-place needs your team's Development profile, granting what each bundle is built with, for the original bundle ID of the app and of every extension: {}",
                    why.join("; ")
                ),
            );
        }
        if !input.in_place_confirmed {
            return block(
                CODE_IN_PLACE_UNCONFIRMED,
                format!(
                    "--install-mode in-place was not confirmed (pass --yes-share-container): {}",
                    IN_PLACE_WARNING.join(" ")
                ),
            );
        }
        let mut notes: Vec<String> = IN_PLACE_WARNING.iter().map(|s| s.to_string()).collect();
        notes.extend(note_lines(input));
        return InstallGate::Pass { notes };
    }
    let blocking = blocking_lines(input);
    if !blocking.is_empty() {
        let what = match input.policy {
            EntitlementsPolicy::Rewrite => {
                "the .dev profiles do not grant what --entitlements rewrite signs (suffixed containers and the other high-risk entitlements)"
            }
            EntitlementsPolicy::Auto => {
                "the .dev build would lose entitlements or configuration the app relies on"
            }
            EntitlementsPolicy::Strip | EntitlementsPolicy::Verify => {
                "a device would refuse the .dev build"
            }
        };
        return block(
            CODE_ENTITLEMENT_LOSS,
            format!("{what}: {}", blocking.join("; ")),
        );
    }
    InstallGate::Pass {
        notes: note_lines(input),
    }
}

/// The impact table printed with a block: one row per finding, with whether it blocks.
pub fn render_impact_table(input: &InstallGateInput<'_>) -> String {
    let mut out = format!(
        "preview_compat_audit (best effort: static scan of the bundle and profiles; server-side bundle ID allowlists, StoreKit and backend checks are not covered), install mode {}, --entitlements {}:\n",
        input.mode.as_str(),
        input.policy.as_str()
    );
    let mut any = false;
    for b in &input.audit.bundles {
        for f in &b.findings {
            any = true;
            let mark = if finding_blocks(input.mode, input.policy, f) {
                "BLOCK"
            } else {
                "note "
            };
            out.push_str(&format!(
                "  {mark}  {:<28}  {} -> {}  {}\n",
                b.label(),
                b.bundle_id,
                b.signed_bundle_id,
                describe_finding(f)
            ));
        }
    }
    if !any {
        out.push_str("  (no findings)\n");
    }
    out
}

/// The commands printed with `XCLOOM-PREVIEW-ENTITLEMENT-LOSS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LossCommands {
    /// Register the `.dev` App IDs with the capabilities the bundles ask for (their shared-data
    /// identifiers already suffixed for `--entitlements rewrite`) and fetch `.dev` profiles.
    pub provision: String,
    /// The preview with `--entitlements strip`; `None` when strip would not pass either.
    pub strip: Option<String>,
    /// Install over the app with the team's Development profile.
    pub in_place: String,
}

/// Inputs of [`entitlement_loss_commands`].
#[derive(Debug, Clone, Copy)]
pub struct LossCommandsInput<'a> {
    pub audit: &'a CompatAudit,
    pub team_id: &'a str,
    /// Repository or `.app` bundle path for the primary `xcloom provision --dev-for` command.
    /// When `None`, falls back to the explicit `--bundle-id` + `--entitlements` form.
    pub dev_for_target: Option<&'a std::path::Path>,
    /// Optional `--scheme` to forward with `xcloom provision --dev-for`.
    pub dev_for_scheme: Option<&'a str>,
    /// Bundle ID suffix (default `".dev"`); omitted from `--dev-for` when equal to `".dev"`.
    pub bundle_id_suffix: &'a str,
    /// `(.dev bundle ID, plist)` of what each bundle asks for, for explicit `--bundle-id` fallback.
    pub entitlements_files: &'a [(String, std::path::PathBuf)],
    /// The preview command line without `--entitlements` / `--install-mode`.
    pub preview_command: &'a str,
    /// The same without its `--profile` flags (the `.dev` profiles do not cover the original IDs
    /// an in-place install signs).
    pub preview_command_without_profiles: &'a str,
    /// The same preview passes [`decide_preview_install`] with `--entitlements strip`.
    pub strip_passes: bool,
}

/// What to print with `XCLOOM-PREVIEW-ENTITLEMENT-LOSS`: provision `.dev` App IDs, strip the
/// shared containers (only when that passes), or install in place. Every value is shell-quoted.
pub fn entitlement_loss_commands(input: &LossCommandsInput<'_>) -> LossCommands {
    let team = input.team_id.trim();
    let provision = if let Some(target) = input.dev_for_target.filter(|p| !p.as_os_str().is_empty())
    {
        let mut cmd = format!(
            "xcloom provision --dev-for {}",
            shell_word(&target.display().to_string())
        );
        if let Some(scheme) = input
            .dev_for_scheme
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            cmd.push_str(&format!(" --scheme {}", shell_word(scheme)));
        }
        let sfx = input.bundle_id_suffix.trim();
        if !sfx.is_empty() && sfx != ".dev" {
            cmd.push_str(&format!(" --bundle-id-suffix {}", shell_word(sfx)));
        }
        if !team.is_empty() {
            cmd.push_str(&format!(" --team-id {}", shell_word(team)));
        }
        cmd
    } else {
        let ids: Vec<&str> = input
            .audit
            .bundles
            .iter()
            .map(|b| b.signed_bundle_id.as_str())
            .collect();
        let mut cmd = format!(
            "xcloom provision --bundle-id {} --profile-type ios-app-development",
            shell_word(&ids.join(","))
        );
        if !team.is_empty() {
            cmd.push_str(&format!(" --team-id {}", shell_word(team)));
        }
        for (id, path) in input.entitlements_files {
            cmd.push_str(&format!(
                " --entitlements {}",
                shell_word(&format!("{id}={}", path.display()))
            ));
        }
        cmd
    };
    LossCommands {
        provision,
        strip: input
            .strip_passes
            .then(|| format!("{} --entitlements strip", input.preview_command)),
        in_place: format!(
            "{} --install-mode in-place --yes-share-container",
            input.preview_command_without_profiles
        ),
    }
}

/// `s` quoted for a POSIX shell when it holds anything but `[A-Za-z0-9._/=:,@+-]`.
pub fn shell_word(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._/=:,@+-".contains(c));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
#[path = "install_mode_tests.rs"]
mod tests;
