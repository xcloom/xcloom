//! Categorized iOS Simulator daemon slimming registry, always-protected daemon invariants,
//! JSON profile overrides, and deterministic [`AppSlimPlan`] resolution.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// System-critical iOS Simulator daemons that MUST NEVER be disabled by built-in categories,
/// app-aware analysis, `--disable-category`, or user `--profile` overrides.
///
/// Includes core window/UI lifecycle services, `simctl bootstatus -b` / XPC deadlock guards,
/// Spotlight leak guards (`com.apple.assistantd`), and XCUITest `DTServiceHub` launch guards
/// (`com.apple.gamed`).
pub const ALWAYS_PROTECTED_DAEMONS: &[&str] = &[
    // Core UI / process / container / preferences / security runtime
    "com.apple.SpringBoard",
    "com.apple.backboardd",
    "com.apple.frontboardd",
    "com.apple.runningboardd",
    "com.apple.containermanagerd",
    "com.apple.lsd",
    "com.apple.cfprefsd.xpc.daemon",
    "com.apple.notifyd",
    "com.apple.securityd",
    "com.apple.trustd",
    "com.apple.pasteboard.pasted",
    // Bootstatus, scheduling, CoreData, location core, profile management, and sharing stability
    "com.apple.diagnosticd",
    "com.apple.dasd",
    "com.apple.sleepd",
    "com.apple.geod",
    "com.apple.managedconfiguration.profiled",
    "com.apple.coredatad",
    "com.apple.sharingd",
    // Disabling com.apple.assistantd triggers Spotlight memory leaks in the simulator
    "com.apple.assistantd",
    // Disabling com.apple.gamed breaks or stalls XCUITest DTServiceHub app launches
    "com.apple.gamed",
    // Xcode debugging / XCUITest / CoreSimulator host bridge & headless HID/hinge control
    "com.apple.CoreSimulator.CoreSimulatorService",
    "com.apple.coredevice.dtuhidd",
    "com.apple.dt.instruments.dtservicehub",
    "com.apple.testmanagerd",
];

/// Returns `true` when `label` is protected by [`ALWAYS_PROTECTED_DAEMONS`].
pub fn is_always_protected_daemon(label: &str) -> bool {
    let trimmed = label.trim();
    ALWAYS_PROTECTED_DAEMONS
        .iter()
        .any(|p| p.eq_ignore_ascii_case(trimmed))
}

/// One logical group of iOS Simulator background daemons with a documented impact and default
/// slimming policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SlimCategory {
    pub id: &'static str,
    pub description: &'static str,
    pub impact: &'static str,
    /// `true`: disabled by default when no `--for` app is inspected.
    /// `false`: kept by default when no `--for` app is inspected, and disabled only when app
    /// analysis confirms the capability is unused or when explicitly disabled via policy.
    pub default_disabled: bool,
    pub daemons: &'static [&'static str],
}

/// Canonical single-source-of-truth registry of all iOS Simulator slimming categories.
///
/// [`SLIM_DISABLED_DAEMONS`] is derived directly from every category with
/// `default_disabled == true`.
pub const SLIM_CATEGORIES: &[SlimCategory] = &[
    SlimCategory {
        id: "widgets",
        description: "WidgetKit, ActivityKit Live Activities, and Lock Screen poster rendering",
        impact: "Disables Home/Lock Screen widgets, Dynamic Island Live Activities, and poster board timelines",
        // Off unless analysis finds WidgetKit, ActivityKit, PosterKit, a widget or poster
        // extension, or `NSSupportsLiveActivities`.
        default_disabled: true,
        daemons: &[
            "com.apple.chronod",
            "com.apple.liveactivitiesd",
            "com.apple.PosterBoard",
        ],
    },
    SlimCategory {
        id: "store",
        description: "App Store, StoreKit, Apple Pay/Wallet, APNs push, and UserNotifications",
        impact: "Disables StoreKit purchases, simctl push delivery, local/remote notifications, and PassKit",
        default_disabled: false,
        daemons: &[
            "com.apple.apsd",
            "com.apple.appstored",
            "com.apple.appstorecomponentsd",
            "com.apple.itunesstored",
            "com.apple.storekitd",
            "com.apple.usernotificationsd",
            "com.apple.passd",
        ],
    },
    SlimCategory {
        id: "photos",
        description: "Photos library asset daemon (assetsd) and image/video conversion services",
        impact: "Disables PhotoPicker / PHPhotoLibrary access and simulator photo/video conversion",
        default_disabled: false,
        daemons: &[
            "com.apple.assetsd",
            "com.apple.photos.ImageConversionService",
            "com.apple.photos.VideoConversionService",
        ],
    },
    SlimCategory {
        id: "icloud",
        description: "iCloud, CloudKit, iCloud Drive, backup, and Keychain cloud sync",
        impact: "Disables CloudKit containers, iCloud Drive sync, and iCloud Keychain syncing",
        default_disabled: true,
        daemons: &[
            "com.apple.cloudd",
            "com.apple.cloudphotod",
            "com.apple.ckdiscretionaryd",
            "com.apple.bird",
            "com.apple.syncdefaultsd",
            "com.apple.SecureBackupDaemon",
            "com.apple.protectedcloudstorage.protectedcloudkeysyncing",
            "com.apple.TrustedPeersHelper",
            "com.apple.cdpd",
            "com.apple.icloudsubscriptionoptimizerd",
            "com.apple.ind",
            "com.apple.appleaccounttransparencyd",
            "com.apple.replicatord",
        ],
    },
    SlimCategory {
        id: "search",
        description: "Spotlight indexing, CoreSpotlight, Proactive suggestions, and Parsec",
        impact: "Disables Spotlight indexing, CSSearchableIndex donations, and Siri Suggestions",
        default_disabled: true,
        daemons: &[
            "com.apple.searchd",
            "com.apple.SearchAgent",
            "com.apple.spotlight.IndexAgent",
            "com.apple.corespotlightservice",
            "com.apple.searchtoold",
            "com.apple.spotlightknowledged",
            "com.apple.spotlightknowledged.updater",
            "com.apple.knowledgeconstructiond",
            "com.apple.proactiveeventtrackerd",
            "com.apple.suggestd",
            "com.apple.duetexpertd",
            "com.apple.parsec-fbf",
            "com.apple.parsecd",
            "com.apple.textunderstandingd",
        ],
    },
    SlimCategory {
        id: "siri",
        description: "Siri services, App Intents/Shortcuts, Speech, Apple Intelligence, and on-device ML",
        impact: "Disables Siri intents, speech synthesis/recognition daemons, and on-device ML/Trial experiments (preserves com.apple.assistantd)",
        default_disabled: true,
        daemons: &[
            "com.apple.assistant_service",
            "com.apple.assistant_cdmd",
            "com.apple.siriknowledged",
            "com.apple.siriactionsd",
            "com.apple.siriinferenced",
            "com.apple.sirittsd",
            "com.apple.corespeechd",
            "com.apple.voiced",
            "com.apple.voicebankingd",
            "com.apple.announced",
            "com.apple.intelligencecontextd",
            "com.apple.intelligenceflowd",
            "com.apple.intelligenceplatformd",
            "com.apple.intelligencetasksd",
            "com.apple.generativeexperiencesd",
            "com.apple.modelcatalogd",
            "com.apple.modelmanagerd",
            "com.apple.mlhostd",
            "com.apple.mlruntimed",
            "com.apple.naturallanguaged",
            "com.apple.triald",
            "com.apple.triald.system",
        ],
    },
    SlimCategory {
        id: "media",
        description: "Background photo/media ML analysis, photo streams, and iTunes cloud library",
        impact: "Disables background face/media analysis, Photo Stream, and Apple Music cloud sync",
        default_disabled: true,
        daemons: &[
            "com.apple.photoanalysisd",
            "com.apple.mediaanalysisd",
            "com.apple.mediaanalysisd.service",
            "com.apple.assetsd.nebulad",
            "com.apple.photosface",
            "com.apple.mediastream.mstreamd",
            "com.apple.medialibraryd",
            "com.apple.itunescloudd",
        ],
    },
    SlimCategory {
        id: "health",
        description: "HealthKit, Fitness, Activity rings, and coaching daemons",
        impact: "Disables HealthKit store access, activity awards/sharing, and Fitness coaching",
        default_disabled: true,
        daemons: &[
            "com.apple.healthd",
            "com.apple.healthappd",
            "com.apple.healthcontentd",
            "com.apple.healtheventsd",
            "com.apple.healthrecordsd",
            "com.apple.activityawardsd",
            "com.apple.activitysharingd",
            "com.apple.fitcore",
            "com.apple.fitcore.session",
            "com.apple.fitnesscoachingd",
            "com.apple.fitnessintelligenced",
        ],
    },
    SlimCategory {
        id: "maps_bg",
        description: "Maps background sync, snapshots, navigation, Routine, and FindMy",
        impact: "Disables MapKit snapshot service, Maps sync, significant locations, and FindMy (preserves com.apple.geod)",
        default_disabled: true,
        daemons: &[
            "com.apple.geoanalyticsd",
            "com.apple.Maps.geocorrectiond",
            "com.apple.Maps.mapssyncd",
            "com.apple.maps.destinationd",
            "com.apple.MapKit.SnapshotService",
            "com.apple.navd",
            "com.apple.routined",
            "com.apple.findmy.findmylocated",
            "com.apple.countryd",
        ],
    },
    SlimCategory {
        id: "home",
        description: "HomeKit home configuration and accessory event daemons",
        impact: "Disables HomeKit accessory discovery and home event automation",
        default_disabled: true,
        daemons: &["com.apple.homed", "com.apple.homeeventsd"],
    },
    SlimCategory {
        id: "connectivity",
        description: "CarKit, Watch companion, Rapport/Continuity, Business, and SocialLayer",
        impact: "Disables WatchConnectivity/backup, CarPlay daemons, Rapport continuity, and Shared with You",
        default_disabled: true,
        daemons: &[
            "com.apple.carkitd",
            "com.apple.nanobackupd",
            "com.apple.wcd",
            "com.apple.companiond",
            "com.apple.rapportd",
            "com.apple.businessservicesd",
            "com.apple.sociallayerd",
            "com.apple.StatusKitAgent",
        ],
    },
    SlimCategory {
        id: "web",
        description: "Safari and WebKit background sync, history, SafeBrowsing, ad attribution, and Web Push",
        impact: "Disables Safari bookmark/history sync, password breach checks, ad attribution, and Web Push",
        default_disabled: true,
        daemons: &[
            "com.apple.Safari.History",
            "com.apple.Safari.passwordbreachd",
            "com.apple.Safari.SafeBrowsing.Service",
            "com.apple.SafariBookmarksSyncAgent",
            "com.apple.safarifetcherd",
            "com.apple.WebBookmarks.webbookmarksd",
            "com.apple.webkit.adattributiond",
            "com.apple.webkit.webpushd",
            "com.apple.webprivacyd",
            "com.apple.ap.adprivacyd",
            "com.apple.ap.promotedcontentd",
        ],
    },
    SlimCategory {
        id: "pim",
        description: "Mail, Calendar, Contacts, Reminders, and Exchange/DataAccess background sync",
        impact: "Disables Contacts, EventKit calendar/reminder stores, and Mail background daemons",
        default_disabled: true,
        daemons: &[
            "com.apple.email.maild",
            "com.apple.icloudmailagent",
            "com.apple.exchangesyncd",
            "com.apple.dataaccess.dataaccessd",
            "com.apple.calaccessd",
            "com.apple.contactsd",
            "com.apple.contacts.postersyncd",
            "com.apple.remindd",
            "com.apple.peopled",
            "com.apple.avatarsd",
        ],
    },
    SlimCategory {
        id: "messaging",
        description: "FaceTime, Messages/IDS, and CallKit/Telephony background services",
        impact: "Disables CallKit call services, IDS messaging daemons, and FaceTime message storage",
        default_disabled: true,
        daemons: &[
            "com.apple.imautomatichistorydeletionagent",
            "com.apple.facetimemessagestored",
            "com.apple.identityservicesd",
            "com.apple.ids_simd",
            "com.apple.telephonyutilities.callservicesd",
            "com.apple.communicationtrustd",
        ],
    },
    SlimCategory {
        id: "apps",
        description: "Game save/controller, News, Weather, Stocks, Tips, Stickers, Finance, and App Clips",
        impact: "Disables consumer Apple app feeds, App Clip services, and GameController/gamesaved (preserves com.apple.gamed)",
        default_disabled: true,
        daemons: &[
            "com.apple.gamesaved",
            "com.apple.GameController.gamecontrollerd",
            "com.apple.newsd",
            "com.apple.weatherd",
            "com.apple.stocksd",
            "com.apple.tipsd",
            "com.apple.stickersd",
            "com.apple.finhealthd",
            "com.apple.merchantd",
            "com.apple.coreidvd",
            "com.apple.ClipServices.clipserviced",
        ],
    },
    SlimCategory {
        id: "family",
        description: "Screen Time, Usage Tracking, Family Circle, Family Controls, and Ask to Buy",
        impact: "Disables FamilyControls, DeviceActivity, Screen Time agents, and Family Circle",
        default_disabled: true,
        daemons: &[
            "com.apple.ScreenTimeAgent",
            "com.apple.ScreenTimeSettingsAgent",
            "com.apple.UsageTrackingAgent",
            "com.apple.familycircled",
            "com.apple.FamilyControlsAgent",
            "com.apple.asktod",
        ],
    },
    SlimCategory {
        id: "mdm",
        description: "Remote Management / MDM agents and passcode nag prompts",
        impact: "Disables MDM/RemoteManagement enrollment daemons (preserves com.apple.managedconfiguration.profiled)",
        default_disabled: true,
        daemons: &[
            "com.apple.managedconfiguration.passcodenagd",
            "com.apple.RemoteManagementAgent",
            "com.apple.remotemanagementd",
        ],
    },
    SlimCategory {
        id: "telemetry",
        description: "Analytics, diagnostic extensions, feedback, RTC reporting, and background asset churn",
        impact: "Disables simulator telemetry uploads, DeviceCheck, and background asset download churn",
        default_disabled: true,
        daemons: &[
            "com.apple.analyticsd",
            "com.apple.diagnosticextensionsd",
            "com.apple.feedbackd",
            "com.apple.rtcreportingd",
            "com.apple.securityuploadd",
            "com.apple.devicecheckd",
            "com.apple.jetpackassetd",
            "com.apple.managedassetsd",
            "com.apple.storagedatad",
        ],
    },
    SlimCategory {
        id: "other",
        description: "Follow-up prompts, Setup Assistant buddy, SOS, and accessibility asset downloads",
        impact: "Disables Setup Assistant buddy prompts, SOS daemon, and background AX asset fetches",
        default_disabled: true,
        daemons: &[
            "com.apple.followupd",
            "com.apple.purplebuddy.budd",
            "com.apple.sosd",
            "com.apple.accessibility.axassetsd",
        ],
    },
];

const fn count_default_disabled_daemons() -> usize {
    let mut total = 0usize;
    let mut i = 0usize;
    while i < SLIM_CATEGORIES.len() {
        if SLIM_CATEGORIES[i].default_disabled {
            total += SLIM_CATEGORIES[i].daemons.len();
        }
        i += 1;
    }
    total
}

const DEFAULT_DISABLED_DAEMON_COUNT: usize = count_default_disabled_daemons();

const fn build_default_disabled_daemons() -> [&'static str; DEFAULT_DISABLED_DAEMON_COUNT] {
    let mut buf = [""; DEFAULT_DISABLED_DAEMON_COUNT];
    let mut out = 0usize;
    let mut i = 0usize;
    while i < SLIM_CATEGORIES.len() {
        if SLIM_CATEGORIES[i].default_disabled {
            let daemons = SLIM_CATEGORIES[i].daemons;
            let mut j = 0usize;
            while j < daemons.len() {
                buf[out] = daemons[j];
                out += 1;
                j += 1;
            }
        }
        i += 1;
    }
    buf
}

const DEFAULT_DISABLED_DAEMONS_ARRAY: [&str; DEFAULT_DISABLED_DAEMON_COUNT] =
    build_default_disabled_daemons();

/// Non-essential background iOS Simulator daemons disabled by default when no app is inspected.
///
/// Derived at compile time from [`SLIM_CATEGORIES`] (`default_disabled == true`) so there is a
/// single source of truth. Strictly excludes [`ALWAYS_PROTECTED_DAEMONS`] (including
/// `com.apple.assistantd` and `com.apple.gamed`) as well as conservative default-kept categories
/// (`store`, `photos`).
pub const SLIM_DISABLED_DAEMONS: &[&str] = &DEFAULT_DISABLED_DAEMONS_ARRAY;

/// Single source of truth for representative background daemon executable names disabled by
/// [`SLIM_DISABLED_DAEMONS`]. Consumers such as `xcloom sim status` inspect live simulator process
/// trees against this list rather than maintaining a separate copy.
pub const SLIM_SIGNAL_DAEMONS: &[&str] = &[
    "cloudd",
    "photoanalysisd",
    "mediaanalysisd",
    "homed",
    "bird",
    "siriknowledged",
];

/// Look up a [`SlimCategory`] by case-insensitive ID.
pub fn find_slim_category(id: &str) -> Option<&'static SlimCategory> {
    let needle = id.trim();
    SLIM_CATEGORIES
        .iter()
        .find(|c| c.id.eq_ignore_ascii_case(needle))
}

/// Comma-separated list of all valid category IDs for error messages.
pub fn valid_slim_category_ids_display() -> String {
    SLIM_CATEGORIES
        .iter()
        .map(|c| c.id)
        .collect::<Vec<_>>()
        .join(", ")
}

/// JSON schema accepted by `--profile <json>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SlimProfileFile {
    pub keep_categories: Vec<String>,
    pub disable_categories: Vec<String>,
    pub keep_daemons: Vec<String>,
    pub disable_daemons: Vec<String>,
}

/// User overrides combined from `--profile <json>`, `--keep-category`, `--disable-category`,
/// and `--keep`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SlimPolicy {
    pub keep_categories: Vec<String>,
    pub disable_categories: Vec<String>,
    pub keep_daemons: Vec<String>,
    pub disable_daemons: Vec<String>,
}

impl SlimPolicy {
    pub fn is_empty(&self) -> bool {
        self.keep_categories.is_empty()
            && self.disable_categories.is_empty()
            && self.keep_daemons.is_empty()
            && self.disable_daemons.is_empty()
    }

    /// Parse a JSON profile file and merge any CLI/MCP overrides on top of it.
    pub fn from_profile_and_overrides(
        profile_path: Option<&Path>,
        keep_categories: &[String],
        disable_categories: &[String],
        keep_daemons: &[String],
    ) -> Result<Self> {
        let mut policy = if let Some(path) = profile_path {
            let raw = fs::read_to_string(path)
                .with_context(|| format!("reading slim profile JSON {}", path.display()))?;
            let parsed: SlimProfileFile = serde_json::from_str(&raw)
                .with_context(|| format!("parsing slim profile JSON {}", path.display()))?;
            Self {
                keep_categories: parsed.keep_categories,
                disable_categories: parsed.disable_categories,
                keep_daemons: parsed.keep_daemons,
                disable_daemons: parsed.disable_daemons,
            }
        } else {
            Self::default()
        };

        policy
            .keep_categories
            .extend(split_csv_items(keep_categories));
        policy
            .disable_categories
            .extend(split_csv_items(disable_categories));
        policy.keep_daemons.extend(split_csv_items(keep_daemons));
        policy.validate()?;
        Ok(policy)
    }

    /// Validate that every referenced category ID exists in [`SLIM_CATEGORIES`].
    pub fn validate(&self) -> Result<()> {
        for raw in &self.keep_categories {
            let id = raw.trim();
            if id.is_empty() {
                continue;
            }
            if find_slim_category(id).is_none() {
                bail!(
                    "unknown slim category '{id}' in keep_categories (valid categories: {})",
                    valid_slim_category_ids_display()
                );
            }
        }
        for raw in &self.disable_categories {
            let id = raw.trim();
            if id.is_empty() {
                continue;
            }
            if find_slim_category(id).is_none() {
                bail!(
                    "unknown slim category '{id}' in disable_categories (valid categories: {})",
                    valid_slim_category_ids_display()
                );
            }
        }
        Ok(())
    }
}

/// Split repeatable comma-separated CLI strings into trimmed non-empty tokens.
pub fn split_csv_items(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        for part in item.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

/// A category kept active in an [`AppSlimPlan`] along with the exact evidence or policy reasons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptCategory {
    pub id: String,
    pub reasons: Vec<String>,
}

/// Reason attached to default-kept categories when no `--for` app was inspected.
pub const DEFAULT_POLICY_KEEP_REASON: &str =
    "default conservative policy (kept when no --for app is analyzed)";
pub(crate) const NO_METADATA_KEEP_REASON: &str =
    "no app bundle or iOS project metadata found (conservative default)";
pub(crate) const BUNDLE_FRAMEWORKS_CAP_REASON: &str =
    "embedded framework scan cap (64) reached (preserving all slim categories so uninspected frameworks are not broken)";
pub(crate) const PROJECT_WALK_CAP_REASON: &str =
    "project walk/file cap reached (preserving default-kept category defensively)";
pub(crate) const PROJECT_DIR_CONSERVATIVE_KEEP_REASON: &str =
    "project_dir analysis preserves default-kept category (external SPM/CocoaPods dependencies require .app inspection to disable safely)";

fn is_generic_conservative_only_reason(reason: &str) -> bool {
    matches!(
        reason,
        DEFAULT_POLICY_KEEP_REASON
            | NO_METADATA_KEEP_REASON
            | PROJECT_WALK_CAP_REASON
            | PROJECT_DIR_CONSERVATIVE_KEEP_REASON
    )
}

/// Complete resolved slimming plan produced either from app analysis (`--for`) or the safe default
/// category policy, combined with any user [`SlimPolicy`] overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSlimPlan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<PathBuf>,
    /// `"app_bundle"`, `"project_dir"`, `"multi_target"`, or `"default_policy"`.
    pub mode: String,
    pub kept_categories: Vec<KeptCategory>,
    pub disabled_categories: Vec<String>,
    pub disabled_daemons: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept_daemons: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_overrides_blocked: Vec<String>,
    pub inspected_artifacts: usize,
    pub analysis_ms: u64,
    /// `true` when scanning hit an analysis safety cap (such as >64 embedded frameworks, which
    /// preserves all slim categories, or the project-directory walk cap, which preserves
    /// default-kept categories).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// The user asked for this plan (`--for`, `--profile`, category or daemon flags). Only a
    /// requested plan makes XCLoom boot natively instead of through a host `sim-boot` queue on
    /// `PATH`; plans XCLoom derives on its own (`xcloom test`, smoke, matrix) yield to the queue.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub requested: bool,
}

/// Source tag for [`ALWAYS_PROTECTED_DAEMONS`] violations in [`DisabledRequiredDaemon`].
pub(crate) const ALWAYS_PROTECTED_SOURCE: &str = "always_protected";

/// One daemon required by an [`AppSlimPlan`] or [`ALWAYS_PROTECTED_DAEMONS`] that was found
/// disabled in a booted simulator's active `launchd_sim` state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DisabledRequiredDaemon {
    pub daemon: String,
    /// Category ID (for example `"icloud"`, `"store"`), `"kept_daemons"`, or [`ALWAYS_PROTECTED_SOURCE`].
    pub source: String,
    pub reasons: Vec<String>,
}

impl DisabledRequiredDaemon {
    pub(crate) fn is_always_protected(&self) -> bool {
        self.source == ALWAYS_PROTECTED_SOURCE
    }
}

/// Returns `true` when `plan` requires daemons outside `"store"` backed by concrete app evidence,
/// explicit daemon pins, or embedded-framework truncation (>64 frameworks).
///
/// On a shared Mac with a host `sim-boot` queue (whose default slim profile keeps only `store`),
/// passing `--stock` to `sim-boot` preserves those daemons while staying inside the shared queue.
pub(crate) fn plan_requires_non_store_for_host_queue(plan: &AppSlimPlan) -> bool {
    if plan.truncated || !plan.kept_daemons.is_empty() {
        return true;
    }
    plan.kept_categories.iter().any(|kept| {
        kept.id != "store"
            && (kept.reasons.is_empty()
                || kept
                    .reasons
                    .iter()
                    .any(|r| !is_generic_conservative_only_reason(r)))
    })
}

/// Verify that `runtime_disabled` (from `launchctl print-disabled system`) does not disable any
/// daemon in [`ALWAYS_PROTECTED_DAEMONS`], `plan.kept_daemons`, or any strictly required category
/// of `plan`.
///
/// Categories backed by app/bundle evidence, explicit `--keep-category`/profile overrides,
/// embedded-framework truncation (>64 frameworks), and `"store"` are enforced. A non-`store`
/// category (`photos`) kept solely by a generic `project_dir` or `default_policy` fallback without
/// app evidence is not flagged against a host `sim-boot` queue whose default profile only keeps
/// `store`.
pub(crate) fn find_disabled_required_daemons(
    plan: Option<&AppSlimPlan>,
    runtime_disabled: &BTreeSet<String>,
) -> Vec<DisabledRequiredDaemon> {
    if runtime_disabled.is_empty() {
        return Vec::new();
    }
    let is_disabled = |label: &str| {
        runtime_disabled
            .iter()
            .any(|d| d.eq_ignore_ascii_case(label))
    };

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut violations: Vec<DisabledRequiredDaemon> = Vec::new();

    for &daemon in ALWAYS_PROTECTED_DAEMONS {
        if is_disabled(daemon) && seen.insert(daemon.to_ascii_lowercase()) {
            violations.push(DisabledRequiredDaemon {
                daemon: daemon.to_string(),
                source: ALWAYS_PROTECTED_SOURCE.to_string(),
                reasons: vec!["system-critical simulator daemon".to_string()],
            });
        }
    }

    let Some(plan) = plan else {
        return violations;
    };

    for daemon in &plan.kept_daemons {
        let trimmed = daemon.trim();
        if !trimmed.is_empty() && is_disabled(trimmed) && seen.insert(trimmed.to_ascii_lowercase())
        {
            violations.push(DisabledRequiredDaemon {
                daemon: trimmed.to_string(),
                source: "kept_daemons".to_string(),
                reasons: vec!["explicitly kept by --keep / profile".to_string()],
            });
        }
    }

    for kept_cat in &plan.kept_categories {
        let strictly_required = kept_cat.id == "store"
            || kept_cat.reasons.is_empty()
            || kept_cat
                .reasons
                .iter()
                .any(|r| !is_generic_conservative_only_reason(r));
        if !strictly_required {
            continue;
        }
        let Some(cat) = find_slim_category(&kept_cat.id) else {
            continue;
        };
        for &daemon in cat.daemons {
            if is_disabled(daemon) && seen.insert(daemon.to_ascii_lowercase()) {
                violations.push(DisabledRequiredDaemon {
                    daemon: daemon.to_string(),
                    source: kept_cat.id.clone(),
                    reasons: kept_cat.reasons.clone(),
                });
            }
        }
    }

    violations
}

/// Format an actionable error or warning message when a post-boot daemon check finds required
/// daemons disabled in a booted simulator.
pub(crate) fn format_disabled_required_daemons_error(
    udid: &str,
    backend: &str,
    violations: &[DisabledRequiredDaemon],
) -> String {
    let mut by_source: BTreeMap<&str, (Vec<&str>, &[String])> = BTreeMap::new();
    for v in violations {
        let entry = by_source
            .entry(v.source.as_str())
            .or_insert_with(|| (Vec::new(), v.reasons.as_slice()));
        entry.0.push(v.daemon.as_str());
    }
    let detail = by_source
        .into_iter()
        .map(|(source, (daemons, reasons))| {
            let reason_note = if reasons.is_empty() {
                String::new()
            } else {
                format!(" [{}]", reasons.join("; "))
            };
            format!("{source}: {}{reason_note}", daemons.join(", "))
        })
        .collect::<Vec<_>>()
        .join(" | ");
    format!(
        "simulator {udid} booted via `{backend}` has required daemon(s) disabled in launchd_sim ({detail}). \
         Re-run with `--stock` (or `XCLOOM_SIM_NO_SLIM=1`) or keep those categories enabled in the host `sim-boot` profile / external boot command."
    )
}

impl AppSlimPlan {
    /// Produce a compact summary suitable for embedding in `BootReport`, smoke, matrix, and test
    /// JSON reports.
    pub fn summary(&self) -> SlimPlanSummary {
        SlimPlanSummary {
            mode: self.mode.clone(),
            target_path: self.target_path.clone(),
            kept_categories: self.kept_categories.clone(),
            disabled_categories: self.disabled_categories.clone(),
            disabled_daemon_count: self.disabled_daemons.len(),
            analysis_ms: self.analysis_ms,
        }
    }
}

/// Compact summary of an [`AppSlimPlan`] embedded in boot/smoke/matrix/test reports.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimPlanSummary {
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<PathBuf>,
    pub kept_categories: Vec<KeptCategory>,
    pub disabled_categories: Vec<String>,
    pub disabled_daemon_count: usize,
    pub analysis_ms: u64,
}

impl SlimPlanSummary {
    /// One-line human-readable summary of kept categories, disabled categories, and daemon count.
    pub fn format_inline(&self) -> String {
        let kept = if self.kept_categories.is_empty() {
            "none".to_string()
        } else {
            self.kept_categories
                .iter()
                .map(|k| k.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!(
            "mode={} kept=[{kept}] disabled={} categories ({} daemons, {} ms)",
            self.mode,
            self.disabled_categories.len(),
            self.disabled_daemon_count,
            self.analysis_ms
        )
    }
}

/// Catalog entry emitted by `xcloom sim profiles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimCategoryCatalogEntry {
    pub id: String,
    pub description: String,
    pub impact: String,
    pub default_disabled: bool,
    pub daemon_count: usize,
    pub daemons: Vec<String>,
}

/// Structured report emitted by `xcloom sim profiles --json` and MCP `xcloom_sim(profiles)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlimProfilesCatalog {
    pub categories: Vec<SlimCategoryCatalogEntry>,
    pub total_categories: usize,
    pub default_disabled_daemon_count: usize,
    pub total_categorized_daemon_count: usize,
    pub always_protected_daemons: Vec<String>,
}

/// Build the structured slimming profiles catalog, optionally filtered to one category ID.
pub fn build_slim_profiles_catalog(category_filter: Option<&str>) -> Result<SlimProfilesCatalog> {
    let selected: Vec<&SlimCategory> =
        if let Some(raw) = category_filter.map(str::trim).filter(|s| !s.is_empty()) {
            let Some(cat) = find_slim_category(raw) else {
                bail!(
                    "unknown slim category '{raw}' (valid categories: {})",
                    valid_slim_category_ids_display()
                );
            };
            vec![cat]
        } else {
            SLIM_CATEGORIES.iter().collect()
        };

    let categories: Vec<SlimCategoryCatalogEntry> = selected
        .iter()
        .map(|cat| SlimCategoryCatalogEntry {
            id: cat.id.to_string(),
            description: cat.description.to_string(),
            impact: cat.impact.to_string(),
            default_disabled: cat.default_disabled,
            daemon_count: cat.daemons.len(),
            daemons: cat.daemons.iter().map(|d| (*d).to_string()).collect(),
        })
        .collect();

    let total_categorized_daemon_count: usize =
        SLIM_CATEGORIES.iter().map(|c| c.daemons.len()).sum();

    Ok(SlimProfilesCatalog {
        total_categories: categories.len(),
        categories,
        default_disabled_daemon_count: SLIM_DISABLED_DAEMONS.len(),
        total_categorized_daemon_count,
        always_protected_daemons: ALWAYS_PROTECTED_DAEMONS
            .iter()
            .map(|d| (*d).to_string())
            .collect(),
    })
}

/// Resolve the safe default slim plan (no app inspected) plus any user [`SlimPolicy`] overrides.
///
/// Without overrides, keeps conservative default categories (`store`, `photos`) and
/// [`ALWAYS_PROTECTED_DAEMONS`], disabling all `default_disabled == true` categories.
pub fn resolve_default_slim_plan(policy: &SlimPolicy) -> Result<AppSlimPlan> {
    let mut base_kept: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for cat in SLIM_CATEGORIES {
        if !cat.default_disabled {
            base_kept.insert(cat.id, vec![DEFAULT_POLICY_KEEP_REASON.to_string()]);
        }
    }
    resolve_plan_from_kept_reasons(None, "default_policy", base_kept, policy, 0, 0)
}

/// Shared deterministic resolver combining base kept categories (`id -> reasons`) with user
/// [`SlimPolicy`] overrides while unconditionally enforcing [`ALWAYS_PROTECTED_DAEMONS`].
pub(crate) fn resolve_plan_from_kept_reasons(
    target_path: Option<PathBuf>,
    mode: &str,
    mut kept_map: BTreeMap<&'static str, Vec<String>>,
    policy: &SlimPolicy,
    inspected_artifacts: usize,
    analysis_ms: u64,
) -> Result<AppSlimPlan> {
    policy.validate()?;

    let mut disable_cat_overrides: BTreeSet<&'static str> = BTreeSet::new();
    for raw in &policy.disable_categories {
        if let Some(cat) = find_slim_category(raw) {
            disable_cat_overrides.insert(cat.id);
        }
    }
    let mut keep_cat_overrides: BTreeSet<&'static str> = BTreeSet::new();
    for raw in &policy.keep_categories {
        if let Some(cat) = find_slim_category(raw) {
            keep_cat_overrides.insert(cat.id);
        }
    }

    // Apply explicit --disable-category first, then --keep-category (keep wins on conflict).
    for id in &disable_cat_overrides {
        if !keep_cat_overrides.contains(id) {
            kept_map.remove(id);
        }
    }
    for id in &keep_cat_overrides {
        let entry = kept_map.entry(*id).or_default();
        let reason = "explicitly kept by --keep-category / profile".to_string();
        if !entry.contains(&reason) {
            entry.push(reason);
        }
    }

    let mut kept_categories = Vec::new();
    let mut disabled_categories = Vec::new();
    let mut disabled_set: BTreeSet<String> = BTreeSet::new();

    for cat in SLIM_CATEGORIES {
        if let Some(mut reasons) = kept_map.remove(cat.id) {
            reasons.sort();
            reasons.dedup();
            kept_categories.push(KeptCategory {
                id: cat.id.to_string(),
                reasons,
            });
        } else {
            disabled_categories.push(cat.id.to_string());
            for &daemon in cat.daemons {
                disabled_set.insert(daemon.to_string());
            }
        }
    }

    let mut protected_overrides_blocked: BTreeSet<String> = BTreeSet::new();
    for raw in &policy.disable_daemons {
        let label = raw.trim();
        if label.is_empty() {
            continue;
        }
        if is_always_protected_daemon(label) {
            protected_overrides_blocked.insert(label.to_string());
        } else {
            disabled_set.insert(label.to_string());
        }
    }

    let mut kept_daemons_set: BTreeSet<String> = BTreeSet::new();
    for raw in &policy.keep_daemons {
        let label = raw.trim();
        if !label.is_empty() {
            kept_daemons_set.insert(label.to_string());
        }
    }
    disabled_set.retain(|d| {
        if is_always_protected_daemon(d) {
            protected_overrides_blocked.insert(d.clone());
            return false;
        }
        !kept_daemons_set.iter().any(|k| k.eq_ignore_ascii_case(d))
    });

    Ok(AppSlimPlan {
        target_path,
        mode: mode.to_string(),
        kept_categories,
        disabled_categories,
        disabled_daemons: disabled_set.into_iter().collect(),
        kept_daemons: kept_daemons_set.into_iter().collect(),
        protected_overrides_blocked: protected_overrides_blocked.into_iter().collect(),
        inspected_artifacts,
        analysis_ms,
        truncated: false,
        requested: false,
    })
}
