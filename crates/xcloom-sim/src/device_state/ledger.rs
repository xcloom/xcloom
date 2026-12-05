//! The per-UDID ledger file and the types it stores.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Hinge angles closer than this are the same posture (matches `sim hinge` idempotence).
const HINGE_SAME_EPSILON_DEG: f64 = 0.5;

pub use crate::display::UiOrientation;

/// Device state XCLoom changes or checks. `None` means not known (not read, or unreadable).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceUiState {
    /// `light` or `dark`.
    pub appearance: Option<String>,
    /// `simctl ui content_size` name (`large` is the default text size).
    pub content_size: Option<String>,
    pub increase_contrast: Option<bool>,
    /// `AppleLocale` in `.GlobalPreferences` (`en_US`).
    pub locale: Option<String>,
    /// `AppleICUForce24HourTime` is set (`false` when absent: the locale decides, 12-hour for `en_US`).
    pub clock_24h: Option<bool>,
    /// `simctl status_bar <udid> list` shows an override.
    pub status_bar_overridden: Option<bool>,
    pub orientation: Option<UiOrientation>,
    /// Last hinge angle XCLoom set during this boot (iPhone Duo).
    pub hinge_deg: Option<f64>,
    /// Apple daemons disabled on this simulator (`disabled.plist` layers and `launchd_sim`).
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    pub disabled_daemons: BTreeSet<String>,
}

/// One field of [`DeviceUiState`] that XCLoom changes and can put back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceField {
    Appearance,
    ContentSize,
    IncreaseContrast,
    Locale,
    Clock24h,
    StatusBarOverridden,
    Orientation,
    HingeDeg,
}

impl DeviceField {
    pub const ALL: [DeviceField; 8] = [
        Self::Appearance,
        Self::ContentSize,
        Self::IncreaseContrast,
        Self::Locale,
        Self::Clock24h,
        Self::StatusBarOverridden,
        Self::Orientation,
        Self::HingeDeg,
    ];

    /// The three `simctl ui` traits.
    pub const UI: [DeviceField; 3] = [Self::Appearance, Self::ContentSize, Self::IncreaseContrast];

    pub fn name(self) -> &'static str {
        match self {
            Self::Appearance => "appearance",
            Self::ContentSize => "content_size",
            Self::IncreaseContrast => "increase_contrast",
            Self::Locale => "locale",
            Self::Clock24h => "clock_24h",
            Self::StatusBarOverridden => "status_bar_overridden",
            Self::Orientation => "orientation",
            Self::HingeDeg => "hinge_deg",
        }
    }

    /// Fields that reset when the simulator reboots (CoreSimulator keeps the others).
    pub fn per_boot(self) -> bool {
        matches!(
            self,
            Self::StatusBarOverridden | Self::Orientation | Self::HingeDeg
        )
    }

    pub fn get(self, s: &DeviceUiState) -> Option<FieldValue> {
        match self {
            Self::Appearance => s.appearance.clone().map(FieldValue::Appearance),
            Self::ContentSize => s.content_size.clone().map(FieldValue::ContentSize),
            Self::IncreaseContrast => s.increase_contrast.map(FieldValue::IncreaseContrast),
            Self::Locale => s.locale.clone().map(FieldValue::Locale),
            Self::Clock24h => s.clock_24h.map(FieldValue::Clock24h),
            Self::StatusBarOverridden => {
                s.status_bar_overridden.map(FieldValue::StatusBarOverridden)
            }
            Self::Orientation => s.orientation.map(FieldValue::Orientation),
            Self::HingeDeg => s.hinge_deg.map(FieldValue::HingeDeg),
        }
    }
}

/// A value of one [`DeviceField`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "field", content = "value", rename_all = "snake_case")]
pub enum FieldValue {
    Appearance(String),
    ContentSize(String),
    IncreaseContrast(bool),
    Locale(String),
    Clock24h(bool),
    StatusBarOverridden(bool),
    Orientation(UiOrientation),
    HingeDeg(f64),
}

impl FieldValue {
    pub fn field(&self) -> DeviceField {
        match self {
            Self::Appearance(_) => DeviceField::Appearance,
            Self::ContentSize(_) => DeviceField::ContentSize,
            Self::IncreaseContrast(_) => DeviceField::IncreaseContrast,
            Self::Locale(_) => DeviceField::Locale,
            Self::Clock24h(_) => DeviceField::Clock24h,
            Self::StatusBarOverridden(_) => DeviceField::StatusBarOverridden,
            Self::Orientation(_) => DeviceField::Orientation,
            Self::HingeDeg(_) => DeviceField::HingeDeg,
        }
    }

    /// Equal as device state: appearance and text size compare by their `simctl` names (so
    /// `xxxl` equals `extra-extra-extra-large`), hinge angles within 0.5 deg.
    pub fn same_as(&self, other: &FieldValue) -> bool {
        let ap = |v: &str| crate::ui_settings::parse_appearance(v).ok();
        let cs = |v: &str| crate::ui_settings::parse_content_size(v).ok();
        match (self, other) {
            (Self::Appearance(a), Self::Appearance(b)) => {
                ap(a).is_some_and(|x| ap(b) == Some(x)) || a == b
            }
            (Self::ContentSize(a), Self::ContentSize(b)) => {
                cs(a).is_some_and(|x| cs(b) == Some(x)) || a == b
            }
            (Self::HingeDeg(a), Self::HingeDeg(b)) => (a - b).abs() <= HINGE_SAME_EPSILON_DEG,
            _ => self == other,
        }
    }

    /// `field=value`, for logs and reports.
    pub fn describe(&self) -> String {
        let v = match self {
            Self::Appearance(s) | Self::ContentSize(s) | Self::Locale(s) => s.clone(),
            Self::IncreaseContrast(b) | Self::Clock24h(b) | Self::StatusBarOverridden(b) => {
                b.to_string()
            }
            Self::Orientation(q) => q.as_str().to_string(),
            Self::HingeDeg(d) => format!("{d:.1}"),
        };
        format!("{}={v}", self.field().name())
    }
}

impl DeviceUiState {
    pub fn set(&mut self, v: &FieldValue) {
        match v {
            FieldValue::Appearance(s) => self.appearance = Some(s.clone()),
            FieldValue::ContentSize(s) => self.content_size = Some(s.clone()),
            FieldValue::IncreaseContrast(b) => self.increase_contrast = Some(*b),
            FieldValue::Locale(s) => self.locale = Some(s.clone()),
            FieldValue::Clock24h(b) => self.clock_24h = Some(*b),
            FieldValue::StatusBarOverridden(b) => self.status_bar_overridden = Some(*b),
            FieldValue::Orientation(q) => self.orientation = Some(*q),
            FieldValue::HingeDeg(d) => self.hinge_deg = Some(*d),
        }
    }

    pub fn clear(&mut self, f: DeviceField) {
        match f {
            DeviceField::Appearance => self.appearance = None,
            DeviceField::ContentSize => self.content_size = None,
            DeviceField::IncreaseContrast => self.increase_contrast = None,
            DeviceField::Locale => self.locale = None,
            DeviceField::Clock24h => self.clock_24h = None,
            DeviceField::StatusBarOverridden => self.status_bar_overridden = None,
            DeviceField::Orientation => self.orientation = None,
            DeviceField::HingeDeg => self.hinge_deg = None,
        }
    }

    /// The three `simctl ui` traits as [`crate::SimUiSettings`].
    pub fn ui_settings(&self) -> crate::SimUiSettings {
        crate::SimUiSettings {
            appearance: self.appearance.clone(),
            content_size: self.content_size.clone(),
            increase_contrast: self.increase_contrast,
        }
    }

    /// The values a [`crate::SimUiSettings`] sets.
    pub fn values_from_ui(s: &crate::SimUiSettings) -> Vec<FieldValue> {
        let mut out = Vec::new();
        if let Some(a) = &s.appearance {
            out.push(FieldValue::Appearance(a.clone()));
        }
        if let Some(c) = &s.content_size {
            out.push(FieldValue::ContentSize(c.clone()));
        }
        if let Some(i) = s.increase_contrast {
            out.push(FieldValue::IncreaseContrast(i));
        }
        out
    }
}

/// The latest change XCLoom made to one field: the value before XCLoom first changed it
/// (`None` when it could not be read) and the value XCLoom set last.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mutation {
    /// Entry point that made the change (`sim ui`, `sim screenshot`, `sim lease`, `sim hinge`, ...).
    pub source: String,
    #[serde(default)]
    pub before: Option<FieldValue>,
    pub after: FieldValue,
    pub at_epoch_secs: u64,
}

/// What XCLoom changed on one simulator. `mutations` holds at most one entry per field;
/// `baseline` holds the original value of each field in `mutations` (when it was readable).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DeviceStateLedger {
    pub udid: String,
    #[serde(default)]
    pub boot_token: String,
    #[serde(default)]
    pub baseline: DeviceUiState,
    #[serde(default)]
    pub mutations: Vec<Mutation>,
    /// Last value XCLoom set or saw for each field, kept after a field is restored (so the hinge
    /// angle stays known after `sim fold`). Per-boot fields reset with the boot session.
    #[serde(default)]
    pub last_known: DeviceUiState,
}

impl DeviceStateLedger {
    pub fn new(udid: &str, boot_token: &str) -> Self {
        Self {
            udid: udid.to_string(),
            boot_token: boot_token.to_string(),
            ..Self::default()
        }
    }

    pub fn touched(&self, f: DeviceField) -> bool {
        self.mutations.iter().any(|m| m.after.field() == f)
    }

    /// The value `f` had before XCLoom first changed it.
    pub fn original(&self, f: DeviceField) -> Option<FieldValue> {
        f.get(&self.baseline)
    }

    /// The value XCLoom last set on `f` (`None` when untouched).
    pub fn last_set(&self, f: DeviceField) -> Option<&FieldValue> {
        self.mutations
            .iter()
            .find(|m| m.after.field() == f)
            .map(|m| &m.after)
    }

    /// Record that `source` set `after`, which was `before` (`None` = unreadable). The first
    /// change of a field keeps its `before` as the original; setting a field back to its
    /// original removes the field from the ledger.
    pub fn record(
        &mut self,
        before: Option<FieldValue>,
        after: FieldValue,
        source: &str,
        now: u64,
    ) {
        let f = after.field();
        self.last_known.set(&after);
        if !self.touched(f)
            && let Some(b) = before.as_ref().filter(|b| b.field() == f)
        {
            self.baseline.set(b);
        }
        if self.original(f).is_some_and(|o| o.same_as(&after)) {
            self.forget(f);
            return;
        }
        let first_before = self
            .mutations
            .iter()
            .find(|m| m.after.field() == f)
            .map(|m| m.before.clone())
            .unwrap_or(before);
        self.mutations.retain(|m| m.after.field() != f);
        self.mutations.push(Mutation {
            source: source.to_string(),
            before: first_before,
            after,
            at_epoch_secs: now,
        });
    }

    /// Drop `f` from the ledger (restored, or superseded by someone else's change).
    pub fn forget(&mut self, f: DeviceField) {
        self.mutations.retain(|m| m.after.field() != f);
        self.baseline.clear(f);
    }

    /// Start a new boot session: per-boot fields reset with the reboot, so their entries go.
    fn roll_boot(&mut self, boot_token: &str) {
        if self.boot_token == boot_token {
            return;
        }
        for f in DeviceField::ALL.into_iter().filter(|f| f.per_boot()) {
            self.forget(f);
            self.last_known.clear(f);
        }
        self.boot_token = boot_token.to_string();
    }

    /// Nothing to restore and no per-boot value to remember (the hinge angle).
    fn is_empty(&self) -> bool {
        self.mutations.is_empty()
            && DeviceField::ALL
                .into_iter()
                .filter(|f| f.per_boot())
                .all(|f| f.get(&self.last_known).is_none())
    }
}

/// Directory holding the ledgers: `$XCLOOM_SIM_LEASE_DIR/device-state` when that override is
/// set, else `<home state>/sim-device-state` beside `sim-leases`.
pub fn device_state_dir() -> PathBuf {
    match std::env::var("XCLOOM_SIM_LEASE_DIR") {
        Ok(custom) if !custom.trim().is_empty() => {
            PathBuf::from(custom.trim()).join("device-state")
        }
        _ => xcloom_core::cache_root::home_state_dir().join("sim-device-state"),
    }
}

/// Ledger files in one directory, one `<UDID>.json` per simulator, each updated under its own
/// `<UDID>.lock` `flock`.
#[derive(Debug, Clone)]
pub struct LedgerStore {
    dir: PathBuf,
}

impl LedgerStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn default_store() -> Self {
        Self::new(device_state_dir())
    }

    fn file(&self, udid: &str, ext: &str) -> Result<PathBuf> {
        let name = crate::udid::sanitize_lease_filename(udid)?;
        let stem = name.trim_end_matches(".json");
        Ok(self.dir.join(format!("{stem}.{ext}")))
    }

    /// The ledger of `udid` as of `boot_token` (empty when there is none or it is unreadable).
    pub fn load(&self, udid: &str, boot_token: &str) -> DeviceStateLedger {
        let mut l = self
            .file(udid, "json")
            .ok()
            .and_then(|p| fs::read(p).ok())
            .and_then(|raw| serde_json::from_slice::<DeviceStateLedger>(&raw).ok())
            .unwrap_or_else(|| DeviceStateLedger::new(udid, boot_token));
        l.udid = udid.to_string();
        l.roll_boot(boot_token);
        l
    }

    /// Read, change and write the ledger of `udid` under its lock. An empty ledger is removed.
    pub fn update<R>(
        &self,
        udid: &str,
        boot_token: &str,
        f: impl FnOnce(&mut DeviceStateLedger) -> R,
    ) -> Result<R> {
        fs::create_dir_all(&self.dir)
            .with_context(|| format!("creating {}", self.dir.display()))?;
        let _lock = crate::boot::FileLock::acquire(&self.file(udid, "lock")?)?;
        let mut l = self.load(udid, boot_token);
        let out = f(&mut l);
        let path = self.file(udid, "json")?;
        if l.is_empty() {
            match fs::remove_file(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
            }
        } else {
            write_atomic(&path, &serde_json::to_vec_pretty(&l)?)?;
        }
        Ok(out)
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).with_context(|| format!("writing {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))
}

pub(crate) fn now_epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Per-boot session token for a simulator, from the modification time of files CoreSimulator
/// rewrites on each boot, so per-boot ledger entries reset when the simulator reboots.
pub fn boot_session_token(udid: &str) -> String {
    let dev_dir = xcloom_core::config::home_dir()
        .join("Library/Developer/CoreSimulator/Devices")
        .join(udid);
    for cand in [
        dev_dir.join("data/var/run/syslog.pid"),
        dev_dir.join("data/var/run"),
        dev_dir.join("device.plist"),
    ] {
        let Some(nanos) = fs::metadata(&cand)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
        else {
            continue;
        };
        let name = cand.file_name().and_then(|s| s.to_str()).unwrap_or("");
        return format!("{name}:{nanos}");
    }
    "unknown".to_string()
}

/// The ledger of `udid` in the default store, as of its current boot session.
pub fn ledger_for(udid: &str) -> DeviceStateLedger {
    LedgerStore::default_store().load(udid, &boot_session_token(udid))
}

/// Record a change in the default store. Never fails the caller's change: a ledger that cannot
/// be written is reported on stderr.
pub fn record_change(udid: &str, before: Option<FieldValue>, after: FieldValue, source: &str) {
    let store = LedgerStore::default_store();
    let token = boot_session_token(udid);
    let now = now_epoch_secs();
    if let Err(err) = store.update(udid, &token, |l| l.record(before, after, source, now)) {
        eprintln!("xcloom: warning: could not record simulator state change for {udid}: {err:#}");
    }
}

/// `true` when XCLoom has not changed `field` on `udid` yet, so the caller should read the
/// current value and pass it to [`record_change`] as the original.
pub fn needs_original(udid: &str, field: DeviceField) -> bool {
    !ledger_for(udid).touched(field)
}

/// The hinge angle XCLoom last set on `udid` during its current boot (`None` before the first
/// hinge command of this boot).
pub fn recorded_hinge_angle(udid: &str) -> Option<f64> {
    ledger_for(udid)
        .last_known
        .hinge_deg
        .filter(|d| d.is_finite())
}
