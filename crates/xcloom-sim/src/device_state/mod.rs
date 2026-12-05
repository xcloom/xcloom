//! What XCLoom changed on a simulator and how to put it back.
//!
//! [`DeviceStateLedger`] keeps, per UDID, the value each field had before XCLoom first changed
//! it (appearance, text size, contrast, locale, 24-hour clock, status bar override, orientation,
//! hinge angle) and the value XCLoom last set. It lives under the lease cache tree
//! (`<home state>/sim-device-state/<UDID>.json`, or `$XCLOOM_SIM_LEASE_DIR/device-state/`), next
//! to the lease records. CoreSimulator keeps appearance, text size, contrast, locale and clock
//! across reboots, so those entries survive a reboot; the status bar override, orientation and
//! hinge angle reset with each boot, so their entries are dropped when the boot session changes.
//!
//! - Every entry point that changes one of these fields records it here (`sim_set_ui`, the status
//!   bar override, `sim locale`, `sim rotate`, the hinge).
//! - [`ScopedDeviceState`] puts back what one screenshot or capture run changed.
//! - [`restore_all`] puts back everything the ledger holds (lease release, lease shutdown).
//! - [`reset_to_clean_baseline`] brings a newly leased simulator to the clean-room baseline.
//!
//! Daemon slimming records its own per-key writes beside the `disabled.plist` it edits
//! (`boot::slim`), under the same lock as the file; [`disabled`] reads the disabled daemons back
//! from every layer and from the running `launchd_sim`.

mod baseline;
pub mod disabled;
pub mod ledger;
mod ops;
mod scoped;
#[cfg(test)]
mod tests;

pub use baseline::{clean_baseline, reset_to_clean_baseline, ResetReport};
pub use disabled::{
    parse_print_disabled, DisabledEntry, DisabledLayer, StockVerification, PRINT_DISABLED_DOMAIN,
};
pub use ledger::{
    boot_session_token, device_state_dir, ledger_for, record_change, recorded_hinge_angle,
    DeviceField, DeviceStateLedger, DeviceUiState, FieldValue, LedgerStore, Mutation,
    UiOrientation,
};
pub(crate) use ops::parse_enabled as ops_parse_enabled;
pub use ops::{read_device_state_with, DeviceOps, SystemDeviceOps};
pub use scoped::ScopedDeviceState;

use serde::{Deserialize, Serialize};

/// Outcome of [`restore_all`]: which fields were put back, and which were left alone and why.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RestoreAllReport {
    /// Fields set back to the value they had before XCLoom changed them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub restored: Vec<String>,
    /// Fields someone else changed after XCLoom did; left as they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drifted: Vec<String>,
    /// Fields whose value before XCLoom's change could not be read; left as they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unknown_original: Vec<String>,
    /// Fields the restore failed on (`field: error`); kept in the ledger for the next restore.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
}

impl RestoreAllReport {
    pub fn is_empty(&self) -> bool {
        self.restored.is_empty()
            && self.drifted.is_empty()
            && self.unknown_original.is_empty()
            && self.failed.is_empty()
    }
}

/// Put back every field the ledger of `udid` holds, using the real simulator. A simulator that
/// is not booted cannot be changed; its entries stay in the ledger and show up in `failed`.
pub fn restore_all(udid: &str) -> RestoreAllReport {
    let store = LedgerStore::default_store();
    let token = boot_session_token(udid);
    if store.load(udid, &token).mutations.is_empty() {
        return RestoreAllReport::default();
    }
    restore_all_with(&store, udid, &token, &mut SystemDeviceOps)
}

/// [`restore_all`] at lease release or before a lease shutdown; what could not be put back is
/// reported on stderr (the release itself goes ahead).
pub fn restore_all_before_release(udid: &str) {
    for line in release_messages(udid, &restore_all(udid)) {
        eprintln!("{line}");
    }
}

/// What [`restore_all_before_release`] tells the user. A per-boot field (hinge angle,
/// orientation, status bar override) whose earlier value could not be read is not mentioned:
/// nothing can read it (there is no API for the hinge angle), and a reboot resets it anyway.
pub(crate) fn release_messages(udid: &str, r: &RestoreAllReport) -> Vec<String> {
    let mut out = Vec::new();
    if !r.drifted.is_empty() {
        out.push(format!(
            "xcloom: {udid}: left {} as someone else set it after XCLoom",
            r.drifted.join(", ")
        ));
    }
    let unknown: Vec<&str> = r
        .unknown_original
        .iter()
        .map(String::as_str)
        .filter(|name| {
            !DeviceField::ALL
                .into_iter()
                .any(|f| f.per_boot() && f.name() == *name)
        })
        .collect();
    if !unknown.is_empty() {
        out.push(format!(
            "xcloom: {udid}: could not put back {}: the value before XCLoom's change was not readable",
            unknown.join(", ")
        ));
    }
    if !r.failed.is_empty() {
        out.push(format!(
            "xcloom: warning: {udid}: putting back device state failed: {}",
            r.failed.join("; ")
        ));
    }
    out
}

/// [`restore_all`] against `store` and `ops`. The ledger is read first and updated at the end,
/// never locked while `ops` runs (the production ops record into the same ledger).
pub(crate) fn restore_all_with(
    store: &LedgerStore,
    udid: &str,
    boot_token: &str,
    ops: &mut dyn DeviceOps,
) -> RestoreAllReport {
    let ledger = store.load(udid, boot_token);
    let mut report = RestoreAllReport::default();
    let fields: Vec<DeviceField> = ledger.mutations.iter().map(|m| m.after.field()).collect();
    if fields.is_empty() {
        return report;
    }
    let now = ops.read(udid, &fields);
    let mut targets = Vec::new();
    let mut settled = Vec::new();
    for m in &ledger.mutations {
        let field = m.after.field();
        let Some(original) = ledger.original(field) else {
            report.unknown_original.push(field.name().to_string());
            settled.push(field);
            continue;
        };
        match field.get(&now) {
            Some(cur) if !cur.same_as(&m.after) && !cur.same_as(&original) => {
                report.drifted.push(field.name().to_string());
                settled.push(field);
            }
            Some(cur) if cur.same_as(&original) => {
                report.restored.push(field.name().to_string());
                settled.push(field);
            }
            _ => targets.push(original),
        }
    }
    for target in targets {
        let field = target.field();
        match ops.apply(udid, std::slice::from_ref(&target)) {
            Ok(_) => {
                report.restored.push(field.name().to_string());
                settled.push(field);
            }
            Err(err) => report.failed.push(format!("{}: {err:#}", field.name())),
        }
    }
    if let Err(err) = store.update(udid, boot_token, |l| {
        for f in &settled {
            l.forget(*f);
        }
    }) {
        report.failed.push(format!("ledger: {err:#}"));
    }
    report
}

#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use anyhow::{bail, Result};
    use std::cell::RefCell;
    use std::rc::Rc;

    /// [`DeviceOps`] over an in-memory device that logs every read and change.
    #[derive(Clone, Default)]
    pub struct FakeDeviceOps {
        pub state: Rc<RefCell<DeviceUiState>>,
        pub log: Rc<RefCell<Vec<String>>>,
        pub fail_on: Option<DeviceField>,
    }

    impl FakeDeviceOps {
        pub fn with_state(state: DeviceUiState) -> Self {
            Self {
                state: Rc::new(RefCell::new(state)),
                ..Self::default()
            }
        }

        pub fn events(&self) -> Vec<String> {
            self.log.borrow().clone()
        }
    }

    impl DeviceOps for FakeDeviceOps {
        fn read(&mut self, _udid: &str, fields: &[DeviceField]) -> DeviceUiState {
            let names: Vec<&str> = fields.iter().map(|f| f.name()).collect();
            self.log
                .borrow_mut()
                .push(format!("read {}", names.join(",")));
            let mut out = DeviceUiState::default();
            let state = self.state.borrow();
            for f in fields {
                if let Some(v) = f.get(&state) {
                    out.set(&v);
                }
            }
            out
        }

        fn apply(&mut self, _udid: &str, values: &[FieldValue]) -> Result<DeviceUiState> {
            for v in values {
                if Some(v.field()) == self.fail_on {
                    self.log.borrow_mut().push(format!("fail {}", v.describe()));
                    bail!("simulated failure setting {}", v.field().name());
                }
                self.log.borrow_mut().push(format!("set {}", v.describe()));
                self.state.borrow_mut().set(v);
            }
            Ok(self.state.borrow().clone())
        }
    }
}
