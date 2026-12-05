//! [`ScopedDeviceState`]: put back what one screenshot or capture run changed.

use super::ledger::{DeviceField, DeviceUiState, FieldValue};
use super::ops::{DeviceOps, SystemDeviceOps};
use anyhow::Result;

/// Changes made through this guard are put back when it is restored or dropped, on success or
/// error. With `persist`, the UI traits and the status bar override stay as set; the hinge
/// always goes back (an unfolded iPhone Duo left by a capture breaks the next command's display
/// choice).
///
/// Each field goes back to the value read just before this guard first changed it. A field
/// whose earlier value could not be read is left as it is, except the hinge and the status bar:
/// XCLoom only knows the hinge angle it set itself, and an iPhone Duo boots folded, so an
/// unknown angle folds back to 0 deg; an unknown status bar is cleared.
pub struct ScopedDeviceState<O: DeviceOps = SystemDeviceOps> {
    udid: String,
    persist: bool,
    ops: O,
    before: DeviceUiState,
    touched: Vec<DeviceField>,
    remembered: Vec<DeviceField>,
}

impl ScopedDeviceState<SystemDeviceOps> {
    pub fn begin(udid: &str, persist: bool) -> Self {
        Self::with_ops(udid, persist, SystemDeviceOps)
    }
}

impl<O: DeviceOps> ScopedDeviceState<O> {
    pub fn with_ops(udid: &str, persist: bool, ops: O) -> Self {
        Self {
            udid: udid.to_string(),
            persist,
            ops,
            before: DeviceUiState::default(),
            touched: Vec::new(),
            remembered: Vec::new(),
        }
    }

    /// Values read before the first change of each field (`None` where unreadable).
    pub fn baseline(&self) -> &DeviceUiState {
        &self.before
    }

    /// Read and keep the current value of each of `fields` not read yet (fields this scope will
    /// not put back, such as the UI traits with `persist`, are not read).
    pub fn remember(&mut self, fields: &[DeviceField]) {
        let new: Vec<DeviceField> = fields
            .iter()
            .copied()
            .filter(|f| !self.remembered.contains(f) && self.restorable(*f))
            .collect();
        if new.is_empty() {
            return;
        }
        let read = self.ops.read(&self.udid, &new);
        for f in new {
            if let Some(v) = f.get(&read) {
                self.before.set(&v);
            }
            self.remembered.push(f);
        }
    }

    /// Mark `fields` as changed by this scope (by a call that made the change itself), so they
    /// are put back. Call [`Self::remember`] for them before the change.
    pub fn note_changed(&mut self, fields: &[DeviceField]) {
        for f in fields {
            if !self.touched.contains(f) {
                self.touched.push(*f);
            }
        }
    }

    /// Remember, then set `values`. A value equal to the one read before is not a change and is
    /// not put back. Returns the state the change reports back.
    pub fn apply(&mut self, values: &[FieldValue]) -> Result<DeviceUiState> {
        let fields: Vec<DeviceField> = values.iter().map(FieldValue::field).collect();
        self.remember(&fields);
        let changed: Vec<DeviceField> = values
            .iter()
            .filter(|v| !v.field().get(&self.before).is_some_and(|b| b.same_as(v)))
            .map(FieldValue::field)
            .collect();
        // Marked before the change: a change that fails halfway may still have set a field.
        self.note_changed(&changed);
        self.ops.apply(&self.udid, values)
    }

    fn restorable(&self, f: DeviceField) -> bool {
        !self.persist || f == DeviceField::HingeDeg
    }

    /// The value `f` goes back to. When it could not be read before the change, the hinge folds
    /// back to 0 deg and the status bar override is cleared (the state a simulator boots in);
    /// other fields are left as they are.
    fn target(&self, f: DeviceField) -> Option<FieldValue> {
        f.get(&self.before).or(match f {
            DeviceField::HingeDeg => Some(FieldValue::HingeDeg(0.0)),
            DeviceField::StatusBarOverridden => Some(FieldValue::StatusBarOverridden(false)),
            _ => None,
        })
    }

    /// Put back `fields` now (only those this scope changed). Returns what was put back.
    pub fn restore_fields_now(&mut self, fields: &[DeviceField]) -> Result<Vec<FieldValue>> {
        let mut order: Vec<DeviceField> = self
            .touched
            .iter()
            .copied()
            .filter(|f| fields.contains(f) && self.restorable(*f))
            .collect();
        // Hinge first, so the UI traits go back on the display the device started on.
        order.sort_by_key(|f| *f != DeviceField::HingeDeg);
        let targets: Vec<FieldValue> = order.iter().filter_map(|f| self.target(*f)).collect();
        self.touched.retain(|f| !order.contains(f));
        if targets.is_empty() {
            return Ok(Vec::new());
        }
        let mut first_err = None;
        let mut restored = Vec::new();
        // The `simctl ui` traits go in one call; the others one by one so one failure does not
        // keep the rest from being put back.
        let (ui, other): (Vec<FieldValue>, Vec<FieldValue>) = targets
            .into_iter()
            .partition(|v| DeviceField::UI.contains(&v.field()));
        let mut groups: Vec<Vec<FieldValue>> = other.into_iter().map(|v| vec![v]).collect();
        if !ui.is_empty() {
            groups.push(ui);
        }
        for group in groups {
            match self.ops.apply(&self.udid, &group) {
                Ok(_) => restored.extend(group),
                Err(err) => {
                    first_err.get_or_insert(err);
                }
            }
        }
        match first_err {
            Some(err) => Err(err.context(format!(
                "putting back simulator state on {} after the capture",
                self.udid
            ))),
            None => Ok(restored),
        }
    }

    /// Put back everything this scope changed. Returns what was put back.
    pub fn restore_now(&mut self) -> Result<Vec<FieldValue>> {
        self.restore_fields_now(&DeviceField::ALL)
    }
}

impl<O: DeviceOps> Drop for ScopedDeviceState<O> {
    fn drop(&mut self) {
        if let Err(err) = self.restore_now() {
            eprintln!("xcloom: warning: {err:#}");
        }
    }
}
