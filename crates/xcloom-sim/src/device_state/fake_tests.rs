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
