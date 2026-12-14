use super::ActiveXcodeSpecs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

/// Set for the whole process: every [`super::check_active_xcode`] reports
/// [`ActiveXcodeSpecs::TestAssumeMatched`]. On from the start in this crate's unit tests.
static ASSUME_MATCHED: AtomicBool = AtomicBool::new(cfg!(test));

/// Recorded hash-certified Xcode 27.2 (`TOOL_OPTIONS_XCODE_BUILD`) Layer A `.xcspec` rule
/// snapshot used by T0 unit tests under `TestAssumeMatched` / `assume_matched()`, verified
/// against `TOOL_OPTIONS` via [`super::CertifiedRuleSet::from_verified`] on first load so T0
/// tests exercise the single spec-driven Layer A evaluator on both macOS and Linux.
pub fn recorded_layer_a_rules() -> Arc<super::CertifiedRuleSet> {
    static RECORDED: OnceLock<Arc<super::CertifiedRuleSet>> = OnceLock::new();
    Arc::clone(RECORDED.get_or_init(|| {
        let store: super::ParsedRuleStore =
            serde_json::from_str(include_str!("layer_a_test_snapshot.json"))
                .expect("parse committed Layer A xcspec test snapshot");
        let rules = super::CertifiedRuleSet::from_verified(
            super::TOOL_OPTIONS_XCODE_BUILD.to_string(),
            &store,
        );
        assert!(
            crate::product_spec::rule_eval::CERTIFIED_LAYER_A_ORDER_GROUPS
                .iter()
                .all(|group| {
                    crate::product_spec::rule_eval::verify_batch_relative_order(&rules, group)
                        .is_ok()
                        && group.iter().all(|name| rules.get(name).is_some())
                }),
            "committed Layer A xcspec test snapshot failed certification against TOOL_OPTIONS"
        );
        Arc::new(rules)
    }))
}

/// From now on, every [`super::check_active_xcode`] in this process reports
/// [`ActiveXcodeSpecs::TestAssumeMatched`]: for tests whose fixtures must build on the Direct
/// engine whichever Xcode the host has. Process-wide because the check can run on any thread
/// of a build.
pub fn assume_matched() {
    ASSUME_MATCHED.store(true, Ordering::Relaxed);
}

pub(super) fn bypass_for_flag(enabled: bool) -> Option<Arc<ActiveXcodeSpecs>> {
    enabled.then(|| Arc::new(ActiveXcodeSpecs::TestAssumeMatched))
}

pub(super) fn installed(
    developer_dir: Option<&Path>,
    cache_dir: Option<&Path>,
) -> Option<Arc<ActiveXcodeSpecs>> {
    #[cfg(test)]
    if let Some(specs) = on_this_thread::take_call(developer_dir, cache_dir) {
        return Some(specs);
    }
    #[cfg(not(test))]
    let _ = (developer_dir, cache_dir);
    bypass_for_flag(ASSUME_MATCHED.load(Ordering::Relaxed))
}

pub(super) fn bypass_rules() -> Option<Option<Arc<super::CertifiedRuleSet>>> {
    #[cfg(test)]
    if let Some(specs) = on_this_thread::peek_specs() {
        return match *specs {
            ActiveXcodeSpecs::TestAssumeMatched | ActiveXcodeSpecs::Compared { .. } => {
                Some(Some(recorded_layer_a_rules()))
            }
            ActiveXcodeSpecs::NoXcode | ActiveXcodeSpecs::Unreadable { .. } => Some(None),
        };
    }
    ASSUME_MATCHED
        .load(Ordering::Relaxed)
        .then(|| Some(recorded_layer_a_rules()))
}

pub(super) fn installed_rules() -> Option<Option<Arc<super::CertifiedRuleSet>>> {
    #[cfg(test)]
    {
        on_this_thread::get_rules()
    }
    #[cfg(not(test))]
    {
        None
    }
}

#[cfg(test)]
pub(crate) use on_this_thread::{install, install_rules};

#[cfg(test)]
mod on_this_thread {
    use super::super::CertifiedRuleSet;
    use super::ActiveXcodeSpecs;
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    /// `(developer_dir, cache_dir)` a `check_active_xcode` call was given.
    pub(crate) type Call = (Option<PathBuf>, Option<PathBuf>);

    struct Installed {
        specs: Arc<ActiveXcodeSpecs>,
        calls: Vec<Call>,
    }

    thread_local! {
        static INSTALLED: RefCell<Option<Installed>> = const { RefCell::new(None) };
        static INSTALLED_RULES: RefCell<Option<Option<Arc<CertifiedRuleSet>>>> =
            const { RefCell::new(None) };
    }

    /// Until the guard drops, `check_active_xcode` on this thread returns `specs` and records
    /// its arguments.
    pub(crate) fn install(specs: ActiveXcodeSpecs) -> Guard {
        INSTALLED.with(|i| {
            *i.borrow_mut() = Some(Installed {
                specs: Arc::new(specs),
                calls: Vec::new(),
            })
        });
        Guard(())
    }

    /// Until the guard drops, `current_certified_rules` and `active_certified_rules` on this
    /// thread return `rules`.
    pub(crate) fn install_rules(rules: Option<Arc<CertifiedRuleSet>>) -> RulesGuard {
        INSTALLED_RULES.with(|r| {
            *r.borrow_mut() = Some(rules);
        });
        RulesGuard(())
    }

    pub(crate) struct RulesGuard(());

    impl Drop for RulesGuard {
        fn drop(&mut self) {
            INSTALLED_RULES.with(|r| *r.borrow_mut() = None);
        }
    }

    pub(super) fn peek_specs() -> Option<Arc<ActiveXcodeSpecs>> {
        INSTALLED.with(|i| i.borrow().as_ref().map(|x| Arc::clone(&x.specs)))
    }

    pub(super) fn get_rules() -> Option<Option<Arc<CertifiedRuleSet>>> {
        INSTALLED_RULES.with(|r| r.borrow().clone())
    }

    pub(crate) struct Guard(());

    impl Guard {
        /// The calls made on this thread since [`install`].
        pub(crate) fn calls(&self) -> Vec<Call> {
            INSTALLED.with(|i| {
                i.borrow()
                    .as_ref()
                    .map(|x| x.calls.clone())
                    .unwrap_or_default()
            })
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            INSTALLED.with(|i| *i.borrow_mut() = None);
        }
    }

    /// What a test installed on this thread, recording the call's arguments.
    pub(super) fn take_call(
        developer_dir: Option<&Path>,
        cache_dir: Option<&Path>,
    ) -> Option<Arc<ActiveXcodeSpecs>> {
        INSTALLED.with(|i| {
            i.borrow_mut().as_mut().map(|x| {
                x.calls.push((
                    developer_dir.map(Path::to_path_buf),
                    cache_dir.map(Path::to_path_buf),
                ));
                x.specs.clone()
            })
        })
    }
}
