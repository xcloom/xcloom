//! Shared test-only helpers for XCLoom workspace crates.
//!
//! This crate is a `[dev-dependencies]`-only workspace member (reusing only existing workspace
//! dependencies). Never add it to `[dependencies]` of any production crate.

mod cms;
mod env;
mod hang;
mod plist_nosync;
pub mod rust_src;

pub use cms::cms_signed_data;
pub use env::{EnvGuard, CLOUD_CONFIG_PATH_VARS, CLOUD_ENV_VARS};
pub use hang::hang_guard;
#[cfg(unix)]
pub use hang::KillPidFileOnDrop;
pub use plist_nosync::PlistWriteNoSyncExt;
mod stub_cache;

pub use stub_cache::{
    link_cached_immutable_stub, mkfifo, shared_module_cache_dir, write_cached_stub_script,
};
