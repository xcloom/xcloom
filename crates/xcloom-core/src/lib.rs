//! Shared leaf primitives for XCLoom workspace crates.
//!
//! Owns configuration parsing, diagnostics, safe filesystem and archive readers,
//! Mach-O inspection, Swift syntax scanning, process guards, tunnel wire types,
//! trace parsing, and shared formatting/encoding helpers.
//! Does not own build orchestration, code signing, simulator control, or network
//! servers.
//! Depends on no other workspace crate.

pub mod batch_codec;
pub mod build_num;
pub mod cache_root;
pub mod cas_entry;
pub mod ci_lint;
pub mod cms_ber;
pub mod config;
pub mod device_kill_ledger;
pub mod diagnostics;
pub mod disk;
pub mod edge_tunnel;
pub mod explain;
pub mod fs_clone;
pub mod fs_safe;
pub mod glyph;
pub mod hash;
pub mod host_load;
#[cfg(feature = "http-client")]
pub mod http_client;
pub mod job_branch;
pub mod macho;
pub mod opt_trace;
pub mod parity_types;
pub mod pbxproj_cocoapods;
pub mod plist_ext;
pub mod process_guard;
pub mod proxy_env;
pub mod qr;
pub mod redact;
pub mod simctl_runner;
pub mod suggest;
pub mod swift_syntax;
pub mod tar_guard;
pub mod test_results;
pub mod toolchain;
pub mod trace;
pub mod tunnel;
pub mod units;
mod util;
pub mod yaml;
pub mod zip_read;

pub use hash::sha256_hex;
pub use process_guard::CancelOnDrop;

pub use util::{
    constant_time_eq, escape_html, evaluate_http_byte_range, generate_uuid_v4, is_valid_uuid_v4,
    parse_single_http_byte_range, percent_encode_url_query, sanitize_http_host_header,
    sanitize_sdk_build_version, sha256_reader_bytes, sha256_reader_hex, HttpRangeError,
    EPHEMERAL_ENV_INSTALL_ID,
};
