//! No system proxy settings to read outside macOS (`reqwest` reads only the environment there).

pub(super) fn system_proxy_bypass_list() -> Vec<String> {
    Vec::new()
}
