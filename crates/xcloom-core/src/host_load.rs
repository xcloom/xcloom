//! Host load averages, read in one place for every crate that throttles on them.
//!
//! macOS reads `getloadavg(3)`. Linux reads `/proc/loadavg`, which also works on musl targets
//! where `getloadavg` is missing. Other platforms report `None`.

/// The 1-, 5- and 15-minute load averages, or `None` when the host does not report them.
pub fn load_averages() -> Option<[f64; 3]> {
    #[cfg(target_os = "macos")]
    {
        let mut avg = [0.0f64; 3];
        // SAFETY: `avg` has room for the 3 samples requested.
        let n = unsafe { libc::getloadavg(avg.as_mut_ptr(), 3) };
        (n == 3 && avg.iter().all(|v| v.is_finite() && *v >= 0.0)).then_some(avg)
    }
    #[cfg(target_os = "linux")]
    {
        parse_proc_loadavg(&std::fs::read_to_string("/proc/loadavg").ok()?)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// The 1-minute load average, or `None` when the host does not report it.
pub fn load_average_1m() -> Option<f64> {
    load_averages().map(|avg| avg[0])
}

/// Parse the first three fields of `/proc/loadavg` (`"1.42 0.98 0.75 2/412 12345"`).
#[cfg(any(target_os = "linux", test))]
fn parse_proc_loadavg(contents: &str) -> Option<[f64; 3]> {
    let mut fields = contents.split_whitespace();
    let mut avg = [0.0f64; 3];
    for slot in &mut avg {
        let v = fields.next()?.parse::<f64>().ok()?;
        if !v.is_finite() || v < 0.0 {
            return None;
        }
        *slot = v;
    }
    Some(avg)
}

#[cfg(test)]
#[path = "host_load_tests.rs"]
mod tests;
