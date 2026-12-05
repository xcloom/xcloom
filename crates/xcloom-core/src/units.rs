//! Human-readable byte sizes.
//!
//! App and upload sizes use decimal (SI) units, the units Finder and App Store Connect show:
//! 1 KB = 1,000 bytes, 1 MB = 1,000,000 bytes, 1 GB = 10^9 bytes ([`format_bytes`]).
//! Local disk and cache usage uses binary units: 1 KiB = 1,024 bytes ([`format_bytes_binary`]).

const UNITS: [(f64, &str, usize); 4] = [
    (1e12, "TB", 2),
    (1e9, "GB", 2),
    (1e6, "MB", 2),
    (1e3, "KB", 1),
];

/// Format a byte count with decimal units, e.g. `11.94 MB`, `352.8 KB`, `512 B`.
pub fn format_bytes(bytes: u64) -> String {
    let b = bytes as f64;
    for (i, &(div, unit, decimals)) in UNITS.iter().enumerate() {
        if b < div {
            continue;
        }
        let shown = format!("{:.*}", decimals, b / div);
        // `999,960 B` rounds to `1000.0 KB`; show it in the next larger unit instead.
        if i > 0 && shown.parse::<f64>().unwrap_or(0.0) >= 1000.0 {
            let (div, unit, decimals) = UNITS[i - 1];
            return format!("{:.*} {unit}", decimals, b / div);
        }
        return format!("{shown} {unit}");
    }
    format!("{bytes} B")
}

const BINARY_UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];

/// Format a byte count with binary units and one decimal, e.g. `4.2 MiB`, `101.0 MiB`, `512 B`.
/// Used for local disk and cache usage (`xcloom disk`, `xcloom cache stats`, `xcloom sim status`),
/// where sizes are compared with `du` and `df`; app and upload sizes use [`format_bytes`].
pub fn format_bytes_binary(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut size = bytes as f64 / 1024.0;
    let mut unit = 0;
    // Move up while the value would print as `1024.0` or more in the current unit.
    while unit + 1 < BINARY_UNITS.len() && size >= 1023.95 {
        size /= 1024.0;
        unit += 1;
    }
    format!("{size:.1} {}", BINARY_UNITS[unit])
}

/// Format a signed byte delta with an explicit sign, e.g. `+1.2 KB`, `-3.40 MB`, `0 B`.
pub fn format_signed_bytes(delta: i64) -> String {
    let sign = match delta.signum() {
        1 => "+",
        -1 => "-",
        _ => "",
    };
    format!("{sign}{}", format_bytes(delta.unsigned_abs()))
}

#[cfg(test)]
#[path = "units_tests.rs"]
mod tests;
