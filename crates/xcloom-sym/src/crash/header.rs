//! Bounded crash-report reading, `.ips` v1/v2 header extraction, and binary image parsing.

use super::model::{CrashImageRef, CrashReportHeader, DEFAULT_CRASH_READ_CAP_BYTES};
use crate::ips::{looks_like_apple_text_crash, parse_v1_binary_image_line};
use crate::{format_hyphenated_uuid_32, norm_uuid};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

fn is_uuid_shaped(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
}

/// UDID of the iOS Simulator a crashed process ran in, found in its coalition name
/// (`com.apple.CoreSimulator.SimDevice.<UDID>`) or a path under `CoreSimulator/Devices/<UDID>/`.
pub fn simulator_udid_from_crash_text(raw: &str) -> Option<String> {
    for marker in ["CoreSimulator.SimDevice.", "/CoreSimulator/Devices/"] {
        for (idx, _) in raw.match_indices(marker) {
            let start = idx + marker.len();
            if let Some(cand) = raw.get(start..start + 36)
                && is_uuid_shaped(cand)
            {
                return Some(cand.to_ascii_uppercase());
            }
        }
    }
    None
}

/// Safely read a regular crash report file with a bounded byte cap (defaulting to
/// [`DEFAULT_CRASH_READ_CAP_BYTES`] = 8 MiB when `cap_bytes == 0`), refusing symlinks,
/// FIFOs, sockets, and other non-regular files via `O_NOFOLLOW | O_NONBLOCK` + `fstat`.
pub fn read_crash_file_bounded(path: &Path, cap_bytes: usize) -> Result<(String, u64)> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat crash report {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!("refusing non-regular or symlink file {}", path.display());
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = open_opts
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let fd_meta = file
        .metadata()
        .with_context(|| format!("fstat crash report {}", path.display()))?;
    if !fd_meta.file_type().is_file() {
        bail!("refusing non-regular file {}", path.display());
    }
    let size_bytes = fd_meta.len();
    let limit = if cap_bytes == 0 {
        DEFAULT_CRASH_READ_CAP_BYTES
    } else {
        cap_bytes
    };
    let mut buf = Vec::with_capacity((size_bytes as usize).min(limit).min(256 * 1024));
    file.take(limit as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {}", path.display()))?;
    Ok((String::from_utf8_lossy(&buf).into_owned(), size_bytes))
}

pub(super) fn read_bounded_utf8(path: &Path, cap_bytes: usize) -> Result<(String, u64)> {
    read_crash_file_bounded(path, cap_bytes)
}

pub(super) fn mtime_unix_secs(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn is_crash_report_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("ips") || ext.eq_ignore_ascii_case("crash"))
}

/// Split raw `.ips` text into `(optional_line1_json_header, optional_v2_json_body, raw_body_str)`.
pub(super) fn split_ips_parts(raw: &str) -> (Option<Value>, Option<Value>, &str) {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return (None, None, "");
    }
    if trimmed.starts_with('{')
        && let Ok(v) = serde_json::from_str::<Value>(trimmed)
        && v.is_object()
    {
        return (None, Some(v), trimmed);
    }
    if let Some((first_line, rest)) = trimmed.split_once('\n') {
        let first_trim = first_line.trim();
        let rest_trim = rest.trim();
        if first_trim.starts_with('{')
            && let Ok(hdr) = serde_json::from_str::<Value>(first_trim)
            && hdr.is_object()
        {
            if rest_trim.starts_with('{') {
                let body = serde_json::from_str::<Value>(rest_trim)
                    .ok()
                    .filter(|v| v.is_object());
                return (Some(hdr), body, rest_trim);
            }
            return (Some(hdr), None, rest_trim);
        }
    }
    (None, None, trimmed)
}

fn non_empty_str(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn format_v2_os_version(hdr: Option<&Value>, body: Option<&Value>) -> Option<String> {
    if let Some(os) = body.and_then(|b| b.get("osVersion")) {
        if let Some(s) = os.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            return Some(s.to_string());
        }
        let train = non_empty_str(os.get("train"));
        let build = non_empty_str(os.get("build"));
        match (train, build) {
            (Some(t), Some(b)) => return Some(format!("{t} ({b})")),
            (Some(t), None) => return Some(t),
            (None, Some(b)) => return Some(b),
            (None, None) => {}
        }
    }
    non_empty_str(hdr.and_then(|h| h.get("os_version")))
}

fn format_v2_termination(body: &Value) -> Option<String> {
    let term = body.get("termination")?;
    let mut parts: Vec<String> = Vec::new();
    if let Some(ns) = non_empty_str(term.get("namespace")) {
        parts.push(format!("Namespace {ns}"));
    }
    if let Some(code) = term.get("code") {
        if let Some(n) = code.as_u64() {
            parts.push(format!("Code 0x{n:x}"));
        } else if let Some(s) = code.as_str().map(str::trim).filter(|s| !s.is_empty()) {
            parts.push(format!("Code {s}"));
        }
    }
    if let Some(ind) = non_empty_str(term.get("indicator")) {
        parts.push(ind);
    }
    if let Some(reasons) = term.get("reasons").and_then(Value::as_array) {
        for r in reasons.iter().filter_map(Value::as_str).take(2) {
            let trimmed = r.trim();
            if !trimmed.is_empty() && !parts.iter().any(|p| p.contains(trimmed)) {
                parts.push(trimmed.to_string());
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn split_v1_exception_type_and_signal(raw: &str) -> (Option<String>, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Some((lhs, rhs)) = trimmed.split_once('(') {
        let etype = lhs.trim();
        let sig = rhs.trim().trim_end_matches(')').trim();
        return (
            (!etype.is_empty()).then(|| etype.to_string()),
            (!sig.is_empty()).then(|| sig.to_string()),
        );
    }
    (Some(trimmed.to_string()), None)
}

fn extract_json_object_slice_lightweight<'a>(raw: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = raw[search_from..].find(&needle) {
        let key_end = search_from + rel + needle.len();
        let after_key = &raw[key_end..];
        let trimmed_ws = after_key.trim_start();
        if let Some(after_colon) = trimmed_ws.strip_prefix(':') {
            let after_colon_ws = after_colon.trim_start();
            if after_colon_ws.starts_with('{') {
                let obj_start = raw.len() - after_colon_ws.len();
                let mut depth = 0usize;
                let mut in_string = false;
                let mut escaped = false;
                for (off, ch) in raw[obj_start..].char_indices() {
                    if in_string {
                        if escaped {
                            escaped = false;
                        } else if ch == '\\' {
                            escaped = true;
                        } else if ch == '"' {
                            in_string = false;
                        }
                    } else {
                        match ch {
                            '"' => in_string = true,
                            '{' => depth += 1,
                            '}' => {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    return Some(&raw[obj_start..obj_start + off + 1]);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                // Truncated inside the target JSON object: return the partial object slice.
                return Some(&raw[obj_start..]);
            }
        }
        search_from = key_end;
    }
    None
}

fn extract_json_string_field_lightweight(raw: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = raw.find(&needle)?;
    let rest = raw[pos + needle.len()..].trim_start();
    let after_colon = rest.strip_prefix(':')?.trim_start();
    let after_quote = after_colon.strip_prefix('"')?;
    let mut out = String::new();
    let mut escaped = false;
    for ch in after_quote.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return (!out.trim().is_empty()).then_some(out);
        } else {
            out.push(ch);
        }
        if out.len() > 256 {
            break;
        }
    }
    None
}

/// Extract lightweight metadata from a raw `.ips` v1/v2 or `.crash` report string.
pub fn extract_crash_header(
    raw: &str,
    file_path: &Path,
    size_bytes: u64,
    modified_unix: u64,
) -> Option<CrashReportHeader> {
    let (hdr_val, body_val, body_str) = split_ips_parts(raw);
    if hdr_val.is_none() && body_val.is_none() && !looks_like_apple_text_crash(body_str) {
        return None;
    }

    if let Some(ref body) = body_val {
        let app_name = non_empty_str(body.get("procName"))
            .or_else(|| non_empty_str(hdr_val.as_ref().and_then(|h| h.get("app_name"))))
            .or_else(|| non_empty_str(hdr_val.as_ref().and_then(|h| h.get("name"))))
            .or_else(|| non_empty_str(body.get("coalitionName")))
            .or_else(|| {
                non_empty_str(body.get("procPath"))
                    .and_then(|p| p.rsplit('/').next().map(str::to_string))
            })
            .unwrap_or_else(|| {
                file_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("App")
                    .to_string()
            });

        let bundle_id = non_empty_str(hdr_val.as_ref().and_then(|h| h.get("bundleID")))
            .or_else(|| non_empty_str(body.get("bundleID")))
            .or_else(|| {
                non_empty_str(
                    body.get("bundleInfo")
                        .and_then(|b| b.get("CFBundleIdentifier")),
                )
            })
            .or_else(|| {
                // A simulator daemon's coalition is its device (`...SimDevice.<UDID>`), not a bundle.
                non_empty_str(body.get("coalitionName"))
                    .filter(|c| c.contains('.') && !c.contains("CoreSimulator.SimDevice."))
            });

        let timestamp = non_empty_str(body.get("captureTime"))
            .or_else(|| non_empty_str(hdr_val.as_ref().and_then(|h| h.get("timestamp"))));
        let exception_type = non_empty_str(body.get("exception").and_then(|e| e.get("type")));
        let exception_signal = non_empty_str(body.get("exception").and_then(|e| e.get("signal")));
        let exception_subtype = non_empty_str(body.get("exception").and_then(|e| e.get("subtype")))
            .or_else(|| non_empty_str(body.get("exception").and_then(|e| e.get("codes"))));
        let termination_reason = format_v2_termination(body);
        let os_version = format_v2_os_version(hdr_val.as_ref(), Some(body));
        let pid = body
            .get("pid")
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok());

        return Some(CrashReportHeader {
            app_name,
            bundle_id,
            timestamp,
            modified_unix,
            exception_type,
            exception_signal,
            exception_subtype,
            termination_reason,
            os_version,
            pid,
            simulator_udid: simulator_udid_from_crash_text(raw),
            file_path: file_path.to_path_buf(),
            size_bytes,
        });
    }

    // Truncated v2 JSON body with valid line-1 JSON metadata header
    if let Some(ref hdr) = hdr_val
        && body_str.starts_with('{')
    {
        let app_name = non_empty_str(hdr.get("app_name"))
            .or_else(|| non_empty_str(hdr.get("name")))
            .or_else(|| extract_json_string_field_lightweight(body_str, "procName"))
            .unwrap_or_else(|| "App".to_string());
        let bundle_id = non_empty_str(hdr.get("bundleID"))
            .or_else(|| extract_json_string_field_lightweight(body_str, "CFBundleIdentifier"));
        let timestamp = non_empty_str(hdr.get("timestamp"))
            .or_else(|| extract_json_string_field_lightweight(body_str, "captureTime"));
        let os_version = format_v2_os_version(Some(hdr), None);
        let exc_slice = extract_json_object_slice_lightweight(body_str, "exception");
        let exception_type =
            exc_slice.and_then(|s| extract_json_string_field_lightweight(s, "type"));
        let exception_signal =
            exc_slice.and_then(|s| extract_json_string_field_lightweight(s, "signal"));
        let exception_subtype = exc_slice
            .and_then(|s| extract_json_string_field_lightweight(s, "subtype"))
            .or_else(|| exc_slice.and_then(|s| extract_json_string_field_lightweight(s, "codes")));
        return Some(CrashReportHeader {
            app_name,
            bundle_id,
            timestamp,
            modified_unix,
            exception_type,
            exception_signal,
            exception_subtype,
            termination_reason: None,
            os_version,
            pid: None,
            simulator_udid: simulator_udid_from_crash_text(raw),
            file_path: file_path.to_path_buf(),
            size_bytes,
        });
    }

    // Classic `.ips` v1 / `.crash` plain text
    let mut app_name = non_empty_str(hdr_val.as_ref().and_then(|h| h.get("app_name")))
        .or_else(|| non_empty_str(hdr_val.as_ref().and_then(|h| h.get("name"))))
        .unwrap_or_default();
    let mut bundle_id = non_empty_str(hdr_val.as_ref().and_then(|h| h.get("bundleID")));
    let mut timestamp = non_empty_str(hdr_val.as_ref().and_then(|h| h.get("timestamp")));
    let mut exception_type = None;
    let mut exception_signal = None;
    let mut exception_subtype = None;
    let mut termination_reason = None;
    let mut os_version = format_v2_os_version(hdr_val.as_ref(), None);
    let mut pid = None;

    for raw_line in body_str.lines().take(120) {
        let line = raw_line.trim();
        if line.starts_with("Thread 0") || line.starts_with("Binary Images:") {
            break;
        }
        if let Some(rest) = line.strip_prefix("Process:") {
            let proc_raw = rest.trim();
            if let Some((name_part, pid_part)) = proc_raw.rsplit_once('[') {
                let clean = name_part.trim();
                if !clean.is_empty() {
                    app_name = clean.to_string();
                }
                let pid_digits: String = pid_part
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(p) = pid_digits.parse::<u32>() {
                    pid = Some(p);
                }
            } else if !proc_raw.is_empty() {
                app_name = proc_raw.to_string();
            }
        } else if let Some(rest) = line.strip_prefix("Identifier:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                bundle_id = Some(trimmed.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Date/Time:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                timestamp = Some(trimmed.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("OS Version:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                os_version = Some(trimmed.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Exception Type:") {
            let (et, sig) = split_v1_exception_type_and_signal(rest);
            exception_type = et;
            exception_signal = sig;
        } else if let Some(rest) = line.strip_prefix("Exception Subtype:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                exception_subtype = Some(trimmed.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Exception Codes:") {
            if exception_subtype.is_none() {
                let trimmed = rest.trim();
                if !trimmed.is_empty() {
                    exception_subtype = Some(trimmed.to_string());
                }
            }
        } else if let Some(rest) = line.strip_prefix("Termination Reason:") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                termination_reason = Some(trimmed.to_string());
            }
        }
    }

    if app_name.is_empty() {
        app_name = file_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("App")
            .to_string();
    }

    Some(CrashReportHeader {
        app_name,
        bundle_id,
        timestamp,
        modified_unix,
        exception_type,
        exception_signal,
        exception_subtype,
        termination_reason,
        os_version,
        pid,
        simulator_udid: simulator_udid_from_crash_text(raw),
        file_path: file_path.to_path_buf(),
        size_bytes,
    })
}

/// Returns `true` when `image_name` or `image_path` belongs to Apple's OS/system frameworks or
/// runtime libraries rather than the application or its embedded frameworks.
pub fn is_apple_system_image(image_name: &str, image_path: Option<&str>) -> bool {
    let trimmed = image_name.trim();
    if trimmed.is_empty() || trimmed == "??" {
        return true;
    }
    if let Some(path) = image_path.map(str::trim).filter(|s| !s.is_empty())
        && (path.starts_with("/System/Library/")
            || path.starts_with("/usr/lib/")
            || path.starts_with("/usr/libexec/")
            || path.contains("/RuntimeRoot/System/Library/")
            || path.contains("/RuntimeRoot/usr/lib/")
            || path.contains("/Platforms/") && path.contains("/Library/Developer/"))
    {
        return true;
    }

    const EXACT_SYSTEM_IMAGES: &[&str] = &[
        "dyld",
        "dyld_sim",
        "CoreFoundation",
        "Foundation",
        "UIKit",
        "UIKitCore",
        "UIKitServices",
        "SwiftUI",
        "SwiftUICore",
        "AttributeGraph",
        "RenderBox",
        "AppKit",
        "QuartzCore",
        "CoreGraphics",
        "GraphicsServices",
        "CoreAnimation",
        "CoreText",
        "CoreData",
        "CoreMedia",
        "CoreServices",
        "CoreImage",
        "CoreAudio",
        "CoreHaptics",
        "CoreUI",
        "Combine",
        "CFNetwork",
        "Network",
        "Security",
        "Metal",
        "MetalPerformanceShaders",
        "FrontBoard",
        "FrontBoardServices",
        "BoardServices",
        "RunningBoardServices",
        "BackBoardServices",
        "SpringBoardServices",
        "Accessibility",
        "WebKit",
        "JavaScriptCore",
        "UpdateCycle",
        "AudioToolbox",
        "AVFAudio",
        "AVFoundation",
        "StoreKit",
        "UserNotifications",
        "WatchKit",
        "RealityKit",
        "ARKit",
        "SceneKit",
        "SpriteKit",
        "CloudKit",
        "MapKit",
        "Photos",
        "Contacts",
        "EventKit",
    ];
    if EXACT_SYSTEM_IMAGES
        .iter()
        .any(|sys| trimmed.eq_ignore_ascii_case(sys))
    {
        return true;
    }

    const SYSTEM_PREFIXES: &[&str] = &[
        "libsystem_",
        "libobjc",
        "libdispatch",
        "libdyld",
        "libswift",
        "libc++",
        "libxpc",
        "libsqlite3",
        "libboringssl",
        "libnetwork",
        "libBacktraceRecording",
        "libMainThreadChecker",
        "libclang_rt",
        "libAccessibility",
        "libicucore",
        "libxml2",
        "libz.",
    ];
    let low = trimmed.to_ascii_lowercase();
    SYSTEM_PREFIXES
        .iter()
        .any(|pfx| low.starts_with(&pfx.to_ascii_lowercase()))
}

/// Extract all unique Mach-O image descriptors (`name`, canonical `uuid`, `path`, `is_system_image`)
/// referenced in an `.ips` v2 JSON or `.ips` v1 / `.crash` report, preserving first-seen order.
pub fn extract_ips_image_refs(ips_raw: &str) -> Result<Vec<CrashImageRef>> {
    let trimmed = ips_raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        bail!("empty .ips crash report");
    }

    let (_hdr, body_val, body_str) = split_ips_parts(trimmed);
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    if let Some(body) = body_val {
        if let Some(images) = body.get("usedImages").and_then(Value::as_array) {
            for img in images {
                let Some(raw_uuid) = img.get("uuid").and_then(Value::as_str) else {
                    continue;
                };
                let norm = norm_uuid(raw_uuid);
                if norm.len() < 16 {
                    continue;
                }
                let canonical = format_hyphenated_uuid_32(&norm);
                if !seen.insert(canonical.clone()) {
                    continue;
                }
                let path = non_empty_str(img.get("path"));
                let name = non_empty_str(img.get("name"))
                    .or_else(|| {
                        path.as_deref()
                            .and_then(|p| p.rsplit('/').next())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                let is_sys = is_apple_system_image(&name, path.as_deref());
                out.push(CrashImageRef {
                    name,
                    uuid: canonical,
                    path,
                    is_system_image: is_sys,
                });
            }
        }
        return Ok(out);
    }

    if !looks_like_apple_text_crash(body_str) {
        bail!("unrecognized .ips crash format (expected Apple .ips v1 text or .ips v2 JSON)");
    }

    let mut in_binary_images = false;
    for raw_line in body_str.lines() {
        let line = raw_line.trim();
        if line.starts_with("Binary Images:") {
            in_binary_images = true;
            continue;
        }
        if !in_binary_images {
            continue;
        }
        if line.starts_with("EOF")
            || line.starts_with("External Modification")
            || line.starts_with("VM Region")
        {
            break;
        }
        if let Some((_base, _end, name, uuid_fmt)) = parse_v1_binary_image_line(line) {
            if !seen.insert(uuid_fmt.clone()) {
                continue;
            }
            let path = line
                .find('>')
                .map(|gt| line[gt + 1..].trim())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let is_sys = is_apple_system_image(&name, path.as_deref());
            out.push(CrashImageRef {
                name,
                uuid: uuid_fmt,
                path,
                is_system_image: is_sys,
            });
        }
    }
    Ok(out)
}

/// Extract all unique canonical hyphenated Mach-O image UUIDs referenced by a crash report.
pub fn extract_ips_image_uuids(ips_raw: &str) -> Result<Vec<String>> {
    Ok(extract_ips_image_refs(ips_raw)?
        .into_iter()
        .map(|img| img.uuid)
        .collect())
}
