//! Crash diagnostic extraction, first app-frame selection, and root-cause classification.

use super::header::{is_apple_system_image, split_ips_parts};
use super::model::{CrashAppFrame, CrashReportHeader, CrashRootCause, CrashRootCauseKind};
use crate::{SourceFrame, SymbolicatedCrashReport, SymbolicatedLocation};
use serde_json::Value;
use std::collections::BTreeMap;

pub(super) fn extract_diagnostic_messages(ips_raw: &str) -> Vec<String> {
    let mut msgs = Vec::new();
    let (_hdr, body_val, body_str) = split_ips_parts(ips_raw);
    if let Some(body) = body_val {
        if let Some(asi) = body.get("asi").and_then(Value::as_object) {
            for arr in asi.values().filter_map(Value::as_array) {
                for v in arr.iter().filter_map(Value::as_str) {
                    let t = v.trim();
                    if !t.is_empty() && !msgs.iter().any(|m| m == t) {
                        msgs.push(t.to_string());
                    }
                }
            }
        }
        if let Some(sigs) = body.get("asiSignatures").and_then(Value::as_array) {
            for v in sigs.iter().filter_map(Value::as_str) {
                let t = v.trim();
                if !t.is_empty() && !msgs.iter().any(|m| m == t) {
                    msgs.push(t.to_string());
                }
            }
        }
        if let Some(reasons) = body
            .get("termination")
            .and_then(|t| t.get("reasons"))
            .and_then(Value::as_array)
        {
            for v in reasons.iter().filter_map(Value::as_str) {
                let t = v.trim();
                if !t.is_empty() && !msgs.iter().any(|m| m == t) {
                    msgs.push(t.to_string());
                }
            }
        }
        if let Some(desc) = body
            .get("termination")
            .and_then(|t| t.get("indicator"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !msgs.iter().any(|m| m == desc)
        {
            msgs.push(desc.to_string());
        }
        if let Some(notes) = body
            .get("exception")
            .and_then(|e| e.get("note"))
            .and_then(Value::as_str)
        {
            let t = notes.trim();
            if !t.is_empty() && !msgs.iter().any(|m| m == t) {
                msgs.push(t.to_string());
            }
        }
    } else {
        let mut in_asi = false;
        for raw_line in body_str.lines().take(200) {
            let line = raw_line.trim();
            if let Some(rest) = line.strip_prefix("Application Specific Information:") {
                in_asi = true;
                let rest = rest.trim();
                if !rest.is_empty() {
                    msgs.push(rest.to_string());
                }
                continue;
            }
            if in_asi {
                if line.is_empty()
                    || line.starts_with("Thread ")
                    || line.starts_with("Last Exception Backtrace:")
                    || line.starts_with("Binary Images:")
                {
                    in_asi = false;
                } else {
                    msgs.push(line.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("Termination Description:") {
                let t = rest.trim();
                if !t.is_empty() {
                    msgs.push(t.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("Dyld Error Message:") {
                let t = rest.trim();
                if !t.is_empty() {
                    msgs.push(t.to_string());
                }
            }
        }
    }
    msgs
}

pub(super) fn find_first_app_frame(
    symbolicated: &SymbolicatedCrashReport,
    image_paths: &BTreeMap<String, String>,
) -> Option<CrashAppFrame> {
    let triggered = symbolicated
        .threads
        .iter()
        .find(|t| t.triggered)
        .or_else(|| {
            symbolicated
                .faulting_thread
                .and_then(|idx| symbolicated.threads.iter().find(|t| t.index == idx))
        })
        .or_else(|| symbolicated.threads.first())?;

    let app_frames: Vec<(usize, &SymbolicatedLocation)> = triggered
        .rich_frames
        .iter()
        .enumerate()
        .filter(|(_, loc)| {
            let path = image_paths.get(&loc.image_name).map(String::as_str);
            !is_apple_system_image(&loc.image_name, path)
        })
        .collect();

    // The innermost stack frame that runs app code. Within a frame, prefer the innermost source
    // frame from app source: inlined Swift runtime helpers and `<compiler-generated>` thunks sit
    // on top of the app function that called them. A frame without app source still counts when
    // its out-of-line function is an app function (a synthesized getter has no source line).
    for &(f_idx, loc) in &app_frames {
        if let Some(fr) = loc.frames.iter().find(|fr| is_app_source_frame(fr)) {
            return Some(app_frame_from_source(f_idx, loc, fr));
        }
        if loc.resolved && is_app_function_name(&loc.symbol) {
            let out_of_line = loc.frames.iter().find(|fr| !fr.inlined);
            return Some(CrashAppFrame {
                frame_index: f_idx,
                image_name: loc.image_name.clone(),
                symbol: loc.symbol.clone(),
                symbol_offset: loc.symbol_offset,
                file: out_of_line.map_or_else(|| loc.file.clone(), |fr| fr.file.clone()),
                line: out_of_line.map_or(loc.line, |fr| fr.line),
                column: out_of_line.map_or(loc.column, |fr| fr.column),
                resolved: true,
                inlined: false,
                address: Some(loc.query_address.clone()),
            });
        }
    }
    let &(f_idx, loc) = app_frames.first()?;
    if let Some(inner) = loc.frames.first() {
        return Some(app_frame_from_source(f_idx, loc, inner));
    }
    Some(CrashAppFrame {
        frame_index: f_idx,
        image_name: loc.image_name.clone(),
        symbol: loc.symbol.clone(),
        symbol_offset: loc.symbol_offset,
        file: loc.file.clone(),
        line: loc.line,
        column: loc.column,
        resolved: loc.resolved,
        inlined: false,
        address: Some(loc.query_address.clone()),
    })
}

fn app_frame_from_source(
    f_idx: usize,
    loc: &SymbolicatedLocation,
    fr: &SourceFrame,
) -> CrashAppFrame {
    CrashAppFrame {
        frame_index: f_idx,
        image_name: loc.image_name.clone(),
        symbol: fr.function.clone(),
        symbol_offset: if fr.inlined { 0 } else { loc.symbol_offset },
        file: fr.file.clone().or_else(|| loc.file.clone()),
        line: fr.line.or(loc.line),
        column: fr.column.or(loc.column),
        resolved: loc.resolved,
        inlined: fr.inlined,
        address: Some(loc.query_address.clone()),
    }
}

/// `true` when a DWARF source frame points at app source: it has a real file and is neither a
/// `<compiler-generated>` thunk nor Swift standard library / runtime code inlined into the app.
pub(crate) fn is_app_source_frame(fr: &SourceFrame) -> bool {
    let Some(file) = fr.file.as_deref() else {
        return false;
    };
    if file.ends_with("<compiler-generated>") || file.contains("/swift/stdlib/") {
        return false;
    }
    !is_swift_runtime_function(&fr.function)
}

fn is_swift_runtime_function(f: &str) -> bool {
    const RUNTIME_PREFIXES: &[&str] = &["Swift.", "(extension in Swift):", "_Concurrency."];
    const RUNTIME_SCOPES: &[&str] = &[
        " in Swift.",
        " of Swift.",
        " in _Concurrency.",
        " in (extension in Swift):",
    ];
    RUNTIME_PREFIXES.iter().any(|p| f.starts_with(p))
        || RUNTIME_SCOPES.iter().any(|s| f.contains(s))
}

/// `true` for a demangled function name that is app code: neither Swift runtime code nor a
/// helper the compiler emits (thunks, witnesses, outlined copies, metadata accessors).
pub(crate) fn is_app_function_name(f: &str) -> bool {
    const COMPILER_HELPER_PREFIXES: &[&str] = &[
        "thunk for ",
        "reabstraction thunk",
        "partial apply",
        "protocol witness for ",
        "dispatch thunk of ",
        "@objc ",
        "merged ",
        "outlined ",
        "OUTLINED_FUNCTION_",
        "type metadata ",
        "lazy protocol witness table ",
        "value witness ",
        "key path ",
        "initializeBufferWithCopyOfBuffer ",
        "destroy for ",
        "assignWithCopy for ",
        "assignWithTake for ",
        "initializeWithCopy for ",
        "initializeWithTake for ",
        "getEnumTagSinglePayload for ",
        "storeEnumTagSinglePayload for ",
        "0x",
    ];
    let f = f.trim();
    !f.is_empty()
        && !is_swift_runtime_function(f)
        && !COMPILER_HELPER_PREFIXES.iter().any(|p| f.starts_with(p))
}

fn format_frame_hint(first_app_frame: Option<&CrashAppFrame>) -> String {
    match first_app_frame {
        Some(f) => match f.short_location() {
            Some(loc) => format!("{loc} ({})", f.symbol),
            None if f.resolved && !f.inlined => {
                format!("{} + {} ({})", f.symbol, f.symbol_offset, f.image_name)
            }
            None if f.resolved => format!("{} ({})", f.symbol, f.image_name),
            None => format!("frame #{} in {}", f.frame_index, f.image_name),
        },
        None => "the triggered thread stack".to_string(),
    }
}

fn append_location_if_new(
    detail: &str,
    first_app_frame: Option<&CrashAppFrame>,
    where_hint: &str,
) -> String {
    let trimmed = detail.trim().trim_end_matches('.');
    if let Some(loc) = first_app_frame.and_then(CrashAppFrame::short_location)
        && trimmed.contains(&loc)
    {
        return format!("{trimmed}.");
    }
    format!("{trimmed} at {where_hint}.")
}

/// Where the logs around a crash are, by where the process ran: `xcloom logs` reads only
/// simulator logs, so device and Mac reports point elsewhere.
pub(super) fn recent_logs_hint(header: &CrashReportHeader) -> String {
    if let Some(udid) = header.simulator_udid.as_deref() {
        return format!("recent simulator logs (`xcloom logs --udid {udid}`)");
    }
    let os = header
        .os_version
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    if os.contains("macos") || os.contains("mac os") {
        "the Mac's unified log around the crash time (`log show --last 10m`)".to_string()
    } else {
        "the device's crash reports and console (`xcloom device crashes`, or Xcode > Devices and Simulators > Open Console)".to_string()
    }
}

pub(super) fn classify_crash_root_cause(
    header: &CrashReportHeader,
    symbolicated: &SymbolicatedCrashReport,
    diagnostic_msgs: &[String],
    first_app_frame: Option<&CrashAppFrame>,
) -> CrashRootCause {
    let exc_type = header.exception_type.as_deref().unwrap_or("");
    let exc_sig = header.exception_signal.as_deref().unwrap_or("");
    let exc_sub = header.exception_subtype.as_deref().unwrap_or("");
    let term = header.termination_reason.as_deref().unwrap_or("");

    let triggered_frames: &[SymbolicatedLocation] = symbolicated
        .threads
        .iter()
        .find(|t| t.triggered)
        .or_else(|| {
            symbolicated
                .faulting_thread
                .and_then(|idx| symbolicated.threads.iter().find(|t| t.index == idx))
        })
        .map(|t| t.rich_frames.as_slice())
        .unwrap_or(&[]);

    let frame_symbols_joined = triggered_frames
        .iter()
        .take(24)
        .map(|f| format!("{} {}", f.image_name, f.symbol))
        .collect::<Vec<_>>()
        .join("\n");

    let top_frames_joined = triggered_frames
        .iter()
        .take(4)
        .map(|f| format!("{} {}", f.image_name, f.symbol))
        .collect::<Vec<_>>()
        .join("\n");
    let top_frames_low = top_frames_joined.to_ascii_lowercase();
    let top_frames_have_swift_concurrency = triggered_frames.iter().take(4).any(|f| {
        f.image_name
            .to_ascii_lowercase()
            .contains("libswift_concurrency")
    });

    let meta_only = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        exc_type,
        exc_sig,
        exc_sub,
        term,
        symbolicated.exception_summary,
        diagnostic_msgs.join("\n"),
    );
    let meta_low = meta_only.to_ascii_lowercase();

    let combined = format!("{meta_only}\n{frame_symbols_joined}");
    let low = combined.to_ascii_lowercase();
    let primary_msg = diagnostic_msgs.first().cloned().filter(|s| !s.is_empty());
    let where_hint = format_frame_hint(first_app_frame);

    // 1. Watchdog timeout (0x8badf00d)
    if low.contains("0x8badf00d")
        || low.contains("8badf00d")
        || low.contains("2343432205")
        || (low.contains("frontboard")
            && (low.contains("failed to scene-update")
                || low.contains("failed to launch")
                || low.contains("watchdog")))
    {
        return CrashRootCause {
            kind: CrashRootCauseKind::WatchdogTimeout0x8badf00d,
            summary: format!(
                "iOS/macOS watchdog killed {} (0x8badf00d) because the main thread stayed blocked during launch or scene transition.",
                symbolicated.app_name
            ),
            next_step: format!(
                "Move synchronous I/O, locks, or heavy initialization off the main thread around {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 2. Background file lock (0xdead10cc)
    if low.contains("0xdead10cc")
        || low.contains("dead10cc")
        || low.contains("3735883980")
        || (low.contains("file lock") && low.contains("background"))
    {
        return CrashRootCause {
            kind: CrashRootCauseKind::BackgroundFileLock0xdead10cc,
            summary: format!(
                "The OS terminated {} (0xdead10cc) for holding a shared SQLite/file lock while suspended in the background.",
                symbolicated.app_name
            ),
            next_step: "Wrap background database work in `beginBackgroundTask` and close or checkpoint shared files before suspension.".to_string(),
            diagnostic_message: primary_msg,
        };
    }

    // 3. Dynamic linker missing library / symbol (scoped strictly to termination/exception/
    // diagnostic metadata — never deep stack frames where `dyld start` sits on every main thread).
    if meta_low.contains("namespace dyld")
        || meta_low.contains("library not loaded")
        || meta_low.contains("symbol not found")
        || meta_low.contains("dyld_fatal_error")
        || (meta_low.contains("dyld")
            && (meta_low.contains("missing") || meta_low.contains("termination namespace: dyld")))
    {
        let detail = primary_msg
            .as_deref()
            .or(header.termination_reason.as_deref())
            .unwrap_or("required dynamic library or symbol was not found at launch");
        return CrashRootCause {
            kind: CrashRootCauseKind::DyldMissingLibrary,
            summary: format!("Dynamic linker aborted launch: {detail}."),
            next_step: "Verify the framework is embedded in `Frameworks/`, signed with the same identity, and matches `@rpath` / deployment target.".to_string(),
            diagnostic_message: primary_msg,
        };
    }

    // 4. Explicit Swift Concurrency actor isolation / dispatch queue assertion trap.
    // Generic `libswift_Concurrency` frame fallback runs AFTER array-bounds & Swift force-unwrap
    // checks so a `fatalError`/force-unwrap inside a `Task` is never misclassified.
    if meta_low.contains("incorrect actor executor")
        || meta_low.contains("data race detected")
        || low.contains("swift_task_iscurrentexecutor")
        || low.contains("swift_task_checkisolated")
        || low.contains("_dispatch_assert_queue_fail")
        || low.contains("dispatch_assert_queue")
        || top_frames_low.contains("swift_task_iscurrentexecutor")
        || top_frames_low.contains("swift_task_checkisolated")
    {
        return CrashRootCause {
            kind: CrashRootCauseKind::SwiftConcurrencyActorTrap,
            summary: format!(
                "Swift Concurrency or dispatch queue isolation check failed at {where_hint}."
            ),
            next_step: format!(
                "Ensure UI/actor state accessed at {where_hint} runs on `@MainActor` or the expected actor executor."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 5. Swift array bounds or integer overflow
    if low.contains("index out of range")
        || low.contains("index out of bounds")
        || low.contains("arithmetic overflow")
        || low.contains("integer overflow")
        || low.contains("not enough bits to represent")
        || low.contains("range requires lowerbound <= upperbound")
        || low.contains("_checksubscript")
        || low.contains("array.subscript")
    {
        let detail = primary_msg
            .as_deref()
            .unwrap_or("Swift collection index or arithmetic bounds check trapped");
        return CrashRootCause {
            kind: CrashRootCauseKind::SwiftArrayBoundsOrOverflow,
            summary: append_location_if_new(detail, first_app_frame, &where_hint),
            next_step: format!(
                "Validate collection indices and arithmetic ranges before indexing at {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 6. Objective-C unrecognized selector (before generic ObjCException)
    if low.contains("unrecognized selector sent to") || low.contains("doesnotrecognizeselector") {
        let detail = primary_msg
            .as_deref()
            .unwrap_or("unrecognized selector sent to Objective-C receiver");
        return CrashRootCause {
            kind: CrashRootCauseKind::ObjCUnrecognizedSelector,
            summary: format!("Objective-C runtime threw unrecognized selector exception: {detail}."),
            next_step: format!(
                "Check target/action wiring, `@objc` annotations, or dynamic casts near {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 7. Generic uncaught Objective-C exception
    if low.contains("nsinvalidargumentexception")
        || low.contains("nsrangeexception")
        || low.contains("nsinternalinconsistencyexception")
        || low.contains("nsgenericexception")
        || low.contains("uncaught exception")
        || low.contains("objc_exception_throw")
        || low.contains("__exceptionpreprocess")
    {
        let detail = primary_msg
            .as_deref()
            .unwrap_or("uncaught NSException aborted the process");
        return CrashRootCause {
            kind: CrashRootCauseKind::ObjCException,
            summary: format!("Uncaught Objective-C exception: {detail}."),
            next_step: format!(
                "Inspect the arguments and preconditions passed into the Cocoa/UIKit API at {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 8. Swift force-unwrap / fatalError / preconditionFailure
    let is_swift_trap_signal = exc_type.eq_ignore_ascii_case("EXC_BREAKPOINT")
        || exc_type.eq_ignore_ascii_case("EXC_BAD_INSTRUCTION")
        || exc_sig.eq_ignore_ascii_case("SIGTRAP")
        || exc_sig.eq_ignore_ascii_case("SIGILL");
    if low.contains("unexpectedly found nil")
        || low.contains("fatal error:")
        || low.contains("precondition failed")
        || low.contains("assertion failed")
        || low.contains("_swift_runtime_on_report")
        || low.contains("_swift_stdlib_reportfatalerror")
        || low.contains("_fatalerrormessage")
        || low.contains("_assertionfailure")
        || low.contains("swift_unexpectederror")
        || (is_swift_trap_signal
            && (low.contains("libswiftcore") || low.contains("swift_dynamiccast")))
    {
        let detail = primary_msg
            .as_deref()
            .unwrap_or("Swift runtime trap (force-unwrap, force-cast, or fatalError)");
        return CrashRootCause {
            kind: CrashRootCauseKind::SwiftForceUnwrapOrFatalError,
            summary: append_location_if_new(detail, first_app_frame, &where_hint),
            next_step: format!(
                "Inspect optional unwraps, force casts (`as!`), and `precondition`/`fatalError` calls at {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 8b. Fallback Swift Concurrency trap when `libswift_Concurrency` sits in top frames (#0..#3)
    // and no more specific Swift/ObjC failure was identified above.
    if top_frames_have_swift_concurrency
        && (is_swift_trap_signal || exc_sig.eq_ignore_ascii_case("SIGABRT"))
    {
        return CrashRootCause {
            kind: CrashRootCauseKind::SwiftConcurrencyActorTrap,
            summary: format!(
                "Swift Concurrency or dispatch queue isolation check failed at {where_hint}."
            ),
            next_step: format!(
                "Ensure UI/actor state accessed at {where_hint} runs on `@MainActor` or the expected actor executor."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 9. Null pointer / invalid memory access
    if exc_type.eq_ignore_ascii_case("EXC_BAD_ACCESS")
        || exc_sig.eq_ignore_ascii_case("SIGSEGV")
        || exc_sig.eq_ignore_ascii_case("SIGBUS")
        || low.contains("kern_invalid_address")
        || low.contains("kern_protection_failure")
        || low.contains("segv_accerr")
    {
        let subtype_note = if !exc_sub.is_empty() {
            format!(" ({exc_sub})")
        } else {
            String::new()
        };
        return CrashRootCause {
            kind: CrashRootCauseKind::NullPointerOrMemoryAccess,
            summary: format!(
                "Invalid memory access{subtype_note} crashed {} at {where_hint}.",
                symbolicated.app_name
            ),
            next_step: format!(
                "Check for deallocated references (`unowned`/dangling pointers) or unsafe pointer dereferences at {where_hint}."
            ),
            diagnostic_message: primary_msg,
        };
    }

    // 10. Honest unclassified fallback
    let fallback_exc = if !symbolicated.exception_summary.is_empty() {
        symbolicated.exception_summary.clone()
    } else {
        "unclassified crash signal".to_string()
    };
    CrashRootCause {
        kind: CrashRootCauseKind::Unknown,
        summary: format!(
            "{} terminated with {fallback_exc} at {where_hint}.",
            symbolicated.app_name
        ),
        next_step: format!(
            "Inspect the triggered thread stack around {where_hint} and {}.",
            recent_logs_hint(header)
        ),
        diagnostic_message: primary_msg,
    }
}
