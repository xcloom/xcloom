use crate::{
    format_hyphenated_uuid_32, norm_uuid, parse_hex_or_dec_u64, strip_arm64e_pac,
    strip_arm64e_pac_with_base, strip_compiler_clone_suffix, CrashThreadReport, DsymIndex,
    LoadedDsymSlice, SourceFrame, SymbolicatedCrashReport, SymbolicatedLocation,
};
use anyhow::{bail, Context, Result};
use rayon::prelude::*;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

/// Format a symbol already recorded inside an Apple `.ips` crash frame (`frames[i].symbol`):
/// Apple's `ReportCrash` has already stripped the Mach-O linkage leading `_` from C symbols
/// (so `__pthread_kill` and `__exceptionPreprocess` must keep both underscores), while mangled
/// Swift/C++/Rust symbols (`$s...`, `_$s...`, `_Z...`, `__Z...`, `_R...`, `__R...`) are demangled in-process.
pub(crate) fn format_ips_symbol_name(raw_ips_sym: &str) -> String {
    let base = strip_compiler_clone_suffix(raw_ips_sym.trim());
    let dem = symbolic_demangle::demangle(base);
    if dem != base {
        return dem.into_owned();
    }
    if (base.starts_with("_$s")
        || base.starts_with("_$S")
        || base.starts_with("_$e")
        || base.starts_with("_T0")
        || base.starts_with("__T0")
        || base.starts_with("__Z")
        || base.starts_with("__R"))
        && let Some(stripped) = base.strip_prefix('_')
    {
        let dem2 = symbolic_demangle::demangle(stripped);
        if dem2 != stripped {
            return dem2.into_owned();
        }
        if let Some(rest) = stripped.strip_prefix("$e") {
            let synth = format!("$s{rest}");
            let dem_e = symbolic_demangle::demangle(&synth);
            if dem_e != synth {
                return dem_e.into_owned();
            }
        }
    }
    if let Some(rest) = base.strip_prefix("$e") {
        let synth = format!("$s{rest}");
        let dem_e = symbolic_demangle::demangle(&synth);
        if dem_e != synth {
            return dem_e.into_owned();
        }
    }
    raw_ips_sym.to_string()
}

/// ` (File.swift:12)`, ` (File.swift)` or nothing: the source suffix of one frame line.
pub(crate) fn source_suffix(file: Option<&str>, line: Option<u32>) -> String {
    match (file, line) {
        (Some(f), Some(l)) => format!(" ({}:{l})", f.rsplit('/').next().unwrap_or(f)),
        (Some(f), None) => format!(" ({})", f.rsplit('/').next().unwrap_or(f)),
        _ => String::new(),
    }
}

/// Text of one symbolicated stack frame, shared by `xcloom symbolicate` and `xcloom crash`: one
/// line per source frame in `atos -i` order (inlined frames innermost first, the out-of-line
/// function last). A frame nothing covers reads `<address> (<image> + <offset in image>)`.
pub(crate) fn frame_text_lines(loc: &SymbolicatedLocation) -> Vec<String> {
    if !loc.resolved && loc.frames.is_empty() {
        return vec![loc.unresolved_text()];
    }
    if loc.frames.is_empty() {
        return vec![format!(
            "{} + {}{}",
            loc.symbol,
            loc.symbol_offset,
            source_suffix(loc.file.as_deref(), loc.line)
        )];
    }
    loc.frames
        .iter()
        .map(|fr| {
            let src = source_suffix(fr.file.as_deref(), fr.line);
            if fr.inlined {
                format!("{} [inlined]{src}", fr.function)
            } else {
                format!("{} + {}{src}", loc.symbol, loc.symbol_offset)
            }
        })
        .collect()
}

fn format_crash_frame_lines(f_idx: usize, loc: &SymbolicatedLocation) -> Vec<String> {
    frame_text_lines(loc)
        .into_iter()
        .map(|body| format!("#{:<2} {:<24} {body}", f_idx, loc.image_name))
        .collect()
}

fn json_u64_flex(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| {
        let s = v.as_str()?.trim();
        parse_hex_or_dec_u64(s).ok()
    })
}

impl DsymIndex {
    /// Parse and symbolicate an Apple `.ips` v1 (plain-text / JSON-header + text) or `.ips` v2
    /// (JSON-header + JSON-body or standalone JSON) crash report across iOS 16–27 & macOS 14–26.
    pub fn symbolicate_ips_crash(&self, ips_raw: &str) -> Result<SymbolicatedCrashReport> {
        let t0 = Instant::now();
        let trimmed = ips_raw.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            bail!("empty .ips crash report");
        }

        // 1. Single-document JSON `.ips` v2
        if let Ok(v) = serde_json::from_str::<Value>(trimmed)
            && v.is_object()
        {
            return self.symbolicate_ips_v2_json(None, &v, t0);
        }

        // 2. Two-part Apple `.ips` (line 1 JSON metadata header + line 2.. body: either JSON v2 or plain-text v1)
        if let Some((first_line, rest)) = trimmed.split_once('\n') {
            let first_trim = first_line.trim();
            let rest_trim = rest.trim();
            if first_trim.starts_with('{')
                && let Ok(hdr_val) = serde_json::from_str::<Value>(first_trim)
            {
                if rest_trim.starts_with('{') {
                    let body_val: Value = serde_json::from_str(rest_trim)
                        .context("parsing Apple .ips v2 JSON crash body")?;
                    if !body_val.is_object() {
                        bail!("expected JSON object in .ips v2 crash body");
                    }
                    return self.symbolicate_ips_v2_json(Some(&hdr_val), &body_val, t0);
                }
                if looks_like_apple_text_crash(rest_trim) {
                    return self.symbolicate_ips_v1_text(Some(&hdr_val), rest_trim, t0);
                }
            }
        }

        // 3. Classic plain-text Apple `.ips` v1 / `.crash` report without JSON header line
        if looks_like_apple_text_crash(trimmed) {
            return self.symbolicate_ips_v1_text(None, trimmed, t0);
        }

        bail!("unrecognized .ips crash format (expected Apple .ips v1 text or .ips v2 JSON)");
    }

    fn symbolicate_ips_v2_json(
        &self,
        header_val: Option<&Value>,
        body_val: &Value,
        t0: Instant,
    ) -> Result<SymbolicatedCrashReport> {
        let app_name = body_val["procName"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                header_val
                    .and_then(|h| h["app_name"].as_str().or_else(|| h["name"].as_str()))
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                body_val["coalitionName"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                body_val["procPath"]
                    .as_str()
                    .and_then(|p| p.rsplit('/').next())
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or("App")
            .to_string();

        let exc_type = body_val["exception"]["type"].as_str().unwrap_or("CRASH");
        let exc_sig = body_val["exception"]["signal"].as_str().unwrap_or("");
        let exc_sub = body_val["exception"]["subtype"].as_str().unwrap_or("");
        let term_ind = body_val["termination"]["indicator"]
            .as_str()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                body_val["termination"]["reasons"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("");
        let asi_first = body_val["asi"]
            .as_object()
            .and_then(|m| m.values().find_map(|arr| arr.as_array()?.first()?.as_str()))
            .or_else(|| {
                body_val["asiSignatures"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("");

        let mut summary_parts = vec![exc_type, exc_sig, exc_sub, term_ind];
        if term_ind.is_empty() && !asi_first.is_empty() {
            summary_parts.push(asi_first);
        }
        let exception_summary = summary_parts
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" — ");

        let faulting_thread = json_u64_flex(&body_val["faultingThread"]).map(|x| x as usize);

        let empty_vec = Vec::new();
        let used_images = body_val["usedImages"].as_array().unwrap_or(&empty_vec);
        let mut matched_dsyms = Vec::new();
        let mut preloaded_by_img_idx: Vec<Option<Arc<LoadedDsymSlice>>> =
            Vec::with_capacity(used_images.len());
        for img in used_images {
            let resolved = img["uuid"].as_str().and_then(|u| self.get_by_uuid(u));
            if let Some(ref ds) = resolved {
                let label = format!("{} ({})", ds.image_name, ds.uuid);
                if !matched_dsyms.contains(&label) {
                    matched_dsyms.push(label);
                }
            }
            preloaded_by_img_idx.push(resolved);
        }

        let raw_threads = body_val["threads"].as_array().unwrap_or(&empty_vec);
        let threads: Vec<CrashThreadReport> = raw_threads
            .par_iter()
            .enumerate()
            .map(|(t_idx, th)| {
                let triggered = th["triggered"]
                    .as_bool()
                    .unwrap_or(Some(t_idx) == faulting_thread);
                let tname = th["name"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .or_else(|| th["queue"].as_str().filter(|s| !s.is_empty()))
                    .map(|s| s.to_string());

                let raw_frames = th["frames"].as_array().unwrap_or(&empty_vec);
                let mut lines = Vec::with_capacity(raw_frames.len());
                let mut rich = Vec::with_capacity(raw_frames.len());

                for (f_idx, fr) in raw_frames.iter().enumerate() {
                    let img_idx = json_u64_flex(&fr["imageIndex"]).unwrap_or(u64::MAX) as usize;
                    let img_off = json_u64_flex(&fr["imageOffset"]).unwrap_or(0);
                    let img_obj = used_images.get(img_idx);
                    let img_name = img_obj
                        .and_then(|o| {
                            o["name"].as_str().filter(|s| !s.is_empty()).or_else(|| {
                                o["path"]
                                    .as_str()
                                    .and_then(|p| p.rsplit('/').next())
                                    .filter(|s| !s.is_empty())
                            })
                        })
                        .unwrap_or("??");
                    let img_base = img_obj
                        .and_then(|o| json_u64_flex(&o["base"]))
                        .map(strip_arm64e_pac)
                        .unwrap_or(0);
                    let img_uuid = img_obj.and_then(|o| o["uuid"].as_str()).unwrap_or("");
                    let runtime_addr = if let Some(pc_raw) = json_u64_flex(&fr["pc"]) {
                        strip_arm64e_pac_with_base(pc_raw, img_base)
                    } else if img_off >= (1u64 << 36) && img_base > 0 {
                        strip_arm64e_pac_with_base(img_off, img_base)
                    } else {
                        img_base.saturating_add(img_off)
                    };

                    let matched_ds = preloaded_by_img_idx
                        .get(img_idx)
                        .and_then(|opt| opt.as_ref());

                    if let Some(ds) = matched_ds {
                        let (mut loc, resolved_any) =
                            ds.symbolicate_internal(runtime_addr, img_base);
                        if !resolved_any
                            && let Some(ips_sym) = fr["symbol"].as_str().filter(|s| !s.is_empty())
                        {
                            loc.symbol = format_ips_symbol_name(ips_sym);
                            loc.symbol_offset =
                                json_u64_flex(&fr["symbolLocation"]).unwrap_or(loc.symbol_offset);
                            loc.resolved = true;
                        }
                        lines.extend(format_crash_frame_lines(f_idx, &loc));
                        rich.push(loc);
                    } else if let Some(raw_sym) = fr["symbol"].as_str().filter(|s| !s.is_empty()) {
                        let sym = format_ips_symbol_name(raw_sym);
                        let sloc = json_u64_flex(&fr["symbolLocation"]).unwrap_or(0);
                        let src_file = fr["sourceFile"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(|s| s.to_string());
                        let src_line = json_u64_flex(&fr["sourceLine"]).map(|l| l as u32);
                        // Apple marks a frame the report symbolicated as inlined with `inline`.
                        let frames = if fr["inline"].as_bool() == Some(true) {
                            vec![SourceFrame {
                                function: sym.clone(),
                                file: src_file.clone(),
                                line: src_line,
                                column: None,
                                inlined: true,
                            }]
                        } else {
                            Vec::new()
                        };
                        let loc = SymbolicatedLocation {
                            query_address: format!("0x{runtime_addr:x}"),
                            vmaddr: format!("0x{runtime_addr:x}"),
                            image_name: img_name.to_string(),
                            uuid: img_uuid.to_string(),
                            symbol: sym,
                            symbol_offset: sloc,
                            inlined_frames: Vec::new(),
                            file: src_file,
                            line: src_line,
                            column: None,
                            resolved: true,
                            frames,
                        };
                        lines.extend(format_crash_frame_lines(f_idx, &loc));
                        rich.push(loc);
                    } else {
                        let loc = SymbolicatedLocation {
                            query_address: format!("0x{runtime_addr:x}"),
                            vmaddr: format!("0x{runtime_addr:x}"),
                            image_name: img_name.to_string(),
                            uuid: img_uuid.to_string(),
                            symbol: format!("0x{img_base:x}"),
                            symbol_offset: img_off,
                            inlined_frames: Vec::new(),
                            file: None,
                            line: None,
                            column: None,
                            resolved: false,
                            frames: Vec::new(),
                        };
                        lines.extend(format_crash_frame_lines(f_idx, &loc));
                        rich.push(loc);
                    }
                }

                CrashThreadReport {
                    index: t_idx,
                    name: tname,
                    triggered,
                    frames: lines,
                    rich_frames: rich,
                }
            })
            .collect();

        let effective_faulting =
            faulting_thread.or_else(|| threads.iter().find(|t| t.triggered).map(|t| t.index));

        Ok(SymbolicatedCrashReport {
            app_name,
            exception_summary,
            faulting_thread: effective_faulting,
            matched_dsyms,
            threads,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }

    fn symbolicate_ips_v1_text(
        &self,
        header_val: Option<&Value>,
        text: &str,
        t0: Instant,
    ) -> Result<SymbolicatedCrashReport> {
        #[derive(Clone)]
        struct V1BinaryImage {
            base: u64,
            end: u64,
            name: String,
            uuid: String,
            dsym: Option<Arc<LoadedDsymSlice>>,
        }

        let mut app_name = header_val
            .and_then(|h| h["app_name"].as_str().or_else(|| h["name"].as_str()))
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("App")
            .to_string();
        let mut exc_type = String::new();
        let mut exc_subtype = String::new();
        let mut term_reason = String::new();
        let mut faulting_thread: Option<usize> = None;

        let mut in_binary_images = false;
        let mut images: Vec<V1BinaryImage> = Vec::new();
        let mut matched_dsyms: Vec<String> = Vec::new();

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with("Binary Images:") {
                in_binary_images = true;
                continue;
            }
            if in_binary_images {
                if line.starts_with("EOF")
                    || line.starts_with("External Modification")
                    || line.starts_with("VM Region")
                {
                    in_binary_images = false;
                    continue;
                }
                if let Some((base, end, name, uuid_fmt)) = parse_v1_binary_image_line(line) {
                    let resolved = self.get_by_uuid(&uuid_fmt);
                    if let Some(ref ds) = resolved {
                        let label = format!("{} ({})", ds.image_name, ds.uuid);
                        if !matched_dsyms.contains(&label) {
                            matched_dsyms.push(label);
                        }
                    }
                    images.push(V1BinaryImage {
                        base,
                        end,
                        name,
                        uuid: uuid_fmt,
                        dsym: resolved,
                    });
                }
                continue;
            }

            if let Some(rest) = line.strip_prefix("Process:") {
                let proc_raw = rest.trim();
                let clean = proc_raw
                    .rsplit_once('[')
                    .map(|(n, _)| n.trim())
                    .unwrap_or(proc_raw);
                if !clean.is_empty() {
                    app_name = clean.to_string();
                }
            } else if let Some(rest) = line.strip_prefix("Exception Type:") {
                exc_type = rest.trim().to_string();
            } else if let Some(rest) = line.strip_prefix("Exception Subtype:") {
                exc_subtype = rest.trim().to_string();
            } else if exc_subtype.is_empty() && line.starts_with("Exception Codes:") {
                exc_subtype = line["Exception Codes:".len()..].trim().to_string();
            } else if let Some(rest) = line.strip_prefix("Termination Reason:") {
                term_reason = rest.trim().to_string();
            } else if let Some(rest) = line
                .strip_prefix("Triggered by Thread:")
                .or_else(|| line.strip_prefix("Crashed Thread:"))
                && let Some(num_tok) = rest.split_whitespace().next()
                && let Ok(idx) = num_tok.parse::<usize>()
            {
                faulting_thread = Some(idx);
            }
        }

        type RawIpsV1Frame = (usize, String, u64, String);
        type RawIpsV1Thread = (usize, bool, Option<String>, Vec<RawIpsV1Frame>);
        let mut thread_names: HashMap<usize, String> = HashMap::new();
        let mut raw_threads: Vec<RawIpsV1Thread> = Vec::new();
        let mut current_thread_pos: Option<usize> = None;

        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.starts_with("Binary Images:") {
                break;
            }
            if line.is_empty() {
                current_thread_pos = None;
                continue;
            }
            if let Some(after_th) = line.strip_prefix("Thread ") {
                let digits: String = after_th
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                if let Ok(t_idx) = digits.parse::<usize>() {
                    let rem = after_th[digits.len()..].trim();
                    if let Some(name_part) = rem.strip_prefix("name:") {
                        let n = name_part.trim();
                        if !n.is_empty() {
                            thread_names.insert(t_idx, n.to_string());
                        }
                        continue;
                    }
                    if rem.contains("Thread State") {
                        current_thread_pos = None;
                        continue;
                    }
                    if rem.starts_with(':') || rem.starts_with("Crashed") {
                        let is_crashed =
                            rem.starts_with("Crashed") || Some(t_idx) == faulting_thread;
                        if is_crashed && faulting_thread.is_none() {
                            faulting_thread = Some(t_idx);
                        }
                        let inline_q = rem
                            .split_once("::")
                            .or_else(|| rem.split_once(':'))
                            .map(|(_, q)| q.trim())
                            .filter(|q| !q.is_empty())
                            .map(|q| q.to_string());
                        let tname = inline_q.or_else(|| thread_names.get(&t_idx).cloned());
                        raw_threads.push((t_idx, is_crashed, tname, Vec::new()));
                        current_thread_pos = Some(raw_threads.len() - 1);
                        continue;
                    }
                }
            }

            if let Some(tp) = current_thread_pos
                && let Some(frame_tuple) = parse_v1_stack_frame_line(line)
            {
                raw_threads[tp].3.push(frame_tuple);
            }
        }

        let mut threads = Vec::with_capacity(raw_threads.len());
        for (t_idx, triggered, tname, frames_raw) in raw_threads {
            let mut lines = Vec::with_capacity(frames_raw.len());
            let mut rich = Vec::with_capacity(frames_raw.len());

            for (f_idx, img_col, runtime_addr_raw, tail) in frames_raw {
                let matched_img = images
                    .iter()
                    .find(|im| {
                        let ca = strip_arm64e_pac_with_base(runtime_addr_raw, im.base);
                        im.base > 0 && ca >= im.base && ca <= im.end
                    })
                    .or_else(|| images.iter().find(|im| im.name == img_col));

                let img_name = matched_img
                    .map(|im| im.name.as_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or(img_col.as_str());
                let img_base = matched_img.map(|im| im.base).unwrap_or(0);
                let img_uuid = matched_img.map(|im| im.uuid.as_str()).unwrap_or("");
                let clean_addr = strip_arm64e_pac_with_base(runtime_addr_raw, img_base);

                let parsed_tail = parse_v1_frame_tail(&tail, img_base);

                if let Some(ds) = matched_img.and_then(|im| im.dsym.as_ref()) {
                    let eff_base = if img_base > 0 {
                        img_base
                    } else {
                        parsed_tail.explicit_base.unwrap_or(0)
                    };
                    let (mut loc, resolved_any) =
                        ds.symbolicate_internal(runtime_addr_raw, eff_base);
                    if !resolved_any && let Some(ref sym_s) = parsed_tail.raw_symbol {
                        loc.symbol = format_ips_symbol_name(sym_s);
                        loc.symbol_offset = parsed_tail.offset;
                        loc.resolved = true;
                    }
                    lines.extend(format_crash_frame_lines(f_idx, &loc));
                    rich.push(loc);
                } else if let Some(raw_sym) = parsed_tail.raw_symbol {
                    let sym = format_ips_symbol_name(&raw_sym);
                    let loc = SymbolicatedLocation {
                        query_address: format!("0x{runtime_addr_raw:x}"),
                        vmaddr: format!("0x{clean_addr:x}"),
                        image_name: img_name.to_string(),
                        uuid: img_uuid.to_string(),
                        symbol: sym,
                        symbol_offset: parsed_tail.offset,
                        inlined_frames: Vec::new(),
                        file: parsed_tail.file,
                        line: parsed_tail.line,
                        column: None,
                        resolved: true,
                        frames: Vec::new(),
                    };
                    lines.extend(format_crash_frame_lines(f_idx, &loc));
                    rich.push(loc);
                } else {
                    let eff_base = if img_base > 0 {
                        img_base
                    } else {
                        parsed_tail.explicit_base.unwrap_or(clean_addr)
                    };
                    let loc = SymbolicatedLocation {
                        query_address: format!("0x{runtime_addr_raw:x}"),
                        vmaddr: format!("0x{clean_addr:x}"),
                        image_name: img_name.to_string(),
                        uuid: img_uuid.to_string(),
                        symbol: format!("0x{eff_base:x}"),
                        symbol_offset: clean_addr.saturating_sub(eff_base),
                        inlined_frames: Vec::new(),
                        file: None,
                        line: None,
                        column: None,
                        resolved: false,
                        frames: Vec::new(),
                    };
                    lines.extend(format_crash_frame_lines(f_idx, &loc));
                    rich.push(loc);
                }
            }

            threads.push(CrashThreadReport {
                index: t_idx,
                name: tname,
                triggered,
                frames: lines,
                rich_frames: rich,
            });
        }

        let exc_head = if exc_type.is_empty() {
            "CRASH"
        } else {
            exc_type.as_str()
        };
        let exception_summary = [exc_head, exc_subtype.as_str(), term_reason.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" — ");

        Ok(SymbolicatedCrashReport {
            app_name,
            exception_summary,
            faulting_thread,
            matched_dsyms,
            threads,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }
}

pub(crate) fn looks_like_apple_text_crash(s: &str) -> bool {
    s.contains("Exception Type:")
        || s.contains("Binary Images:")
        || s.contains("Thread 0")
        || (s.contains("Process:") && s.contains("Crashed"))
}

pub(crate) fn parse_v1_binary_image_line(line: &str) -> Option<(u64, u64, String, String)> {
    let (range_part, rest) = line.split_once('-')?;
    let base_tok = range_part.split_whitespace().next()?;
    let base = parse_hex_or_dec_u64(base_tok).ok()?;

    let mut rest_words = rest.split_whitespace();
    let end_tok = rest_words.next()?;
    let end = parse_hex_or_dec_u64(end_tok).ok()?;
    let raw_name_tok = rest_words.next()?.trim_start_matches('+');

    let lt = line.find('<')?;
    let gt = line[lt + 1..].find('>')? + lt + 1;
    let uuid_norm = norm_uuid(&line[lt + 1..gt]);
    if uuid_norm.len() < 16 {
        return None;
    }
    let uuid_fmt = format_hyphenated_uuid_32(&uuid_norm);

    let after_gt = line[gt + 1..].trim();
    let name = if let Some(path_leaf) = after_gt.rsplit('/').next().filter(|s| !s.is_empty()) {
        path_leaf.to_string()
    } else {
        raw_name_tok.to_string()
    };
    Some((base, end, name, uuid_fmt))
}

fn parse_v1_stack_frame_line(line: &str) -> Option<(usize, String, u64, String)> {
    let mut chars = line.char_indices();
    let mut end_digits = 0usize;
    for (idx, c) in &mut chars {
        if c.is_ascii_digit() {
            end_digits = idx + c.len_utf8();
        } else {
            break;
        }
    }
    if end_digits == 0 {
        return None;
    }
    let frame_idx: usize = line[..end_digits].parse().ok()?;
    let after_idx = line[end_digits..].trim_start();

    let mut addr_byte_range: Option<(usize, usize, u64)> = None;
    let mut cursor = 0usize;
    for tok in after_idx.split_whitespace() {
        let pos = after_idx[cursor..].find(tok)? + cursor;
        cursor = pos + tok.len();
        if (tok.starts_with("0x") || tok.starts_with("0X"))
            && pos > 0
            && let Ok(addr) = parse_hex_or_dec_u64(tok)
        {
            addr_byte_range = Some((pos, pos + tok.len(), addr));
            break;
        }
    }
    let (addr_start, addr_end, runtime_addr) = addr_byte_range?;
    let img_name = after_idx[..addr_start].trim().to_string();
    if img_name.is_empty() {
        return None;
    }
    let tail = after_idx[addr_end..].trim().to_string();
    Some((frame_idx, img_name, runtime_addr, tail))
}

struct V1FrameTail {
    raw_symbol: Option<String>,
    explicit_base: Option<u64>,
    offset: u64,
    file: Option<String>,
    line: Option<u32>,
}

fn parse_v1_frame_tail(tail: &str, known_base: u64) -> V1FrameTail {
    let mut work = tail.trim();
    let mut file = None;
    let mut line = None;

    if work.ends_with(')')
        && let Some(lp) = work.rfind('(')
    {
        let inside = &work[lp + 1..work.len() - 1];
        if let Some((f, l_str)) = inside.rsplit_once(':')
            && let Ok(ln) = l_str.trim().parse::<u32>()
        {
            file = Some(f.trim().to_string());
            line = Some(ln);
            work = work[..lp].trim();
        }
    }

    if let Some((lhs, rhs)) = work.rsplit_once(" + ") {
        let lhs_t = lhs.trim();
        let off = parse_hex_or_dec_u64(rhs.trim()).unwrap_or(0);
        if lhs_t.starts_with("0x") || lhs_t.starts_with("0X") {
            let eb = parse_hex_or_dec_u64(lhs_t).ok();
            return V1FrameTail {
                raw_symbol: None,
                explicit_base: eb,
                offset: off,
                file,
                line,
            };
        }
        if !lhs_t.is_empty() && lhs_t != "???" {
            return V1FrameTail {
                raw_symbol: Some(lhs_t.to_string()),
                explicit_base: (known_base > 0).then_some(known_base),
                offset: off,
                file,
                line,
            };
        }
    }

    V1FrameTail {
        raw_symbol: (!work.is_empty() && !work.starts_with("0x") && work != "???")
            .then(|| work.to_string()),
        explicit_base: (known_base > 0).then_some(known_base),
        offset: 0,
        file,
        line,
    }
}
