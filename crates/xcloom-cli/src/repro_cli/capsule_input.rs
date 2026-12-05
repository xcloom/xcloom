//! Capture directory loading for `repro pack`: strict JSON validation, network exchange
//! parsing, confinement checks, and verified SQLite slices.

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_repro::{
    verify_sliced_sqlite_bytes, KeychainShadowManifest, NetworkExchange, ReproCapsulePayload,
    UiBreadcrumb, VirtualClockSpec,
};

const REPRO_NETWORK_EXCHANGES_SCHEMA_HINT: &str = r#"expected JSON array of NetworkExchange objects: [{"method":"GET","path_and_query":"/v1/items","request_headers":{"Authorization":"Bearer ..."},"request_body":null,"status":200,"response_headers":{},"body":{"kind":"bytes","data":"<base64>"},"recorded_at_unix_ms":0}]"#;

const REPRO_RECOGNIZED_INPUTS_HINT: &str = "recognized inputs: `capsule.json` (plus optional `sqlite/*.sqlite`), or `virtual_clock.json` (required) with optional `network_exchanges.json`, `breadcrumbs.json`, `user_defaults.json`, `keychain_shadow.json` / `keychain_shadow.tsv`, and `sqlite/*.sqlite`";

fn is_macos_finder_noise(name: &str) -> bool {
    name == ".DS_Store" || name.starts_with("._")
}

/// Sanitize a JSON object key name before mentioning it in an error message so secret-bearing
/// or malformed keys (such as `Authorization: Bearer ...` pasted as a key) are never echoed.
fn sanitize_json_key_name(key: &str) -> String {
    let lower = key.to_ascii_lowercase();
    let sensitive = [
        "bearer",
        "token",
        "secret",
        "password",
        "passwd",
        "auth",
        "cookie",
        "apikey",
        "api_key",
        "jwt",
        "credential",
        "private_key",
    ]
    .iter()
    .any(|kw| lower.contains(kw));
    let safe_ident = !key.is_empty()
        && key.len() <= 32
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if sensitive || !safe_ident {
        "[REDACTED_KEY]".to_string()
    } else {
        key.to_string()
    }
}

/// Sanitize a JSON parse error message so quoted strings, backticked enum variants, raw invalid
/// values, and secret-looking tokens from malformed capture files are never echoed in error output.
fn sanitize_json_parse_error(err: &serde_json::Error) -> String {
    let raw = err.to_string();

    // 1. Redact double-quoted, single-quoted, and backtick-quoted spans unless preceded by
    //    `missing field ` or `expected ` (which name schema identifiers, never user values).
    let mut scrubbed = String::with_capacity(raw.len());
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if ch == '"' || ch == '`' {
            let quote = ch;
            let keep_schema_ident = quote == '`'
                && (scrubbed.ends_with("missing field ") || scrubbed.ends_with("expected "));
            let start = i + 1;
            let mut j = start;
            let mut escaped = false;
            while j < chars.len() {
                if quote == '"' && escaped {
                    escaped = false;
                } else if quote == '"' && chars[j] == '\\' {
                    escaped = true;
                } else if chars[j] == quote {
                    break;
                }
                j += 1;
            }
            if keep_schema_ident && j < chars.len() {
                let inner: String = chars[start..j].iter().collect();
                scrubbed.push(quote);
                scrubbed.push_str(&sanitize_json_key_name(&inner));
                scrubbed.push(quote);
            } else {
                scrubbed.push(quote);
                scrubbed.push_str("[REDACTED]");
                scrubbed.push(quote);
            }
            i = if j < chars.len() { j + 1 } else { chars.len() };
        } else {
            scrubbed.push(ch);
            i += 1;
        }
    }

    // 2. Redact unquoted value spans in serde's `invalid type: <val>, expected` and
    //    `invalid value: <val>, expected` diagnostics (e.g. unquoted numeric secrets).
    for prefix in ["invalid type: ", "invalid value: "] {
        if let Some(p_idx) = scrubbed.find(prefix) {
            let val_start = p_idx + prefix.len();
            if let Some(rel_exp) = scrubbed[val_start..].find(", expected") {
                scrubbed.replace_range(val_start..val_start + rel_exp, "[REDACTED]");
            } else {
                scrubbed.replace_range(val_start.., "[REDACTED]");
            }
        }
    }

    // 3. Scrub any remaining long or secret-looking unquoted tokens.
    let final_words: Vec<String> = scrubbed
        .split(' ')
        .map(|w| {
            let lower = w.to_ascii_lowercase();
            let looks_secret = [
                "bearer", "token", "secret", "password", "apikey", "api_key", "jwt",
            ]
            .iter()
            .any(|kw| lower.contains(kw))
                || (w.len() >= 20 && !w.contains("[REDACTED]"));
            if looks_secret {
                "[REDACTED]".to_string()
            } else {
                w.to_string()
            }
        })
        .collect();
    final_words.join(" ")
}

fn check_allowed_object_keys(
    obj: &serde_json::Map<String, Value>,
    allowed: &[&str],
    context_label: &str,
    schema_hint: &str,
) -> Result<()> {
    let unknown: Vec<String> = obj
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .map(|k| sanitize_json_key_name(k))
        .collect();
    if !unknown.is_empty() {
        bail!(
            "invalid {context_label} schema: unrecognized field(s) [{}]; {schema_hint}",
            unknown.join(", ")
        );
    }
    Ok(())
}

fn validate_exchange_body_value(body: &Value, path: &Path, idx: usize) -> Result<()> {
    let Some(obj) = body.as_object() else {
        bail!(
            "invalid {} schema: entry #{idx}.body must be a JSON object; {REPRO_NETWORK_EXCHANGES_SCHEMA_HINT}",
            path.display()
        );
    };
    let kind = obj.get("kind").and_then(Value::as_str).ok_or_else(|| {
        anyhow::anyhow!(
            "invalid {} schema: entry #{idx}.body.kind must be one of `bytes`, `sse`, or `web_socket`; {REPRO_NETWORK_EXCHANGES_SCHEMA_HINT}",
            path.display()
        )
    })?;
    match kind {
        "bytes" => check_allowed_object_keys(
            obj,
            &["kind", "data"],
            &format!("{} entry #{idx}.body", path.display()),
            REPRO_NETWORK_EXCHANGES_SCHEMA_HINT,
        )?,
        "sse" => {
            check_allowed_object_keys(
                obj,
                &["kind", "frames"],
                &format!("{} entry #{idx}.body", path.display()),
                REPRO_NETWORK_EXCHANGES_SCHEMA_HINT,
            )?;
            if let Some(frames) = obj.get("frames").and_then(Value::as_array) {
                for (fi, f) in frames.iter().enumerate() {
                    let Some(fobj) = f.as_object() else {
                        bail!(
                            "invalid {} schema: entry #{idx}.body.frames[{fi}] must be an object",
                            path.display()
                        );
                    };
                    check_allowed_object_keys(
                        fobj,
                        &["event", "id", "data", "delay_ms"],
                        &format!("{} entry #{idx}.body.frames[{fi}]", path.display()),
                        REPRO_NETWORK_EXCHANGES_SCHEMA_HINT,
                    )?;
                }
            }
        }
        "web_socket" => {
            check_allowed_object_keys(
                obj,
                &["kind", "frames"],
                &format!("{} entry #{idx}.body", path.display()),
                REPRO_NETWORK_EXCHANGES_SCHEMA_HINT,
            )?;
            if let Some(frames) = obj.get("frames").and_then(Value::as_array) {
                for (fi, f) in frames.iter().enumerate() {
                    let Some(fobj) = f.as_object() else {
                        bail!(
                            "invalid {} schema: entry #{idx}.body.frames[{fi}] must be an object",
                            path.display()
                        );
                    };
                    let fk = fobj.get("kind").and_then(Value::as_str).unwrap_or("");
                    if !matches!(fk, "text" | "binary") {
                        bail!(
                            "invalid {} schema: entry #{idx}.body.frames[{fi}].kind must be `text` or `binary`",
                            path.display()
                        );
                    }
                    check_allowed_object_keys(
                        fobj,
                        &["kind", "payload", "delay_ms"],
                        &format!("{} entry #{idx}.body.frames[{fi}]", path.display()),
                        REPRO_NETWORK_EXCHANGES_SCHEMA_HINT,
                    )?;
                }
            }
        }
        _ => bail!(
            "invalid {} schema: entry #{idx}.body.kind must be one of `bytes`, `sse`, or `web_socket`; {REPRO_NETWORK_EXCHANGES_SCHEMA_HINT}",
            path.display()
        ),
    }
    Ok(())
}

fn parse_network_exchanges_json(raw: &str, path: &Path) -> Result<Vec<NetworkExchange>> {
    let val: Value = serde_json::from_str(raw).map_err(|e| {
        anyhow::anyhow!(
            "parsing {} failed ({}); {REPRO_NETWORK_EXCHANGES_SCHEMA_HINT}",
            path.display(),
            sanitize_json_parse_error(&e)
        )
    })?;
    let Some(arr) = val.as_array() else {
        bail!(
            "invalid {} schema: top-level JSON value must be an array; {REPRO_NETWORK_EXCHANGES_SCHEMA_HINT}",
            path.display()
        );
    };
    const ALLOWED_EXCHANGE_KEYS: &[&str] = &[
        "method",
        "path_and_query",
        "request_headers",
        "request_body",
        "status",
        "response_headers",
        "body",
        "recorded_at_unix_ms",
    ];
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            bail!(
                "invalid {} schema: entry #{idx} must be a JSON object; {REPRO_NETWORK_EXCHANGES_SCHEMA_HINT}",
                path.display()
            );
        };
        check_allowed_object_keys(
            obj,
            ALLOWED_EXCHANGE_KEYS,
            &format!("{} entry #{idx}", path.display()),
            REPRO_NETWORK_EXCHANGES_SCHEMA_HINT,
        )?;
        if let Some(body) = obj.get("body") {
            validate_exchange_body_value(body, path, idx)?;
        }
    }
    serde_json::from_value(val).map_err(|e| {
        anyhow::anyhow!(
            "invalid {} schema ({}); {REPRO_NETWORK_EXCHANGES_SCHEMA_HINT}",
            path.display(),
            sanitize_json_parse_error(&e)
        )
    })
}

fn read_dir_sorted_strict(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut entries = Vec::new();
    for entry in
        fs::read_dir(dir).with_context(|| format!("reading directory {}", dir.display()))?
    {
        let entry = entry.with_context(|| format!("reading entry in {}", dir.display()))?;
        entries.push(entry.path());
    }
    entries.sort();
    Ok(entries)
}

fn ensure_confined_inside(canon_root: &Path, path: &Path, label: &str) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("inspecting {label} {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing symlink in repro input directory for {label}: {}",
            path.display()
        );
    }
    let canon = fs::canonicalize(path)
        .with_context(|| format!("canonicalizing {label} {}", path.display()))?;
    if !canon.starts_with(canon_root) {
        bail!(
            "{label} {} escapes repro input directory {}",
            path.display(),
            canon_root.display()
        );
    }
    Ok(canon)
}

pub(super) fn load_capsule_payload_from_dir(input_dir: &Path) -> Result<ReproCapsulePayload> {
    if !input_dir.is_dir() {
        bail!(
            "repro input directory does not exist: {}",
            input_dir.display()
        );
    }
    let canon_root = fs::canonicalize(input_dir)
        .with_context(|| format!("canonicalizing {}", input_dir.display()))?;

    let capsule_json = canon_root.join("capsule.json");
    let has_capsule_json = fs::symlink_metadata(&capsule_json)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);

    // Scan all top-level entries strictly: propagate read_dir errors, reject symlinks and
    // non-regular files, reject raw unsliced `.db`/`.sqlite` files, and fail closed on any
    // unrecognized file or subdirectory (such as `http.json`) so caller inputs are never silently
    // dropped with `network_exchange_count: 0`.
    let mut unrecognized: Vec<String> = Vec::new();
    for p in read_dir_sorted_strict(&canon_root)? {
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| p.display().to_string());
        let meta =
            fs::symlink_metadata(&p).with_context(|| format!("inspecting {}", p.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlink `{name}` in repro input directory {}",
                input_dir.display()
            );
        }
        if meta.file_type().is_file() {
            if is_macos_finder_noise(&name) {
                continue;
            }
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if ext.eq_ignore_ascii_case("sqlite") || ext.eq_ignore_ascii_case("db") {
                bail!(
                    "refusing to pack raw SQLite database {}: run `xcloom repro slice-sqlite` first and place verified slices under `sqlite/`",
                    p.display()
                );
            }
            let recognized = if has_capsule_json {
                name == "capsule.json"
            } else {
                matches!(
                    name.as_str(),
                    "virtual_clock.json"
                        | "keychain_shadow.json"
                        | "keychain_shadow.tsv"
                        | "user_defaults.json"
                        | "network_exchanges.json"
                        | "breadcrumbs.json"
                )
            };
            if !recognized {
                unrecognized.push(name);
            } else {
                ensure_confined_inside(&canon_root, &p, &name)?;
            }
        } else if meta.file_type().is_dir() {
            if name != "sqlite" {
                unrecognized.push(format!("{name}/"));
            } else {
                ensure_confined_inside(&canon_root, &p, "sqlite/")?;
            }
        } else {
            bail!(
                "refusing non-regular entry `{name}` in repro input directory {}",
                input_dir.display()
            );
        }
    }
    if !unrecognized.is_empty() {
        bail!(
            "unrecognized input file(s) in {}: [{}]; refusing to silently drop them. {REPRO_RECOGNIZED_INPUTS_HINT}. For HTTP captures, rename/convert to `network_exchanges.json` ({REPRO_NETWORK_EXCHANGES_SCHEMA_HINT})",
            input_dir.display(),
            unrecognized.join(", ")
        );
    }

    if has_capsule_json {
        ensure_confined_inside(&canon_root, &capsule_json, "capsule.json")?;
        let raw = fs::read_to_string(&capsule_json)
            .with_context(|| format!("reading {}", capsule_json.display()))?;
        let mut payload: ReproCapsulePayload = serde_json::from_str(&raw).map_err(|e| {
            anyhow::anyhow!(
                "parsing {} failed ({})",
                capsule_json.display(),
                sanitize_json_parse_error(&e)
            )
        })?;
        for (name, bytes) in &payload.sqlite_slices {
            verify_sliced_sqlite_bytes(name, bytes)?;
        }
        collect_verified_sqlite_files_into(
            &canon_root,
            &canon_root.join("sqlite"),
            &mut payload.sqlite_slices,
        )?;
        return Ok(payload);
    }

    let clock_path = canon_root.join("virtual_clock.json");
    let keychain_json_path = canon_root.join("keychain_shadow.json");
    let keychain_tsv_path = canon_root.join("keychain_shadow.tsv");
    let defaults_path = canon_root.join("user_defaults.json");
    let net_path = canon_root.join("network_exchanges.json");
    let crumbs_path = canon_root.join("breadcrumbs.json");

    let mut sqlite_slices = BTreeMap::new();
    collect_verified_sqlite_files_into(
        &canon_root,
        &canon_root.join("sqlite"),
        &mut sqlite_slices,
    )?;

    let found_any = clock_path.is_file()
        || keychain_json_path.is_file()
        || keychain_tsv_path.is_file()
        || defaults_path.is_file()
        || net_path.is_file()
        || crumbs_path.is_file()
        || !sqlite_slices.is_empty();
    if !found_any {
        bail!(
            "no repro capsule inputs found in {} ({REPRO_RECOGNIZED_INPUTS_HINT})",
            input_dir.display()
        );
    }

    if !clock_path.is_file() {
        bail!(
            "missing required {} in repro input directory (refusing to fabricate a 1970-01-01 virtual clock)",
            clock_path.display()
        );
    }
    let clock_hint = r#"expected {"anchor_unix_ms":0,"timezone_iana":"UTC","locale_id":"en_US"}"#;
    let clock_val: Value =
        serde_json::from_str(&fs::read_to_string(&clock_path)?).map_err(|e| {
            anyhow::anyhow!(
                "parsing {} failed ({}); {clock_hint}",
                clock_path.display(),
                sanitize_json_parse_error(&e)
            )
        })?;
    if let Some(obj) = clock_val.as_object() {
        check_allowed_object_keys(
            obj,
            &["anchor_unix_ms", "timezone_iana", "locale_id"],
            &clock_path.display().to_string(),
            clock_hint,
        )?;
    }
    let virtual_clock: VirtualClockSpec = serde_json::from_value(clock_val).map_err(|e| {
        anyhow::anyhow!(
            "parsing {} failed ({}); {clock_hint}",
            clock_path.display(),
            sanitize_json_parse_error(&e)
        )
    })?;

    let keychain_shadow: KeychainShadowManifest = if keychain_json_path.is_file() {
        serde_json::from_str(&fs::read_to_string(&keychain_json_path)?).map_err(|e| {
            anyhow::anyhow!(
                "parsing {} failed ({})",
                keychain_json_path.display(),
                sanitize_json_parse_error(&e)
            )
        })?
    } else if keychain_tsv_path.is_file() {
        KeychainShadowManifest::from_tsv(&fs::read_to_string(&keychain_tsv_path)?)
            .with_context(|| format!("parsing {}", keychain_tsv_path.display()))?
    } else {
        KeychainShadowManifest::default()
    };

    let user_defaults_json: Value = if defaults_path.is_file() {
        serde_json::from_str(&fs::read_to_string(&defaults_path)?).map_err(|e| {
            anyhow::anyhow!(
                "parsing {} failed ({})",
                defaults_path.display(),
                sanitize_json_parse_error(&e)
            )
        })?
    } else {
        json!({})
    };

    let network_exchanges: Vec<NetworkExchange> = if net_path.is_file() {
        parse_network_exchanges_json(&fs::read_to_string(&net_path)?, &net_path)?
    } else {
        Vec::new()
    };

    let crumbs_hint = r#"expected JSON array of {"timestamp_unix_ms":0,"kind":"tap","target":"...","metadata":{}}"#;
    let ui_breadcrumbs: Vec<UiBreadcrumb> = if crumbs_path.is_file() {
        let crumbs_val: Value =
            serde_json::from_str(&fs::read_to_string(&crumbs_path)?).map_err(|e| {
                anyhow::anyhow!(
                    "parsing {} failed ({}); {crumbs_hint}",
                    crumbs_path.display(),
                    sanitize_json_parse_error(&e)
                )
            })?;
        if let Some(arr) = crumbs_val.as_array() {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(obj) = item.as_object() {
                    check_allowed_object_keys(
                        obj,
                        &["timestamp_unix_ms", "kind", "target", "metadata"],
                        &format!("{} entry #{idx}", crumbs_path.display()),
                        crumbs_hint,
                    )?;
                }
            }
        }
        serde_json::from_value(crumbs_val).map_err(|e| {
            anyhow::anyhow!(
                "parsing {} failed ({}); {crumbs_hint}",
                crumbs_path.display(),
                sanitize_json_parse_error(&e)
            )
        })?
    } else {
        Vec::new()
    };

    Ok(ReproCapsulePayload {
        virtual_clock,
        keychain_shadow,
        user_defaults_json,
        sqlite_slices,
        network_exchanges,
        ui_breadcrumbs,
    })
}

fn collect_verified_sqlite_files_into(
    canon_root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        bail!("refusing symlink directory {}", dir.display());
    }
    if !meta.file_type().is_dir() {
        return Ok(());
    }
    let canon_dir = ensure_confined_inside(canon_root, dir, "sqlite/")?;
    collect_verified_sqlite_recursive(canon_root, &canon_dir, &canon_dir, out)
}

fn collect_verified_sqlite_recursive(
    canon_root: &Path,
    sqlite_root: &Path,
    cur: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    for p in read_dir_sorted_strict(cur)? {
        let name = p
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| p.display().to_string());
        let meta =
            fs::symlink_metadata(&p).with_context(|| format!("inspecting {}", p.display()))?;
        if meta.file_type().is_symlink() {
            bail!(
                "refusing symlink `{name}` inside sqlite/ directory: {}",
                p.display()
            );
        }
        if meta.file_type().is_dir() {
            let canon_sub = ensure_confined_inside(canon_root, &p, &name)?;
            collect_verified_sqlite_recursive(canon_root, sqlite_root, &canon_sub, out)?;
        } else if meta.file_type().is_file() {
            if is_macos_finder_noise(&name) {
                continue;
            }
            let canon_file = ensure_confined_inside(canon_root, &p, &name)?;
            let rel = canon_file
                .strip_prefix(sqlite_root)
                .unwrap_or(&canon_file)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&canon_file)
                .with_context(|| format!("reading {}", canon_file.display()))?;
            verify_sliced_sqlite_bytes(&canon_file.display().to_string(), &bytes)?;
            out.insert(rel, bytes);
        } else {
            bail!(
                "refusing non-regular entry `{name}` inside sqlite/ directory: {}",
                p.display()
            );
        }
    }
    Ok(())
}
