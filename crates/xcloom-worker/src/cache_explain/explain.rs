use super::decoder::command_line_delta;
use super::ledger::{env_digest_normalized, Ledger, LedgerEntry};
use super::parser::{
    file_digest, parse_xcodebuild_log, primary_source, task_identity, uncacheable_category,
};
use super::render::advice;
use super::types::{
    ExplainInputs, Roots, TaskBlock, MAX_DECODED_GROUPS, REASON_ABSOLUTE_PATH, REASON_EVICTED,
    REASON_INPUT_CHANGED, REASON_SAME_MODULE_CHANGED, REASON_SETTINGS_CHANGED, REASON_UNKNOWN,
    REASON_UPSTREAM_CHANGED,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

#[derive(Debug, Default)]
struct ReasonAgg {
    count: u64,
    targets: BTreeMap<String, u64>,
    examples: Vec<String>,
}

impl ReasonAgg {
    fn add(&mut self, target: &str, example: Option<String>) {
        self.count += 1;
        *self.targets.entry(target.to_string()).or_default() += 1;
        if let Some(e) = example
            && self.examples.len() < 5
            && !self.examples.contains(&e)
        {
            self.examples.push(e);
        }
    }
}

fn describe_path_arg(roots: &Roots, arg: &str) -> String {
    let root = match roots.root_in(arg) {
        Some("$WT") => "worktree",
        Some("$DD") => "DerivedData",
        Some("$CACHE") => "xcloom cache",
        _ => "absolute",
    };
    let shown: String = roots.normalize(arg).chars().take(140).collect();
    format!("{root} path in key: `{shown}`")
}

#[derive(Debug, Default)]
struct TargetAgg {
    hits: u64,
    misses: u64,
    reasons: BTreeMap<&'static str, ReasonAgg>,
}

fn serialize_reasons(reasons: &BTreeMap<&'static str, ReasonAgg>) -> Vec<Value> {
    let mut v: Vec<(&&str, &ReasonAgg)> = reasons.iter().collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.1.count));
    v.into_iter()
        .map(|(r, a)| {
            let mut tg: Vec<(&String, &u64)> = a.targets.iter().collect();
            tg.sort_by(|x, y| y.1.cmp(x.1));
            json!({
                "reason": r,
                "count": a.count,
                "targets": tg.iter().take(6).map(|(t, n)| json!({"target": t, "count": n})).collect::<Vec<_>>(),
                "examples": a.examples,
                "advice": advice(r),
            })
        })
        .collect()
}

pub(super) enum EnvCompareMode<'a> {
    Live {
        build_env: &'a HashMap<String, String>,
        dropped_count: usize,
    },
    RecordedDigest {
        digest: BTreeMap<String, String>,
        dropped_count: Option<usize>,
    },
    Unavailable,
}

/// Attribute every cache miss of one build and summarize uncacheable work. Updates the ledger.
pub fn explain(inp: &ExplainInputs<'_>) -> Value {
    explain_inner(
        inp,
        true,
        EnvCompareMode::Live {
            build_env: inp.build_env,
            dropped_count: inp.dropped_env.len(),
        },
    )
}

/// Attribute every cache miss of one build against the existing ledger without modifying it.
pub fn explain_read_only(inp: &ExplainInputs<'_>) -> Value {
    explain_inner(
        inp,
        false,
        EnvCompareMode::Live {
            build_env: inp.build_env,
            dropped_count: inp.dropped_env.len(),
        },
    )
}

pub(super) fn explain_inner(
    inp: &ExplainInputs<'_>,
    update_ledger: bool,
    env_mode: EnvCompareMode<'_>,
) -> Value {
    let parsed = parse_xcodebuild_log(inp.log);
    let roots = Roots::new(inp.worktree, inp.derived_data, inp.cache_base);
    let wt_key = fs::canonicalize(inp.worktree)
        .unwrap_or_else(|_| inp.worktree.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let dd_key = fs::canonicalize(inp.derived_data)
        .unwrap_or_else(|_| inp.derived_data.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let old = Ledger::load(inp.ledger_path);
    let mut new = Ledger::default();

    // Pass 1: identities, digests, which targets had a primary input change in this build.
    struct Item<'b> {
        block: &'b TaskBlock,
        id: String,
        digest: Option<String>,
    }
    let mut items: Vec<Item<'_>> = Vec::new();
    let mut changed_inputs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut prior_worktree_counts: BTreeMap<String, usize> = BTreeMap::new();
    for t in parsed
        .tasks
        .iter()
        .filter(|t| !t.is_cache_machinery() && t.cache_hit.is_some())
    {
        let id = task_identity(t, &roots);
        let digest = primary_source(t).and_then(|p| file_digest(&p));
        if let Some(prev) = old.tasks.get(&id) {
            if !prev.worktree.is_empty() && prev.worktree != wt_key {
                *prior_worktree_counts
                    .entry(prev.worktree.clone())
                    .or_default() += 1;
            }
            if let Some(d) = &digest
                && !prev.input.is_empty()
                && &prev.input != d
                && let Some(p) = primary_source(t)
            {
                changed_inputs
                    .entry(t.target.clone().unwrap_or_default())
                    .or_default()
                    .push(roots.normalize(&p.to_string_lossy()));
            }
        }
        items.push(Item {
            block: t,
            id,
            digest,
        });
    }

    // Pass 2: rules that need no key decoding; everything else waits for its target's
    // representative command-line comparison.
    enum Verdict {
        Done(&'static str, String),
        NeedsDecode {
            group: (String, String),
            prev: LedgerEntry,
            key: String,
        },
    }
    let mut verdicts: Vec<(String, Verdict)> = Vec::new();
    let mut by_target: BTreeMap<String, TargetAgg> = BTreeMap::new();
    for it in &items {
        let t = it.block;
        let target = t
            .target
            .clone()
            .unwrap_or_else(|| "(SDK / shared module)".into());
        if let Some(k) = &t.key {
            let entry = new
                .tasks
                .entry(it.id.clone())
                .or_insert_with(|| LedgerEntry {
                    key: String::new(),
                    alt_keys: Vec::new(),
                    input: it.digest.clone().unwrap_or_default(),
                    worktree: wt_key.clone(),
                    derived_data: dd_key.clone(),
                });
            entry.add_key(k.clone());
            if entry.input.is_empty() {
                entry.input = it.digest.clone().unwrap_or_default();
            }
        }
        if t.cache_hit == Some(true) {
            by_target.entry(target).or_default().hits += 1;
            continue;
        }
        if t.cache_hit != Some(false) {
            continue;
        }
        by_target.entry(target.clone()).or_default().misses += 1;
        let file = primary_source(t)
            .map(|p| roots.normalize(&p.to_string_lossy()))
            .unwrap_or_default();
        let v = match (old.tasks.get(&it.id), &t.key) {
            // Without a prior ledger record (first cold build or deleted ledger), we cannot prove
            // whether the miss came from a first build, a source edit, or a flag change: report
            // `unknown` honestly so it counts in `unknown_share`.
            (None, _) => Verdict::Done(
                REASON_UNKNOWN,
                format!("{target}: no prior ledger record for this task"),
            ),
            (Some(_), None) => Verdict::Done(REASON_UNKNOWN, format!("{target}: no cache key in log")),
            (Some(p), Some(k)) if p.matches_key(k) => Verdict::Done(
                REASON_EVICTED,
                format!("{target}: same key as the last build, but no stored result (collected or never stored)"),
            ),
            (Some(p), Some(_)) if it.digest.as_ref().is_some_and(|d| !p.input.is_empty() && &p.input != d) => {
                Verdict::Done(REASON_INPUT_CHANGED, format!("{target}: {file} changed"))
            }
            (Some(p), Some(k)) => Verdict::NeedsDecode {
                group: (target.clone(), t.kind.clone()),
                prev: p.clone(),
                key: k.clone(),
            },
        };
        verdicts.push((target, v));
    }

    // Pass 3: decode one representative (old key, new key) pair per (target, task type). Flags
    // and path roots are target-wide, so the representative's delta holds for its group.
    let mut reps: BTreeMap<(String, String), (LedgerEntry, String)> = BTreeMap::new();
    for (_, v) in &verdicts {
        if let Verdict::NeedsDecode { group, prev, key } = v
            && (reps.len() < MAX_DECODED_GROUPS || reps.contains_key(group))
        {
            reps.entry(group.clone())
                .or_insert_with(|| (prev.clone(), key.clone()));
        }
    }
    let rep_list: Vec<((String, String), (LedgerEntry, String))> = reps.into_iter().collect();
    // Collect every unique cache key needed across all groups (both new keys and prior keys) and
    // decode them all concurrently rather than sequentially per group.
    let mut unique_keys: BTreeSet<&str> = BTreeSet::new();
    for (_, (prev, key)) in &rep_list {
        unique_keys.insert(key.as_str());
        for pk in prev.all_keys() {
            unique_keys.insert(pk);
        }
    }
    let key_list: Vec<&str> = unique_keys.into_iter().collect();
    let decoded_map: HashMap<&str, Vec<String>> = if key_list.is_empty() {
        HashMap::new()
    } else {
        let max_workers = key_list.len().min(16);
        std::thread::scope(|s| {
            let handles: Vec<_> = key_list
                .chunks(key_list.len().div_ceil(max_workers).max(1))
                .map(|chunk| {
                    s.spawn(move || {
                        chunk
                            .iter()
                            .filter_map(|&k| inp.decoder.command_line(k).map(|cmd| (k, cmd)))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().unwrap_or_default())
                .collect()
        })
    };
    let decoded_pairs: Vec<Option<(Vec<String>, Vec<String>)>> = rep_list
        .iter()
        .map(|(_, (prev, key))| {
            let new_cmd = decoded_map.get(key.as_str())?;
            // When a single normalized task identity emitted multiple module-context keys in the
            // prior build (e.g. mixed Swift+C framework `.pcm` variants), compare against the
            // prior key whose command line is closest.
            let best_old = prev
                .all_keys()
                .into_iter()
                .filter_map(|pk| decoded_map.get(pk))
                .min_by_key(|old_cmd| {
                    let (rem, add) = command_line_delta(old_cmd, new_cmd);
                    rem.len() + add.len()
                })?;
            Some((best_old.clone(), new_cmd.clone()))
        })
        .collect();
    let mut group_verdict: BTreeMap<(String, String), (&'static str, String)> = BTreeMap::new();
    let mut decoded = 0u64;
    for (((target, kind), (prev, _)), pair) in rep_list.iter().zip(decoded_pairs) {
        let verdict = match pair {
            None => (
                REASON_UNKNOWN,
                format!("{target}: key changed; command line not recoverable from the CAS"),
            ),
            Some((o, n)) => {
                decoded += 1;
                let (removed, added) = command_line_delta(&o, &n);
                // Arguments that only differ by the worktree / DerivedData root they name (this
                // build's roots vs. the roots of the build that stored the previous key).
                let old_roots = Roots::new(
                    Path::new(&prev.worktree),
                    Path::new(&prev.derived_data),
                    inp.cache_base,
                );
                let path_arg = added.iter().find(|a| {
                    roots.root_in(a).is_some()
                        && removed
                            .iter()
                            .any(|r| old_roots.normalize(r) == roots.normalize(a))
                });
                if let Some(a) = path_arg {
                    (
                        REASON_ABSOLUTE_PATH,
                        format!("{target}: {}", describe_path_arg(&roots, a)),
                    )
                } else if !added.is_empty() || !removed.is_empty() {
                    let fmt = |v: &[String]| {
                        v.iter()
                            .take(6)
                            .map(|s| roots.normalize(s))
                            .collect::<Vec<_>>()
                            .join(" ")
                    };
                    (
                        REASON_SETTINGS_CHANGED,
                        format!("{target} ({kind}): +[{}] -[{}]", fmt(&added), fmt(&removed)),
                    )
                } else if let Some(f) = changed_inputs.get(target.as_str()).and_then(|v| v.first())
                {
                    (
                        REASON_SAME_MODULE_CHANGED,
                        format!(
                            "{target}: {f} changed (same module; this task's source is unchanged)"
                        ),
                    )
                } else {
                    let ups: Vec<&str> = changed_inputs
                        .keys()
                        .filter(|k| !k.is_empty())
                        .map(String::as_str)
                        .take(3)
                        .collect();
                    let via = if ups.is_empty() {
                        "an imported module, header or generated file".to_string()
                    } else {
                        format!("upstream target(s) {}", ups.join(", "))
                    };
                    (
                        REASON_UPSTREAM_CHANGED,
                        format!("{target}: same flags, inputs differ via {via}"),
                    )
                }
            }
        };
        group_verdict.insert((target.clone(), kind.clone()), verdict);
    }

    let mut reasons: BTreeMap<&'static str, ReasonAgg> = BTreeMap::new();
    for (target, v) in verdicts {
        let (reason, example) = match v {
            Verdict::Done(r, e) => (r, e),
            Verdict::NeedsDecode { group, .. } => group_verdict.get(&group).cloned().unwrap_or((
                REASON_UNKNOWN,
                format!("{target}: not decoded (more than {MAX_DECODED_GROUPS} targets needed key comparison)"),
            )),
        };
        reasons
            .entry(reason)
            .or_default()
            .add(&target, Some(example.clone()));
        by_target
            .entry(target.clone())
            .or_default()
            .reasons
            .entry(reason)
            .or_default()
            .add(&target, Some(example));
    }

    // Environment drift: compare against this worktree's last build, or against the sibling
    // worktree that produced the prior ledger keys on a new worktree's first build. When the
    // build environment was not recorded for a standalone log, report `unavailable` rather than
    // comparing an empty map that would falsely flag every variable as `removed`.
    let (env_json, maybe_cur_env) = match env_mode {
        EnvCompareMode::Unavailable => (
            json!({
                "status": "unavailable",
                "reason": "build environment was not recorded for this log",
                "dropped_variables": Value::Null,
                "drift": Value::Null,
            }),
            None,
        ),
        EnvCompareMode::Live {
            build_env,
            dropped_count,
        } => {
            let cur_env = env_digest_normalized(build_env, &roots);
            let env_note = compute_env_drift(&cur_env, &wt_key, &old, &prior_worktree_counts);
            (
                json!({
                    "status": "ok",
                    "dropped_variables": dropped_count,
                    "drift": env_note,
                }),
                Some(cur_env),
            )
        }
        EnvCompareMode::RecordedDigest {
            digest,
            dropped_count,
        } => {
            let env_note = compute_env_drift(&digest, &wt_key, &old, &prior_worktree_counts);
            (
                json!({
                    "status": "ok",
                    "dropped_variables": dropped_count,
                    "drift": env_note,
                }),
                Some(digest),
            )
        }
    };
    if let Some(cur_env) = maybe_cur_env {
        new.env.insert(wt_key, cur_env);
    }
    if update_ledger {
        drop(new.store_merged(inp.ledger_path));
    }

    // Uncacheable work, from the timing summary (task-seconds, summed over parallel tasks).
    let cacheable_kinds: BTreeSet<&str> = parsed
        .tasks
        .iter()
        .filter(|t| !t.is_cache_machinery() && t.cache_hit.is_some())
        .map(|t| t.kind.as_str())
        .collect();
    let mut by_cat: BTreeMap<&'static str, (u64, f64, Vec<String>)> = BTreeMap::new();
    let mut uncacheable = Vec::new();
    for r in &parsed.timing {
        if cacheable_kinds.contains(r.kind.as_str()) && uncacheable_category(&r.kind) == "other" {
            continue;
        }
        let cat = uncacheable_category(&r.kind);
        let e = by_cat.entry(cat).or_default();
        e.0 += r.tasks;
        e.1 += r.seconds;
        e.2.push(r.kind.clone());
        uncacheable
            .push(json!({"kind": r.kind, "category": cat, "tasks": r.tasks, "seconds": r.seconds}));
    }
    // Without a timing summary, still count executed uncacheable task blocks.
    if parsed.timing.is_empty() {
        let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
        for t in parsed
            .tasks
            .iter()
            .filter(|t| t.cache_hit.is_none() && t.is_work())
        {
            *counts.entry(t.kind.as_str()).or_default() += 1;
        }
        for (k, n) in counts {
            let cat = uncacheable_category(k);
            let e = by_cat.entry(cat).or_default();
            e.0 += n;
            e.2.push(k.to_string());
            uncacheable
                .push(json!({"kind": k, "category": cat, "tasks": n, "seconds": Value::Null}));
        }
    }
    let scripts: Vec<String> = parsed
        .tasks
        .iter()
        .filter(|t| t.kind == "PhaseScriptExecution")
        .map(|t| {
            // `PhaseScriptExecution Stamp\ build\ info /path/Script-X.sh`: name ends at the first
            // unescaped space.
            let rest = t
                .subject
                .strip_prefix("PhaseScriptExecution ")
                .unwrap_or("");
            let mut name = String::new();
            let mut chars = rest.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => name.extend(chars.next()),
                    ' ' => break,
                    _ => name.push(c),
                }
            }
            format!("{} ({})", name, t.target.as_deref().unwrap_or("?"))
        })
        .collect();

    let hits = parsed.hits() as u64;
    let misses = parsed.misses() as u64;
    let unknown = reasons.get(REASON_UNKNOWN).map(|r| r.count).unwrap_or(0);
    let reasons_json = serialize_reasons(&reasons);
    let by_target_json: serde_json::Map<String, Value> = by_target
        .iter()
        .map(|(tg, agg)| {
            let tg_unknown = agg.reasons.get(REASON_UNKNOWN).map(|r| r.count).unwrap_or(0);
            let tg_total = agg.hits + agg.misses;
            (
                tg.clone(),
                json!({
                    "cacheable_tasks": tg_total,
                    "hits": agg.hits,
                    "misses": agg.misses,
                    "hit_rate": if tg_total > 0 { Some(agg.hits as f64 / tg_total as f64) } else { None },
                    "misses_by_reason": agg.reasons.iter().map(|(k, v)| (k.to_string(), json!(v.count))).collect::<serde_json::Map<_, _>>(),
                    "unknown_share": if agg.misses > 0 { Some(tg_unknown as f64 / agg.misses as f64) } else { None },
                    "reasons": serialize_reasons(&agg.reasons),
                }),
            )
        })
        .collect();
    json!({
        "tasks_executed": parsed.executed_tasks(),
        "cacheable_tasks": hits + misses,
        "hits": hits,
        "misses": misses,
        "hit_rate": if hits + misses > 0 { Some(hits as f64 / (hits + misses) as f64) } else { None },
        "misses_by_reason": reasons.iter().map(|(k, v)| (k.to_string(), json!(v.count))).collect::<serde_json::Map<_, _>>(),
        "unknown_share": if misses > 0 { Some(unknown as f64 / misses as f64) } else { None },
        "keys_compared": decoded,
        "reasons": reasons_json,
        "by_target": by_target_json,
        "uncacheable": uncacheable,
        "uncacheable_by_category": by_cat.iter().map(|(k, (n, s, kinds))| (k.to_string(), json!({"tasks": n, "seconds": s, "kinds": kinds}))).collect::<serde_json::Map<_, _>>(),
        "script_phases_run": scripts,
        "always_run_scripts": parsed.always_run_scripts,
        "environment": env_json,
    })
}

fn compute_env_drift(
    cur_env: &BTreeMap<String, String>,
    wt_key: &str,
    old: &Ledger,
    prior_worktree_counts: &BTreeMap<String, usize>,
) -> Option<Value> {
    let sibling_env_key = prior_worktree_counts
        .iter()
        .max_by_key(|(_, c)| *c)
        .map(|(w, _)| w.as_str())
        .filter(|w| old.env.contains_key(*w))
        .or_else(|| {
            old.env
                .keys()
                .find(|k| k.as_str() != wt_key)
                .map(String::as_str)
        });
    let (compared_wt, prev_env_opt) = match old.env.get(wt_key) {
        Some(prev) => (None, Some(prev)),
        None => match sibling_env_key.and_then(|k| old.env.get(k).map(|e| (k, e))) {
            Some((k, prev)) => (Some(k.to_string()), Some(prev)),
            None => (None, None),
        },
    };
    prev_env_opt.map(|prev| {
        let added: Vec<&String> = cur_env.keys().filter(|k| !prev.contains_key(*k)).collect();
        let removed: Vec<&String> = prev.keys().filter(|k| !cur_env.contains_key(*k)).collect();
        let changed: Vec<&String> = cur_env
            .iter()
            .filter(|(k, v)| prev.get(*k).is_some_and(|pv| pv != *v))
            .map(|(k, _)| k)
            .collect();
        let mut obj = json!({
            "added": added,
            "removed": removed,
            "changed": changed,
            "changed_since_last_build": !(added.is_empty() && removed.is_empty() && changed.is_empty()),
        });
        if let (Some(cmp), Some(map)) = (&compared_wt, obj.as_object_mut()) {
            map.insert("compared_against_worktree".into(), json!(cmp));
        }
        obj
    })
}
