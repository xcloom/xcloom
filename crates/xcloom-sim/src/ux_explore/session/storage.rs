//! Session directory confinement, file locking, atomic JSON persistence, selector resolution, and lease helpers.

use super::super::audit::{
    compute_state_fingerprint_with_occlusion, extract_actionable_candidates_with_occlusion,
    UxExploreGraph, UxExploreSummary, UxFinding,
};
use super::super::report::{
    reject_symlink_components, validate_ux_report_output_path, write_bytes_atomic_nofollow,
};
use super::types::{
    UxSessionElementBrief, UxSessionRecord, UxSessionTreeSummary, GRAPH_FILE, MAX_SEEN_OSLOG_LINES,
    MAX_SESSION_JSON_BYTES, SESSION_LOCK_FILE, SESSION_STATE_FILE, UX_SESSION_SCHEMA_VERSION,
};
use crate::lease::{
    default_lease_owner_pid, now_epoch_secs, release_lease_with, renew_lease_in_dir,
    ReleaseOutcome, SimHost,
};
use crate::occlusion::OcclusionScan;
use crate::runtime_launch::launch_env::validate_bundle_id;
use crate::snapshot::{cow_namespace_leaf, default_ux_cow_snapshots_root};
use crate::tree::{UiElementNode, UiTreeSnapshot};
use crate::udid::validate_strict_sim_udid;
use anyhow::{bail, Context, Result};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub(super) fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(super) fn generate_session_id(udid: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let short_udid: String = udid
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect::<String>()
        .to_ascii_lowercase();
    let suffix = if short_udid.is_empty() {
        "sim".to_string()
    } else {
        short_udid
    };
    format!(
        "uxs-{suffix}-{}-{:x}",
        std::process::id(),
        nanos & 0xffff_ffff
    )
}

/// Validate a session directory path using the shared confinement validator (no `..`, no symlinks,
/// no NUL bytes, never `/` or bare `$HOME`).
pub fn validate_ux_session_dir(path: &Path) -> Result<()> {
    validate_ux_report_output_path(path, "session_dir")
}

/// Validate a checkpoint name strictly against `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`.
pub fn validate_ux_checkpoint_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("checkpoint name must not be empty");
    }
    if name.len() > 64 {
        bail!(
            "checkpoint name '{}' exceeds maximum length of 64 characters",
            name
        );
    }
    if name.contains('\0') {
        bail!("checkpoint name must not contain NUL bytes");
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        bail!(
            "checkpoint name '{}' must start with an ASCII letter or digit (pattern: ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$)",
            name
        );
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        bail!(
            "checkpoint name '{}' contains invalid characters (allowed: ^[A-Za-z0-9][A-Za-z0-9_-]{{0,63}}$)",
            name
        );
    }
    Ok(())
}

pub(super) fn validate_optional_input_path(path: Option<&Path>, label: &str) -> Result<()> {
    let Some(p) = path else {
        return Ok(());
    };
    let raw = p.to_string_lossy();
    if raw.trim().is_empty() {
        bail!("{label} path must not be empty");
    }
    if raw.contains('\0') {
        bail!("{label} path must not contain NUL bytes");
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            bail!(
                "{label} path '{}' must not contain '..' path traversal components",
                p.display()
            );
        }
    }
    reject_symlink_components(p, label)?;
    Ok(())
}

pub(super) fn ensure_confined_subdir(canon_session_dir: &Path, name: &str) -> Result<PathBuf> {
    let sub = canon_session_dir.join(name);
    match fs::symlink_metadata(&sub) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked subdirectory '{}' inside session_dir",
                    sub.display()
                );
            }
            if !meta.is_dir() {
                bail!(
                    "'{}' exists inside session_dir and is not a directory",
                    sub.display()
                );
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(&sub)
                .with_context(|| format!("creating session subdir {}", sub.display()))?;
        }
        Err(e) => {
            return Err(e).with_context(|| format!("inspecting session subdir {}", sub.display()));
        }
    }
    let canon_sub = fs::canonicalize(&sub)
        .with_context(|| format!("canonicalizing session subdir {}", sub.display()))?;
    if !canon_sub.starts_with(canon_session_dir) {
        bail!(
            "session subdir '{}' resolves outside session_dir '{}'",
            sub.display(),
            canon_session_dir.display()
        );
    }
    Ok(canon_sub)
}

pub(super) enum ConfinedRead {
    Bytes(Vec<u8>),
    NotFound,
}

pub(super) fn read_confined_file_optional(
    canon_session_dir: &Path,
    rel: &str,
    max_bytes: u64,
) -> Result<ConfinedRead> {
    let rel_path = Path::new(rel);
    let mut cur = canon_session_dir.to_path_buf();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            bail!(
                                "refusing symlinked path '{}' inside session_dir",
                                cur.display()
                            );
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(ConfinedRead::NotFound),
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("inspecting '{}' in session_dir", cur.display())
                        });
                    }
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("refusing unsafe relative path '{}' inside session_dir", rel);
            }
        }
    }
    let canon = fs::canonicalize(&cur)
        .with_context(|| format!("canonicalizing '{}' inside session_dir", rel))?;
    if !canon.starts_with(canon_session_dir) {
        bail!(
            "path '{}' resolves outside session_dir '{}'",
            rel,
            canon_session_dir.display()
        );
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(&canon)
        .with_context(|| format!("opening '{}'", canon.display()))?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("'{}' is not a regular file", canon.display());
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading '{}'", canon.display()))?;
    if bytes.len() as u64 > max_bytes {
        bail!(
            "file '{}' exceeds {} byte safety cap",
            canon.display(),
            max_bytes
        );
    }
    Ok(ConfinedRead::Bytes(bytes))
}

pub(super) fn read_confined_file(
    canon_session_dir: &Path,
    rel: &str,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    match read_confined_file_optional(canon_session_dir, rel, max_bytes)? {
        ConfinedRead::Bytes(b) => Ok(b),
        ConfinedRead::NotFound => bail!(
            "'{}' not found inside session_dir '{}'",
            rel,
            canon_session_dir.display()
        ),
    }
}

pub(super) fn resolve_existing_session_dir(session_dir: &Path) -> Result<PathBuf> {
    validate_ux_session_dir(session_dir)?;
    let meta = fs::symlink_metadata(session_dir)
        .with_context(|| format!("inspecting session_dir '{}'", session_dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked session_dir '{}'", session_dir.display());
    }
    if !meta.is_dir() {
        bail!(
            "session_dir '{}' does not exist or is not a directory",
            session_dir.display()
        );
    }
    fs::canonicalize(session_dir)
        .with_context(|| format!("canonicalizing session_dir '{}'", session_dir.display()))
}

/// Non-blocking file lock guard (`File::try_lock` for mutators, `File::try_lock_shared` for status
/// readers) protecting `<session_dir>/session.json` and `<session_dir>/ux-graph.json` from
/// concurrent mutation races and torn reads.
pub(crate) struct SessionFileLock {
    _lock: xcloom_core::fs_safe::LockedFile,
}

impl SessionFileLock {
    pub(crate) fn acquire(canon_session_dir: &Path) -> Result<Self> {
        Self::acquire_mode(canon_session_dir, true)
    }

    pub(crate) fn acquire_shared(canon_session_dir: &Path) -> Result<Self> {
        Self::acquire_mode(canon_session_dir, false)
    }

    fn acquire_mode(canon_session_dir: &Path, exclusive: bool) -> Result<Self> {
        let lock_path = canon_session_dir.join(SESSION_LOCK_FILE);
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            if meta.file_type().is_symlink() {
                bail!("refusing symlinked session lock '{}'", lock_path.display());
            }
            if meta.is_dir() {
                bail!("session lock path '{}' is a directory", lock_path.display());
            }
        }
        let mut opts = OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        let file = opts
            .open(&lock_path)
            .with_context(|| format!("opening session lock {}", lock_path.display()))?;
        let acquired = if exclusive {
            xcloom_core::fs_safe::LockedFile::try_lock_exclusive(file)
        } else {
            xcloom_core::fs_safe::LockedFile::try_lock_shared(file)
        }
        .with_context(|| format!("acquiring lock on {}", lock_path.display()))?;
        let Some(lock) = acquired else {
            bail!(
                "UX session '{}' is currently locked by another active operation (concurrent access refused)",
                canon_session_dir.display()
            );
        };
        Ok(Self { _lock: lock })
    }
}

pub(super) fn summarize_tree_with_occlusion(
    tree: &UiTreeSnapshot,
    occlusion: Option<&OcclusionScan>,
) -> UxSessionTreeSummary {
    let (fp, title) = compute_state_fingerprint_with_occlusion(tree, occlusion);
    let (cands, _) = extract_actionable_candidates_with_occlusion(tree, occlusion, &[], &[]);
    let elements: Vec<UxSessionElementBrief> = tree
        .elements
        .iter()
        .take(64)
        .map(|el| UxSessionElementBrief {
            ref_id: el.ref_id.clone(),
            role: el.role.clone(),
            identifier: el.identifier.clone(),
            label: el.label.clone(),
            value: el.value.clone(),
            enabled: el.enabled,
            bounds: [el.x, el.y, el.width, el.height],
        })
        .collect();
    UxSessionTreeSummary {
        title,
        fingerprint: fp,
        viewport_width: tree.viewport_width,
        viewport_height: tree.viewport_height,
        element_count: tree.element_count,
        interactive_count: cands.len(),
        elements,
    }
}

pub(super) fn recompute_graph_summary(graph: &mut UxExploreGraph) {
    let mut all_findings: Vec<UxFinding> = Vec::new();
    for node in &graph.nodes {
        all_findings.extend(node.findings.iter().cloned());
        for vc in &node.variant_checks {
            all_findings.extend(vc.findings.iter().cloned());
        }
    }
    for edge in &graph.edges {
        all_findings.extend(edge.findings.iter().cloned());
    }

    let mut error_findings = 0usize;
    let mut warning_findings = 0usize;
    for f in &all_findings {
        match f.severity.as_str() {
            "error" => error_findings += 1,
            "warning" => warning_findings += 1,
            _ => {}
        }
    }

    let failed_edges = graph
        .edges
        .iter()
        .filter(|e| {
            matches!(
                e.status.as_str(),
                "restore_failed"
                    | "replay_diverged"
                    | "tap_failed"
                    | "action_failed"
                    | "capture_failed"
            )
        })
        .count();
    let successful_edges = graph.edges.len().saturating_sub(failed_edges);

    let layout_warnings = all_findings
        .iter()
        .filter(|f| {
            f.severity == "warning"
                && matches!(
                    f.code.as_str(),
                    "HIG_TAP_TARGET_TOO_SMALL"
                        | "TEXT_TRUNCATION"
                        | "SIBLING_OVERLAP"
                        | "CONTROL_OVERLAPS_TEXT"
                        | "VIEWPORT_OVERFLOW"
                        | "DUO_HINGE_CREASE_OCCLUSION"
                )
        })
        .count();
    let layout_errors = all_findings
        .iter()
        .filter(|f| f.severity == "error" && f.code == "VIEWPORT_OVERFLOW")
        .count();

    let oslog_finding_count = all_findings
        .iter()
        .filter(|f| f.code.eq_ignore_ascii_case("OSLOG_ERROR"))
        .count();
    let oslog_edge_count = graph
        .edges
        .iter()
        .filter(|e| !e.oslog_errors.is_empty())
        .count();

    let summary = UxExploreSummary {
        nodes_discovered: graph.nodes.len(),
        edges_explored: successful_edges,
        failed_edges,
        restore_failures: 0,
        replay_divergences: 0,
        capture_failures: graph
            .edges
            .iter()
            .filter(|e| e.status == "capture_failed")
            .count(),
        variant_failures: 0,
        loop_edges: graph.edges.iter().filter(|e| e.is_loop_edge).count(),
        dead_taps: graph.edges.iter().filter(|e| e.dead_tap).count(),
        crashes: graph.edges.iter().map(|e| e.crashes.len()).sum(),
        oslog_error_edges: oslog_edge_count.max(oslog_finding_count),
        layout_warnings,
        layout_errors,
        skipped_destructive: 0,
        total_findings: all_findings.len(),
        error_findings,
        warning_findings,
        variant_checks_run: 0,
    };

    let has_failures = error_findings > 0
        || summary.crashes > 0
        || summary.dead_taps > 0
        || summary.failed_edges > 0;
    let verdict = if has_failures {
        "fail".to_string()
    } else if summary.edges_explored == 0 {
        "unverified".to_string()
    } else {
        "pass".to_string()
    };
    let passed = verdict == "pass";

    graph.ok = passed;
    graph.passed = passed;
    graph.verdict = verdict;
    graph.summary = summary;
    graph.findings = all_findings;
    graph.generated_at_unix = now_unix_secs();
}

pub(super) fn persist_session_and_graph(
    canon_session_dir: &Path,
    record: &UxSessionRecord,
    graph: &UxExploreGraph,
) -> Result<()> {
    let graph_bytes = serde_json::to_vec_pretty(graph)?;
    let rec_bytes = serde_json::to_vec_pretty(record)?;
    write_bytes_atomic_nofollow(&canon_session_dir.join(GRAPH_FILE), &graph_bytes)?;
    write_bytes_atomic_nofollow(&canon_session_dir.join(SESSION_STATE_FILE), &rec_bytes)?;
    Ok(())
}

pub(super) fn load_session_record(canon_session_dir: &Path) -> Result<UxSessionRecord> {
    let bytes = read_confined_file(
        canon_session_dir,
        SESSION_STATE_FILE,
        MAX_SESSION_JSON_BYTES,
    )
    .with_context(|| {
        format!(
            "reading {} in session_dir '{}'",
            SESSION_STATE_FILE,
            canon_session_dir.display()
        )
    })?;
    let rec: UxSessionRecord = serde_json::from_slice(&bytes).with_context(|| {
        format!(
            "parsing {SESSION_STATE_FILE} in {}",
            canon_session_dir.display()
        )
    })?;
    if rec.schema_version != UX_SESSION_SCHEMA_VERSION {
        bail!(
            "unsupported session schema_version {} (expected {UX_SESSION_SCHEMA_VERSION})",
            rec.schema_version
        );
    }
    let _ = validate_strict_sim_udid(&rec.udid).with_context(|| {
        format!(
            "invalid udid '{}' in {}",
            rec.udid,
            canon_session_dir.join(SESSION_STATE_FILE).display()
        )
    })?;
    let _ = validate_bundle_id(&rec.bundle_id).with_context(|| {
        format!(
            "invalid bundle_id '{}' in {}",
            rec.bundle_id,
            canon_session_dir.join(SESSION_STATE_FILE).display()
        )
    })?;
    Ok(rec)
}

pub(super) fn load_session_graph(canon_session_dir: &Path) -> Result<UxExploreGraph> {
    let bytes = read_confined_file(canon_session_dir, GRAPH_FILE, MAX_SESSION_JSON_BYTES)
        .with_context(|| {
            format!(
                "reading {} in session_dir '{}'",
                GRAPH_FILE,
                canon_session_dir.display()
            )
        })?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parsing {GRAPH_FILE} in {}", canon_session_dir.display()))
}

/// Inspect `canon_session_dir` before acquiring any simulator lease so corrupt, symlinked, active,
/// or un-released prior session directories fail closed BEFORE touching simulator resources.
pub(super) fn validate_session_dir_ready_for_start(canon_session_dir: &Path) -> Result<()> {
    let state_path = canon_session_dir.join(SESSION_STATE_FILE);
    match fs::symlink_metadata(&state_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked '{}' inside session_dir",
                    state_path.display()
                );
            }
            if !meta.is_file() {
                bail!(
                    "'{}' exists inside session_dir and is not a regular file",
                    state_path.display()
                );
            }
            let existing = load_session_record(canon_session_dir).with_context(|| {
                format!(
                    "existing '{}' is corrupt or invalid; remove or choose a fresh --session-dir",
                    state_path.display()
                )
            })?;
            if existing.active {
                bail!(
                    "an active UX session ('{}') already exists in '{}'; stop it first with `xcloom ux session stop` or choose a new --session-dir",
                    existing.session_id,
                    canon_session_dir.display()
                );
            }
            if existing.owned_lease && !existing.released_and_shut_down {
                bail!(
                    "prior UX session ('{}') in '{}' still has an unreleased owned simulator lease on {}; run `xcloom ux session stop` or `xcloom sim lease --release {}` first",
                    existing.session_id,
                    canon_session_dir.display(),
                    existing.udid,
                    existing.udid
                );
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting '{}'", state_path.display())),
    }
}

fn parse_point_target(target: &str) -> Option<(f64, f64)> {
    let trimmed = target.trim();
    let (lhs, rhs) = trimmed.split_once(',')?;
    let x: f64 = lhs.trim().parse().ok()?;
    let y: f64 = rhs.trim().parse().ok()?;
    if x.is_finite() && y.is_finite() {
        Some((x, y))
    } else {
        None
    }
}

fn is_syntax_safe_selector_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw == raw.trim()
        && !raw.contains('#')
        && !raw.contains('@')
        && !raw.contains('"')
        && !raw.contains('\\')
        && !raw.contains('\n')
        && !raw.contains('\r')
}

pub(crate) fn selector_for_element(el: &UiElementNode) -> String {
    if is_syntax_safe_selector_token(&el.identifier) {
        return format!("id:{}", el.identifier);
    }
    if is_syntax_safe_selector_token(&el.label) {
        return format!("label:{}", el.label);
    }
    let cx = el.x + el.width / 2.0;
    let cy = el.y + el.height / 2.0;
    format!("{:.0},{:.0}", cx.round(), cy.round())
}

pub(super) fn resolve_tap_target(
    target: &str,
    before_tree: &UiTreeSnapshot,
) -> Result<(String, String, String, (f64, f64))> {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        bail!("tap target must not be empty");
    }
    if let Some((x, y)) = parse_point_target(trimmed) {
        return Ok((
            trimmed.to_string(),
            "Point".to_string(),
            trimmed.to_string(),
            (x, y),
        ));
    }
    if trimmed.starts_with("@e") {
        let el = before_tree
            .elements
            .iter()
            .find(|e| e.ref_id == trimmed)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "element ref '{}' not found in current session screen tree ({} elements)",
                    trimmed,
                    before_tree.elements.len()
                )
            })?;
        let center = (el.x + el.width / 2.0, el.y + el.height / 2.0);
        return Ok((
            selector_for_element(el),
            el.role.clone(),
            if el.label.is_empty() {
                el.identifier.clone()
            } else {
                el.label.clone()
            },
            center,
        ));
    }
    let matched = if let Some(id_val) = trimmed.strip_prefix("id:") {
        if id_val.trim().is_empty() {
            bail!("tap selector '{trimmed}' has an empty id query");
        }
        before_tree.elements.iter().find(|e| e.identifier == id_val)
    } else if let Some(lbl_val) = trimmed.strip_prefix("label:") {
        if lbl_val.trim().is_empty() {
            bail!("tap selector '{trimmed}' has an empty label query");
        }
        before_tree.elements.iter().find(|e| e.label == lbl_val)
    } else if let Some(lbl_sub) = trimmed.strip_prefix("label~:") {
        if lbl_sub.trim().is_empty() {
            bail!("tap selector '{trimmed}' has an empty substring label query");
        }
        let low = lbl_sub.to_ascii_lowercase();
        before_tree
            .elements
            .iter()
            .find(|e| e.label.to_ascii_lowercase().contains(&low))
    } else {
        before_tree
            .elements
            .iter()
            .find(|e| e.identifier == trimmed || e.label == trimmed)
    };
    let el = matched.ok_or_else(|| {
        anyhow::anyhow!(
            "no element matching selector '{}' in current session screen tree ({} elements); inspect tree_summary or pass explicit x,y coordinates",
            trimmed,
            before_tree.elements.len()
        )
    })?;
    let center = (el.x + el.width / 2.0, el.y + el.height / 2.0);
    Ok((
        trimmed.to_string(),
        el.role.clone(),
        if el.label.is_empty() {
            trimmed.to_string()
        } else {
            el.label.clone()
        },
        center,
    ))
}

pub(super) fn find_back_button(tree: &UiTreeSnapshot) -> Option<&UiElementNode> {
    const BACK_LABELS: &[&str] = &["back", "返回", "戻る", "zurück", "retour", "atrás"];
    tree.elements.iter().find(|el| {
        if !el.enabled || !matches!(el.role.as_str(), "Button" | "Link") {
            return false;
        }
        let lbl = el.label.trim().to_ascii_lowercase();
        let id = el.identifier.trim().to_ascii_lowercase();
        BACK_LABELS.iter().any(|k| lbl == *k) || id.contains("backbutton") || id == "back"
    })
}

pub(super) fn push_seen_logs(seen: &mut Vec<String>, new_lines: &[String]) {
    let mut existing: HashSet<String> = seen.iter().cloned().collect();
    for line in new_lines {
        if existing.insert(line.clone()) {
            seen.push(line.clone());
        }
    }
    if seen.len() > MAX_SEEN_OSLOG_LINES {
        let drop_n = seen.len() - MAX_SEEN_OSLOG_LINES;
        seen.drain(0..drop_n);
    }
}

/// Resolve the owner PID for an auto-leased interactive session (NEVER allows PID 0 / `--ttl-only`).
pub(crate) fn resolve_session_owner_pid(explicit: Option<u32>) -> Result<u32> {
    if let Some(pid) = explicit {
        if pid == 0 {
            bail!("--owner-pid must be a positive process ID (TTL-only simulator leases are refused for interactive sessions)");
        }
        return Ok(pid);
    }
    default_lease_owner_pid().ok_or_else(|| {
        anyhow::anyhow!(
            "cannot infer persistent parent process PID (ppid <= 1); pass --owner-pid <PID> or an explicit --udid <UUID>"
        )
    })
}

/// Verify and renew a session's owned lease in `dir` before touching the simulator. Fails closed
/// if the lease expired, its owner exited, or another owner took over the simulator.
pub(crate) fn verify_and_renew_owned_lease_in_dir(
    dir: &Path,
    record: &UxSessionRecord,
    now_secs: u64,
) -> Result<()> {
    if !record.owned_lease {
        return Ok(());
    }
    let caller = record.lease_caller()?;
    let _ = renew_lease_in_dir(
        dir,
        &record.udid,
        Some(record.lease_ttl_secs),
        &caller,
        now_secs,
    )
    .with_context(|| {
        format!(
            "refusing to drive simulator {} for UX session '{}': owned lease is no longer valid or was taken over",
            record.udid, record.session_id
        )
    })?;
    Ok(())
}

/// Identity-checked release of an owned simulator lease: NEVER releases or shuts down another
/// owner's lease. Returns `(shut_down, optional_warning)`.
pub(crate) fn release_owned_lease_for_record_with(
    host: &mut dyn SimHost,
    dir: &Path,
    record: &UxSessionRecord,
) -> (bool, Option<String>) {
    if !record.owned_lease || record.released_and_shut_down {
        return (record.released_and_shut_down, None);
    }
    let caller = match record.lease_caller() {
        Ok(c) => c,
        Err(err) => {
            return (
                false,
                Some(format!(
                    "cannot verify owned lease identity for {}: {err:#}; leaving simulator running",
                    record.udid
                )),
            );
        }
    };
    match release_lease_with(host, dir, &record.udid, true, &caller, now_epoch_secs()) {
        Ok(ReleaseOutcome {
            released: true,
            shut_down,
            kept_running_reason,
            ..
        }) => {
            let warn = if !shut_down {
                kept_running_reason
            } else {
                None
            };
            (shut_down, warn)
        }
        Ok(ReleaseOutcome {
            released: false,
            kept_running_reason,
            ..
        }) => (
            false,
            Some(kept_running_reason.unwrap_or_else(|| {
                format!(
                    "owned lease for {} was not released because it is no longer held by this session",
                    record.udid
                )
            })),
        ),
        Err(err) => (
            false,
            Some(format!(
                "failed to release/shut down owned simulator {}: {err:#}",
                record.udid
            )),
        ),
    }
}

fn expected_relocated_session_leaf(canon_session_dir: &Path) -> String {
    cow_namespace_leaf(&format!("session:{}", canon_session_dir.display()))
}

pub(super) fn cleanup_relocated_session_snapshot_store(canon_session_dir: &Path, candidate: &Path) {
    let cow_root = default_ux_cow_snapshots_root();
    cleanup_relocated_session_snapshot_store_with_cow_root(
        canon_session_dir,
        candidate,
        cow_root.as_deref(),
    );
}

pub(crate) fn cleanup_relocated_session_snapshot_store_with_cow_root(
    canon_session_dir: &Path,
    candidate: &Path,
    cow_root: Option<&Path>,
) {
    // Only remove THIS session's exact relocated leaf under `cow_root`; never delete
    // `cow_root`, another session's snapshot store, anything inside `canon_session_dir`, or any
    // symlink/arbitrary path from a tampered `session.json`.
    let Some(cow_root) = cow_root else {
        return;
    };
    if reject_symlink_components(cow_root, "CoW snapshot cache root").is_err()
        || reject_symlink_components(candidate, "session snapshot store").is_err()
    {
        return;
    }
    let Ok(canon_cow_root) = fs::canonicalize(cow_root) else {
        return;
    };
    let expected_relocated =
        canon_cow_root.join(expected_relocated_session_leaf(canon_session_dir));
    if candidate.starts_with(canon_session_dir) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(candidate) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return;
    }
    if let Ok(canon_cand) = fs::canonicalize(candidate)
        && canon_cand == expected_relocated
    {
        let _ = fs::remove_dir_all(&canon_cand);
    }
}

pub(super) fn resolve_session_snapshot_store(
    canon_session_dir: &Path,
    record: &UxSessionRecord,
) -> Result<PathBuf> {
    let cow_root = default_ux_cow_snapshots_root();
    resolve_session_snapshot_store_with_cow_root(canon_session_dir, record, cow_root.as_deref())
}

pub(crate) fn resolve_session_snapshot_store_with_cow_root(
    canon_session_dir: &Path,
    record: &UxSessionRecord,
    cow_root: Option<&Path>,
) -> Result<PathBuf> {
    let Some(ref persisted) = record.snapshot_store_dir else {
        return ensure_confined_subdir(canon_session_dir, "snapshots");
    };

    if !persisted.is_absolute()
        || persisted
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        bail!(
            "refusing invalid session snapshot store path '{}' (must be absolute with no '..')",
            persisted.display()
        );
    }
    reject_symlink_components(persisted, "session snapshot store")?;

    let expected_local = canon_session_dir.join("snapshots");
    if persisted == &expected_local {
        return ensure_confined_subdir(canon_session_dir, "snapshots");
    }

    let Some(cow_root) = cow_root else {
        bail!(
            "refusing relocated session snapshot store '{}': CoW snapshot cache root is unavailable (HOME unset)",
            persisted.display()
        );
    };
    reject_symlink_components(cow_root, "CoW snapshot cache root")?;

    let expected_leaf = expected_relocated_session_leaf(canon_session_dir);
    let expected_raw = cow_root.join(&expected_leaf);
    let expected_canon = fs::canonicalize(cow_root)
        .ok()
        .map(|canon_root| canon_root.join(&expected_leaf));
    let matches_expected =
        persisted == &expected_raw || expected_canon.as_deref() == Some(persisted.as_path());
    if !matches_expected {
        bail!(
            "refusing tampered session snapshot store '{}': expected '{}' or '{}'",
            persisted.display(),
            expected_local.display(),
            expected_canon.as_ref().unwrap_or(&expected_raw).display()
        );
    }

    // Only create directories AFTER verifying `persisted` matches this session's exact expected path.
    fs::create_dir_all(cow_root)
        .with_context(|| format!("creating CoW snapshot cache root {}", cow_root.display()))?;
    let canon_cow_root = fs::canonicalize(cow_root).with_context(|| {
        format!(
            "canonicalizing CoW snapshot cache root {}",
            cow_root.display()
        )
    })?;
    let expected_final = canon_cow_root.join(&expected_leaf);
    fs::create_dir_all(&expected_final).with_context(|| {
        format!(
            "creating session snapshot store {}",
            expected_final.display()
        )
    })?;
    reject_symlink_components(&expected_final, "session snapshot store")?;
    let canon_persisted = fs::canonicalize(&expected_final).with_context(|| {
        format!(
            "canonicalizing session snapshot store {}",
            expected_final.display()
        )
    })?;
    if canon_persisted != expected_final {
        bail!(
            "refusing session snapshot store '{}' whose canonical path '{}' does not match expected '{}'",
            persisted.display(),
            canon_persisted.display(),
            expected_final.display()
        );
    }
    Ok(canon_persisted)
}
