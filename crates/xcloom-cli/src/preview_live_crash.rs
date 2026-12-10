//! Host side of `.dev` crash capture for `xcloom preview --live`.
//!
//! A `crash_report` payload is validated ([`CrashReport::from_slice`]), classified
//! ([`classify_previous_session`]), scrubbed, attributed to the hot patch its frames ran in (by
//! image `LC_UUID`), symbolicated against the session's chain dylibs and the app executable, and
//! saved owner-only as `crashes/<crash_id>.json` and `crashes/<crash_id>.txt`.
//!
//! - A verdict that is not reported (a clean exit, the background, a reinstall, a kill this
//!   host asked for, ...) writes nothing, and a resend of a saved `crash_id` is ignored. Host
//!   kills come from the device kill ledger ([`xcloom_core::device_kill_ledger`]).
//! - Ring lines, `__crash_info` messages, the stdio tail and an exception's reason go through the
//!   repro scrubber before anything is written.
//! - The report is saved at once from what is on disk: a dSYM made earlier for the image's UUID
//!   in `<work_dir>/crash-dsyms/`, else the binary's symbol table (function names only). Frames
//!   nothing resolves stay unresolved with their image UUID.
//! - Work that takes seconds runs on background threads, never on the inbox poll
//!   ([`CrashFollowUp`]): `xcrun dsymutil` for images without a dSYM (line numbers need the
//!   object files the image was linked from), then a re-symbolication that rewrites the JSON and
//!   the text; and, with the device UDID known, the system's own crash report for the same crash,
//!   saved as `crashes/<crash_id>.system.ips`. Both add their keys through
//!   [`merge_crash_json`], which re-reads the JSON under a lock, so neither loses the other's.

use super::{
    confined_artifact_path, validate_artifact_id, write_new_private_file_0600,
    DevicePayloadDisposition, ReceivedDeviceArtifactEvent,
};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use xcloom_core::device_kill_ledger;
use xcloom_core::edge_tunnel::crash_report::SessionFacts;
use xcloom_core::edge_tunnel::crash_report::{CrashReport, CrashSource, Termination};
use xcloom_core::edge_tunnel::patch_chain::BaselineUuid;
use xcloom_pack::live_preview::crash_classify::{
    classify_previous_session, kill_lookup_since_ms, HostContext, HostKill, PreviousSession,
    Suspected,
};
use xcloom_pack::live_preview::session_ipc::LiveSessionPaths;
use xcloom_repro::{ScrubContext, REDACTED_PREFIX};
use xcloom_sym::{CrashReportHeader, DsymIndex};

/// Subdirectory of the artifacts directory crash reports are saved in.
pub(crate) const CRASHES_DIR: &str = "crashes";
/// Subdirectory of the work dir the dSYMs made for crash reports are kept in.
const DSYM_DIR: &str = "crash-dsyms";
/// `xcrun dsymutil` on one image; a debug app executable with many objects takes seconds.
const DSYMUTIL_TIMEOUT: Duration = Duration::from_secs(60);
/// Host and device clocks agree to within seconds; a system crash report captured this far
/// outside the crashed process's life still counts.
const SYSTEM_REPORT_SLACK_MS: u64 = 5_000;
/// Frames and ring lines in the `.txt` summary.
const TXT_FRAMES: usize = 12;
const TXT_RING_LINES: usize = 10;

/// What the host knows that helps read a crash report. The default knows nothing: the report is
/// saved, but no frame is attributed or symbolicated and no system report is looked for.
#[derive(Debug, Clone, Default)]
pub(crate) struct CrashContext {
    /// The direct-engine work dir: `hot-index.json` names the app executable, and dSYMs are
    /// kept in `crash-dsyms/`.
    pub(crate) work_dir: Option<PathBuf>,
    /// The session's patch chain (`<gen>.dylib`); defaults to the work dir's session chain.
    pub(crate) chain_dir: Option<PathBuf>,
    /// The device whose system crash reports are searched.
    pub(crate) device_udid: Option<String>,
    /// The app's bundle id; a system crash report must name it when it is known.
    pub(crate) bundle_id: Option<String>,
    /// Make missing dSYMs with `xcrun dsymutil` in the background for line numbers; when off,
    /// only dSYMs made earlier are used.
    pub(crate) make_dsyms: bool,
    /// The device kill ledger: a process this host terminated is not reported. `None` (or no
    /// `bundle_id`) knows of no kills.
    pub(crate) kill_ledger: Option<PathBuf>,
}

impl CrashContext {
    /// The kills of this app the ledger holds since `prev` launched.
    ///
    /// Commands that kill an app name the device as `devicectl list devices` resolved it (a
    /// hardware UDID, else an ECID or CoreDevice identifier, or what the user typed), while this
    /// session knows the `--device-udid` it was given. The device is compared only when both are
    /// identifiers of the same form (see [`device_kill_ledger::may_be_same_device`]); otherwise
    /// a kill of this bundle id on any device counts.
    fn host_context(&self, prev: &SessionFacts) -> HostContext {
        let (Some(ledger), Some(bundle_id)) = (&self.kill_ledger, &self.bundle_id) else {
            return HostContext::default();
        };
        let kills = device_kill_ledger::kills_for(
            ledger,
            bundle_id,
            self.device_udid.as_deref(),
            kill_lookup_since_ms(prev),
        );
        HostContext {
            kills: kills.into_iter().map(|at_ms| HostKill { at_ms }).collect(),
        }
    }

    fn chain_dir(&self) -> Option<PathBuf> {
        self.chain_dir.clone().or_else(|| {
            self.work_dir
                .as_deref()
                .map(|w| LiveSessionPaths::for_work_dir(w).chain_dir)
        })
    }
}

/// `crashed`, `foreground_termination` or `not_reported`: the verdict's name.
pub(crate) fn verdict_name(v: &PreviousSession) -> &'static str {
    match v {
        PreviousSession::Crashed => "crashed",
        PreviousSession::ForegroundTermination { .. } => "foreground_termination",
        PreviousSession::NotReported { .. } => "not_reported",
    }
}

/// What became of one `crash_report` payload.
pub(crate) enum CrashSave {
    /// Saved; the follow-ups still have to run.
    Saved(Box<ReceivedDeviceArtifactEvent>, Vec<CrashFollowUp>),
    /// A resend of a saved report, or a verdict that is not reported: nothing was written.
    Ignored,
    Rejected(String),
}

/// Validate, classify and save one `crash_report` payload, and start its follow-ups on
/// background threads.
pub(crate) fn persist_crash_report(
    artifacts_dir: &Path,
    seq: u64,
    raw: &[u8],
    ctx: &CrashContext,
) -> DevicePayloadDisposition {
    match save_crash_report(artifacts_dir, seq, raw, ctx) {
        CrashSave::Saved(event, follow_ups) => {
            for job in follow_ups {
                job.spawn();
            }
            DevicePayloadDisposition::Persisted(event)
        }
        CrashSave::Ignored => DevicePayloadDisposition::IgnoredAck,
        CrashSave::Rejected(error) => DevicePayloadDisposition::Rejected {
            seq,
            kind: "crash_report".to_string(),
            error,
        },
    }
}

/// [`persist_crash_report`] without starting the follow-ups.
pub(crate) fn save_crash_report(
    artifacts_dir: &Path,
    seq: u64,
    raw: &[u8],
    ctx: &CrashContext,
) -> CrashSave {
    let mut report = match CrashReport::from_slice(raw) {
        Ok(r) => r,
        Err(e) => return CrashSave::Rejected(e.to_string()),
    };
    let id = match validate_artifact_id(Some(report.crash_id.as_str()), "crash", seq) {
        Ok(id) => id,
        Err(e) => return CrashSave::Rejected(format!("{e:#}")),
    };
    if fs::symlink_metadata(artifacts_dir.join(CRASHES_DIR).join(format!("{id}.json"))).is_ok() {
        // The device resends until it sees the report stored; this host already has it.
        return CrashSave::Ignored;
    }
    let verdict = classify_previous_session(
        &report.previous_session,
        &report.current_session,
        report.termination.as_ref(),
        &ctx.host_context(&report.previous_session),
    );
    if !verdict.is_reported() {
        return CrashSave::Ignored;
    }
    let redacted_count = scrub_report(&mut report);
    match save_crash(
        artifacts_dir,
        seq,
        &id,
        report,
        verdict,
        redacted_count,
        ctx,
    ) {
        Ok(Some((event, follow_ups))) => CrashSave::Saved(Box::new(event), follow_ups),
        // Another ingest of the same report saved it first.
        Ok(None) => CrashSave::Ignored,
        Err(e) => CrashSave::Rejected(format!("{e:#}")),
    }
}

/// Everything symbolicating a saved report needs; the background dSYM job keeps a copy.
#[derive(Debug, Clone)]
pub(crate) struct Symbolizer {
    /// The scrubbed report.
    report: CrashReport,
    verdict: PreviousSession,
    /// Upper-case image UUID to patch generation.
    gens: BTreeMap<String, u64>,
    attribution: PatchAttribution,
    /// The binaries this host has for the images holding a frame, by UUID.
    binaries: BTreeMap<String, PathBuf>,
    /// `<work_dir>/crash-dsyms`, when there is a work dir.
    dsym_dir: Option<PathBuf>,
}

/// A symbolicated stack and what is derived from it.
struct Symbolicated {
    frames: Vec<CrashFrame>,
    line_info: &'static str,
    top_frame: Option<String>,
    summary: String,
    txt: String,
}

impl Symbolizer {
    fn new(report: CrashReport, verdict: PreviousSession, ctx: &CrashContext) -> Self {
        let chain = ctx
            .chain_dir()
            .map(|d| chain_patch_binaries(&d))
            .unwrap_or_default();
        let gens: BTreeMap<String, u64> = chain.iter().map(|(u, (g, _))| (u.clone(), *g)).collect();
        let attribution = attribute_patches(&report, &gens);
        let mut all: BTreeMap<String, PathBuf> =
            chain.into_iter().map(|(u, (_, p))| (u, p)).collect();
        if let Some(work) = &ctx.work_dir {
            all.extend(app_binaries(work));
        }
        let wanted: BTreeSet<String> = stack_addresses(&report)
            .iter()
            .filter_map(|&a| report.image_for(a))
            .map(|i| i.uuid.as_str().to_string())
            .collect();
        all.retain(|uuid, _| wanted.contains(uuid));
        Self {
            report,
            verdict,
            gens,
            attribution,
            binaries: all,
            dsym_dir: ctx.work_dir.as_ref().map(|w| w.join(DSYM_DIR)),
        }
    }

    fn cached_dsym(&self, uuid: &str) -> Option<PathBuf> {
        let dir = self.dsym_dir.as_deref()?;
        dwarf_file_for(&dir.join(format!("{uuid}.dSYM")), uuid)
    }

    /// The file to read each image's symbols from now: its cached dSYM, else the binary.
    pub(crate) fn symbol_files(&self) -> Vec<(String, PathBuf)> {
        self.binaries
            .iter()
            .map(|(uuid, bin)| {
                let file = self.cached_dsym(uuid).unwrap_or_else(|| bin.clone());
                (uuid.clone(), file)
            })
            .collect()
    }

    /// Images that have no dSYM yet (none when there is no work dir to keep one in).
    pub(crate) fn missing_dsyms(&self) -> Vec<(String, PathBuf)> {
        if self.dsym_dir.is_none() {
            return Vec::new();
        }
        self.binaries
            .iter()
            .filter(|(uuid, _)| self.cached_dsym(uuid).is_none())
            .map(|(u, b)| (u.clone(), b.clone()))
            .collect()
    }

    fn symbolicate(&self) -> Symbolicated {
        let index = DsymIndex::from_uuid_paths(self.symbol_files());
        let frames = symbolicate_frames(&self.report, &index, &self.gens);
        let line_info = line_info(&frames);
        let top_frame = frames
            .first()
            .filter(|f| f.function.is_some())
            .map(CrashFrame::display);
        let summary = crash_summary(
            &self.report,
            &self.verdict,
            top_frame.as_deref(),
            self.attribution.top_frame_patch_gen,
        );
        let txt = render_crash_txt(
            &self.report,
            &self.verdict,
            &frames,
            line_info,
            &self.attribution,
        );
        Symbolicated {
            frames,
            line_info,
            top_frame,
            summary,
            txt,
        }
    }
}

/// Write the report from what is on disk now, and list the follow-ups that may improve it.
fn save_crash(
    artifacts_dir: &Path,
    seq: u64,
    id: &str,
    report: CrashReport,
    verdict: PreviousSession,
    redacted_count: usize,
    ctx: &CrashContext,
) -> Result<Option<(ReceivedDeviceArtifactEvent, Vec<CrashFollowUp>)>> {
    let symbolizer = Symbolizer::new(report, verdict, ctx);
    let now = symbolizer.symbolicate();
    let report = &symbolizer.report;
    let verdict = &symbolizer.verdict;
    let attribution = &symbolizer.attribution;
    let applied_gen = report.previous_session.applied_gen;

    let json_path = confined_artifact_path(artifacts_dir, CRASHES_DIR, &format!("{id}.json"))?;
    let txt_path = confined_artifact_path(artifacts_dir, CRASHES_DIR, &format!("{id}.txt"))?;
    let doc = json!({
        "kind": "crash_report",
        "crash_id": id,
        "tunnel_seq": seq,
        "saved_at_ms": now_ms(),
        "verdict": verdict,
        "source": report.source,
        "summary": now.summary,
        "applied_gen": applied_gen,
        "top_frame": now.top_frame,
        "top_frame_patch_gen": attribution.top_frame_patch_gen,
        "patch_gens_in_stack": attribution.patch_gens_in_stack,
        "line_info": now.line_info,
        "frames": now.frames,
        "redacted_count": redacted_count,
        "txt_path": txt_path,
        "report": report,
    });
    let mut created = Vec::new();
    if let Err(err) =
        write_new_private_file_0600(&json_path, &serde_json::to_vec_pretty(&doc)?, &mut created)
    {
        if created.is_empty()
            && err
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
        {
            return Ok(None);
        }
        for p in &created {
            let _ = fs::remove_file(p);
        }
        return Err(err);
    }
    if let Err(err) = crate::preview_cli::write_private_file_0600(&txt_path, now.txt.as_bytes()) {
        // Without the JSON the device's resend is saved again.
        let _ = fs::remove_file(&json_path);
        return Err(err);
    }

    let mut follow_ups = Vec::new();
    let missing = symbolizer.missing_dsyms();
    if ctx.make_dsyms && !missing.is_empty() {
        follow_ups.push(CrashFollowUp::Dsyms(Box::new(DsymUpgradeJob {
            symbolizer: symbolizer.clone(),
            missing,
            json_path: json_path.clone(),
            txt_path: txt_path.clone(),
        })));
    }
    if let Some(udid) = ctx.device_udid.clone() {
        follow_ups.push(CrashFollowUp::SystemReport(SystemReportJob {
            udid,
            bundle_id: ctx.bundle_id.clone(),
            window_ms: (
                report
                    .previous_session
                    .launched_at_ms
                    .saturating_sub(SYSTEM_REPORT_SLACK_MS),
                report
                    .current_session
                    .launched_at_ms
                    .saturating_add(SYSTEM_REPORT_SLACK_MS),
            ),
            crashes_dir: json_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default(),
            crash_id: id.to_string(),
            json_path: json_path.clone(),
            symbol_files: symbolizer.symbol_files(),
        }));
    }

    let event = ReceivedDeviceArtifactEvent::Crash {
        seq,
        crash_id: id.to_string(),
        verdict: verdict.clone(),
        source: report.source,
        json_path,
        txt_path,
        top_frame: now.top_frame,
        top_frame_patch_gen: attribution.top_frame_patch_gen,
        patch_gens_in_stack: attribution.patch_gens_in_stack.clone(),
        applied_gen,
        summary: now.summary,
    };
    Ok(Some((event, follow_ups)))
}

/// Work on a saved report that takes seconds, run on its own thread so the inbox poll never
/// waits for it.
pub(crate) enum CrashFollowUp {
    /// Make the missing dSYMs, then re-symbolicate and rewrite the JSON and text.
    Dsyms(Box<DsymUpgradeJob>),
    /// Pull the device's system crash report for this crash.
    SystemReport(SystemReportJob),
}

impl CrashFollowUp {
    fn spawn(self) {
        let name = match &self {
            Self::Dsyms(_) => "xcloom-crash-dsymutil",
            Self::SystemReport(_) => "xcloom-crash-system-report",
        };
        let spawned = std::thread::Builder::new()
            .name(name.into())
            .spawn(move || self.run());
        if let Err(e) = spawned {
            eprintln!("xcloom preview --live: cannot start {name}: {e}");
        }
    }

    /// Run on this thread (the spawned thread, or a test).
    pub(crate) fn run(self) {
        let (json_path, result) = match self {
            Self::Dsyms(job) => (job.json_path.clone(), job.run()),
            Self::SystemReport(job) => (job.json_path.clone(), job.run()),
        };
        if let Err(e) = result {
            eprintln!(
                "xcloom preview --live: cannot update {}: {e:#}",
                json_path.display()
            );
        }
    }
}

/// Make the dSYMs a saved report lacked, then symbolicate it again.
pub(crate) struct DsymUpgradeJob {
    symbolizer: Symbolizer,
    missing: Vec<(String, PathBuf)>,
    json_path: PathBuf,
    txt_path: PathBuf,
}

impl DsymUpgradeJob {
    fn run(self) -> Result<()> {
        let Some(dir) = self.symbolizer.dsym_dir.as_deref() else {
            return Ok(());
        };
        let failed: Vec<&str> = self
            .missing
            .iter()
            .filter(|(uuid, bin)| ensure_dsym(dir, uuid, bin).is_none())
            .map(|(uuid, _)| uuid.as_str())
            .collect();
        let mut fields = Map::new();
        if !failed.is_empty() {
            fields.insert(
                "symbolication_error".into(),
                json!(format!(
                    "xcrun dsymutil made no dSYM for {}",
                    failed.join(", ")
                )),
            );
        }
        if failed.len() == self.missing.len() {
            return merge_crash_json(&self.json_path, fields, None);
        }
        let s = self.symbolizer.symbolicate();
        fields.insert("frames".into(), serde_json::to_value(&s.frames)?);
        fields.insert("line_info".into(), json!(s.line_info));
        fields.insert("top_frame".into(), json!(s.top_frame));
        fields.insert("summary".into(), json!(s.summary));
        fields.insert("symbolication_upgraded_at_ms".into(), json!(now_ms()));
        merge_crash_json(&self.json_path, fields, Some((&self.txt_path, &s.txt)))
    }
}

/// Merge `fields` into `<crash_id>.json`, and replace the `.txt` with `txt` when given. The one
/// way the background jobs change a saved report: under an exclusive lock on
/// `<crash_id>.json.lock` it re-reads the current JSON, sets only these keys, and replaces the
/// files atomically, so jobs finishing in any order keep each other's keys.
pub(crate) fn merge_crash_json(
    json_path: &Path,
    fields: Map<String, Value>,
    txt: Option<(&Path, &str)>,
) -> Result<()> {
    let lock_name = format!(
        "{}.lock",
        json_path
            .file_name()
            .and_then(|n| n.to_str())
            .context("crash report path has no file name")?
    );
    let _lock = super::events::lock_exclusive(&json_path.with_file_name(lock_name))?;
    let raw = fs::read(json_path).with_context(|| format!("reading {}", json_path.display()))?;
    let mut doc: Value =
        serde_json::from_slice(&raw).with_context(|| format!("parsing {}", json_path.display()))?;
    let obj = doc
        .as_object_mut()
        .with_context(|| format!("{} is not a JSON object", json_path.display()))?;
    obj.extend(fields);
    if let Some((txt_path, text)) = txt {
        xcloom_core::fs_safe::write_private_bytes_atomic(
            txt_path,
            text.as_bytes(),
            "crash report file",
        )?;
    }
    xcloom_core::fs_safe::write_private_bytes_atomic(
        json_path,
        &serde_json::to_vec_pretty(&doc)?,
        "crash report file",
    )
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Scrub the report's free text (ring lines, `__crash_info` messages, the stdio tail, an
/// exception's reason) with one scrub context, so one secret maps to one token. Returns how
/// many values were redacted.
pub(crate) fn scrub_report(report: &mut CrashReport) -> usize {
    let ctx = ScrubContext::new_random();
    let mut count = 0usize;
    let mut scrub = |s: &mut String| {
        let before = s.matches(REDACTED_PREFIX).count();
        let out = ctx.scrub_string_or_url_value(s);
        count += out.matches(REDACTED_PREFIX).count().saturating_sub(before);
        *s = out;
    };
    if let Some(ring) = report.ring.as_mut() {
        for r in &mut ring.records {
            scrub(&mut r.text);
        }
    }
    for m in &mut report.crash_info_messages {
        scrub(m);
    }
    if let Some(t) = report.stdio_tail.as_mut() {
        scrub(t);
    }
    match report.termination.as_mut() {
        Some(Termination::Exception { name, reason, .. }) => {
            scrub(name);
            scrub(reason);
        }
        Some(Termination::Metrickit {
            termination_reason: Some(reason),
            ..
        }) => {
            scrub(reason);
        }
        _ => {}
    }
    count
}

/// The crashing thread's addresses, innermost first: `pc` when the registers were recorded
/// (unless the frames already start with it), then the frames.
fn stack_addresses(report: &CrashReport) -> Vec<u64> {
    let mut out = Vec::with_capacity(report.frames.len() + 1);
    if let Some(r) = &report.registers {
        out.push(r.pc);
    }
    for (i, &a) in report.frames.iter().enumerate() {
        if i == 0 && out.first() == Some(&a) {
            continue;
        }
        out.push(a);
    }
    out
}

/// Which hot patches the crashing thread was in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub(crate) struct PatchAttribution {
    /// The generation of the patch holding the innermost frame.
    pub(crate) top_frame_patch_gen: Option<u64>,
    /// Every generation holding a frame, ascending.
    pub(crate) patch_gens_in_stack: Vec<u64>,
}

/// Attribute the stack to patch generations by image UUID (`gens_by_uuid`: upper-case UUID to
/// generation).
pub(crate) fn attribute_patches(
    report: &CrashReport,
    gens_by_uuid: &BTreeMap<String, u64>,
) -> PatchAttribution {
    let gen_of = |addr: u64| {
        report
            .image_for(addr)
            .and_then(|i| gens_by_uuid.get(i.uuid.as_str()).copied())
    };
    let stack = stack_addresses(report);
    let in_stack: BTreeSet<u64> = stack.iter().filter_map(|&a| gen_of(a)).collect();
    PatchAttribution {
        top_frame_patch_gen: stack.first().and_then(|&a| gen_of(a)),
        patch_gens_in_stack: in_stack.into_iter().collect(),
    }
}

/// Every `LC_UUID` of `path`, upper case.
fn macho_uuids(path: &Path) -> Vec<String> {
    xcloom_core::macho::parse_macho_uuids(path)
        .map(|set| {
            set.into_iter()
                .filter_map(|u| BaselineUuid::parse(&u.uuid).ok())
                .map(|u| u.as_str().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The chain's patch dylibs by UUID: `<gen>.dylib` in `chain_dir`.
fn chain_patch_binaries(chain_dir: &Path) -> BTreeMap<String, (u64, PathBuf)> {
    let mut out = BTreeMap::new();
    let Ok(rd) = fs::read_dir(chain_dir) else {
        return out;
    };
    for path in rd.flatten().map(|e| e.path()) {
        if path.extension().is_none_or(|e| e != "dylib") {
            continue;
        }
        let Some(generation) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        for uuid in macho_uuids(&path) {
            out.insert(uuid, (generation, path.clone()));
        }
    }
    out
}

/// The app launch executable and active code image `hot-index.json` names, indexed by UUID.
fn app_binaries(work_dir: &Path) -> BTreeMap<String, PathBuf> {
    let Ok(bins) = crate::preview_live::hot_index_app_binaries(work_dir) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for bin in bins {
        for uuid in macho_uuids(&bin) {
            out.insert(uuid, bin.clone());
        }
    }
    out
}

/// The DWARF file of `<dir>/<uuid>.dSYM`, made with `xcrun dsymutil` (in its own process
/// group, killed after [`DSYMUTIL_TIMEOUT`]) when there is none yet. Runs on a background
/// thread only. `None` when `dsymutil` is missing, fails, times out, or makes a dSYM for another
/// UUID. Two jobs making the same dSYM each work in their own temporary folder; the second
/// rename finds the first one's dSYM in place and keeps it.
fn ensure_dsym(dir: &Path, uuid: &str, binary: &Path) -> Option<PathBuf> {
    let dsym = dir.join(format!("{uuid}.dSYM"));
    if let Some(dwarf) = dwarf_file_for(&dsym, uuid) {
        return Some(dwarf);
    }
    fs::create_dir_all(dir).ok()?;
    let work = tempfile::Builder::new()
        .prefix(&format!(".{uuid}.dSYM.tmp-"))
        .tempdir_in(dir)
        .ok()?;
    let made_path = work.path().join(format!("{uuid}.dSYM"));
    let mut cmd = std::process::Command::new("xcrun");
    cmd.arg("dsymutil").arg(binary).arg("-o").arg(&made_path);
    let made = xcloom_core::process_guard::output_within(
        cmd,
        DSYMUTIL_TIMEOUT,
        true,
        "xcrun dsymutil for a crash report",
    )
    .is_ok_and(|o| o.status.success())
        && dwarf_file_for(&made_path, uuid).is_some();
    if !made {
        return None;
    }
    // Fails when another job put a dSYM there first; either way one is in place.
    let _ = fs::rename(&made_path, &dsym);
    dwarf_file_for(&dsym, uuid)
}

/// The Mach-O in `<dsym>/Contents/Resources/DWARF` that carries `uuid`.
fn dwarf_file_for(dsym: &Path, uuid: &str) -> Option<PathBuf> {
    fs::read_dir(dsym.join("Contents/Resources/DWARF"))
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.is_file() && macho_uuids(p).iter().any(|u| u == uuid))
}

/// One frame of the crashing thread as saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CrashFrame {
    pub(crate) index: usize,
    pub(crate) address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) image_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) image_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) patch_gen: Option<u64>,
    /// Absent when nothing resolved the address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) function: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) line: Option<u32>,
}

impl CrashFrame {
    /// `Card.body.getter (Card.swift:42)`, or the address and where it lies when unresolved.
    pub(crate) fn display(&self) -> String {
        match (&self.function, &self.file, self.line) {
            (Some(f), Some(file), Some(line)) => {
                let name = Path::new(file)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(file);
                format!("{f} ({name}:{line})")
            }
            (Some(f), _, _) => f.clone(),
            (None, _, _) => match (&self.image_uuid, self.image_offset) {
                (Some(u), Some(off)) => format!("{} ({u} + 0x{off:x})", self.address),
                _ => format!("{} (no listed image)", self.address),
            },
        }
    }
}

/// The image offset to look `frame` up at. With recorded registers (a signal) the innermost
/// frame is the faulting instruction and is looked up as is. Every other frame, and every frame
/// of a report without registers (an uncaught exception, MetricKit), is a return address,
/// looked up one byte earlier so the call, not the instruction after it, is named.
pub(crate) fn lookup_offset(frame: usize, has_registers: bool, offset: u64) -> u64 {
    if frame == 0 && has_registers {
        offset
    } else {
        offset.saturating_sub(1)
    }
}

/// Symbolicate the stack (see [`lookup_offset`]).
fn symbolicate_frames(
    report: &CrashReport,
    index: &DsymIndex,
    gens_by_uuid: &BTreeMap<String, u64>,
) -> Vec<CrashFrame> {
    stack_addresses(report)
        .into_iter()
        .enumerate()
        .map(|(i, addr)| {
            let image = report.image_for(addr);
            let offset = image.map(|im| addr - im.load_addr);
            let loc = image.zip(offset).and_then(|(im, off)| {
                let lookup = lookup_offset(i, report.registers.is_some(), off);
                index
                    .symbolicate_uuid_offset(im.uuid.as_str(), lookup)
                    .filter(|l| l.resolved)
            });
            CrashFrame {
                index: i,
                address: format!("0x{addr:x}"),
                image_uuid: image.map(|im| im.uuid.as_str().to_string()),
                image_offset: offset,
                patch_gen: image.and_then(|im| gens_by_uuid.get(im.uuid.as_str()).copied()),
                function: loc.as_ref().map(|l| l.symbol.clone()),
                file: loc.as_ref().and_then(|l| l.file.clone()),
                line: loc.as_ref().and_then(|l| l.line),
            }
        })
        .collect()
}

/// `available` when a frame has a source line, `function_only` when frames resolved only to
/// functions, `unavailable` when nothing resolved.
pub(crate) fn line_info(frames: &[CrashFrame]) -> &'static str {
    if frames.iter().any(|f| f.line.is_some()) {
        "available"
    } else if frames.iter().any(|f| f.function.is_some()) {
        "function_only"
    } else {
        "unavailable"
    }
}

/// The device's (Darwin) signal name, `signal 31` when the table has none.
fn signal_name(sig: i32) -> String {
    match xcloom_core::process_guard::unix_signal_name(sig) {
        "UNKNOWN_SIGNAL" => format!("signal {sig}"),
        name => name.to_string(),
    }
}

fn one_line(s: &str, max_chars: usize) -> String {
    let joined = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.chars().count() > max_chars {
        let cut: String = joined.chars().take(max_chars).collect();
        format!("{cut}...")
    } else {
        joined
    }
}

/// How the process ended: `crash (SIGSEGV)`, `crash (uncaught NSRangeException: ...)`,
/// `foreground termination (suspected hang)`.
fn describe_end(report: &CrashReport, verdict: &PreviousSession) -> String {
    match (&report.termination, verdict) {
        (Some(Termination::Signal { signal, .. }), _) => {
            format!("crash ({})", signal_name(*signal))
        }
        (Some(Termination::Exception { name, reason, .. }), _) => {
            format!("crash (uncaught {name}: {})", one_line(reason, 160))
        }
        (
            Some(Termination::Metrickit {
                signal,
                termination_reason,
                ..
            }),
            _,
        ) => {
            let what = match (signal, termination_reason) {
                (Some(s), _) => signal_name(*s),
                (None, Some(r)) => one_line(r, 160),
                (None, None) => "no signal recorded".to_string(),
            };
            format!("crash (MetricKit: {what})")
        }
        (
            None,
            PreviousSession::ForegroundTermination {
                suspected,
                during_launch,
                ..
            },
        ) => {
            let why = match suspected {
                Suspected::Hang => "suspected hang",
                Suspected::Memory => "suspected memory limit",
                Suspected::Unknown => "cause unknown",
            };
            let when = if *during_launch { " during launch" } else { "" };
            format!("foreground termination{when} ({why})")
        }
        (None, _) => "crash".to_string(),
    }
}

/// One line for the event, the terminal and `events.jsonl`.
fn crash_summary(
    report: &CrashReport,
    verdict: &PreviousSession,
    top_frame: Option<&str>,
    top_gen: Option<u64>,
) -> String {
    let mut s = describe_end(report, verdict);
    match (top_gen, top_frame) {
        (Some(g), Some(f)) => s += &format!(" in patch {g} at {f}"),
        (Some(g), None) => s += &format!(" in patch {g}"),
        (None, Some(f)) => s += &format!(" at {f}"),
        (None, None) => {}
    }
    if report.rolled_back {
        s += "; the app dropped its hot patches after repeated launch crashes";
    }
    s
}

fn render_crash_txt(
    report: &CrashReport,
    verdict: &PreviousSession,
    frames: &[CrashFrame],
    line_info: &str,
    attribution: &PatchAttribution,
) -> String {
    let mut out = format!(
        "crash {} ({})\n",
        report.crash_id,
        match report.source {
            CrashSource::Recorder => "recorder",
            CrashSource::Metrickit => "metrickit",
        }
    );
    out += &format!("verdict     : {}\n", verdict_name(verdict));
    out += &format!("ended       : {}\n", describe_end(report, verdict));
    for m in &report.crash_info_messages {
        out += &format!("crash info  : {}\n", one_line(m, 400));
    }
    let in_stack = if attribution.patch_gens_in_stack.is_empty() {
        "none".to_string()
    } else {
        attribution
            .patch_gens_in_stack
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    out += &format!(
        "applied gen : {} (patches in stack: {in_stack})\n",
        report.previous_session.applied_gen
    );
    out += &format!("line info   : {line_info}\n");
    if report.truncated {
        out += "truncated   : the device cut this report short\n";
    }
    if !frames.is_empty() {
        out += "\nframes:\n";
        for f in frames.iter().take(TXT_FRAMES) {
            let patch = f
                .patch_gen
                .map(|g| format!("  [patch {g}]"))
                .unwrap_or_default();
            out += &format!("  {:>2}  {}{patch}\n", f.index, f.display());
        }
        if frames.len() > TXT_FRAMES {
            out += &format!("  ... {} more in the .json\n", frames.len() - TXT_FRAMES);
        }
    }
    if let Some(ring) = report.ring.as_ref().filter(|r| !r.records.is_empty()) {
        out += "\nlast ring lines:\n";
        let start = ring.records.len().saturating_sub(TXT_RING_LINES);
        for r in &ring.records[start..] {
            let src = serde_json::to_value(r.src)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            out += &format!("  {} {src}: {}\n", r.t_ms, one_line(&r.text, 300));
        }
    }
    out
}

/// The system crash report captured in `window_ms` (unix ms, both ends inclusive) for
/// `bundle_id` (any app when `None`): the newest one, by the report's own capture time. Reports
/// without a capture time are skipped (a copied file's mtime says nothing about the crash).
pub(crate) fn pick_system_report(
    headers: &[CrashReportHeader],
    bundle_id: Option<&str>,
    window_ms: (u64, u64),
) -> Option<usize> {
    headers
        .iter()
        .enumerate()
        .filter(|(_, h)| bundle_id.is_none_or(|b| h.bundle_id.as_deref() == Some(b)))
        .filter_map(|(i, h)| h.captured_unix().map(|s| (i, s.saturating_mul(1000))))
        // Capture times are whole seconds: the second may start before the window does.
        .filter(|&(_, t)| t.saturating_add(999) >= window_ms.0 && t <= window_ms.1)
        .max_by_key(|&(_, t)| t)
        .map(|(i, _)| i)
}

/// Pull the device's system crash reports and attach the one for this crash.
pub(crate) struct SystemReportJob {
    udid: String,
    bundle_id: Option<String>,
    window_ms: (u64, u64),
    crashes_dir: PathBuf,
    crash_id: String,
    json_path: PathBuf,
    symbol_files: Vec<(String, PathBuf)>,
}

impl SystemReportJob {
    /// Add `system_report`, or `system_report_error` when it could not be found.
    fn run(self) -> Result<()> {
        let mut fields = Map::new();
        match self.fetch() {
            Ok(v) => fields.insert("system_report".into(), v),
            Err(e) => fields.insert("system_report_error".into(), json!(format!("{e:#}"))),
        };
        merge_crash_json(&self.json_path, fields, None)
    }

    fn fetch(&self) -> Result<Value> {
        let tmp = tempfile::Builder::new()
            .prefix(".device-crashes-")
            .tempdir_in(&self.crashes_dir)
            .context("making a folder for the device's crash reports")?;
        let pulled = xcloom_sim::device_pull_crashes(&self.udid, tmp.path())
            .context("copying crash reports from the device")?;
        let mut found: Vec<(CrashReportHeader, String)> = Vec::new();
        for p in pulled {
            let Ok((raw, size)) =
                xcloom_sym::read_crash_file_bounded(&p, xcloom_sym::DEFAULT_CRASH_READ_CAP_BYTES)
            else {
                continue;
            };
            if let Some(h) = xcloom_sym::extract_crash_header(&raw, &p, size, 0) {
                found.push((h, raw));
            }
        }
        let headers: Vec<CrashReportHeader> = found.iter().map(|(h, _)| h.clone()).collect();
        let Some(i) = pick_system_report(&headers, self.bundle_id.as_deref(), self.window_ms)
        else {
            bail!(
                "none of the {} crash reports on device {} is for {} between unix ms {} and {}",
                headers.len(),
                self.udid,
                self.bundle_id.as_deref().unwrap_or("this app"),
                self.window_ms.0,
                self.window_ms.1
            );
        };
        let (header, raw) = &found[i];
        let dst = confined_artifact_path(
            self.crashes_dir.parent().unwrap_or(&self.crashes_dir),
            CRASHES_DIR,
            &format!("{}.system.ips", self.crash_id),
        )?;
        crate::preview_cli::write_private_file_0600(&dst, raw.as_bytes())?;
        let index = DsymIndex::from_uuid_paths(self.symbol_files.clone());
        let summary = xcloom_sym::analyze_crash_report(raw, Some(&index), None)
            .ok()
            .map(|r| xcloom_sym::render_crash_summary_one_liner(&r));
        Ok(json!({
            "path": dst,
            "captured_at": header.timestamp,
            "exception_type": header.exception_type,
            "exception_signal": header.exception_signal,
            "termination_reason": header.termination_reason,
            "summary": summary,
        }))
    }
}

#[cfg(test)]
#[path = "preview_live_crash_tests.rs"]
mod tests;
