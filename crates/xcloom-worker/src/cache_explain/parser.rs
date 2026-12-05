use super::types::{ParsedLog, Roots, TaskBlock, TimingRow};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

const SINGLE_WORD_TASKS: &[&str] = &[
    "Ld",
    "Copy",
    "Touch",
    "Libtool",
    "Strip",
    "Lipo",
    "Validate",
    "Ditto",
    "Preprocess",
    "Analyze",
];
const NON_TASK_PREFIXES: &[&str] = &[
    "Build ",
    "Prepare ",
    "Resolve ",
    "Command ",
    "Cache ",
    "Writing ",
    "User ",
    "Showing ",
    "Computing ",
    "Fetching ",
    "Cloning ",
    "Resolved ",
    "Creating ",
    "Updating ",
    "Note ",
    "Run ",
    "Testing ",
];

fn is_task_header(line: &str) -> Option<&str> {
    let first = line.split(' ').next()?;
    if line.len() == first.len() || !first.starts_with(|c: char| c.is_ascii_uppercase()) {
        return None;
    }
    if NON_TASK_PREFIXES.iter().any(|p| line.starts_with(p)) || first.ends_with(':') {
        return None;
    }
    let humps = first.chars().filter(|c| c.is_ascii_uppercase()).count();
    let camel = first.chars().all(|c| c.is_ascii_alphanumeric()) && humps >= 2;
    (camel || SINGLE_WORD_TASKS.contains(&first)).then_some(first)
}

fn split_target_suffix(header: &str) -> (String, Option<String>, Option<String>) {
    if let Some(idx) = header.rfind(" (in target '") {
        let tail = &header[idx + " (in target '".len()..];
        if let Some((target, rest)) = tail.split_once("' from project '") {
            let project = rest.trim_end_matches(')').trim_end_matches('\'');
            return (
                header[..idx].to_string(),
                Some(target.to_string()),
                Some(project.to_string()),
            );
        }
    }
    (header.to_string(), None, None)
}

/// Cache key printed by a remark: `llvmcas://<hex>` (builtin CAS) or `0~<base64url>` (plugin CAS).
fn extract_key(line: &str) -> Option<String> {
    if let Some(i) = line.find("llvmcas://") {
        let id: String = line[i..]
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != ')')
            .collect();
        return (id.len() > "llvmcas://".len()).then_some(id);
    }
    let i = line.find(" 0~")? + 1;
    let id: String = line[i..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '~' | '-' | '_' | '=' | '+' | '/'))
        .collect();
    (id.len() > 8).then_some(id)
}

/// Parse a full `xcodebuild` log. Blocks are separated by blank lines; within a block the
/// `Cache hit` / `Cache miss` line may precede or follow the task header (concurrent output).
pub fn parse_xcodebuild_log(text: &str) -> ParsedLog {
    let mut out = ParsedLog::default();
    let mut block: Vec<&str> = Vec::new();
    let mut in_timing = false;
    // Output of concurrent tasks interleaves: a block can start with the `Cache hit/miss` line of
    // an earlier task. The remark notes of a block are authoritative for its own task; a leading
    // outcome line that its block's task does not need goes to the latest unresolved earlier task.
    let flush = |block: &mut Vec<&str>, out: &mut ParsedLog| {
        let mut cur: Option<TaskBlock> = None;
        let mut leading: Vec<bool> = Vec::new();
        let mut from_note: Option<bool> = None;
        let mut trailing: Vec<bool> = Vec::new();
        let attach_orphan = |orphan: bool, out: &mut ParsedLog| {
            if let Some(prev) = out
                .tasks
                .iter_mut()
                .rev()
                .take(64)
                .find(|p| p.cache_hit.is_none() && p.awaits_outcome())
            {
                prev.cache_hit = Some(orphan);
            }
        };
        let finish = |t: Option<TaskBlock>,
                      note: Option<bool>,
                      mut trail: Vec<bool>,
                      leading: &mut Vec<bool>,
                      out: &mut ParsedLog| {
            let Some(mut t) = t else { return };
            // Only genuine cacheable compile/module tasks (or blocks with an explicit cache
            // remark note) can receive a cache hit/miss outcome. Cache-machinery blocks
            // (`SwiftCachingUpload`, `ClangCachingPruneData`, ...) and non-cacheable tasks
            // (`WriteAuxiliaryFile`, `Ld`, `MkDir`, ...) never absorb interleaved outcomes.
            if !t.is_cache_machinery() && (note.is_some() || t.awaits_outcome()) {
                if let Some(n) = note {
                    t.cache_hit = Some(n);
                    // Drop at most one matching `Cache hit`/`Cache miss` echo belonging to `t`;
                    // any remaining lines belong to earlier unresolved concurrent tasks.
                    if let Some(pos) = trail.iter().position(|&v| v == n) {
                        trail.remove(pos);
                    } else if let Some(pos) = leading.iter().position(|&v| v == n) {
                        leading.remove(pos);
                    }
                } else if !trail.is_empty() {
                    t.cache_hit = Some(trail.remove(0));
                } else if !leading.is_empty() {
                    t.cache_hit = Some(leading.remove(0));
                }
            }
            for orphan in leading.drain(..) {
                attach_orphan(orphan, out);
            }
            for orphan in trail {
                attach_orphan(orphan, out);
            }
            out.tasks.push(t);
        };
        let parse_cache_note = |line: &str| -> (Option<String>, Option<bool>) {
            let l = line.to_ascii_lowercase();
            let key =
                if l.contains("for key") || l.contains("cache hit:") || l.contains("cache miss:") {
                    extract_key(line)
                } else {
                    None
                };
            let hit = if l.contains("cache found for key")
                || l.contains("replay cache hit")
                || l.contains("replayed cache hit")
            {
                Some(true)
            } else if l.contains("cache miss") {
                Some(false)
            } else {
                None
            };
            (key, hit)
        };
        for &line in block.iter() {
            if !line.starts_with(' ')
                && let Some(kind) = is_task_header(line)
            {
                finish(
                    cur.take(),
                    from_note.take(),
                    std::mem::take(&mut trailing),
                    &mut leading,
                    out,
                );
                let (subject, target, project) = split_target_suffix(line);
                cur = Some(TaskBlock {
                    kind: kind.to_string(),
                    subject,
                    target,
                    project,
                    cache_hit: None,
                    key: None,
                });
                continue;
            }
            let outcome = match line {
                "Cache hit" => Some(true),
                "Cache miss" => Some(false),
                _ => None,
            };
            match (outcome, cur.as_mut()) {
                (Some(o), Some(_)) => trailing.push(o),
                (Some(o), None) => leading.push(o),
                // The cache machinery's own query/materializer tasks repeat the remarks of the
                // compile task they serve; only the compile task carries the outcome.
                (None, Some(t)) if line.starts_with("note: ") && !t.is_cache_machinery() => {
                    let (k, hit) = parse_cache_note(line);
                    if k.is_some() && t.key.is_none() {
                        t.key = k;
                    }
                    if hit.is_some() {
                        from_note = hit;
                    }
                }
                _ => {}
            }
        }
        finish(
            cur.take(),
            from_note.take(),
            std::mem::take(&mut trailing),
            &mut leading,
            out,
        );
        // Outcome lines with no task in their block at all.
        for orphan in leading {
            attach_orphan(orphan, out);
        }
        block.clear();
    };
    for raw in text.lines() {
        let line = raw.trim_end();
        if line == "Build Timing Summary" {
            flush(&mut block, &mut out);
            in_timing = true;
            continue;
        }
        if in_timing {
            if let Some(row) = parse_timing_row(line) {
                out.timing.push(row);
                continue;
            }
            if line.is_empty() {
                continue;
            }
            in_timing = false;
        }
        if line.contains("will be run during every build because")
            && let Some(name) = line.split('\'').nth(1)
        {
            out.always_run_scripts.push(name.to_string());
        }
        // Real block boundaries in `xcodebuild` logs are truly empty lines; indented whitespace
        // lines (`"    "`) appear inside `CompileC` blocks around `Using response file:`.
        if raw.trim_end_matches('\r').is_empty() {
            flush(&mut block, &mut out);
        } else if !line.is_empty() {
            block.push(line);
        }
    }
    flush(&mut block, &mut out);
    out
}

fn parse_timing_row(line: &str) -> Option<TimingRow> {
    // `SwiftCompile (267 tasks) | 93.758 seconds`
    let (left, right) = line.split_once(" | ")?;
    let (kind, count) = left.split_once(" (")?;
    let tasks: u64 = count.split(' ').next()?.parse().ok()?;
    let seconds: f64 = right.trim().strip_suffix(" seconds")?.trim().parse().ok()?;
    if kind.contains(' ') {
        return None;
    }
    Some(TimingRow {
        kind: kind.to_string(),
        tasks,
        seconds,
    })
}

/// Category of a task type that the compilation cache does not cover.
pub fn uncacheable_category(kind: &str) -> &'static str {
    match kind {
        "Ld"
        | "Libtool"
        | "CreateUniversalBinary"
        | "GenerateTAPI"
        | "ConstructStubExecutorLinkFileList"
        | "Strip"
        | "Lipo" => "link",
        "CompileAssetCatalog"
        | "CompileAssetCatalogVariant"
        | "LinkAssetCatalog"
        | "GenerateAssetSymbols"
        | "CompileStoryboard"
        | "LinkStoryboards"
        | "CompileXIB"
        | "CopyStringsFile"
        | "CpResource"
        | "ProcessInfoPlistFile"
        | "CopyPNGFile"
        | "CompileXCStrings"
        | "Copy"
        | "ProcessXCFramework"
        | "CopyPlistFile"
        | "CompileCoreMLModel"
        | "CompileMetalFile"
        | "MetalLink" => "resources",
        "PhaseScriptExecution" => "scripts",
        "CodeSign"
        | "GenerateDSYMFile"
        | "ValidateEmbeddedBinary"
        | "Validate"
        | "CopySwiftLibs"
        | "RegisterExecutionPolicyException"
        | "Touch"
        | "ProcessProductPackaging"
        | "ProcessProductPackagingDER"
        | "RegisterWithLaunchServices" => "signing_packaging",
        "ExtractAppIntentsMetadata" | "AppIntentsSSUTraining" => "app_intents",
        "SwiftDriver"
        | "ScanDependencies"
        | "SwiftDriverJobDiscovery"
        | "WriteAuxiliaryFile"
        | "MkDir"
        | "CreateBuildDirectory"
        | "SwiftMergeGeneratedHeaders"
        | "CpHeader"
        | "SymLink"
        | "GenerateDSYM" => "planning_bookkeeping",
        _ => "other",
    }
}

pub(super) fn strip_pcm_hash(s: &str) -> String {
    // `Foo-3YQ1V9Y1P059ISULEVNF9A8X.pcm` -> `Foo.pcm` (the suffix hashes the module context).
    let mut out = String::with_capacity(s.len());
    for word in s.split(' ') {
        if !out.is_empty() {
            out.push(' ');
        }
        let w = if let Some(stem) = word
            .strip_suffix(".pcm")
            .or_else(|| word.strip_suffix(".scan"))
        {
            match stem.rfind('-') {
                Some(i)
                    if stem.len() - i > 16
                        && stem[i + 1..].chars().all(|c| c.is_ascii_alphanumeric()) =>
                {
                    format!("{}{}", &stem[..i], &word[stem.len()..])
                }
                _ => word.to_string(),
            }
        } else {
            word.to_string()
        };
        out.push_str(&w);
    }
    out
}

/// Worktree-independent identity of a cacheable task.
pub fn task_identity(t: &TaskBlock, roots: &Roots) -> String {
    format!(
        "{}|{}|{}",
        strip_pcm_hash(&roots.normalize(&t.subject)),
        t.target.as_deref().unwrap_or(""),
        t.project.as_deref().unwrap_or("")
    )
}

/// Absolute source file the task compiles, if the header names one.
pub fn primary_source(t: &TaskBlock) -> Option<PathBuf> {
    const EXTS: &[&str] = &[".swift", ".m", ".mm", ".c", ".cc", ".cpp", ".cxx"];
    t.subject
        .split(' ')
        .rev()
        .find(|w| w.starts_with('/') && EXTS.iter().any(|e| w.ends_with(e)))
        .map(PathBuf::from)
}

pub(super) fn file_digest(p: &Path) -> Option<String> {
    let bytes = fs::read(p).ok()?;
    Some(hex::encode(&Sha256::digest(&bytes)[..10]))
}
