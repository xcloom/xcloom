//! Agent skill bundle installer, status probe, and CLI/MCP drift checker (`xcloom skill`).

mod mcp_schema_check;

use anyhow::{bail, Context, Result};
use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::home_dir;

pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/xcloom/SKILL.md");

pub const EMBEDDED_SKILL_REFERENCES: &[(&str, &str)] = &[
    (
        "build-and-cluster.md",
        include_str!("../../../skills/xcloom/references/build-and-cluster.md"),
    ),
    (
        "canvas-and-hot-reload.md",
        include_str!("../../../skills/xcloom/references/canvas-and-hot-reload.md"),
    ),
    (
        "ota-and-cloudflare-tunnel.md",
        include_str!("../../../skills/xcloom/references/ota-and-cloudflare-tunnel.md"),
    ),
    (
        "linux-cross-and-toolchains.md",
        include_str!("../../../skills/xcloom/references/linux-cross-and-toolchains.md"),
    ),
    (
        "signing-preflight-and-asc.md",
        include_str!("../../../skills/xcloom/references/signing-preflight-and-asc.md"),
    ),
];

pub const EMBEDDED_APPSTORE_REVIEW_SKILL_MD: &str =
    include_str!("../../../skills/xcloom-appstore-review/SKILL.md");

pub const EMBEDDED_APPSTORE_REVIEW_REFERENCES: &[(&str, &str)] = &[
    (
        "1-safety.md",
        include_str!("../../../skills/xcloom-appstore-review/references/1-safety.md"),
    ),
    (
        "2-performance.md",
        include_str!("../../../skills/xcloom-appstore-review/references/2-performance.md"),
    ),
    (
        "3-business.md",
        include_str!("../../../skills/xcloom-appstore-review/references/3-business.md"),
    ),
    (
        "4-design.md",
        include_str!("../../../skills/xcloom-appstore-review/references/4-design.md"),
    ),
    (
        "5-legal.md",
        include_str!("../../../skills/xcloom-appstore-review/references/5-legal.md"),
    ),
];

pub const EMBEDDED_UI_QA_SKILL_MD: &str = include_str!("../../../skills/xcloom-ui-qa/SKILL.md");

pub const EMBEDDED_UI_QA_REFERENCES: &[(&str, &str)] = &[
    (
        "matrix-and-diff-ui.md",
        include_str!("../../../skills/xcloom-ui-qa/references/matrix-and-diff-ui.md"),
    ),
    (
        "feel-and-ux-session.md",
        include_str!("../../../skills/xcloom-ui-qa/references/feel-and-ux-session.md"),
    ),
];

pub const EMBEDDED_BINARY_AUDIT_SKILL_MD: &str =
    include_str!("../../../skills/xcloom-binary-audit/SKILL.md");

pub const EMBEDDED_BINARY_AUDIT_REFERENCES: &[(&str, &str)] = &[
    (
        "xray-dead-code-and-assets.md",
        include_str!("../../../skills/xcloom-binary-audit/references/xray-dead-code-and-assets.md"),
    ),
    (
        "startup-order-and-diff.md",
        include_str!("../../../skills/xcloom-binary-audit/references/startup-order-and-diff.md"),
    ),
];

const MAX_SKILL_MD_LINES: usize = 240;
const MAX_COMPANION_SKILL_MD_LINES: usize = 160;

#[derive(Debug, Clone, Copy)]
pub struct BundledSkillSpec {
    pub name: &'static str,
    pub skill_md: &'static str,
    pub references: &'static [(&'static str, &'static str)],
    pub max_skill_md_lines: usize,
    pub checks_cli_mcp_drift: bool,
}

pub const BUNDLED_SKILLS: &[BundledSkillSpec] = &[
    BundledSkillSpec {
        name: "xcloom",
        skill_md: EMBEDDED_SKILL_MD,
        references: EMBEDDED_SKILL_REFERENCES,
        max_skill_md_lines: MAX_SKILL_MD_LINES,
        checks_cli_mcp_drift: true,
    },
    BundledSkillSpec {
        name: "xcloom-appstore-review",
        skill_md: EMBEDDED_APPSTORE_REVIEW_SKILL_MD,
        references: EMBEDDED_APPSTORE_REVIEW_REFERENCES,
        max_skill_md_lines: MAX_COMPANION_SKILL_MD_LINES,
        checks_cli_mcp_drift: false,
    },
    BundledSkillSpec {
        name: "xcloom-ui-qa",
        skill_md: EMBEDDED_UI_QA_SKILL_MD,
        references: EMBEDDED_UI_QA_REFERENCES,
        max_skill_md_lines: MAX_COMPANION_SKILL_MD_LINES,
        checks_cli_mcp_drift: false,
    },
    BundledSkillSpec {
        name: "xcloom-binary-audit",
        skill_md: EMBEDDED_BINARY_AUDIT_SKILL_MD,
        references: EMBEDDED_BINARY_AUDIT_REFERENCES,
        max_skill_md_lines: MAX_COMPANION_SKILL_MD_LINES,
        checks_cli_mcp_drift: false,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SkillInstallSelection {
    #[default]
    All,
    Xcloom,
    AppstoreReview,
    UiQa,
    BinaryAudit,
}

impl SkillInstallSelection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Xcloom => "xcloom",
            Self::AppstoreReview => "appstore-review",
            Self::UiQa => "ui-qa",
            Self::BinaryAudit => "binary-audit",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" | "" => Ok(Self::All),
            "xcloom" => Ok(Self::Xcloom),
            "appstore-review" | "xcloom-appstore-review" => Ok(Self::AppstoreReview),
            "ui-qa" | "xcloom-ui-qa" => Ok(Self::UiQa),
            "binary-audit" | "xcloom-binary-audit" => Ok(Self::BinaryAudit),
            other => {
                bail!("unknown skill selection '{other}' (expected all | xcloom | appstore-review | ui-qa | binary-audit)")
            }
        }
    }

    pub fn selected_specs(self) -> Vec<&'static BundledSkillSpec> {
        match self {
            Self::All => BUNDLED_SKILLS.iter().collect(),
            Self::Xcloom => vec![&BUNDLED_SKILLS[0]],
            Self::AppstoreReview => vec![&BUNDLED_SKILLS[1]],
            Self::UiQa => vec![&BUNDLED_SKILLS[2]],
            Self::BinaryAudit => vec![&BUNDLED_SKILLS[3]],
        }
    }
}

#[derive(Debug, Clone)]
pub struct SkillInstallOptions<'a> {
    pub repo: &'a Path,
    pub claude: bool,
    pub codex: bool,
    pub cursor: bool,
    pub agy: bool,
    pub opencode: bool,
    pub agents: bool,
    pub global: bool,
    pub explicit_dir: Option<&'a Path>,
    pub only: SkillInstallSelection,
}

#[derive(Subcommand, Clone)]
pub enum SkillSub {
    /// Install the bundled xcloom and companion agent skill files (appstore-review, ui-qa, binary-audit) into Claude Code, Codex, Antigravity, Cursor, OpenCode, or other coding agents
    Install {
        #[arg(
            long,
            default_value = ".",
            help = "Project directory for non-global installs"
        )]
        repo: PathBuf,
        #[arg(
            long,
            help = "Install sibling skill dirs under `.claude/skills/` (or `~/.claude/skills/` with `--global`)"
        )]
        claude: bool,
        #[arg(
            long,
            help = "Install sibling skill dirs under `.agents/skills/` (or `~/.codex/skills/` with `--global`)"
        )]
        codex: bool,
        #[arg(
            long = "antigravity",
            alias = "agy",
            help = "Install sibling skill dirs for Antigravity under `.agents/skills/` (or `~/.gemini/config/skills/` with `--global`; alias: `--agy`)"
        )]
        agy: bool,
        #[arg(
            long,
            help = "Install sibling skill dirs under `.cursor/skills/` (or `~/.cursor/skills/` with `--global`)"
        )]
        cursor: bool,
        #[arg(
            long,
            help = "Install sibling skill dirs under `.opencode/skills/` (or `~/.config/opencode/skills/` with `--global`)"
        )]
        opencode: bool,
        #[arg(
            long,
            help = "Install sibling skill dirs under `.agents/skills/` (or `~/.agents/skills/` with `--global`)"
        )]
        agents: bool,
        #[arg(
            long,
            help = "Install for all supported harnesses (Claude Code, Codex, Antigravity, Cursor, OpenCode, and shared `.agents/skills/`)"
        )]
        all: bool,
        #[arg(long, help = "Install into user-level home skill directories")]
        global: bool,
        #[arg(
            long,
            help = "Explicit target directory override (installs `xcloom`, or the single skill chosen by `--only`)"
        )]
        dir: Option<PathBuf>,
        #[arg(
            long,
            value_enum,
            default_value_t = SkillInstallSelection::All,
            help = "Select which bundled skill(s) to install: all, xcloom, appstore-review, ui-qa, or binary-audit"
        )]
        only: SkillInstallSelection,
        #[arg(long, help = "Print the installed destinations as JSON")]
        json: bool,
    },
    /// Check that bundled skill docs are within size limits, have valid links, and document every CLI command and MCP tool
    Check {
        #[arg(
            long,
            help = "Repository root containing `skills/` (defaults to `.` when present, else embedded)"
        )]
        repo: Option<PathBuf>,
        #[arg(long, help = "Print the check report as JSON")]
        json: bool,
    },
    /// Show the bundled skill version, file sizes and where skills are installed
    Status {
        #[arg(
            long,
            help = "Optional project directory to inspect local skill installations"
        )]
        repo: Option<PathBuf>,
        #[arg(long, help = "Print the status as JSON")]
        json: bool,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundledSkillCheckSummary {
    pub ok: bool,
    pub source: String,
    pub skill_name: String,
    pub expected_name: String,
    pub skill_md_lines: usize,
    pub max_skill_md_lines: usize,
    pub frontmatter_valid: bool,
    pub description_len: usize,
    pub reference_links: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillCheckReport {
    pub ok: bool,
    pub source: String,
    pub skill_md_lines: usize,
    pub max_skill_md_lines: usize,
    pub frontmatter_valid: bool,
    pub skill_name: String,
    pub description_len: usize,
    pub reference_links: Vec<String>,
    pub cli_subcommands_total: usize,
    pub mcp_tools_total: usize,
    pub missing_cli_subcommands: Vec<String>,
    pub missing_mcp_tools: Vec<String>,
    #[serde(default)]
    pub mcp_schema_drift: Vec<String>,
    pub skills: Vec<BundledSkillCheckSummary>,
    pub errors: Vec<String>,
}

fn write_text_atomic_no_symlink(path: &Path, content: &str) -> Result<()> {
    if let Ok(sm) = fs::symlink_metadata(path)
        && sm.file_type().is_symlink()
    {
        fs::remove_file(path)?;
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, content.as_bytes())?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn install_bundled_skill_to_dir(
    spec: &BundledSkillSpec,
    dest_dir: &Path,
) -> Result<Vec<PathBuf>> {
    if let Ok(sm) = fs::symlink_metadata(dest_dir)
        && sm.file_type().is_symlink()
    {
        fs::remove_file(dest_dir)
            .with_context(|| format!("replacing existing skill symlink {}", dest_dir.display()))?;
    }
    let refs_dir = dest_dir.join("references");
    if let Ok(sm) = fs::symlink_metadata(&refs_dir)
        && sm.file_type().is_symlink()
    {
        fs::remove_file(&refs_dir)?;
    }
    fs::create_dir_all(&refs_dir)?;

    let mut written = Vec::with_capacity(1 + spec.references.len());
    let skill_p = dest_dir.join("SKILL.md");
    write_text_atomic_no_symlink(&skill_p, spec.skill_md)?;
    written.push(skill_p);

    for (fname, body) in spec.references {
        let rp = refs_dir.join(fname);
        write_text_atomic_no_symlink(&rp, body)?;
        written.push(rp);
    }
    Ok(written)
}

/// The skills folders (`<agent>/skills`) `opts` installs into, under `home` with `global` and
/// under the repository otherwise; `~/.agents/skills` or `<repo>/.agents/skills` when no agent
/// and no explicit folder is chosen.
pub(crate) fn skill_parent_dirs(
    opts: &SkillInstallOptions<'_>,
    home: &Path,
) -> Vec<(&'static str, PathBuf)> {
    let base_repo = fs::canonicalize(opts.repo).unwrap_or_else(|_| opts.repo.to_path_buf());

    let mut parent_dirs: Vec<(&'static str, PathBuf)> = Vec::new();
    if opts.claude {
        let p = if opts.global {
            home.join(".claude/skills")
        } else {
            base_repo.join(".claude/skills")
        };
        parent_dirs.push(("claude", p));
    }
    if opts.codex {
        let p = if opts.global {
            home.join(".codex/skills")
        } else {
            base_repo.join(".agents/skills")
        };
        parent_dirs.push(("codex", p));
    }
    if opts.cursor {
        let p = if opts.global {
            home.join(".cursor/skills")
        } else {
            base_repo.join(".cursor/skills")
        };
        parent_dirs.push(("cursor", p));
    }
    if opts.agy {
        let p = if opts.global {
            home.join(".gemini/config/skills")
        } else {
            // Antigravity workspace discovery scans `.agents/skills/<name>/SKILL.md`.
            base_repo.join(".agents/skills")
        };
        parent_dirs.push(("antigravity", p));
    }
    if opts.opencode {
        let p = if opts.global {
            home.join(".config/opencode/skills")
        } else {
            base_repo.join(".opencode/skills")
        };
        parent_dirs.push(("opencode", p));
    }
    if opts.agents {
        let p = if opts.global {
            home.join(".agents/skills")
        } else {
            base_repo.join(".agents/skills")
        };
        parent_dirs.push(("agents", p));
    }

    if opts.explicit_dir.is_none() && parent_dirs.is_empty() {
        let p = if opts.global {
            home.join(".agents/skills")
        } else {
            base_repo.join(".agents/skills")
        };
        parent_dirs.push(("default", p));
    }
    parent_dirs
}

pub fn execute_skill_install_with_options(opts: &SkillInstallOptions<'_>) -> Result<Value> {
    execute_skill_install_with_home(opts, &home_dir())
}

pub(crate) fn execute_skill_install_with_home(
    opts: &SkillInstallOptions<'_>,
    home: &Path,
) -> Result<Value> {
    let mut targets: Vec<(&str, &BundledSkillSpec, PathBuf)> = Vec::new();
    if let Some(d) = opts.explicit_dir {
        let explicit_spec = match opts.only {
            SkillInstallSelection::AppstoreReview => &BUNDLED_SKILLS[1],
            SkillInstallSelection::UiQa => &BUNDLED_SKILLS[2],
            SkillInstallSelection::BinaryAudit => &BUNDLED_SKILLS[3],
            SkillInstallSelection::All | SkillInstallSelection::Xcloom => &BUNDLED_SKILLS[0],
        };
        targets.push(("dir", explicit_spec, d.to_path_buf()));
    }

    let parent_dirs = skill_parent_dirs(opts, home);

    let selected = opts.only.selected_specs();
    for (harness, parent_dir) in parent_dirs {
        for spec in &selected {
            targets.push((harness, *spec, parent_dir.join(spec.name)));
        }
    }

    let mut seen_paths = BTreeSet::new();
    let mut installed = Vec::new();
    for (harness, spec, dest) in targets {
        if !seen_paths.insert(dest.clone()) {
            continue;
        }
        let files = install_bundled_skill_to_dir(spec, &dest)?;
        installed.push(json!({
            "skill": spec.name,
            "harness": harness,
            "dir": dest,
            "files_written": files.len(),
            "files": files,
        }));
    }

    Ok(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "global": opts.global,
        "only": opts.only.as_str(),
        "installed": installed,
    }))
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn execute_skill_install(
    repo: &Path,
    claude: bool,
    codex: bool,
    cursor: bool,
    agy: bool,
    agents: bool,
    global: bool,
    explicit_dir: Option<&Path>,
) -> Result<Value> {
    execute_skill_install_with_options(&SkillInstallOptions {
        repo,
        claude,
        codex,
        cursor,
        agy,
        opencode: false,
        agents,
        global,
        explicit_dir,
        only: SkillInstallSelection::All,
    })
}

pub(crate) fn parse_skill_frontmatter_for(
    skill_md: &str,
    expected_name: &str,
) -> (bool, String, usize, Vec<String>) {
    let mut errs = Vec::new();
    let normalized = skill_md.replace("\r\n", "\n");
    let Some(after_open) = normalized.strip_prefix("---\n") else {
        errs.push("SKILL.md must begin with `---` YAML frontmatter".to_string());
        return (false, String::new(), 0, errs);
    };
    let Some(end_idx) = after_open.find("\n---\n") else {
        errs.push("SKILL.md YAML frontmatter is missing closing `---` delimiter".to_string());
        return (false, String::new(), 0, errs);
    };
    let fm = &after_open[..end_idx];
    let mut name_val = String::new();
    let mut desc_val = String::new();
    for line in fm.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("name:") {
            name_val = rest.trim().trim_matches('"').trim_matches('\'').to_string();
        } else if let Some(rest) = trimmed.strip_prefix("description:") {
            desc_val = rest.trim().trim_matches('"').trim_matches('\'').to_string();
        }
    }
    if name_val != expected_name {
        errs.push(format!(
            "SKILL.md frontmatter `name` must be '{expected_name}' (found '{name_val}')"
        ));
    }
    if desc_val.is_empty() {
        errs.push("SKILL.md frontmatter `description` must be non-empty".to_string());
    }
    let desc_chars = desc_val.chars().count();
    if desc_chars > MAX_SKILL_DESCRIPTION_CHARS {
        errs.push(format!(
            "SKILL.md frontmatter `description` is {desc_chars} characters; the Agent Skills format allows at most {MAX_SKILL_DESCRIPTION_CHARS}"
        ));
    }
    (errs.is_empty(), name_val, desc_val.len(), errs)
}

/// Longest frontmatter `description` the Agent Skills format accepts.
pub(crate) const MAX_SKILL_DESCRIPTION_CHARS: usize = 1024;

#[cfg(test)]
pub(crate) fn parse_skill_frontmatter(skill_md: &str) -> (bool, String, usize, Vec<String>) {
    parse_skill_frontmatter_for(skill_md, "xcloom")
}

pub(crate) fn extract_markdown_reference_links(skill_md: &str) -> Vec<String> {
    let mut links = Vec::new();
    let bytes = skill_md.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b']'
            && bytes[i + 1] == b'('
            && let Some(rel_close) = skill_md[i + 2..].find(')')
        {
            let target = skill_md[i + 2..i + 2 + rel_close].trim();
            let clean = target.split('#').next().unwrap_or(target).trim();
            let is_external = clean.starts_with("http://")
                || clean.starts_with("https://")
                || clean.starts_with("mailto:");
            if !is_external && (clean.starts_with("references/") || clean.contains(".md")) {
                links.push(clean.to_string());
            }
            i += 2 + rel_close + 1;
            continue;
        }
        i += 1;
    }
    links
}

pub(crate) fn corpus_mentions_subcommand(corpus: &str, sub: &str) -> bool {
    let cmd_phrase = format!("xcloom {sub}");
    if corpus.contains(&cmd_phrase) {
        return true;
    }
    let backticked = format!("`{sub}`");
    corpus.contains(&backticked)
}

fn known_sibling_skill_name(current_skill: &str, link: &str) -> Option<&'static str> {
    let rest = link.strip_prefix("../")?;
    let sibling = rest.strip_suffix("/SKILL.md")?;
    if sibling == current_skill {
        return None;
    }
    BUNDLED_SKILLS
        .iter()
        .find(|s| s.name == sibling)
        .map(|s| s.name)
}

fn check_single_bundled_skill(
    spec: &BundledSkillSpec,
    disk_skills_root: Option<&Path>,
) -> Result<(BundledSkillCheckSummary, String)> {
    let mut errors = Vec::new();
    let (source_label, skill_md_text, ref_map): (String, String, BTreeMap<String, String>) =
        if let Some(skills_root) = disk_skills_root {
            let sdir = skills_root.join(spec.name);
            let skill_p = sdir.join("SKILL.md");
            if !skill_p.is_file() {
                if spec.checks_cli_mcp_drift {
                    bail!("missing skill specification file: {}", skill_p.display());
                }
                errors.push(format!(
                    "missing skill specification file: {}",
                    skill_p.display()
                ));
                return Ok((
                    BundledSkillCheckSummary {
                        ok: false,
                        source: format!("disk:{}", sdir.display()),
                        skill_name: String::new(),
                        expected_name: spec.name.to_string(),
                        skill_md_lines: 0,
                        max_skill_md_lines: spec.max_skill_md_lines,
                        frontmatter_valid: false,
                        description_len: 0,
                        reference_links: Vec::new(),
                        errors,
                    },
                    String::new(),
                ));
            }
            let md = fs::read_to_string(&skill_p)?;
            let mut rmap = BTreeMap::new();
            let refs_dir = sdir.join("references");
            if refs_dir.is_dir() {
                for ent in fs::read_dir(&refs_dir)?.flatten() {
                    let p = ent.path();
                    if p.is_dir() {
                        errors.push(format!(
                            "nested directory inside references/ is forbidden (must be 1 level deep): {}",
                            p.display()
                        ));
                    } else if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md") {
                        let name = p
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("")
                            .to_string();
                        rmap.insert(name, fs::read_to_string(&p)?);
                    }
                }
            } else {
                errors.push(format!(
                    "missing references directory: {}",
                    refs_dir.display()
                ));
            }
            (format!("disk:{}", sdir.display()), md, rmap)
        } else {
            let mut rmap = BTreeMap::new();
            for (fname, body) in spec.references {
                rmap.insert((*fname).to_string(), (*body).to_string());
            }
            ("embedded".to_string(), spec.skill_md.to_string(), rmap)
        };

    let skill_md_lines = skill_md_text.lines().count();
    if skill_md_lines > spec.max_skill_md_lines {
        errors.push(format!(
            "SKILL.md has {skill_md_lines} lines (exceeds <= {} line limit)",
            spec.max_skill_md_lines
        ));
    }

    let (frontmatter_valid, skill_name, description_len, fm_errs) =
        parse_skill_frontmatter_for(&skill_md_text, spec.name);
    errors.extend(fm_errs);

    let raw_links = extract_markdown_reference_links(&skill_md_text);
    let mut reference_links = Vec::new();
    let mut linked_ref_names = BTreeSet::new();
    for link in &raw_links {
        if let Some(sibling) = known_sibling_skill_name(spec.name, link) {
            if let Some(skills_root) = disk_skills_root {
                let target_p = skills_root.join(sibling).join("SKILL.md");
                if !target_p.is_file() {
                    errors.push(format!(
                        "broken sibling skill link '{link}' in SKILL.md (target file missing)"
                    ));
                }
            }
            continue;
        }
        if link.contains("..") || link.starts_with('/') {
            errors.push(format!("illegal path in SKILL.md reference link '{link}'"));
            continue;
        }
        if let Some(rest) = link.strip_prefix("references/") {
            reference_links.push(link.clone());
            if rest.is_empty() || rest.contains('/') || !rest.ends_with(".md") {
                errors.push(format!(
                    "reference link '{link}' must be strictly 1 level deep (`references/<file>.md`)"
                ));
            } else if !ref_map.contains_key(rest) {
                errors.push(format!(
                    "broken reference link '{link}' in SKILL.md (target file missing)"
                ));
            } else {
                linked_ref_names.insert(rest.to_string());
            }
        } else {
            errors.push(format!(
                "unsupported relative markdown link '{link}' in SKILL.md (expected `references/<file>.md`)"
            ));
        }
    }
    if reference_links.is_empty() {
        errors.push("SKILL.md contains no `references/*.md` links".to_string());
    }
    for existing_ref in ref_map.keys() {
        if !linked_ref_names.contains(existing_ref) {
            errors.push(format!(
                "unlinked reference file 'references/{existing_ref}' is not referenced from SKILL.md"
            ));
        }
    }

    let mut combined = String::with_capacity(skill_md_text.len() + 32_768);
    combined.push_str(&skill_md_text);
    combined.push('\n');
    for body in ref_map.values() {
        combined.push_str(body);
        combined.push('\n');
    }

    let summary = BundledSkillCheckSummary {
        ok: errors.is_empty(),
        source: source_label,
        skill_name,
        expected_name: spec.name.to_string(),
        skill_md_lines,
        max_skill_md_lines: spec.max_skill_md_lines,
        frontmatter_valid,
        description_len,
        reference_links,
        errors,
    };
    Ok((summary, combined))
}

pub fn check_skill_spec(
    repo_opt: Option<&Path>,
    cli_subcommands: &[String],
    mcp_tool_names: &[String],
) -> Result<SkillCheckReport> {
    let disk_skills_root: Option<PathBuf> = match repo_opt {
        Some(r) => Some(r.join("skills")),
        None => {
            let local_cand = PathBuf::from("skills/xcloom/SKILL.md");
            local_cand.is_file().then(|| PathBuf::from("skills"))
        }
    };

    let (mut primary, primary_combined) =
        check_single_bundled_skill(&BUNDLED_SKILLS[0], disk_skills_root.as_deref())?;

    let mut missing_cli = Vec::new();
    for sub in cli_subcommands {
        if sub == "help" {
            continue;
        }
        if !corpus_mentions_subcommand(&primary_combined, sub) {
            missing_cli.push(sub.clone());
        }
    }
    if !missing_cli.is_empty() {
        primary.errors.push(format!(
            "CLI subcommands missing from skills/xcloom/: {}",
            missing_cli.join(", ")
        ));
    }

    let mut missing_mcp = Vec::new();
    let is_ident_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let cb = primary_combined.as_bytes();
    for tool in mcp_tool_names {
        let needle = tool.as_str();
        let found_exact = primary_combined.match_indices(needle).any(|(idx, _)| {
            let prev_ok = idx == 0 || !is_ident_byte(cb[idx - 1]);
            let end = idx + needle.len();
            let next_ok = end >= cb.len() || !is_ident_byte(cb[end]);
            prev_ok && next_ok
        });
        if !found_exact {
            missing_mcp.push(tool.clone());
        }
    }
    if !missing_mcp.is_empty() {
        primary.errors.push(format!(
            "MCP tools missing from skills/xcloom/: {}",
            missing_mcp.join(", ")
        ));
    }

    let mut mcp_schema_drift = mcp_schema_check::check_mcp_schema_parity(
        &primary_combined,
        &crate::mcp_server::mcp_tools_schema(),
    );
    mcp_schema_drift.extend(mcp_schema_check::check_nested_cli_subcommands(
        &primary_combined,
    ));
    mcp_schema_drift.extend(mcp_schema_check::check_fallback_attribution_skill_parity(
        &primary_combined,
    ));
    primary.errors.extend(mcp_schema_drift.iter().cloned());
    primary.ok = primary.errors.is_empty();

    let mut errors = primary.errors.clone();
    let mut skills = vec![primary.clone()];
    for companion_spec in &BUNDLED_SKILLS[1..] {
        let (companion, _) =
            check_single_bundled_skill(companion_spec, disk_skills_root.as_deref())?;
        for err in &companion.errors {
            errors.push(format!("[{}] {err}", companion_spec.name));
        }
        skills.push(companion);
    }

    Ok(SkillCheckReport {
        ok: errors.is_empty(),
        source: primary.source,
        skill_md_lines: primary.skill_md_lines,
        max_skill_md_lines: primary.max_skill_md_lines,
        frontmatter_valid: primary.frontmatter_valid,
        skill_name: primary.skill_name,
        description_len: primary.description_len,
        reference_links: primary.reference_links,
        cli_subcommands_total: cli_subcommands
            .iter()
            .filter(|s| s.as_str() != "help")
            .count(),
        mcp_tools_total: mcp_tool_names.len(),
        missing_cli_subcommands: missing_cli,
        missing_mcp_tools: missing_mcp,
        mcp_schema_drift,
        skills,
        errors,
    })
}

fn collect_single_skill_status(spec: &BundledSkillSpec, base_repo: &Path, home: &Path) -> Value {
    let mut embedded = vec![json!({
        "file": "SKILL.md",
        "lines": spec.skill_md.lines().count(),
        "bytes": spec.skill_md.len(),
    })];
    for (fname, body) in spec.references {
        embedded.push(json!({
            "file": format!("references/{fname}"),
            "lines": body.lines().count(),
            "bytes": body.len(),
        }));
    }

    let name = spec.name;
    let candidates = [
        (
            "project:agents",
            base_repo.join(".agents/skills").join(name),
        ),
        (
            "project:claude",
            base_repo.join(".claude/skills").join(name),
        ),
        (
            "project:cursor",
            base_repo.join(".cursor/skills").join(name),
        ),
        (
            "project:opencode",
            base_repo.join(".opencode/skills").join(name),
        ),
        ("global:claude", home.join(".claude/skills").join(name)),
        ("global:codex", home.join(".codex/skills").join(name)),
        (
            "global:antigravity",
            home.join(".gemini/config/skills").join(name),
        ),
        ("global:cursor", home.join(".cursor/skills").join(name)),
        (
            "global:opencode",
            home.join(".config/opencode/skills").join(name),
        ),
        ("global:agents", home.join(".agents/skills").join(name)),
    ];
    let mut destinations = Vec::new();
    for (scope, p) in candidates {
        let sm = fs::symlink_metadata(&p).ok();
        let is_symlink = sm.as_ref().is_some_and(|m| m.file_type().is_symlink());
        let installed = p.join("SKILL.md").is_file();
        destinations.push(json!({
            "scope": scope,
            "path": p,
            "installed": installed,
            "is_symlink": is_symlink,
        }));
    }

    json!({
        "skill_name": spec.name,
        "skill_md_lines": spec.skill_md.lines().count(),
        "max_skill_md_lines": spec.max_skill_md_lines,
        "embedded_files": embedded,
        "destinations": destinations,
    })
}

pub fn collect_skill_status(repo_opt: Option<&Path>) -> Value {
    collect_skill_status_with_home(repo_opt, &home_dir())
}

pub(crate) fn collect_skill_status_with_home(repo_opt: Option<&Path>, home: &Path) -> Value {
    let base_repo = repo_opt
        .map(|r| fs::canonicalize(r).unwrap_or_else(|_| r.to_path_buf()))
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));

    let bundled_skills: Vec<Value> = BUNDLED_SKILLS
        .iter()
        .map(|spec| collect_single_skill_status(spec, &base_repo, home))
        .collect();
    let primary = &bundled_skills[0];

    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "skill_name": primary["skill_name"],
        "skill_md_lines": primary["skill_md_lines"],
        "max_skill_md_lines": primary["max_skill_md_lines"],
        "embedded_files": primary["embedded_files"],
        "destinations": primary["destinations"],
        "bundled_skills": bundled_skills,
    })
}

pub fn run_skill_sub(
    sub: SkillSub,
    cli_subcommands: &[String],
    mcp_tool_names: &[String],
    out: crate::output::Output,
) -> Result<()> {
    match sub {
        SkillSub::Install {
            repo,
            claude,
            codex,
            cursor,
            agy,
            opencode,
            agents,
            all,
            global,
            dir,
            only,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let val = execute_skill_install_with_options(&SkillInstallOptions {
                repo: &repo,
                claude: claude || all,
                codex: codex || all,
                cursor: cursor || all,
                agy: agy || all,
                opencode: opencode || all,
                agents: agents || all,
                global,
                explicit_dir: dir.as_deref(),
                only,
            })?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&val)?);
            } else if let Some(arr) = val["installed"].as_array() {
                for item in arr {
                    println!(
                        "xcloom skill install ({}:{}): wrote {} files -> {}",
                        item["harness"].as_str().unwrap_or(""),
                        item["skill"].as_str().unwrap_or(""),
                        item["files_written"].as_u64().unwrap_or(0),
                        item["dir"].as_str().unwrap_or("")
                    );
                }
            }
        }
        SkillSub::Check {
            repo,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let rep = check_skill_spec(repo.as_deref(), cli_subcommands, mcp_tool_names)?;
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&rep)?);
            } else if rep.ok {
                let extra: Vec<String> = rep
                    .skills
                    .iter()
                    .skip(1)
                    .map(|s| {
                        format!(
                            "{} ({} lines <= {}, {} refs)",
                            s.expected_name,
                            s.skill_md_lines,
                            s.max_skill_md_lines,
                            s.reference_links.len()
                        )
                    })
                    .collect();
                let suffix = if extra.is_empty() {
                    String::new()
                } else {
                    format!(" + {}", extra.join(" + "))
                };
                println!(
                    "xcloom skill check [PASS]: {} ({} lines <= {}, {} CLI subcommands, {} MCP tools, 0 drift){}",
                    rep.source,
                    rep.skill_md_lines,
                    rep.max_skill_md_lines,
                    rep.cli_subcommands_total,
                    rep.mcp_tools_total,
                    suffix
                );
            } else {
                println!("xcloom skill check [FAIL]: {}", rep.source);
                for err in &rep.errors {
                    println!("  [ERROR] {err}");
                }
            }
            if !rep.ok {
                bail!("xcloom skill check failed: {}", rep.errors.join("; "));
            }
        }
        SkillSub::Status {
            repo,
            json: as_json,
        } => {
            let as_json = out.json_with(as_json);
            let val = collect_skill_status(repo.as_deref());
            if as_json {
                crate::emit_json_line(serde_json::to_string_pretty(&val)?);
            } else {
                let bundled_count = val["bundled_skills"].as_array().map(Vec::len).unwrap_or(1);
                println!(
                    "xcloom skill status: v{} ({} bundled skills; xcloom SKILL.md = {} lines, {} embedded files)",
                    val["version"].as_str().unwrap_or(""),
                    bundled_count,
                    val["skill_md_lines"].as_u64().unwrap_or(0),
                    val["embedded_files"].as_array().map(Vec::len).unwrap_or(0)
                );
                if let Some(skills) = val["bundled_skills"].as_array() {
                    for sk in skills {
                        println!(
                            "  [skill] {} ({} lines <= {}, {} files)",
                            sk["skill_name"].as_str().unwrap_or(""),
                            sk["skill_md_lines"].as_u64().unwrap_or(0),
                            sk["max_skill_md_lines"].as_u64().unwrap_or(0),
                            sk["embedded_files"].as_array().map(Vec::len).unwrap_or(0)
                        );
                        if let Some(arr) = sk["destinations"].as_array() {
                            for d in arr {
                                println!(
                                    "    [{}] {:<16} {}",
                                    if d["installed"].as_bool() == Some(true) {
                                        "ok"
                                    } else {
                                        "--"
                                    },
                                    d["scope"].as_str().unwrap_or(""),
                                    d["path"].as_str().unwrap_or("")
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn run_mcp_skill(
    args_obj: &Value,
    cli_subcommands: &[String],
    mcp_tool_names: &[String],
) -> Result<String> {
    let action = args_obj["action"].as_str().unwrap_or("status");
    let repo_opt = args_obj["repo_dir"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    match action {
        "install" => {
            let repo = repo_opt.unwrap_or_else(|| PathBuf::from("."));
            let dir_opt = args_obj["dir"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from);
            let only = match args_obj["only"].as_str() {
                Some(raw) => SkillInstallSelection::parse_str(raw)?,
                None => SkillInstallSelection::All,
            };
            let all = args_obj["all"].as_bool().unwrap_or(false);
            let antigravity = args_obj["antigravity"].as_bool().unwrap_or(false)
                || args_obj["agy"].as_bool().unwrap_or(false);
            let val = execute_skill_install_with_options(&SkillInstallOptions {
                repo: &repo,
                claude: all || args_obj["claude"].as_bool().unwrap_or(false),
                codex: all || args_obj["codex"].as_bool().unwrap_or(false),
                cursor: all || args_obj["cursor"].as_bool().unwrap_or(false),
                agy: all || antigravity,
                opencode: all || args_obj["opencode"].as_bool().unwrap_or(false),
                agents: all || args_obj["agents"].as_bool().unwrap_or(false),
                global: args_obj["global"].as_bool().unwrap_or(false),
                explicit_dir: dir_opt.as_deref(),
                only,
            })?;
            Ok(serde_json::to_string_pretty(&val)?)
        }
        "check" => {
            let rep = check_skill_spec(repo_opt.as_deref(), cli_subcommands, mcp_tool_names)?;
            if !rep.ok {
                bail!("xcloom_skill check failed: {}", rep.errors.join("; "));
            }
            Ok(serde_json::to_string_pretty(&rep)?)
        }
        "status" => Ok(serde_json::to_string_pretty(&collect_skill_status(
            repo_opt.as_deref(),
        ))?),
        other => bail!("unknown xcloom_skill action '{other}' (expected install | check | status)"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn copy_bundled_skills_to_temp(root: &Path) {
        for spec in BUNDLED_SKILLS {
            install_bundled_skill_to_dir(spec, &root.join("skills").join(spec.name)).unwrap();
        }
    }

    #[test]
    fn skill_check_validates_both_disk_and_embedded_bundles() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let cli_subs = crate::cli_subcommands_list();
        let mcp_names = crate::mcp_tool_names_list();

        for rep in [
            check_skill_spec(Some(repo_root), &cli_subs, &mcp_names).unwrap(),
            check_skill_spec(None, &cli_subs, &mcp_names).unwrap(),
        ] {
            assert!(rep.ok, "expected ok report, errors: {:?}", rep.errors);
            assert_eq!(rep.skills.len(), 4);
            assert_eq!(rep.skills[0].skill_name, "xcloom");
            assert_eq!(rep.skills[0].reference_links.len(), 5);
            assert_eq!(rep.skills[1].skill_name, "xcloom-appstore-review");
            assert!(rep.skills[1].frontmatter_valid);
            assert!(rep.skills[1].skill_md_lines <= MAX_COMPANION_SKILL_MD_LINES);
            assert_eq!(rep.skills[1].reference_links.len(), 5);
            assert_eq!(rep.skills[2].skill_name, "xcloom-ui-qa");
            assert!(rep.skills[2].frontmatter_valid);
            assert!(rep.skills[2].skill_md_lines <= MAX_COMPANION_SKILL_MD_LINES);
            assert_eq!(rep.skills[2].reference_links.len(), 2);
            assert_eq!(rep.skills[3].skill_name, "xcloom-binary-audit");
            assert!(rep.skills[3].frontmatter_valid);
            assert!(rep.skills[3].skill_md_lines <= MAX_COMPANION_SKILL_MD_LINES);
            assert_eq!(rep.skills[3].reference_links.len(), 2);
        }
    }

    #[test]
    fn skill_frontmatter_description_is_limited_to_1024_characters() {
        let md = |desc: &str| format!("---\nname: xcloom\ndescription: \"{desc}\"\n---\n\nbody\n");
        let (ok, _, _, errs) =
            parse_skill_frontmatter(&md(&"é".repeat(MAX_SKILL_DESCRIPTION_CHARS)));
        assert!(ok, "{errs:?}");
        let (ok, _, _, errs) =
            parse_skill_frontmatter(&md(&"a".repeat(MAX_SKILL_DESCRIPTION_CHARS + 1)));
        assert!(!ok);
        assert!(errs[0].contains("1025 characters"), "{errs:?}");
        // All bundled skills fit.
        for spec in BUNDLED_SKILLS {
            let (ok, _, _, errs) = parse_skill_frontmatter_for(spec.skill_md, spec.name);
            assert!(ok, "{}: {errs:?}", spec.name);
        }
    }

    #[test]
    fn skill_check_rejects_appstore_review_frontmatter_size_and_link_violations() {
        let cli_subs = crate::cli_subcommands_list();
        let mcp_names = crate::mcp_tool_names_list();

        // 1. Wrong frontmatter name + over 160 lines + broken link + unlinked ref
        let td = tempfile::tempdir().unwrap();
        copy_bundled_skills_to_temp(td.path());
        let review_dir = td.path().join("skills/xcloom-appstore-review");
        let mut bad_md = String::from(
            "---\nname: wrong-name\ndescription: \"desc\"\n---\n\n[broken](references/missing.md)\n",
        );
        for i in 0..165 {
            bad_md.push_str(&format!("line {i}\n"));
        }
        fs::write(review_dir.join("SKILL.md"), bad_md).unwrap();

        let rep = check_skill_spec(Some(td.path()), &cli_subs, &mcp_names).unwrap();
        assert!(!rep.ok);
        assert!(rep
            .errors
            .iter()
            .any(|e| e.contains("[xcloom-appstore-review]") && e.contains("exceeds <= 160")));
        assert!(rep
            .errors
            .iter()
            .any(|e| e.contains("must be 'xcloom-appstore-review'")));
        assert!(rep
            .errors
            .iter()
            .any(|e| e.contains("broken reference link 'references/missing.md'")));
        assert!(rep
            .errors
            .iter()
            .any(|e| e.contains("unlinked reference file 'references/1-safety.md'")));

        // 2. Nested directory under references/ must fail 1-level-deep validation
        let td2 = tempfile::tempdir().unwrap();
        copy_bundled_skills_to_temp(td2.path());
        let nested = td2
            .path()
            .join("skills/xcloom-appstore-review/references/sub");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("extra.md"), "# nested\n").unwrap();
        let rep2 = check_skill_spec(Some(td2.path()), &cli_subs, &mcp_names).unwrap();
        assert!(!rep2.ok);
        assert!(rep2
            .errors
            .iter()
            .any(|e| e.contains("nested directory inside references/")));
    }

    #[test]
    fn skill_install_dual_default_only_filters_and_explicit_dir_compat() {
        let td = tempfile::tempdir().unwrap();
        let proj = td.path().join("proj");
        fs::create_dir_all(&proj).unwrap();

        // Default install writes both sibling skills under each requested harness dir
        let res = execute_skill_install_with_options(&SkillInstallOptions {
            repo: &proj,
            claude: true,
            codex: true,
            cursor: true,
            agy: true,
            opencode: true,
            agents: true,
            global: false,
            explicit_dir: None,
            only: SkillInstallSelection::All,
        })
        .unwrap();
        assert_eq!(res["ok"].as_bool(), Some(true));
        assert_eq!(res["only"].as_str(), Some("all"));
        for rel in [
            ".claude/skills/xcloom/SKILL.md",
            ".claude/skills/xcloom-appstore-review/SKILL.md",
            ".claude/skills/xcloom-appstore-review/references/5-legal.md",
            ".claude/skills/xcloom-ui-qa/SKILL.md",
            ".claude/skills/xcloom-ui-qa/references/matrix-and-diff-ui.md",
            ".claude/skills/xcloom-binary-audit/SKILL.md",
            ".claude/skills/xcloom-binary-audit/references/xray-dead-code-and-assets.md",
            ".agents/skills/xcloom/SKILL.md",
            ".agents/skills/xcloom-appstore-review/SKILL.md",
            ".agents/skills/xcloom-ui-qa/SKILL.md",
            ".agents/skills/xcloom-binary-audit/SKILL.md",
            ".cursor/skills/xcloom/SKILL.md",
            ".cursor/skills/xcloom-appstore-review/SKILL.md",
            ".cursor/skills/xcloom-ui-qa/SKILL.md",
            ".cursor/skills/xcloom-binary-audit/SKILL.md",
            ".opencode/skills/xcloom/SKILL.md",
            ".opencode/skills/xcloom-appstore-review/SKILL.md",
            ".opencode/skills/xcloom-ui-qa/SKILL.md",
            ".opencode/skills/xcloom-binary-audit/SKILL.md",
        ] {
            assert!(proj.join(rel).is_file(), "missing {rel}");
        }
        assert!(
            !proj.join(".gemini/skills").exists(),
            "Antigravity workspace installs into .agents/skills, not .gemini/skills"
        );

        // Global OpenCode install uses `<home>/.config/opencode/skills/<name>/SKILL.md` and
        // `collect_skill_status_with_home` reports both `project:opencode` and `global:opencode`.
        let fake_home = td.path().join("fake-home");
        fs::create_dir_all(&fake_home).unwrap();
        let global_oc = execute_skill_install_with_home(
            &SkillInstallOptions {
                repo: &proj,
                claude: false,
                codex: false,
                cursor: false,
                agy: false,
                opencode: true,
                agents: false,
                global: true,
                explicit_dir: None,
                only: SkillInstallSelection::All,
            },
            &fake_home,
        )
        .unwrap();
        assert_eq!(global_oc["ok"].as_bool(), Some(true));
        assert!(fake_home
            .join(".config/opencode/skills/xcloom/SKILL.md")
            .is_file());
        assert!(fake_home
            .join(".config/opencode/skills/xcloom-appstore-review/SKILL.md")
            .is_file());
        let oc_stat = collect_skill_status_with_home(Some(&proj), &fake_home);
        let dests = oc_stat["destinations"].as_array().expect("destinations");
        assert!(dests
            .iter()
            .any(|d| d["scope"] == "project:opencode" && d["installed"] == json!(true)));
        assert!(dests
            .iter()
            .any(|d| d["scope"] == "global:opencode" && d["installed"] == json!(true)));

        // `--only appstore-review` installs only that companion skill
        let proj_only = td.path().join("proj-only");
        fs::create_dir_all(&proj_only).unwrap();
        let res_only = execute_skill_install_with_options(&SkillInstallOptions {
            repo: &proj_only,
            claude: true,
            codex: false,
            cursor: false,
            agy: false,
            opencode: false,
            agents: false,
            global: false,
            explicit_dir: None,
            only: SkillInstallSelection::AppstoreReview,
        })
        .unwrap();
        assert_eq!(res_only["only"].as_str(), Some("appstore-review"));
        assert!(!proj_only.join(".claude/skills/xcloom/SKILL.md").exists());
        assert!(!proj_only
            .join(".claude/skills/xcloom-ui-qa/SKILL.md")
            .exists());
        assert!(proj_only
            .join(".claude/skills/xcloom-appstore-review/SKILL.md")
            .is_file());

        // `--only ui-qa` and `--only binary-audit` install only the selected companion skill
        let proj_ui = td.path().join("proj-ui");
        fs::create_dir_all(&proj_ui).unwrap();
        let res_ui = execute_skill_install_with_options(&SkillInstallOptions {
            repo: &proj_ui,
            claude: true,
            codex: false,
            cursor: false,
            agy: false,
            opencode: false,
            agents: false,
            global: false,
            explicit_dir: None,
            only: SkillInstallSelection::UiQa,
        })
        .unwrap();
        assert_eq!(res_ui["only"].as_str(), Some("ui-qa"));
        assert!(!proj_ui.join(".claude/skills/xcloom/SKILL.md").exists());
        assert!(proj_ui
            .join(".claude/skills/xcloom-ui-qa/SKILL.md")
            .is_file());
        assert!(proj_ui
            .join(".claude/skills/xcloom-ui-qa/references/feel-and-ux-session.md")
            .is_file());

        let explicit_bin = td.path().join("explicit-binary-audit");
        let res_bin = execute_skill_install_with_options(&SkillInstallOptions {
            repo: &proj_ui,
            claude: false,
            codex: false,
            cursor: false,
            agy: false,
            opencode: false,
            agents: false,
            global: false,
            explicit_dir: Some(&explicit_bin),
            only: SkillInstallSelection::BinaryAudit,
        })
        .unwrap();
        assert_eq!(res_bin["only"].as_str(), Some("binary-audit"));
        assert!(explicit_bin.join("SKILL.md").is_file());
        assert!(explicit_bin
            .join("references/startup-order-and-diff.md")
            .is_file());

        // `--dir <custom>` preserves exact existing behavior (installs xcloom into <custom>)
        let explicit = td.path().join("explicit-dir");
        let res_dir = execute_skill_install_with_options(&SkillInstallOptions {
            repo: &proj_only,
            claude: false,
            codex: false,
            cursor: false,
            agy: false,
            opencode: false,
            agents: false,
            global: false,
            explicit_dir: Some(&explicit),
            only: SkillInstallSelection::All,
        })
        .unwrap();
        assert_eq!(res_dir["ok"].as_bool(), Some(true));
        assert!(explicit.join("SKILL.md").is_file());
        assert!(explicit
            .join("references/ota-and-cloudflare-tunnel.md")
            .is_file());
        assert!(!explicit.join("references/1-safety.md").exists());
    }

    #[test]
    fn skill_status_and_mcp_install_preserve_compat_and_report_bundled_skills() {
        let td = tempfile::tempdir().unwrap();
        let proj = td.path().join("mcp-proj");
        fs::create_dir_all(&proj).unwrap();

        let mcp_out = run_mcp_skill(
            &json!({"action": "install", "repo_dir": proj, "claude": true, "opencode": true}),
            &crate::cli_subcommands_list(),
            &crate::mcp_tool_names_list(),
        )
        .unwrap();
        let mcp_val: Value = serde_json::from_str(&mcp_out).unwrap();
        assert_eq!(mcp_val["ok"].as_bool(), Some(true));
        assert!(proj.join(".claude/skills/xcloom/SKILL.md").is_file());
        assert!(proj
            .join(".claude/skills/xcloom-appstore-review/SKILL.md")
            .is_file());
        assert!(proj.join(".opencode/skills/xcloom/SKILL.md").is_file());

        let stat = collect_skill_status(Some(&proj));
        assert_eq!(stat["skill_name"].as_str(), Some("xcloom"));
        assert_eq!(stat["embedded_files"].as_array().map(Vec::len), Some(6));
        let bundled = stat["bundled_skills"].as_array().expect("bundled_skills");
        assert_eq!(bundled.len(), 4);
        assert_eq!(bundled[0]["skill_name"].as_str(), Some("xcloom"));
        assert_eq!(
            bundled[1]["skill_name"].as_str(),
            Some("xcloom-appstore-review")
        );
        assert_eq!(
            bundled[1]["embedded_files"].as_array().map(Vec::len),
            Some(6)
        );
        assert_eq!(bundled[2]["skill_name"].as_str(), Some("xcloom-ui-qa"));
        assert_eq!(
            bundled[2]["embedded_files"].as_array().map(Vec::len),
            Some(3)
        );
        assert_eq!(
            bundled[3]["skill_name"].as_str(),
            Some("xcloom-binary-audit")
        );
        assert_eq!(
            bundled[3]["embedded_files"].as_array().map(Vec::len),
            Some(3)
        );
        assert!(parse_skill_frontmatter(EMBEDDED_SKILL_MD).0);
    }
}
