//! `xcloom xcodebuild` drop-in passthrough CLI (`--status`, `--clean`, `--products-to`,
//! `--no-warm-slots`, `--cas`, `--no-cas`, plus arbitrary `xcodebuild` arguments).

use crate::output::Output;
use anyhow::Result;
use clap::Args;
use serde_json::json;
use std::path::PathBuf;
use xcloom_core::cache_root::cache_root;
use xcloom_worker::{
    clean_warm_slot_pool, hosted_direct_cas_xcodebuild_notice, is_query_only_xcodebuild_args,
    list_warm_slot_pool_status, repo_key_for_worktree, resolve_passthrough_repo_root,
    run_xcodebuild_passthrough, warm_slots_root, WarmSlotConfig, XcodebuildPassthroughOptions,
};

#[derive(Args, Debug, Clone)]
#[command(
    about = "Drop-in xcodebuild wrapper with fixed-path warm build slots and shared LLVM/Swift CAS",
    long_about = "Drop-in replacement for `xcodebuild` across parallel git worktrees.\n\nPrefix any existing `xcodebuild` command with `xcloom`:\n  xcloom xcodebuild -project App.xcodeproj -scheme App -destination 'generic/platform=iOS Simulator' build\n\nReuses affinity-ranked fixed-path warm build slots (content-diffed APFS clonefile sync + constant slot-local gitdir + scrubbed session env) and shares XCLoom's embedded Unix-socket LLVM/Swift CAS across concurrent slots."
)]
pub(crate) struct XcodebuildCmdArgs {
    /// Repository root override (defaults to git worktree root of -project/-workspace or current directory)
    #[arg(long = "repo")]
    pub(crate) repo: Option<PathBuf>,
    /// Copy built Build/Products directory out of the warm slot into this path after a successful build
    #[arg(long = "products-to")]
    pub(crate) products_to: Option<PathBuf>,
    /// Disable fixed-path warm build slots for this invocation and run in-place
    #[arg(long = "no-warm-slots")]
    pub(crate) no_warm_slots: bool,
    /// Enable embedded Unix-socket LLVM/Swift CAS across concurrent warm slots
    /// (off by default to keep single-file warm-slot edits free of Xcode CAS plugin overhead;
    /// also enabled when XCLOOM_XCODEBUILD_CAS=1 or XCLOOM_REMOTE_CAS_URL is set)
    #[arg(long = "cas", conflicts_with = "no_cas")]
    pub(crate) cas: bool,
    /// Force-disable embedded Unix-socket LLVM/Swift CAS even if XCLOOM_XCODEBUILD_CAS=1 or XCLOOM_REMOTE_CAS_URL is set
    #[arg(long = "no-cas", conflicts_with = "cas")]
    pub(crate) no_cas: bool,
    /// Treat this invocation as an untrusted PR (skips shared warm slots, isolates local CAS, and forces read-only L2 CAS; also forced on when XCLOOM_UNTRUSTED_PR=1/true/yes/on)
    #[arg(long = "untrusted-pr")]
    pub(crate) untrusted_pr: bool,
    /// Suppress xcloom's stderr status summary lines
    #[arg(long = "quiet")]
    pub(crate) quiet: bool,
    /// Show warm build slot pool status for this repository and exit
    #[arg(long = "status", conflicts_with = "clean")]
    pub(crate) status: bool,
    /// Clean unlocked warm build slots for this repository and exit
    #[arg(long = "clean", conflicts_with = "status")]
    pub(crate) clean: bool,
    /// Print dry-run cleanup plan (only with --clean)
    #[arg(long = "dry-run")]
    pub(crate) dry_run: bool,
    /// Arguments forwarded verbatim to `xcodebuild`
    #[arg(
        trailing_var_arg = true,
        allow_hyphen_values = true,
        value_name = "XCODEBUILD_ARGS"
    )]
    pub(crate) xcodebuild_args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedXcodebuildCliPolicy {
    pub(crate) enable_cas: bool,
    pub(crate) untrusted_pr: bool,
    pub(crate) remote_cas_read_only: bool,
    pub(crate) hosted_cas_notice: Option<String>,
}

fn env_truthy(val: Option<&str>) -> bool {
    val.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Pure resolver for `xcloom xcodebuild` CAS and untrusted-PR settings from CLI flags + env.
/// `XCLOOM_UNTRUSTED_PR` and `XCLOOM_REMOTE_CAS_READ_ONLY` strictly escalate security posture
/// and can never weaken explicit CLI flags.
pub(crate) fn resolve_xcodebuild_cli_policy(
    args: &XcodebuildCmdArgs,
    mut env_lookup: impl FnMut(&str) -> Option<String>,
) -> ResolvedXcodebuildCliPolicy {
    let untrusted_pr = xcloom_core::config::resolve_untrusted_pr(
        args.untrusted_pr,
        env_lookup("XCLOOM_UNTRUSTED_PR").as_deref(),
    );
    let remote_cas_read_only =
        untrusted_pr || env_truthy(env_lookup("XCLOOM_REMOTE_CAS_READ_ONLY").as_deref());
    let env_remote_cas_url = env_lookup("XCLOOM_REMOTE_CAS_URL");
    let env_cas = env_truthy(env_lookup("XCLOOM_XCODEBUILD_CAS").as_deref())
        || env_remote_cas_url
            .as_deref()
            .is_some_and(|v| xcloom_cas::parse_s3_or_r2_uri(v).is_ok());
    let enable_cas = !args.no_cas && (args.cas || env_cas);
    let hosted_cas_notice = if is_query_only_xcodebuild_args(&args.xcodebuild_args) {
        None
    } else {
        env_remote_cas_url
            .as_deref()
            .and_then(hosted_direct_cas_xcodebuild_notice)
    };
    ResolvedXcodebuildCliPolicy {
        enable_cas,
        untrusted_pr,
        remote_cas_read_only,
        hosted_cas_notice,
    }
}

pub(crate) async fn run_xcodebuild_cmd(args: XcodebuildCmdArgs, out: Output) -> Result<()> {
    let caller_cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let repo_root =
        resolve_passthrough_repo_root(&caller_cwd, args.repo.as_deref(), &args.xcodebuild_args);
    let cache_dir = cache_root();
    let repo_key = repo_key_for_worktree(&repo_root);
    let pool_dir = warm_slots_root(&cache_dir).join(&repo_key);
    let cfg = WarmSlotConfig::from_process_env(args.no_warm_slots);

    if args.status {
        let slots = list_warm_slot_pool_status(&pool_dir, cfg.max_slots);
        let payload = json!({
            "ok": true,
            "repo_root": repo_root,
            "repo_key": repo_key,
            "pool_dir": pool_dir,
            "max_slots": cfg.max_slots,
            "slots": slots,
        });
        out.emit_or(false, &payload, || {
            println!(
                "Warm build slots for {} (key {repo_key}, max {})",
                repo_root.display(),
                cfg.max_slots
            );
            if slots.is_empty() {
                println!("  (no warm slots allocated yet)");
            } else {
                for s in &slots {
                    let state = if s.locked {
                        format!("LOCKED (pid {})", s.pid)
                    } else if s.warm {
                        "idle (warm)".to_string()
                    } else {
                        "idle (empty)".to_string()
                    };
                    let head_short = if s.git_head.len() > 8 {
                        &s.git_head[..8]
                    } else if s.git_head.is_empty() {
                        "-"
                    } else {
                        &s.git_head
                    };
                    let mb = s.derived_data_bytes as f64 / (1024.0 * 1024.0);
                    println!(
                        "  slot-{}: {:<18} head={:<8} dd={:>7.1} MiB  wt={}",
                        s.slot_index, state, head_short, mb, s.worktree_path
                    );
                }
            }
        })?;
        return Ok(());
    }

    if args.clean {
        let res = clean_warm_slot_pool(&pool_dir, args.dry_run);
        let total_bytes: u64 = res.removed.iter().map(|(_, b)| *b).sum();
        let removed_paths: Vec<serde_json::Value> = res
            .removed
            .iter()
            .map(|(p, b)| json!({ "path": p, "bytes": b }))
            .collect();
        let payload = json!({
            "ok": true,
            "dry_run": args.dry_run,
            "repo_root": repo_root,
            "pool_dir": pool_dir,
            "removed": removed_paths,
            "reclaimed_bytes": total_bytes,
            "skipped": res.skipped_notes,
        });
        out.emit_or(false, &payload, || {
            let verb = if args.dry_run {
                "Would remove"
            } else {
                "Removed"
            };
            let mb = total_bytes as f64 / (1024.0 * 1024.0);
            println!(
                "{verb} {} warm build slot(s) ({mb:.1} MiB) for {}",
                res.removed.len(),
                repo_root.display()
            );
            for note in &res.skipped_notes {
                println!("  skipped: {note}");
            }
        })?;
        return Ok(());
    }

    let as_json = out.is_json();
    let cli_policy = resolve_xcodebuild_cli_policy(&args, |k| std::env::var(k).ok());
    let outcome = run_xcodebuild_passthrough(XcodebuildPassthroughOptions {
        caller_cwd,
        repo_override: args.repo,
        products_to: args.products_to,
        cache_dir_override: None,
        xcodebuild_bin_override: None,
        no_warm_slots: args.no_warm_slots,
        enable_cas: cli_policy.enable_cas,
        untrusted_pr: cli_policy.untrusted_pr,
        remote_cas_read_only: cli_policy.remote_cas_read_only,
        remote_cas_url_override: None,
        quiet: args.quiet || as_json,
        capture_output: as_json,
        xcodebuild_args: args.xcodebuild_args,
    })
    .await?;

    let remote_cas_mode = if outcome.remote_cas_l2_active {
        "byo"
    } else {
        "none"
    };
    crate::telemetry::record_build_telemetry(
        Some("xcodebuild"),
        None,
        Some(remote_cas_mode),
        None,
        None,
    );

    if as_json {
        let mut val = serde_json::to_value(&outcome)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert("ok".to_string(), json!(outcome.exit_code == 0));
        }
        crate::output::emit_json_line(serde_json::to_string_pretty(&val)?);
        if outcome.exit_code != 0 {
            Output::mark_json_emitted();
            crate::telemetry::finish_cli_invocation(outcome.exit_code, Some("build_failed")).await;
            std::process::exit(outcome.exit_code);
        }
        return Ok(());
    }

    if outcome.exit_code != 0 {
        crate::telemetry::finish_cli_invocation(outcome.exit_code, Some("build_failed")).await;
        std::process::exit(outcome.exit_code);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{Cli, Commands};
    use clap::Parser;

    #[test]
    fn xcodebuild_subcommand_parses_verbatim_single_dash_flags_and_xcloom_options() {
        let cli = Cli::try_parse_from([
            "xcloom",
            "xcodebuild",
            "-project",
            "IceCubesApp.xcodeproj",
            "-scheme",
            "IceCubesApp",
            "-destination",
            "generic/platform=iOS Simulator",
            "-quiet",
            "CODE_SIGNING_ALLOWED=NO",
            "build",
        ])
        .expect("parse verbatim xcodebuild args without --");
        let Commands::Xcodebuild(args) = cli.cmd else {
            panic!("expected Commands::Xcodebuild");
        };
        assert!(!args.no_warm_slots);
        assert!(!args.cas);
        assert!(!args.no_cas);
        assert_eq!(
            args.xcodebuild_args,
            vec![
                "-project",
                "IceCubesApp.xcodeproj",
                "-scheme",
                "IceCubesApp",
                "-destination",
                "generic/platform=iOS Simulator",
                "-quiet",
                "CODE_SIGNING_ALLOWED=NO",
                "build",
            ]
        );

        let cli2 = Cli::try_parse_from([
            "xcloom",
            "xcodebuild",
            "--products-to",
            "/tmp/out",
            "--cas",
            "-scheme",
            "App",
            "test",
        ])
        .expect("parse xcloom flags before xcodebuild args");
        let Commands::Xcodebuild(args2) = cli2.cmd else {
            panic!("expected Commands::Xcodebuild");
        };
        assert_eq!(
            args2.products_to.as_deref(),
            Some(std::path::Path::new("/tmp/out"))
        );
        assert!(args2.cas);
        assert!(!args2.no_cas);
        assert_eq!(args2.xcodebuild_args, vec!["-scheme", "App", "test"]);

        let cli_no_cas = Cli::try_parse_from(["xcloom", "xcodebuild", "--no-cas", "build"])
            .expect("parse --no-cas compatibility flag");
        let Commands::Xcodebuild(args_no_cas) = cli_no_cas.cmd else {
            panic!("expected Commands::Xcodebuild");
        };
        assert!(args_no_cas.no_cas);
        assert!(!args_no_cas.cas);

        let cli3 = Cli::try_parse_from(["xcloom", "xcodebuild", "--status", "--json"])
            .expect("parse --status --json");
        assert!(cli3.json);
        let Commands::Xcodebuild(args3) = cli3.cmd else {
            panic!("expected Commands::Xcodebuild");
        };
        assert!(args3.status);
    }

    #[test]
    fn xcodebuild_policy_escalates_untrusted_pr_read_only_and_notices_hosted_http_cas() {
        use super::resolve_xcodebuild_cli_policy;
        use std::collections::HashMap;

        let parse = |argv: &[&str]| {
            let cli = Cli::try_parse_from(argv).expect("parse xcodebuild argv");
            let Commands::Xcodebuild(args) = cli.cmd else {
                panic!("expected Commands::Xcodebuild");
            };
            args
        };
        let env_map = |pairs: &[(&'static str, &str)]| -> HashMap<&'static str, String> {
            pairs.iter().map(|(k, v)| (*k, (*v).to_string())).collect()
        };

        // 1. Default clean env -> trusted, read-write, no hosted CAS notice.
        let base_args = parse(&["xcloom", "xcodebuild", "-scheme", "App", "build"]);
        let p0 = resolve_xcodebuild_cli_policy(&base_args, |_| None);
        assert!(!p0.untrusted_pr);
        assert!(!p0.remote_cas_read_only);
        assert!(!p0.enable_cas);
        assert_eq!(p0.hosted_cas_notice, None);

        // 2. XCLOOM_UNTRUSTED_PR truthy values escalate both untrusted_pr and remote_cas_read_only.
        for truthy in ["1", "true", "TRUE", " yes ", "on"] {
            let env = env_map(&[("XCLOOM_UNTRUSTED_PR", truthy)]);
            let p = resolve_xcodebuild_cli_policy(&base_args, |k| env.get(k).cloned());
            assert!(p.untrusted_pr, "expected escalation for {truthy:?}");
            assert!(
                p.remote_cas_read_only,
                "untrusted_pr must force remote_cas_read_only for {truthy:?}"
            );
        }

        // 3. Env can NEVER disable explicit `--untrusted-pr` CLI flag.
        let cli_untrusted = parse(&[
            "xcloom",
            "xcodebuild",
            "--untrusted-pr",
            "-scheme",
            "App",
            "build",
        ]);
        for falsy in ["0", "false", "no", "off", ""] {
            let env = env_map(&[("XCLOOM_UNTRUSTED_PR", falsy)]);
            let p = resolve_xcodebuild_cli_policy(&cli_untrusted, |k| env.get(k).cloned());
            assert!(
                p.untrusted_pr,
                "XCLOOM_UNTRUSTED_PR={falsy:?} must never weaken --untrusted-pr"
            );
            assert!(p.remote_cas_read_only);
        }

        // 4. XCLOOM_REMOTE_CAS_READ_ONLY=1 propagates without forcing untrusted_pr.
        let ro_env = env_map(&[("XCLOOM_REMOTE_CAS_READ_ONLY", "1")]);
        let p_ro = resolve_xcodebuild_cli_policy(&base_args, |k| ro_env.get(k).cloned());
        assert!(!p_ro.untrusted_pr);
        assert!(p_ro.remote_cas_read_only);

        // 5. http:// and https:// XCLOOM_REMOTE_CAS_URL emit clear Direct-CAS notice recommending
        //    `xcloom build --local --engine auto` (redacting userinfo/query), whereas s3:// and
        //    query-only `-version` do not.
        for url in [
            "https://cloud.xcloom.dev/v1/direct-cas?token=secret",
            "http://user:pass@127.0.0.1:1924/cas",
        ] {
            let env = env_map(&[("XCLOOM_REMOTE_CAS_URL", url)]);
            let p = resolve_xcodebuild_cli_policy(&base_args, |k| env.get(k).cloned());
            let note = p
                .hosted_cas_notice
                .as_deref()
                .expect("expected hosted Direct-CAS notice");
            assert!(
                note.contains("hosted control-plane Direct-CAS")
                    && note.contains("xcloom xcodebuild")
                    && note.contains("xcloom build --local --engine auto"),
                "unexpected notice for {url}: {note}"
            );
            assert!(
                !note.contains("secret") && !note.contains("pass"),
                "notice must redact query/userinfo: {note}"
            );
            assert!(!p.enable_cas);
        }

        let s3_env = env_map(&[("XCLOOM_REMOTE_CAS_URL", "s3://bucket/prefix")]);
        let p_s3 = resolve_xcodebuild_cli_policy(&base_args, |k| s3_env.get(k).cloned());
        assert!(p_s3.enable_cas);
        assert_eq!(p_s3.hosted_cas_notice, None);

        let query_args = parse(&["xcloom", "xcodebuild", "-version"]);
        let https_env = env_map(&[("XCLOOM_REMOTE_CAS_URL", "https://cloud.xcloom.dev")]);
        let p_q = resolve_xcodebuild_cli_policy(&query_args, |k| https_env.get(k).cloned());
        assert_eq!(p_q.hosted_cas_notice, None);
    }
}
