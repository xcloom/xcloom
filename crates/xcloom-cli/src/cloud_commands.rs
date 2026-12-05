//! The cloud resource command groups (`builds`, `cache`, `usage`, `tokens`), flattened into the
//! top-level `Commands`.
//!
//! They live in their own enum so clap builds them in a separate stack frame: debug builds lay
//! out every `Commands` variant in one function frame, and tests parse the CLI on 2 MiB threads.

use crate::Output;
use anyhow::Result;
use clap::{Args, Subcommand};

#[derive(Args)]
pub(crate) struct BuildsCmd {
    #[command(subcommand)]
    pub(crate) sub: crate::builds_cli::BuildsSub,
}

#[derive(Args)]
pub(crate) struct CacheCmd {
    #[command(subcommand)]
    pub(crate) sub: crate::cache_cli::CacheSub,
}

#[derive(Args)]
pub(crate) struct TokensCmd {
    #[command(subcommand)]
    pub(crate) sub: crate::tokens_cli::TokensSub,
}

#[derive(Subcommand)]
pub(crate) enum CloudCommands {
    /// List, inspect, follow, search, cancel, retry remote builds, and reset warm build VMs
    Builds(Box<BuildsCmd>),
    /// Inspect and manage the compilation cache on this machine and on the server
    Cache(Box<CacheCmd>),
    /// Show this billing period's hosted Mac time, credit, storage and cost breakdown
    Usage(Box<crate::usage_cli::UsageArgs>),
    /// List, create and revoke XCLoom Cloud access tokens
    Tokens(Box<TokensCmd>),
}

impl CloudCommands {
    /// Command name for telemetry.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Builds(_) => "builds",
            Self::Cache(_) => "cache",
            Self::Usage(_) => "usage",
            Self::Tokens(_) => "tokens",
        }
    }
}

/// `--format json` or `--format=json` (before `--`) on `builds`, `cache`, `usage` or `tokens`:
/// failures then print the JSON error document, as with `--json`. Other commands are left
/// alone (`device export-agent --format` takes `spm` or `file`).
pub(crate) fn argv_requests_json_format(argv: &[std::ffi::OsString]) -> bool {
    let args: Vec<&str> = argv
        .iter()
        .skip(1)
        .map(|a| a.to_str().unwrap_or(""))
        .take_while(|a| *a != "--")
        .collect();
    let group = args.iter().find(|a| !a.starts_with('-'));
    if !matches!(group, Some(&"builds" | &"cache" | &"usage" | &"tokens")) {
        return false;
    }
    args.iter().enumerate().any(|(i, a)| {
        *a == "--format=json" || (*a == "--format" && args.get(i + 1) == Some(&"json"))
    })
}

pub(crate) async fn run_cloud_cmd(cmd: CloudCommands, out: Output) -> Result<()> {
    match cmd {
        CloudCommands::Builds(b) => crate::builds_cli::run_builds_sub(b.sub, out).await,
        CloudCommands::Cache(c) => crate::cache_cli::run_cache_sub(c.sub, out).await,
        CloudCommands::Usage(u) => crate::usage_cli::run_usage_cmd(*u, out).await,
        CloudCommands::Tokens(t) => crate::tokens_cli::run_tokens_sub(t.sub, out).await,
    }
}
