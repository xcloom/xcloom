//! Compilation cache (`cas`, `cas-serve`) CLI argument types.

use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Subcommand)]
pub(crate) enum CasSub {
    /// Push or pull local direct-engine CAS entries (`direct-cas/<bucket>/<key>`) against a remote CAS server
    #[command(name = "sync-direct")]
    SyncDirect(Box<DirectCasSyncArgs>),
    /// Run a Fair Source HTTP L2 remote Direct-CAS server with Bearer auth, tenant namespaces, S3-FIFO disk quota, and /metrics
    #[command(name = "serve")]
    Serve(Box<DirectCasServeArgs>),
}

#[derive(Args, Clone)]
pub(crate) struct DirectCasServeArgs {
    /// Address and port to bind (e.g. 127.0.0.1:1925 or 127.0.0.1:0 for an ephemeral port)
    #[arg(long, default_value = "127.0.0.1:1925", value_name = "ADDR")]
    pub(crate) listen: String,
    /// Directory storing namespaced CAS blobs and scope manifests
    #[arg(long = "storage-dir", value_name = "DIR")]
    pub(crate) storage_dir: PathBuf,
    /// Bearer token granting read/write access (repeatable; defaults to XCLOOM_REMOTE_CAS_TOKEN when no token flags are given)
    #[arg(long = "token", value_name = "TOKEN")]
    pub(crate) tokens: Vec<String>,
    /// Bearer token granting read-only access (repeatable)
    #[arg(long = "read-only-token", value_name = "TOKEN")]
    pub(crate) read_only_tokens: Vec<String>,
    /// File containing one Bearer token per line (blank lines and `#` comments ignored)
    #[arg(long = "token-file", value_name = "FILE")]
    pub(crate) token_file: Option<PathBuf>,
    /// JSON file containing an array of CasAuthToken objects (`token`, optional `namespace`, `read_only`)
    #[arg(long = "tokens-json", value_name = "FILE")]
    pub(crate) tokens_json: Option<PathBuf>,
    /// Default tenant namespace used when X-XCLoom-Namespace is omitted
    #[arg(
        long = "default-namespace",
        default_value = "default",
        value_name = "NAMESPACE"
    )]
    pub(crate) default_namespace: String,
    /// Bounded disk quota in GiB enforced by deterministic LRU eviction (0 = unbounded)
    #[arg(long = "max-gb", default_value_t = 20.0)]
    pub(crate) max_gb: f64,
    /// Exact bounded disk quota in bytes (overrides --max-gb; 0 = unbounded)
    #[arg(long = "max-bytes")]
    pub(crate) max_bytes: Option<u64>,
    /// Evict blobs older than N days (0 = no age limit)
    #[arg(long = "max-age-days", default_value_t = 0)]
    pub(crate) max_age_days: u64,
    /// Explicitly allow unauthenticated loopback-only access when no tokens are configured
    #[arg(long = "allow-unauthenticated-loopback")]
    pub(crate) allow_unauthenticated_loopback: bool,
    /// Require Bearer authentication for GET /metrics even from loopback
    #[arg(long = "metrics-require-auth")]
    pub(crate) metrics_require_auth: bool,
    /// Atomically write readiness JSON (base_url, listen_addr, pid) to this file once listening
    #[arg(long = "ready-file", value_name = "FILE")]
    pub(crate) ready_file: Option<PathBuf>,
    /// Print server startup metadata as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args, Clone)]
pub(crate) struct DirectCasSyncArgs {
    /// Local direct-CAS directory (`direct-cas`) to push from or pull into
    #[arg(long = "cas-dir", value_name = "DIR")]
    pub(crate) cas_dir: PathBuf,
    /// Remote CAS HTTP/S3/file base URL (defaults to XCLOOM_REMOTE_CAS_URL)
    #[arg(long = "remote-cas", value_name = "URL")]
    pub(crate) remote_cas: Option<String>,
    /// Push local direct-CAS entries to the remote server (and publish `--scope` manifest when provided)
    #[arg(long)]
    pub(crate) push: bool,
    /// Pull remote direct-CAS entries for `--scope` into `--cas-dir`
    #[arg(long)]
    pub(crate) pull: bool,
    /// 64-hex SHA-256 scope key for manifest pull or publish
    #[arg(long, value_name = "SHA256")]
    pub(crate) scope: Option<String>,
    /// Bearer token for authenticating against `--remote-cas` (defaults to XCLOOM_REMOTE_CAS_TOKEN or XCLOOM_TOKEN)
    #[arg(long, value_name = "TOKEN")]
    pub(crate) token: Option<String>,
    /// Logical tenant/namespace sent via X-XCLoom-Namespace (defaults to XCLOOM_REMOTE_CAS_NAMESPACE)
    #[arg(long, value_name = "NAMESPACE")]
    pub(crate) namespace: Option<String>,
    /// Disallow pushing blobs or manifests even if `--push` is passed
    #[arg(long = "read-only")]
    pub(crate) read_only: bool,
    /// Print the sync summary as JSON
    #[arg(long)]
    pub(crate) json: bool,
}

#[derive(Args)]
pub(crate) struct CasServeArgs {
    /// Unix socket path to listen on
    #[arg(long = "socket-path")]
    pub(crate) socket_path: PathBuf,
    /// Local cache directory
    #[arg(long = "l1-dir")]
    pub(crate) l1_dir: PathBuf,
    /// S3-compatible endpoint for the shared second-level cache (S3 is used only when endpoint, bucket and secret key are all set)
    #[arg(long = "s3-endpoint", default_value = "", hide_default_value = true)]
    pub(crate) s3_endpoint: String,
    /// S3 bucket name
    #[arg(long = "s3-bucket", default_value = "", hide_default_value = true)]
    pub(crate) s3_bucket: String,
    /// S3 region
    #[arg(long = "s3-region", default_value = "us-east-1")]
    pub(crate) s3_region: String,
    /// S3 access key ID
    #[arg(long = "s3-access-key", default_value = "xcloom")]
    pub(crate) s3_access_key: String,
    /// S3 secret access key
    #[arg(long = "s3-secret-key", default_value = "", hide_default_value = true)]
    pub(crate) s3_secret_key: String,
}
