//! Control-plane server and tenant slot CLI argument types.

use clap::Args;
use clap::Subcommand;

#[cfg(feature = "cloud-server")]
#[derive(Subcommand)]
pub(crate) enum SlotsSub {
    /// List all slots with their limits and state
    List {
        /// Control-plane URL (overrides `xcloom login` / XCLOOM_URL)
        #[arg(long, default_value = "", hide_default_value = true)]
        url: String,
        /// Reach a localhost control plane through an SSH tunnel to this host
        #[arg(long, default_value = "", hide_default_value = true)]
        ssh: String,
        /// Admin token (overrides `xcloom login --admin-token` / XCLOOM_ADMIN_TOKEN)
        #[arg(long = "admin-token", default_value = "", hide_default_value = true)]
        admin_token: String,
    },
    /// Create a slot (a tenant with its own token and build concurrency)
    Create {
        /// ID of the new slot (or pass --id)
        #[arg(default_value = "", hide_default_value = true)]
        slot_id: String,
        /// ID of the new slot (alternative to the positional argument)
        #[arg(long = "id", default_value = "", hide_default_value = true)]
        id_opt: String,
        /// Display name (default: the slot ID)
        #[arg(long, default_value = "", hide_default_value = true)]
        name: String,
        /// Maximum number of builds this slot may run at once
        #[arg(long, visible_alias = "max-concurrency", default_value_t = 1)]
        concurrency: i64,
        #[arg(
            long,
            help = "Every build in this slot is untrusted (fork PRs): mode=build only, never on signing workers"
        )]
        untrusted: bool,
        #[arg(
            long = "build-timeout-sec",
            help = "Per-slot build timeout in seconds (default: server XCLOOM_BUILD_TIMEOUT_SEC)"
        )]
        build_timeout_sec: Option<f64>,
        /// Control-plane URL (overrides `xcloom login` / XCLOOM_URL)
        #[arg(long, default_value = "", hide_default_value = true)]
        url: String,
        /// Reach a localhost control plane through an SSH tunnel to this host
        #[arg(long, default_value = "", hide_default_value = true)]
        ssh: String,
        /// Admin token (overrides `xcloom login --admin-token` / XCLOOM_ADMIN_TOKEN)
        #[arg(long = "admin-token", default_value = "", hide_default_value = true)]
        admin_token: String,
    },
    /// Change a slot's trust policy, build timeout or concurrency
    Update {
        /// Slot ID
        slot_id: String,
        #[arg(long, action = clap::ArgAction::Set, help = "Mark every build in this slot untrusted (true) or trusted (false)")]
        untrusted: Option<bool>,
        #[arg(
            long = "build-timeout-sec",
            help = "Seconds; 0 resets to the server default"
        )]
        build_timeout_sec: Option<f64>,
        /// Maximum number of builds this slot may run at once
        #[arg(long = "max-concurrency")]
        max_concurrency: Option<i64>,
        /// Control-plane URL (overrides `xcloom login` / XCLOOM_URL)
        #[arg(long, default_value = "", hide_default_value = true)]
        url: String,
        /// Reach a localhost control plane through an SSH tunnel to this host
        #[arg(long, default_value = "", hide_default_value = true)]
        ssh: String,
        /// Admin token (overrides `xcloom login --admin-token` / XCLOOM_ADMIN_TOKEN)
        #[arg(long = "admin-token", default_value = "", hide_default_value = true)]
        admin_token: String,
    },
    /// Stop a slot from starting new builds
    Pause {
        /// Slot ID
        slot_id: String,
        /// Control-plane URL (overrides `xcloom login` / XCLOOM_URL)
        #[arg(long, default_value = "", hide_default_value = true)]
        url: String,
        /// Reach a localhost control plane through an SSH tunnel to this host
        #[arg(long, default_value = "", hide_default_value = true)]
        ssh: String,
        /// Admin token (overrides `xcloom login --admin-token` / XCLOOM_ADMIN_TOKEN)
        #[arg(long = "admin-token", default_value = "", hide_default_value = true)]
        admin_token: String,
    },
    /// Let a paused slot start builds again
    Resume {
        /// Slot ID
        slot_id: String,
        /// Control-plane URL (overrides `xcloom login` / XCLOOM_URL)
        #[arg(long, default_value = "", hide_default_value = true)]
        url: String,
        /// Reach a localhost control plane through an SSH tunnel to this host
        #[arg(long, default_value = "", hide_default_value = true)]
        ssh: String,
        /// Admin token (overrides `xcloom login --admin-token` / XCLOOM_ADMIN_TOKEN)
        #[arg(long = "admin-token", default_value = "", hide_default_value = true)]
        admin_token: String,
    },
    /// Delete a slot and invalidate its token
    Revoke {
        /// Slot ID
        slot_id: String,
        /// Control-plane URL (overrides `xcloom login` / XCLOOM_URL)
        #[arg(long, default_value = "", hide_default_value = true)]
        url: String,
        /// Reach a localhost control plane through an SSH tunnel to this host
        #[arg(long, default_value = "", hide_default_value = true)]
        ssh: String,
        /// Admin token (overrides `xcloom login --admin-token` / XCLOOM_ADMIN_TOKEN)
        #[arg(long = "admin-token", default_value = "", hide_default_value = true)]
        admin_token: String,
    },
}

#[cfg(feature = "cloud-server")]
#[derive(Subcommand)]
pub(crate) enum ServerSub {
    /// Register, list, update, rotate or revoke per-worker tokens (admin)
    Workers {
        #[command(subcommand)]
        sub: WorkersSub,
    },
    /// Create, list, or revoke scoped API tokens for users and CI (admin)
    Tokens {
        #[command(subcommand)]
        sub: TokensSub,
    },
    /// Manage user accounts and emergency passkey recovery actions (admin)
    Users {
        #[command(subcommand)]
        sub: UsersSub,
    },
    /// Rotate and re-encrypt data sealed at rest under older data-encryption keys (admin)
    Keys {
        #[command(subcommand)]
        sub: KeysSub,
    },
    /// Read-only migration and auth preflight checks on a copy of the control-plane database
    Doctor {
        /// Copy of the control-plane database (xcloom.db) to inspect read-only
        #[arg(long)]
        db: std::path::PathBuf,
        /// Environment variable holding comma-separated data-encryption keys
        #[arg(long = "data-key-env")]
        data_key_env: Option<String>,
        /// Atomically write the JSON receipt to this path for the deploy gate
        #[arg(long = "record-receipt")]
        record_receipt: Option<std::path::PathBuf>,
    },
}

#[cfg(feature = "cloud-server")]
#[derive(Subcommand)]
pub(crate) enum KeysSub {
    /// Atomically re-encrypt TOTP secrets, recovery codes, and active sealed rows to the primary data key
    RotateReencrypt {
        /// Run offline directly against a local control-plane state directory instead of calling the admin HTTP API
        #[arg(long = "state-dir")]
        state_dir: Option<std::path::PathBuf>,
        #[command(flatten)]
        conn: AdminConnArgs,
    },
}

#[cfg(feature = "cloud-server")]
#[derive(Subcommand)]
pub(crate) enum UsersSub {
    /// Revoke all passkeys, recovery codes, pending recoveries, and sessions for a user slot
    ResetPasskeys {
        /// Target user slot ID
        slot_id: String,
        #[command(flatten)]
        conn: AdminConnArgs,
    },
}

#[cfg(feature = "cloud-server")]
#[derive(Subcommand)]
pub(crate) enum TokensSub {
    /// Mint a scoped API token (`xcloom_tok_...`); prints the plaintext token once
    Create {
        /// Human-readable label for the token (e.g. `alice-laptop` or `github-ci`)
        name: String,
        /// Tenant slot ID to bind the token to (default: `default`)
        #[arg(long, default_value = "default")]
        slot: String,
        /// Comma-separated scopes (default: `cas,preview,audit,ci`; allowed: `cas`, `preview`, `audit`, `ci`, `billing`)
        #[arg(long, value_delimiter = ',')]
        scopes: Vec<String>,
        /// Optional expiry in days (omit for no expiration)
        #[arg(long = "expires-in-days")]
        expires_in_days: Option<u64>,
        #[command(flatten)]
        conn: AdminConnArgs,
    },
    /// List API tokens for a slot (plaintext tokens are never shown again)
    List {
        /// Tenant slot ID to list tokens for (default: `default`)
        #[arg(long, default_value = "default")]
        slot: String,
        #[command(flatten)]
        conn: AdminConnArgs,
    },
    /// Revoke an API token immediately by ID (`tok_...`)
    Revoke {
        /// Token ID (`tok_...`) returned by `create` or `list`
        token_id: String,
        #[command(flatten)]
        conn: AdminConnArgs,
    },
}

#[cfg(feature = "cloud-server")]
#[derive(Args, Clone)]
pub(crate) struct AdminConnArgs {
    /// Control-plane URL (overrides `xcloom login` / XCLOOM_URL)
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) url: String,
    /// Reach a localhost control plane through an SSH tunnel to this host
    #[arg(long, default_value = "", hide_default_value = true)]
    pub(crate) ssh: String,
    #[arg(
        long = "admin-token",
        default_value = "",
        hide_default_value = true,
        help = "Admin token (prefer `xcloom login --admin-token` or XCLOOM_ADMIN_TOKEN)"
    )]
    pub(crate) admin_token: String,
}

#[cfg(feature = "cloud-server")]
#[derive(Subcommand)]
pub(crate) enum WorkersSub {
    /// Register a worker; prints its token once (store it in a 0600 file for `--worker-token-file`)
    Add {
        /// ID for the new worker (unique per machine)
        worker_id: String,
        #[arg(
            long,
            default_value = "compile-only",
            help = "auto | compile-only | signing-only"
        )]
        role: String,
        #[arg(
            long = "trusted-slots",
            value_delimiter = ',',
            help = "Slots this worker may run (empty = any)"
        )]
        trusted_slots: Vec<String>,
        #[arg(
            long = "can-sign",
            help = "Allow archive/testflight jobs (worker holds signing credentials)"
        )]
        can_sign: bool,
        #[arg(
            long = "accept-untrusted",
            help = "Allow untrusted (fork PR / untrusted slot) builds; never combine with --can-sign"
        )]
        accept_untrusted: bool,
        #[arg(
            long = "ephemeral-vm",
            help = "Mark this compile-only worker as a single-use ephemeral VM eligible for Hosted Beta own-repo builds; never combine with --can-sign"
        )]
        ephemeral_vm: bool,
        #[arg(
            long = "mint-flavors",
            value_delimiter = ',',
            help = "Let this host supervisor mint single-use VM tokens for these flavors (e.g. linux-4vcpu,macos-m6)"
        )]
        mint_flavors: Vec<String>,
        #[arg(
            long = "mint-tasks",
            value_delimiter = ',',
            help = "Artifact task kinds the minted Linux VM tokens may run (needs --mint-flavors)"
        )]
        mint_tasks: Vec<String>,
        #[command(flatten)]
        conn: AdminConnArgs,
    },
    /// List registered workers (tokens are never shown)
    List {
        #[command(flatten)]
        conn: AdminConnArgs,
    },
    /// Change a registered worker's role, trusted slots or capabilities
    Update {
        /// ID of the registered worker
        worker_id: String,
        /// New role: auto | compile-only | signing-only
        #[arg(long)]
        role: Option<String>,
        /// Replace the slots this worker may run (comma-separated; empty = any)
        #[arg(long = "trusted-slots", value_delimiter = ',')]
        trusted_slots: Option<Vec<String>>,
        #[arg(long = "can-sign", action = clap::ArgAction::Set, help = "true|false")]
        can_sign: Option<bool>,
        #[arg(long = "accept-untrusted", action = clap::ArgAction::Set, help = "true|false")]
        accept_untrusted: Option<bool>,
        #[arg(long = "ephemeral-vm", action = clap::ArgAction::Set, help = "true|false")]
        ephemeral_vm: Option<bool>,
        #[arg(
            long = "mint-flavors",
            value_delimiter = ',',
            num_args = 0..,
            help = "Replace the flavors this host may mint VM tokens for; pass an empty value to stop minting"
        )]
        mint_flavors: Option<Vec<String>>,
        #[arg(
            long = "mint-tasks",
            value_delimiter = ',',
            num_args = 0..,
            help = "Replace the task kinds minted Linux VM tokens may run"
        )]
        mint_tasks: Option<Vec<String>>,
        #[command(flatten)]
        conn: AdminConnArgs,
    },
    /// Issue a new token for a worker; the old one stops working immediately
    Rotate {
        /// ID of the registered worker
        worker_id: String,
        #[command(flatten)]
        conn: AdminConnArgs,
    },
    /// Revoke a worker's token; builds it is running fail with "worker revoked"
    Revoke {
        /// ID of the registered worker
        worker_id: String,
        #[command(flatten)]
        conn: AdminConnArgs,
    },
}
