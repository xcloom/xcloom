//! `xcloom preview --install-mode` and the `.dev` entitlement gate: runs `preview_compat_audit`
//! on the source app, asks the decision table in `xcloom_pack::ota::install_mode` whether the
//! preview may be packaged, and turns a block into an error with the impact table and the
//! commands that fix it. The decision itself is pure; this module only gathers its inputs
//! (profiles, `.xcloom.json` `preview.overlay_files`, the in-place confirmation) and prints.
//! A mid-session full-OTA rebuild runs the same gate again ([`recheck_for_repackage`]).

use super::{PreviewOptions, PreviewResignContext};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use xcloom_pack::ota::compat_audit::{
    preview_compat_audit, BundleKind, CompatAudit, CompatAuditInput,
};
use xcloom_pack::ota::install_mode::{
    decide_preview_install, entitlement_loss_commands, render_impact_table, shell_word,
    InstallGate, InstallGateInput, InstallMode, LossCommandsInput, PreviewPackaging,
    CODE_ENTITLEMENT_LOSS, IN_PLACE_WARNING,
};
use xcloom_pack::ota::overlay_files::{resolve_overlay_files, OverlayFile};
use xcloom_pack::ota::{validate_bundle_id, validate_bundle_id_suffix, EntitlementsPolicy};
use xcloom_sign::{signed_entitlements_for, BundleEntitlementsInput, ProvisioningProfileMeta};

/// `--install-mode` and `--bundle-id-suffix` / `--yes-share-container` contradict each other.
pub(super) const CODE_INSTALL_FLAGS: &str = "XCLOOM-PREVIEW-INSTALL-FLAGS";
/// An MCP call asked for `in-place` without the host's opt-in.
pub(super) const CODE_IN_PLACE_MCP: &str = "XCLOOM-PREVIEW-IN-PLACE-MCP";
/// Set to `1` in the MCP server's environment to let `xcloom_ota` install in place.
pub(crate) const ENV_ALLOW_MCP_IN_PLACE: &str = "XCLOOM_ALLOW_MCP_IN_PLACE";
const DEFAULT_BUNDLE_ID_SUFFIX: &str = ".dev";

/// `--install-mode`, `--entitlements` and the bundle ID suffix they imply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct InstallChoice {
    pub(super) mode: InstallMode,
    pub(super) policy: EntitlementsPolicy,
    /// `--bundle-id-suffix` (default `.dev`) side by side; none in place.
    pub(super) suffix: String,
}

impl InstallChoice {
    /// The bundle ID the preview signs the app with.
    pub(super) fn dev_bundle_id(&self, orig: &str) -> String {
        xcloom_pack::ota::dev_root_ids(orig, &self.suffix).1
    }
}

/// Who started the preview.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreviewCaller {
    /// `xcloom preview` on the command line.
    Cli,
    /// MCP `xcloom_ota`; `in_place_allowed` is [`ENV_ALLOW_MCP_IN_PLACE`] set to `1` by the
    /// person running the server.
    Mcp { in_place_allowed: bool },
}

impl PreviewCaller {
    /// The caller for this process: MCP reads [`ENV_ALLOW_MCP_IN_PLACE`].
    pub(super) fn current(background_for_mcp: bool) -> Self {
        if background_for_mcp {
            Self::Mcp {
                in_place_allowed: std::env::var(ENV_ALLOW_MCP_IN_PLACE)
                    .is_ok_and(|v| v.trim() == "1"),
            }
        } else {
            Self::Cli
        }
    }
}

/// Resolve the install choice: an empty `--entitlements` takes the mode's default (`auto` side
/// by side, `verify` in place). Refuses flags that contradict the mode, and an in-place install
/// over MCP unless the host opted in.
pub(super) fn resolve_install_mode(
    opts: &PreviewOptions,
    caller: PreviewCaller,
) -> Result<InstallChoice> {
    let mode: InstallMode = opts.install_mode.parse()?;
    let suffix = match mode {
        InstallMode::InPlace => {
            if let Some(sfx) = &opts.bundle_id_suffix {
                bail!(
                    "{CODE_INSTALL_FLAGS}: --bundle-id-suffix {} does not apply to --install-mode in-place, which keeps the app's bundle ID; drop one of the two",
                    shell_word(sfx)
                );
            }
            if caller
                == (PreviewCaller::Mcp {
                    in_place_allowed: false,
                })
            {
                bail!(
                    "{CODE_IN_PLACE_MCP}: xcloom_ota install_mode in-place replaces the user's installed app and shares its data; a person must allow it by starting the MCP server with {ENV_ALLOW_MCP_IN_PLACE}=1 (yes_share_container alone is not enough)"
                );
            }
            String::new()
        }
        InstallMode::SideBySide => {
            if opts.yes_share_container {
                bail!(
                    "{CODE_INSTALL_FLAGS}: --yes-share-container confirms --install-mode in-place only; a side-by-side .dev app has its own data"
                );
            }
            let sfx = opts
                .bundle_id_suffix
                .as_deref()
                .unwrap_or(DEFAULT_BUNDLE_ID_SUFFIX);
            validate_bundle_id_suffix(sfx).map_err(|_| {
                anyhow!(
                    "{CODE_INSTALL_FLAGS}: --bundle-id-suffix {} must be a non-empty dot-prefixed bundle ID suffix such as .dev (use --install-mode in-place to keep the app's bundle ID)",
                    shell_word(sfx.trim())
                )
            })?
        }
    };
    let raw = opts.entitlements.trim();
    let policy = if raw.is_empty() {
        mode.default_entitlements_policy()
    } else {
        raw.parse()?
    };
    Ok(InstallChoice {
        mode,
        policy,
        suffix,
    })
}

/// What the gate hands to packaging and to the report.
pub(super) struct GateOutcome {
    pub(super) packaging: PreviewPackaging,
    pub(super) notes: Vec<String>,
    pub(super) report: Value,
}

impl GateOutcome {
    /// The audit's notes as report warnings.
    pub(super) fn warnings(&self) -> impl Iterator<Item = String> + '_ {
        self.notes
            .iter()
            .map(|n| format!("preview_compat_audit: {n}"))
    }
}

/// Inputs gathered by the session.
pub(super) struct GateRequest<'a> {
    pub(super) opts: &'a PreviewOptions,
    pub(super) choice: &'a InstallChoice,
    pub(super) src_app: &'a Path,
    pub(super) team_id: &'a str,
    pub(super) main_profile: &'a ProvisioningProfileMeta,
    pub(super) extension_profiles: &'a [PathBuf],
    /// Prompting is allowed (a terminal, not `--json`, not an MCP call).
    pub(super) interactive: bool,
}

/// The preview command the user ran, rebuilt from its options without `--entitlements`,
/// `--install-mode` and `--yes-share-container`, for the commands printed with a block. With
/// `keep_profiles: false` the `--bundle-id-suffix` and the `--profile` / `--extension-profile`
/// paths are left out (an in-place install keeps the app's bundle IDs and needs profiles for
/// them, which preview then finds itself).
pub(super) fn preview_command_line(opts: &PreviewOptions, keep_profiles: bool) -> String {
    let mut words = vec!["xcloom".to_string(), "preview".to_string()];
    let mut flag = |name: &str, value: &str| {
        words.push(name.to_string());
        words.push(shell_word(value));
    };
    match &opts.target {
        Some(t) => flag("--target", &t.display().to_string()),
        None => flag("--repo", &opts.repo.display().to_string()),
    }
    if let Some(s) = &opts.scheme {
        flag("--scheme", s);
    }
    if !opts.team_id.trim().is_empty() {
        flag("--team-id", opts.team_id.trim());
    }
    if let Some(u) = &opts.device_udid {
        flag("--device-udid", u);
    }
    for (name, path) in [
        ("--p12", &opts.p12),
        ("--cert", &opts.cert),
        ("--key", &opts.key),
        ("--chain", &opts.chain),
    ] {
        if let Some(p) = path {
            flag(name, &p.display().to_string());
        }
    }
    if opts.p12.is_some() && opts.p12_password_env != "XCLOOM_P12_PASSWORD" {
        flag("--p12-password-env", &opts.p12_password_env);
    }
    // An in-place install keeps the app's bundle ID, so the suffix goes with the profiles.
    if keep_profiles {
        if let Some(sfx) = &opts.bundle_id_suffix {
            flag("--bundle-id-suffix", sfx);
        }
        if let Some(p) = &opts.profile {
            flag("--profile", &p.display().to_string());
        }
        for p in &opts.extension_profile {
            flag("--extension-profile", &p.display().to_string());
        }
    }
    if let Some(p) = &opts.prepare_only {
        flag("--prepare-only", &p.display().to_string());
    }
    if let Some(r) = &opts.relay_url {
        flag("--relay-url", r);
    }
    if opts.tunnel != "auto" && !opts.tunnel.is_empty() {
        flag("--tunnel", &opts.tunnel);
    }
    for (on, name) in [
        (opts.live, "--live"),
        (opts.no_runtime, "--no-runtime"),
        (opts.no_overlay, "--no-overlay"),
        (opts.no_badge, "--no-badge"),
        (opts.once, "--once"),
        (opts.persist, "--persist"),
    ] {
        if on {
            words.push(name.to_string());
        }
    }
    words.join(" ")
}

fn ask_in_place_confirmation() -> bool {
    let mut err = std::io::stderr();
    let _ = writeln!(err, "xcloom preview --install-mode in-place:");
    for line in IN_PLACE_WARNING {
        let _ = writeln!(err, "  - {line}");
    }
    let _ = write!(err, "Type 'yes' to install over the app: ");
    let _ = err.flush();
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer).is_ok() && answer.trim() == "yes"
}

/// Write what each bundle asks for, with the shared-data identifiers suffixed the way
/// `--entitlements rewrite` signs them, to `<dir>/<.dev bundle ID>.entitlements`, for the
/// printed `xcloom provision --entitlements` command (so the `.dev` App IDs get their own App
/// Groups and iCloud containers, never the production ones). A bundle ID that is not a plain
/// file name is skipped; an existing file, symlink or not, is replaced by a rename, never
/// written through.
pub(super) fn write_entitlements_files(
    dir: &Path,
    src_app: &Path,
    audit: &CompatAudit,
    suffix: &str,
) -> Vec<(String, PathBuf)> {
    if std::fs::create_dir_all(dir).is_err()
        || !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
    {
        return Vec::new();
    }
    let root_rename = audit
        .bundles
        .iter()
        .find(|b| b.kind == BundleKind::Root)
        .filter(|b| b.bundle_id != b.signed_bundle_id)
        .map(|b| (b.bundle_id.as_str(), b.signed_bundle_id.as_str()));
    let is_macos = src_app.join("Contents").join("Info.plist").is_file();
    let mut out = Vec::new();
    for b in &audit.bundles {
        let Ok(id) = validate_bundle_id(&b.signed_bundle_id) else {
            continue;
        };
        let bundle = match b.kind {
            BundleKind::Root => src_app.to_path_buf(),
            _ => src_app.join(&b.path),
        };
        let compiled = xcloom_pack::archive::read_archived_entitlements(&bundle);
        if compiled.is_empty() {
            continue;
        }
        let decided = signed_entitlements_for(&BundleEntitlementsInput {
            compiled: &compiled,
            profile: None,
            policy: EntitlementsPolicy::Rewrite,
            bundle_id_suffix: suffix,
            team_id: "",
            bundle_id: id,
            root_rename,
            is_macos,
        });
        let path = dir.join(format!("{id}.entitlements"));
        if path.parent() != Some(dir) {
            continue;
        }
        if write_replacing(dir, &path, &plist::Value::Dictionary(decided.signed)).is_ok() {
            out.push((id.to_string(), path));
        }
    }
    out
}

/// Write `value` as XML to a new temporary file in `dir` and rename it over `path`.
fn write_replacing(dir: &Path, path: &Path, value: &plist::Value) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    value.to_writer_xml(&mut tmp)?;
    tmp.persist(path)?;
    Ok(())
}

/// The packaging a passing gate hands on: the `strip` list comes from the audit.
fn packaging_for(
    mode: InstallMode,
    policy: EntitlementsPolicy,
    no_badge: bool,
    overlay_files: Vec<OverlayFile>,
    audit: &CompatAudit,
) -> PreviewPackaging {
    PreviewPackaging {
        install_mode: mode,
        no_badge,
        overlay_files,
        stripped_entitlements: if policy == EntitlementsPolicy::Strip {
            audit.stripped_entitlements()
        } else {
            Vec::new()
        },
    }
}

fn load_profiles(
    main: &ProvisioningProfileMeta,
    extensions: &[PathBuf],
) -> Result<Vec<ProvisioningProfileMeta>> {
    let mut profiles = vec![main.clone()];
    for p in extensions {
        profiles.push(
            ProvisioningProfileMeta::from_file(p)
                .with_context(|| format!("reading extension profile {}", p.display()))?,
        );
    }
    Ok(profiles)
}

/// Audit the source app and apply the decision table. `Err` carries the block message (impact
/// table and next commands) for the user.
pub(super) fn check_preview_install(req: &GateRequest<'_>) -> Result<GateOutcome> {
    let profiles = load_profiles(req.main_profile, req.extension_profiles)?;
    let overlay_files = match req.choice.mode {
        InstallMode::SideBySide => {
            let cfg = xcloom_core::config::XCLoomRepoConfig::load_optional(&req.opts.repo)?;
            let map = cfg.map(|c| c.preview.overlay_files).unwrap_or_default();
            resolve_overlay_files(&map, &req.opts.repo)?
        }
        InstallMode::InPlace => Vec::new(),
    };
    let audit_with = |policy| {
        preview_compat_audit(
            req.src_app,
            &CompatAuditInput {
                bundle_id_suffix: &req.choice.suffix,
                team_id: req.team_id,
                profiles: &profiles,
                policy,
                overlay_files: &overlay_files,
            },
        )
    };
    let audit = audit_with(req.choice.policy)?;
    let needs_confirmation =
        req.choice.mode == InstallMode::InPlace && !req.opts.yes_share_container;
    let mut input = InstallGateInput {
        mode: req.choice.mode,
        policy: req.choice.policy,
        audit: &audit,
        in_place_confirmed: req.opts.yes_share_container,
    };
    // Ask only when everything else already passes, so a refused profile never prompts first.
    if needs_confirmation
        && req.interactive
        && matches!(
            decide_preview_install(&InstallGateInput {
                in_place_confirmed: true,
                ..input
            }),
            InstallGate::Pass { .. }
        )
    {
        input.in_place_confirmed = ask_in_place_confirmation();
    }
    match decide_preview_install(&input) {
        InstallGate::Pass { notes } => {
            let packaging = packaging_for(
                req.choice.mode,
                req.choice.policy,
                req.opts.no_badge,
                overlay_files.clone(),
                &audit,
            );
            let report = json!({
                "install_mode": req.choice.mode.as_str(),
                "entitlements_policy": req.choice.policy.as_str(),
                "stripped_entitlements": packaging.stripped_entitlements,
                "compat_audit": audit,
                "notes": notes,
            });
            Ok(GateOutcome {
                packaging,
                notes,
                report,
            })
        }
        InstallGate::Block { code, reason } => {
            let mut msg = format!("{code}: {reason}\n{}", render_impact_table(&input));
            if code == CODE_ENTITLEMENT_LOSS {
                // Offer `strip` only when the same preview would pass with it.
                let strip_passes = req.choice.policy != EntitlementsPolicy::Strip
                    && audit_with(EntitlementsPolicy::Strip).is_ok_and(|a| {
                        matches!(
                            decide_preview_install(&InstallGateInput {
                                policy: EntitlementsPolicy::Strip,
                                audit: &a,
                                ..input
                            }),
                            InstallGate::Pass { .. }
                        )
                    });
                let target_supports_dev_for = |p: &Path| {
                    let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                    if ext.eq_ignore_ascii_case("ipa") || ext.eq_ignore_ascii_case("xcarchive") {
                        return false;
                    }
                    p.is_dir()
                };
                let dev_for_target = match req.opts.target.as_deref() {
                    Some(target) => target_supports_dev_for(target).then_some(target),
                    None => (!req.opts.repo.as_os_str().is_empty()
                        && target_supports_dev_for(&req.opts.repo))
                    .then_some(req.opts.repo.as_path()),
                };
                let dev_for_scheme = (dev_for_target.is_some() && req.opts.target.is_none())
                    .then_some(req.opts.scheme.as_deref())
                    .flatten();
                let files = if dev_for_target.is_some() {
                    Vec::new()
                } else {
                    write_entitlements_files(
                        &xcloom_core::cache_root::cache_root().join("preview-compat"),
                        req.src_app,
                        &audit,
                        &req.choice.suffix,
                    )
                };
                let cmds = entitlement_loss_commands(&LossCommandsInput {
                    audit: &audit,
                    team_id: req.team_id,
                    dev_for_target,
                    dev_for_scheme,
                    bundle_id_suffix: &req.choice.suffix,
                    entitlements_files: &files,
                    preview_command: &preview_command_line(req.opts, true),
                    preview_command_without_profiles: &preview_command_line(req.opts, false),
                    strip_passes,
                });
                msg.push_str("Next steps (one of):\n");
                msg.push_str(&format!(
                    "  - register the .dev App IDs with these capabilities and fetch .dev Development profiles (creating any required App Groups / iCloud containers from the printed manual checklist in the Developer portal), then run with `--entitlements rewrite`: {}\n",
                    cmds.provision
                ));
                if let Some(strip) = &cmds.strip {
                    msg.push_str(&format!(
                        "  - run without the shared containers and without what the .dev profiles do not grant (the .dev overlay lists what was stripped): {strip}\n"
                    ));
                }
                msg.push_str(&format!(
                    "  - install over the app with your own Development profile, sharing its data: {}",
                    cmds.in_place
                ));
            }
            Err(anyhow!(msg))
        }
    }
}

/// The gate again for a mid-session full-OTA rebuild of `src_app` (a branch can add
/// entitlements the first package did not have): `Ok(Ok(packaging))` to sign it with, with the
/// `strip` list recomputed, or `Ok(Err(block message))` (the impact table, which names bundles,
/// keys and profiles). `Err` is a failure to read the profiles or the app. The in-place warning
/// was confirmed when the session started.
pub(super) fn recheck_for_repackage(
    ctx: &PreviewResignContext,
    src_app: &Path,
) -> Result<std::result::Result<PreviewPackaging, String>> {
    let main = ProvisioningProfileMeta::from_file(&ctx.profile_path)
        .with_context(|| format!("reading {}", ctx.profile_path.display()))?;
    let profiles = load_profiles(&main, &ctx.extra_profile_paths)?;
    let audit = preview_compat_audit(
        src_app,
        &CompatAuditInput {
            bundle_id_suffix: &ctx.bundle_id_suffix,
            team_id: &ctx.team_id,
            profiles: &profiles,
            policy: ctx.entitlements_policy,
            overlay_files: &ctx.packaging.overlay_files,
        },
    )?;
    let input = InstallGateInput {
        mode: ctx.packaging.install_mode,
        policy: ctx.entitlements_policy,
        audit: &audit,
        in_place_confirmed: true,
    };
    Ok(match decide_preview_install(&input) {
        InstallGate::Pass { .. } => Ok(packaging_for(
            ctx.packaging.install_mode,
            ctx.entitlements_policy,
            ctx.packaging.no_badge,
            ctx.packaging.overlay_files.clone(),
            &audit,
        )),
        InstallGate::Block { code, reason } => {
            Err(format!("{code}: {reason}\n{}", render_impact_table(&input)))
        }
    })
}

/// `true` when the preview may ask on the terminal.
pub(super) fn can_prompt(opts: &PreviewOptions, background_for_mcp: bool) -> bool {
    !opts.json && !background_for_mcp && std::io::stdin().is_terminal()
}

#[cfg(test)]
#[path = "install_gate_tests.rs"]
mod tests;
