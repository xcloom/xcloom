//! `xcodebuild` + prebuilt `.ipa`/`.xcarchive` branches of `run_local_pipeline`.

mod cmd;
mod execute;
mod prebuilt;
mod prepare;
mod upload;

#[cfg(test)]
pub(crate) use cmd::{
    build_local_xcodebuild_cmd, classify_xcodebuild_build_kind,
    ensure_xcodebuild_fallback_disables_debug_dylib_for_two_layer, LocalXcodebuildCmdInput,
};
pub use upload::bump_archive_short_version;
#[cfg(test)]
pub(crate) use upload::{
    build_local_xcodebuild_pack_ipa_options, upload_local_testflight_with_closed_train_retry,
    ClosedTrainRetry, LocalPackIpaInput, LocalTestflightUploadRequest,
};

use crate::local_pipeline::options::LocalBuildOptions;
use crate::local_pipeline::report::finalize_xcodebuild_pipeline_json;
use crate::product_reuse;
use anyhow::Result;
use serde_json::Value;
use std::path::PathBuf;
use std::time::Instant;
use xcloom_core::config::{ApplePlatform, XCLoomRepoConfig};

pub(in crate::local_pipeline) struct LocalXcodebuildBranchCtx {
    pub(in crate::local_pipeline) opts: LocalBuildOptions,
    pub(in crate::local_pipeline) repo_real: PathBuf,
    pub(in crate::local_pipeline) repo_id: String,
    pub(in crate::local_pipeline) t_start: Instant,
    pub(in crate::local_pipeline) vcfg_init: Option<XCLoomRepoConfig>,
    pub(in crate::local_pipeline) platform_early: ApplePlatform,
    pub(in crate::local_pipeline) cache_base: PathBuf,
    pub(in crate::local_pipeline) l1_dir: PathBuf,
    pub(in crate::local_pipeline) dd_dir: PathBuf,
    pub(in crate::local_pipeline) work_dir: PathBuf,
    pub(in crate::local_pipeline) reuse_eligible: bool,
    pub(in crate::local_pipeline) prefetched_tree: Option<product_reuse::TreeFingerprint>,
    pub(in crate::local_pipeline) reuse_request: Option<String>,
    pub(in crate::local_pipeline) engine_fallback_reason: Option<String>,
    pub(in crate::local_pipeline) project_generator_prepared: bool,
}

pub(in crate::local_pipeline) async fn run_local_xcodebuild_branch(
    ctx: LocalXcodebuildBranchCtx,
) -> Result<Value> {
    if let Some(ref pre_ipa) = ctx.opts.prebuilt_ipa {
        return prebuilt::run_prebuilt_ipa_fast_path(
            pre_ipa,
            &ctx.opts,
            ctx.vcfg_init.as_ref(),
            ctx.platform_early,
            ctx.t_start,
        )
        .await;
    }
    if let Some(ref pre_arch) = ctx.opts.archive_path {
        return prebuilt::run_prebuilt_archive_fast_path(
            pre_arch,
            &ctx.opts,
            ctx.vcfg_init.as_ref(),
            ctx.platform_early,
            &ctx.work_dir,
            ctx.t_start,
        )
        .await;
    }

    let mut env = prepare::prepare_xcodebuild_env(ctx)?;
    let (reuse_hit, product_reuse_check_ms) = prepare::try_product_reuse_hit(&mut env)?;
    if let Some(out) = reuse_hit {
        return Ok(out);
    }

    let ws = prepare::prepare_warm_slot_and_overlay(&mut env).await?;
    let mut cas = prepare::start_local_cas_server(&mut env, &ws.exec_dd)?;
    let (mut env, mut wt_cache) = prepare::build_exec_cache_session(
        env,
        &ws.exec_repo,
        &ws.exec_dd,
        ws.warm_slot_lease.is_some(),
    );

    let mut result = execute::execute_local_xcodebuild_run(
        &mut env,
        &ws,
        &cas,
        &mut wt_cache,
        product_reuse_check_ms,
    )
    .await;

    let t_cas_shutdown = Instant::now();
    cas.cas_handle.shutdown().await;
    drop(cas.sock_tmp);
    drop(ws.warm_slot_lease);
    let cas_shutdown_ms = prepare::elapsed_ms(t_cas_shutdown);
    if let Ok(ref mut val) = result {
        finalize_xcodebuild_pipeline_json(
            val,
            env.opts.engine,
            env.engine_fallback_reason.as_deref(),
            cas_shutdown_ms,
            prepare::elapsed_ms(env.t_start),
        );
    }
    result
}

#[cfg(test)]
#[path = "../xcodebuild_tests.rs"]
mod build_kind_tests;
