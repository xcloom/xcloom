use super::*;
use crate::local_pipeline::direct::{
    post_build_cas_copies, should_push_direct_remote_cas, should_stage_direct_host_outbox,
    PostBuildCasCopies,
};
use crate::local_pipeline::LocalBuildOptions;
use xcloom_cas::DirectRemoteCasConfig;

#[test]
fn local_untrusted_pr_flag_is_strict_on_every_axis() {
    let strict = JobSecurityCapabilities::from_local_flags(true, false);
    assert!(strict.read_only_cache);
    assert!(strict.lock_hooks_and_plugins);
    assert!(strict.untrusted_source());
    assert!(!strict.allows_repo_code());
    assert!(!strict.reusable_vm);

    let open = JobSecurityCapabilities::from_local_flags(false, false);
    assert_eq!(open, JobSecurityCapabilities::default());
    assert!(!open.untrusted_source());
    assert!(open.allows_repo_code());

    let hosted = JobSecurityCapabilities::from_local_flags(false, true);
    assert!(hosted.hosted_ephemeral_vm);
    assert!(!hosted.untrusted_source());
}

#[test]
fn untrusted_source_is_set_by_either_axis() {
    for (ro, lock, want) in [
        (false, false, false),
        (true, false, true),
        (false, true, true),
        (true, true, true),
    ] {
        let caps = JobSecurityCapabilities {
            read_only_cache: ro,
            lock_hooks_and_plugins: lock,
            ..Default::default()
        };
        assert_eq!(caps.untrusted_source(), want, "ro={ro} lock={lock}");
    }
}

#[test]
fn local_options_without_capabilities_keep_the_untrusted_pr_flag_meaning() {
    for untrusted_pr in [false, true] {
        let opts = LocalBuildOptions {
            untrusted_pr,
            ..Default::default()
        };
        assert_eq!(
            opts.security(),
            JobSecurityCapabilities::from_local_flags(untrusted_pr, false)
        );
    }
}

#[test]
fn explicit_capabilities_override_the_legacy_flag() {
    // A remote hosted own-repo build: hooks locked, cache writable.
    let caps = JobSecurityCapabilities {
        read_only_cache: false,
        lock_hooks_and_plugins: true,
        hosted_ephemeral_vm: true,
        reusable_vm: true,
    };
    let opts = LocalBuildOptions {
        untrusted_pr: true,
        capabilities: Some(caps),
        ..Default::default()
    };
    assert_eq!(opts.security(), caps);
}

#[test]
fn hooks_locked_build_with_writable_cache_still_pushes_direct_cas() {
    let caps = JobSecurityCapabilities {
        read_only_cache: false,
        lock_hooks_and_plugins: true,
        ..Default::default()
    };
    // No worker override: only the cache axis decides.
    let local = LocalBuildOptions {
        untrusted_pr: true,
        capabilities: Some(caps),
        ..Default::default()
    };
    assert!(should_push_direct_remote_cas(&local, false));
    assert!(should_stage_direct_host_outbox(&local, None));
    assert!(!should_push_direct_remote_cas(&local, true));

    // Read-only cache without override never pushes or stages, whatever the hook axis says.
    for lock in [false, true] {
        let ro = LocalBuildOptions {
            capabilities: Some(JobSecurityCapabilities {
                read_only_cache: true,
                lock_hooks_and_plugins: lock,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(!should_push_direct_remote_cas(&ro, false), "lock={lock}");
        assert!(!should_stage_direct_host_outbox(&ro, None), "lock={lock}");
    }

    // A read-only-cache build never pushes, even through a writable override.
    let with_override = LocalBuildOptions {
        capabilities: Some(JobSecurityCapabilities {
            read_only_cache: true,
            ..Default::default()
        }),
        remote_cas_config_override: Some(DirectRemoteCasConfig::new("https://cas.example")),
        ..Default::default()
    };
    assert!(!should_push_direct_remote_cas(&with_override, false));
    assert!(!should_push_direct_remote_cas(&with_override, true));
}

#[test]
fn staging_outbox_adds_a_copy_and_never_replaces_the_network_push() {
    let writable = LocalBuildOptions::default();
    let read_only = LocalBuildOptions {
        capabilities: Some(JobSecurityCapabilities {
            read_only_cache: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let copies = |network_push, outbox| PostBuildCasCopies {
        network_push,
        outbox,
    };
    // (options, remote client read-only?, scope plan ready, outbox hooks) -> copies
    let table: [(
        &LocalBuildOptions,
        Option<bool>,
        bool,
        bool,
        PostBuildCasCopies,
    ); 8] = [
        // Both apply: both run (an outbox used to skip the network push).
        (&writable, Some(false), true, true, copies(true, true)),
        (&writable, Some(false), true, false, copies(true, false)),
        // No remote client: the outbox is the only copy.
        (&writable, None, false, true, copies(false, true)),
        // No scope plan: nothing to push, the outbox still gets its copy.
        (&writable, Some(false), false, true, copies(false, true)),
        // A read-only client pushes nothing and stages nothing.
        (&writable, Some(true), true, true, copies(false, false)),
        // A read-only-cache build makes no copy at all.
        (&read_only, Some(false), true, true, copies(false, false)),
        (&read_only, None, false, true, copies(false, false)),
        (&writable, None, false, false, copies(false, false)),
    ];
    for (opts, client_ro, plan, outbox, want) in table {
        assert_eq!(
            post_build_cas_copies(opts, client_ro, plan, outbox),
            want,
            "read_only_cache={} client_ro={client_ro:?} plan={plan} outbox={outbox}",
            opts.security().read_only_cache
        );
    }
}

#[test]
fn read_only_cache_never_writes_the_shared_swiftpm_store() {
    use crate::local_pipeline::{
        may_publish_shared_source_packages, may_resolve_into_shared_spm_store,
    };
    let with = |caps: JobSecurityCapabilities, hosted: bool| LocalBuildOptions {
        capabilities: Some(caps),
        hosted_ephemeral_vm: hosted,
        ..Default::default()
    };
    let open = JobSecurityCapabilities::default();
    assert!(may_resolve_into_shared_spm_store(&with(open, false)));
    assert!(may_publish_shared_source_packages(&with(open, false)));
    assert!(!may_publish_shared_source_packages(&with(open, true)));

    // Non-fork build whose server marked Direct-CAS read-only, repository code allowed.
    let ro = JobSecurityCapabilities {
        read_only_cache: true,
        ..Default::default()
    };
    assert!(!may_resolve_into_shared_spm_store(&with(ro, false)));
    assert!(!may_publish_shared_source_packages(&with(ro, false)));

    let locked = JobSecurityCapabilities {
        lock_hooks_and_plugins: true,
        ..Default::default()
    };
    assert!(!may_resolve_into_shared_spm_store(&with(locked, false)));
    assert!(may_publish_shared_source_packages(&with(locked, false)));
}
