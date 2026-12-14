use super::*;
use std::collections::BTreeMap;

fn sv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn classifies_ephemeral_command_subshells_accurately() {
    assert!(is_ephemeral_command_subshell_argv(&sv(&[
        "/bin/sh",
        "-c",
        "xcloom sim lease"
    ])));
    assert!(is_ephemeral_command_subshell_argv(&sv(&[
        "/bin/zsh",
        "-lc",
        "xcloom sim lease"
    ])));
    assert!(is_ephemeral_command_subshell_argv(&sv(&[
        "bash",
        "-euo",
        "pipefail",
        "-c",
        "xcloom sim lease"
    ])));
    assert!(is_ephemeral_command_subshell_argv(&sv(&[
        "fish",
        "--command",
        "xcloom sim lease"
    ])));
    assert!(is_ephemeral_command_subshell_argv(&sv(&[
        "-zsh",
        "-ic",
        "xcloom sim lease"
    ])));

    // Interactive shells, scripts, and non-shell hosts must NOT be skipped.
    assert!(!is_ephemeral_command_subshell_argv(&sv(&["-zsh"])));
    assert!(!is_ephemeral_command_subshell_argv(&sv(&[
        "/bin/bash",
        "-l"
    ])));
    assert!(!is_ephemeral_command_subshell_argv(&sv(&[
        "/bin/bash",
        "deploy.sh",
        "-c",
        "Release"
    ])));
    assert!(!is_ephemeral_command_subshell_argv(&sv(&[
        "/usr/local/bin/node",
        "-c",
        "index.js"
    ])));
    assert!(!is_ephemeral_command_subshell_argv(&sv(&[
        "cargo", "test", "-c"
    ])));
}

#[test]
fn walks_past_chained_ephemeral_subshells_to_agent_ancestor() {
    let parents: BTreeMap<u32, u32> = BTreeMap::from([(300, 200), (200, 100), (100, 1)]);
    let argvs: BTreeMap<u32, Vec<String>> = BTreeMap::from([
        (300, sv(&["/bin/sh", "-c", "zsh -lc 'xcloom sim lease'"])),
        (200, sv(&["/bin/zsh", "-lc", "xcloom sim lease"])),
        (
            100,
            sv(&["/usr/local/bin/claude-agent", "--session", "abc"]),
        ),
    ]);
    let resolved = resolve_default_lease_owner_with(
        300,
        |p| parents.get(&p).copied(),
        |p| argvs.contains_key(&p),
        |p| argvs.get(&p).cloned(),
    );
    assert_eq!(resolved.owner_pid, Some(100));
    assert_eq!(resolved.skipped_ephemeral_shells, vec![300, 200]);
    assert!(resolved.warning.is_none());
}

#[test]
fn falls_back_with_ttl_only_warning_when_no_long_lived_ancestor_exists() {
    let parents: BTreeMap<u32, u32> = BTreeMap::from([(300, 200), (200, 1)]);
    let argvs: BTreeMap<u32, Vec<String>> = BTreeMap::from([
        (300, sv(&["/bin/sh", "-c", "xcloom sim lease"])),
        (200, sv(&["/bin/zsh", "-c", "sh -c ..."])),
    ]);
    let resolved = resolve_default_lease_owner_with(
        300,
        |p| parents.get(&p).copied(),
        |p| argvs.contains_key(&p),
        |p| argvs.get(&p).cloned(),
    );
    assert_eq!(resolved.owner_pid, None);
    assert_eq!(resolved.skipped_ephemeral_shells, vec![300, 200]);
    let warn = resolved.warning.expect("should suggest --ttl-only");
    assert!(warn.contains("--ttl-only"), "unexpected warning: {warn}");
}

#[test]
fn parses_macos_procargs2_buffer_layout() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&3i32.to_ne_bytes());
    buf.extend_from_slice(b"/bin/zsh\0\0\0");
    buf.extend_from_slice(b"zsh\0-lc\0xcloom sim lease\0PATH=/usr/bin\0");
    let parsed = parse_macos_procargs2(&buf).unwrap();
    assert_eq!(parsed, sv(&["zsh", "-lc", "xcloom sim lease"]));
    assert!(is_ephemeral_command_subshell_argv(&parsed));
}

#[test]
fn probes_real_current_process_argv() {
    let argv = process_argv_of(std::process::id()).expect("should read own argv");
    assert!(!argv.is_empty());
    assert!(!is_ephemeral_command_subshell_argv(&argv));
}
