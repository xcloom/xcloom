use super::*;
use serde_json::json;

const TTY: TermEnv = TermEnv {
    is_tty: true,
    no_color: false,
    dumb: false,
    ci: false,
};
const PIPE: TermEnv = TermEnv {
    is_tty: false,
    no_color: false,
    dumb: false,
    ci: false,
};

fn running(phases: Value, current: &str) -> Value {
    json!({ "status": "running", "current_phase": current, "phases": phases })
}

#[test]
fn running_line_numbers_phases_and_names_the_one_that_just_finished() {
    let p = running(
        json!([
            { "key": "queue", "label": "Queue", "seconds": 0.8, "status": "done" },
            { "key": "cas_prefetch", "label": "Cache prefetch", "seconds": 1.94, "status": "done" },
            { "key": "compile", "label": "Compile & link", "seconds": 3.0, "status": "running" }
        ]),
        "compile",
    );
    assert_eq!(
        running_line(&p, "compile", "Compile & link"),
        "xcloom: [3] Compile & link (Cache prefetch 1.9s)"
    );
    // The first phase has nothing before it; no duration is invented.
    let first = running(
        json!([{ "key": "queue", "label": "Queue", "seconds": 0.1, "status": "running" }]),
        "queue",
    );
    assert_eq!(running_line(&first, "queue", "Queue"), "xcloom: [1] Queue");
}

#[test]
fn status_lines_are_timestamped_in_pipes_and_highlighted_on_a_terminal() {
    let line = "xcloom: [3] Compile & link (Cache prefetch 1.9s)";
    // 2026-11-28 21:30:04 UTC
    let t = 1_795_901_404;
    assert_eq!(
        decorate_status_line(line, PIPE, t),
        format!("[21:30:04Z] {line}")
    );
    let ci_pipe = TermEnv { ci: true, ..PIPE };
    assert!(decorate_status_line(line, ci_pipe, t).starts_with("[21:30:04Z] xcloom: [3]"));
    let tty = decorate_status_line(line, TTY, t);
    assert_eq!(
        tty,
        "xcloom: [3] \x1b[1mCompile & link\x1b[0m\x1b[2m (Cache prefetch 1.9s)\x1b[0m"
    );
    let no_color = TermEnv {
        no_color: true,
        ..TTY
    };
    assert_eq!(decorate_status_line(line, no_color, t), line);
    // Queue lines (no phase number) pass through unchanged on a terminal.
    assert_eq!(
        decorate_status_line("xcloom: queued #2/5", TTY, t),
        "xcloom: queued #2/5"
    );
}

#[test]
fn queued_line_links_the_console_only_on_an_interactive_terminal() {
    let url = "https://console.example.com/builds/vx_20261129_ab12";
    assert_eq!(
        queued_line("vx_20261129_ab12", Some(url), PIPE),
        format!("xcloom: build vx_20261129_ab12 queued -> {url}")
    );
    assert_eq!(
        queued_line("vx_20261129_ab12", Some(url), TTY),
        format!("xcloom: build vx_20261129_ab12 queued -> \x1b]8;;{url}\x1b\\{url}\x1b]8;;\x1b\\")
    );
    assert_eq!(
        queued_line("vx_20261129_ab12", None, TTY),
        "xcloom: build vx_20261129_ab12 queued"
    );
}

#[test]
fn console_url_prefers_the_server_value_then_env_then_api_base() {
    use crate::cloud_api::console_build_url;
    let api = "https://cloud.example.com/";
    let with_server =
        json!({ "build_id": "vx_1", "console_url": "https://console.example.com/builds/vx_1" });
    assert_eq!(
        console_build_url(&with_server, api, Some("https://other.example.com")).as_deref(),
        Some("https://console.example.com/builds/vx_1")
    );
    let plain = json!({ "build_id": "vx_1" });
    assert_eq!(
        console_build_url(&plain, api, Some("https://console.example.com/")).as_deref(),
        Some("https://console.example.com/builds/vx_1")
    );
    assert_eq!(
        console_build_url(&plain, api, None).as_deref(),
        Some("https://cloud.example.com/builds/vx_1")
    );
    // An escape sequence from the server is never printed; the derived URL is used instead.
    let hostile = json!({ "build_id": "vx_1", "console_url": "https://x/\x1b]8;;evil" });
    assert_eq!(
        console_build_url(&hostile, api, None).as_deref(),
        Some("https://cloud.example.com/builds/vx_1")
    );
    assert!(console_build_url(&json!({ "build_id": "../etc" }), api, None).is_none());
}

#[test]
fn failure_card_shows_the_top_diagnosis_console_link_and_logs_command() {
    let build = json!({
        "build_id": "vx_20261129_ab12",
        "status": "failed",
        "error": "xcodebuild exited with 65",
        "console_url": "https://console.example.com/builds/vx_20261129_ab12",
        "remote_explain": {
            "matched": true,
            "diagnoses": [{
                "title": "No provisioning profile matches the bundle ID",
                "root_cause": "The profile for com.example.app is missing on the worker.",
                "suggested_commands": ["xcloom provision --bundle-id com.example.app"]
            }]
        }
    });
    let card = failure_card(&build, PIPE).unwrap();
    assert_eq!(
        card,
        "Likely cause: No provisioning profile matches the bundle ID\n  The profile for com.example.app is missing on the worker.\n  Try: xcloom provision --bundle-id com.example.app\nConsole: https://console.example.com/builds/vx_20261129_ab12\nRun 'xcloom builds logs vx_20261129_ab12 --errors' for the full error output."
    );
    // Successful and local builds get no card.
    assert!(failure_card(
        &json!({ "status": "succeeded", "build_id": "vx_1", "console_url": "https://c/x" }),
        PIPE
    )
    .is_none());
    assert!(failure_card(&json!({ "status": "failed", "build_id": "vx_1" }), PIPE).is_none());
    // Server explain unavailable: still the link and the logs command.
    let bare = json!({
        "build_id": "vx_2", "status": "failed", "error": "",
        "console_url": "https://c.example/builds/vx_2",
        "remote_explain": { "unavailable": "HTTP 404 Not Found" }
    });
    let card = failure_card(&bare, PIPE).unwrap();
    assert!(
        card.starts_with("Console: https://c.example/builds/vx_2"),
        "{card}"
    );
    assert!(card.ends_with("Run 'xcloom builds logs vx_2 --errors' for the full error output."));
}

#[test]
fn running_line_and_summary_render_vm_boot_badge_and_live_compile_progress() {
    let p = json!({
        "status": "running",
        "current_phase": "compile",
        "vm_boot_kind": "warm_reuse",
        "progress": {
            "targets_done": 4,
            "targets_total": 12,
            "cache_hits": 3,
            "cache_misses": 1,
            "active_target": "CoreKit"
        },
        "phases": [
            { "key": "queue", "label": "Queue", "seconds": 0.4, "status": "done" },
            { "key": "compile", "label": "Compile & link", "seconds": 2.0, "status": "running" }
        ]
    });
    assert_eq!(
        running_line(&p, "compile", "Compile & link"),
        "xcloom: [2] Compile & link [warm VM] · 4/12 (3 cached) (Queue 0.4s)"
    );
    assert_eq!(vm_boot_badge(Some("virgin_standby")), Some("standby VM"));
    assert_eq!(vm_boot_badge(Some("cold_clone")), Some("cold VM"));
    assert_eq!(vm_boot_badge(Some("other")), None);

    let summary = crate::build_flow::format_summary(&json!({
        "build_id": "vx_1",
        "status": "succeeded",
        "mode": "build",
        "total_seconds": 6.2,
        "engine": "direct",
        "vm_boot_kind": "virgin_standby"
    }));
    assert!(
        summary.contains("| engine direct | standby VM"),
        "{summary}"
    );
}
