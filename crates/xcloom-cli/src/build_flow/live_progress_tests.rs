use super::*;

fn ms(v: u64) -> Duration {
    Duration::from_millis(v)
}

#[test]
fn direct_engine_frame_shows_targets_and_the_active_one() {
    let counters = DirectProgressCounters::default();
    counters.set_targets_total(6);
    counters.record_target_done(Some("ShowcaseKit"));
    counters.record_target_done(Some("Models"));
    counters.record_target_done(Some("Net"));
    counters.record_target_done(None);
    counters.set_active_target(Some("ShowcaseShaders"));
    assert_eq!(
        format_build_progress(
            "BenchShowcase",
            &BuildProgressView::read(&counters),
            ms(6_240)
        ),
        "  Building BenchShowcase  4/6 targets  compiling ShowcaseShaders  6.2s"
    );
}

#[test]
fn finished_target_leaves_the_line_and_the_app_target_shows_while_it_compiles() {
    // Before the fix the line kept `ShowcaseShaders` after it finished (record_target_done set
    // it as the active target) and hid the app target because it is named like the scheme.
    let counters = DirectProgressCounters::default();
    counters.set_targets_total(2);
    counters.set_active_target(Some("ShowcaseShaders"));
    counters.record_target_done(Some("ShowcaseShaders"));
    assert_eq!(
        format_build_progress(
            "BenchShowcase",
            &BuildProgressView::read(&counters),
            ms(2_800)
        ),
        "  Building BenchShowcase  1/2 targets  2.8s"
    );
    counters.set_active_target(Some("BenchShowcase"));
    assert_eq!(
        format_build_progress(
            "BenchShowcase",
            &BuildProgressView::read(&counters),
            ms(4_100)
        ),
        "  Building BenchShowcase  1/2 targets  compiling BenchShowcase  4.1s"
    );
    // The app target was compiled; linking and signing follow under the same active name.
    counters.record_target_done(Some("BenchShowcase"));
    counters.set_active_target(Some("BenchShowcase"));
    assert_eq!(
        format_build_progress(
            "BenchShowcase",
            &BuildProgressView::read(&counters),
            ms(5_900)
        ),
        "  Building BenchShowcase  2/2 targets  5.9s"
    );
}

#[test]
fn xcodebuild_frame_counts_tasks_when_no_targets_are_planned() {
    let counters = DirectProgressCounters::default();
    for _ in 0..37 {
        counters.record_task(Some("ShowcaseShaders"));
    }
    assert_eq!(
        format_build_progress(
            "BenchShowcase",
            &BuildProgressView::read(&counters),
            ms(900)
        ),
        "  Building BenchShowcase  37 tasks  compiling ShowcaseShaders  0.9s"
    );
    let one = DirectProgressCounters::default();
    one.record_task(None);
    assert_eq!(
        format_build_progress("App", &BuildProgressView::read(&one), ms(300)),
        "  Building App  1 task  0.3s"
    );
}

#[test]
fn frame_before_any_progress_and_with_a_blank_active_target() {
    assert_eq!(
        format_build_progress("BenchShowcase", &BuildProgressView::default(), ms(260)),
        "  Building BenchShowcase  0.3s"
    );
    let blank = BuildProgressView {
        active_target: Some("  ".into()),
        ..Default::default()
    };
    assert_eq!(
        format_build_progress("App", &blank, ms(12_000)),
        "  Building App  12.0s"
    );
}

#[test]
fn finish_returns_after_the_thread_stops_even_before_the_first_frame() {
    // Started and finished at once: the thread must exit on the stop message without waiting
    // for a frame, and draw nothing (it never passed FIRST_FRAME_AFTER).
    for mode in [ProgressMode::Live, ProgressMode::Lines] {
        let live = LiveBuildProgress::start(
            "App".into(),
            Arc::new(DirectProgressCounters::default()),
            Instant::now(),
            mode,
        );
        live.finish();
    }
}

#[test]
fn progress_mode_is_live_on_a_terminal_lines_elsewhere_and_off_for_json() {
    const PIPE: TermEnv = TermEnv {
        is_tty: false,
        no_color: false,
        dumb: false,
        ci: false,
    };
    let tty = TermEnv {
        is_tty: true,
        ..PIPE
    };
    let dumb_tty = TermEnv { dumb: true, ..tty };
    let ci_pipe = TermEnv { ci: true, ..PIPE };
    let auto = LocalBuildEngine::Auto;
    assert_eq!(progress_mode(tty, false, auto), Some(ProgressMode::Live));
    assert_eq!(progress_mode(PIPE, false, auto), Some(ProgressMode::Lines));
    assert_eq!(
        progress_mode(ci_pipe, false, LocalBuildEngine::Direct),
        Some(ProgressMode::Lines)
    );
    assert_eq!(
        progress_mode(dumb_tty, false, auto),
        Some(ProgressMode::Lines)
    );
    for env in [tty, PIPE, dumb_tty] {
        assert_eq!(progress_mode(env, true, auto), None, "{env:?}");
    }
    // `--engine xcodebuild` keeps its own step lines in a pipe; a terminal still gets the line.
    assert_eq!(
        progress_mode(PIPE, false, LocalBuildEngine::Xcodebuild),
        None
    );
    assert_eq!(
        progress_mode(tty, false, LocalBuildEngine::Xcodebuild),
        Some(ProgressMode::Live)
    );
}

fn done(name: Option<&str>, at_ms: u64) -> (Option<String>, Duration) {
    (name.map(str::to_string), ms(at_ms))
}

#[test]
fn line_mode_prints_each_finished_target_once_in_order() {
    let mut log = LineLog::default();
    let view = BuildProgressView {
        targets_total: 2,
        ..Default::default()
    };
    // Under a second: nothing yet, and nothing is consumed.
    assert!(log
        .next_lines(
            "BenchShowcase",
            &view,
            &[done(Some("ShowcaseShaders"), 400)],
            ms(600),
            false
        )
        .is_empty());
    assert_eq!(log.printed(), 0);
    assert_eq!(
        log.next_lines(
            "BenchShowcase",
            &view,
            &[done(Some("ShowcaseShaders"), 400)],
            ms(2_700),
            false
        ),
        vec!["  [1/2] ShowcaseShaders  done at 0.4s"]
    );
    assert_eq!(log.printed(), 1);
    // Nothing new and not quiet for long: no line.
    assert!(log
        .next_lines("BenchShowcase", &view, &[], ms(3_000), false)
        .is_empty());
    assert_eq!(
        log.next_lines(
            "BenchShowcase",
            &view,
            &[done(Some("BenchShowcase"), 5_400), done(None, 5_420)],
            ms(5_500),
            true
        ),
        vec![
            "  [2/2] BenchShowcase  done at 5.4s",
            // More targets than planned: the total grows with the count.
            "  [3/3] target  done at 5.4s",
        ]
    );
}

#[test]
fn line_mode_prints_the_status_line_after_ten_quiet_seconds_but_not_at_the_end() {
    let mut log = LineLog::default();
    let view = BuildProgressView {
        targets_total: 2,
        targets_done: 1,
        active_target: Some("BenchShowcase".into()),
        ..Default::default()
    };
    assert_eq!(
        log.next_lines(
            "BenchShowcase",
            &view,
            &[done(Some("Kit"), 1_000)],
            ms(1_100),
            false
        ),
        vec!["  [1/2] Kit  done at 1.0s"]
    );
    assert!(log
        .next_lines("BenchShowcase", &view, &[], ms(11_000), false)
        .is_empty());
    assert_eq!(
        log.next_lines("BenchShowcase", &view, &[], ms(11_100), false),
        vec!["  Building BenchShowcase  1/2 targets  compiling BenchShowcase  11.1s"]
    );
    assert!(log
        .next_lines("BenchShowcase", &view, &[], ms(15_000), false)
        .is_empty());
    // The final call never prints a status line: the summary follows.
    assert!(log
        .next_lines("BenchShowcase", &view, &[], ms(40_000), true)
        .is_empty());
    // A build under a second prints nothing at all, even at the end.
    let mut fast = LineLog::default();
    assert!(fast
        .next_lines("App", &view, &[done(Some("Kit"), 20)], ms(40), true)
        .is_empty());
}

#[test]
fn progress_frame_paints_only_the_verb_and_only_with_color() {
    let frame = crate::term_style::live_line_frame("  Building App  1/2 targets  3.0s", 80);
    let plain = paint_progress_frame(&frame, false);
    assert_eq!(plain, frame);
    let colored = paint_progress_frame(&frame, true);
    assert!(
        colored.contains("\x1b[1;36mBuilding\x1b[0m App  1/2 targets  3.0s"),
        "{colored:?}"
    );
    assert_eq!(colored.matches("\x1b[1;36m").count(), 1);
}
