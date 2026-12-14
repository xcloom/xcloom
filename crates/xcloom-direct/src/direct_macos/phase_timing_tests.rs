use super::*;

fn ms(v: u64) -> u64 {
    v * 1000
}

#[test]
fn empty_or_zero_wall_returns_zeros() {
    assert_eq!(
        attribute_overlapped_wall_ms(0, 0, &[]),
        OverlappedPhaseMs::default()
    );
    assert_eq!(
        attribute_overlapped_wall_ms(500, ms(500), &[]),
        OverlappedPhaseMs::default()
    );
    // Inverted intervals are ignored safely.
    assert_eq!(
        attribute_overlapped_wall_ms(
            100,
            ms(100),
            &[WallInterval {
                start_us: ms(80),
                end_us: ms(20),
                bucket: PhaseBucket::Compile,
            }]
        ),
        OverlappedPhaseMs::default()
    );
}

#[test]
fn sequential_disjoint_intervals_receive_exact_durations() {
    let out = attribute_overlapped_wall_ms(
        1000,
        ms(1000),
        &[
            WallInterval {
                start_us: ms(0),
                end_us: ms(200),
                bucket: PhaseBucket::Spm,
            },
            WallInterval {
                start_us: ms(200),
                end_us: ms(500),
                bucket: PhaseBucket::Scripts,
            },
            WallInterval {
                start_us: ms(500),
                end_us: ms(600),
                bucket: PhaseBucket::Assets,
            },
            WallInterval {
                start_us: ms(600),
                end_us: ms(1000),
                bucket: PhaseBucket::Compile,
            },
        ],
    );
    assert_eq!(out.spm_ms, 200);
    assert_eq!(out.scripts_ms, 300);
    assert_eq!(out.assets_ms, 100);
    assert_eq!(out.compile_ms, 400);
    assert_eq!(out.total_ms(), 1000);
}

#[test]
fn parallel_same_bucket_spans_are_not_double_counted_or_overweighted() {
    // 50 concurrent SPM targets running during [0, 400) alongside 1 Scripts phase [0, 400).
    let mut ivs: Vec<WallInterval> = (0..50)
        .map(|_| WallInterval {
            start_us: ms(0),
            end_us: ms(400),
            bucket: PhaseBucket::Spm,
        })
        .collect();
    ivs.push(WallInterval {
        start_us: ms(0),
        end_us: ms(400),
        bucket: PhaseBucket::Scripts,
    });
    let out = attribute_overlapped_wall_ms(400, ms(400), &ivs);
    assert_eq!(out.spm_ms, 200);
    assert_eq!(out.scripts_ms, 200);
    assert_eq!(out.assets_ms, 0);
    assert_eq!(out.compile_ms, 0);
    assert_eq!(out.total_ms(), 400);
}

#[test]
fn swiftfin_shaped_phase2_timeline_stays_additive_and_under_wall() {
    // Mirrors real Swiftfin 1-line edit Phase 2 (wall = 4349 ms):
    // - SPM setup + targets + macros: [0, 366)
    // - Assets: [156, 181)
    // - PreCompile scripts: [157, 2153)
    // - Overlapped Swiftfin compile: [2156, 4348)
    let out = attribute_overlapped_wall_ms(
        4349,
        ms(4349),
        &[
            WallInterval {
                start_us: ms(0),
                end_us: ms(366),
                bucket: PhaseBucket::Spm,
            },
            WallInterval {
                start_us: ms(156),
                end_us: ms(181),
                bucket: PhaseBucket::Assets,
            },
            WallInterval {
                start_us: ms(157),
                end_us: ms(2153),
                bucket: PhaseBucket::Scripts,
            },
            WallInterval {
                start_us: ms(2156),
                end_us: ms(4348),
                bucket: PhaseBucket::Compile,
            },
        ],
    );
    assert!(out.total_ms() <= 4349, "must never exceed wall: {out:?}");
    assert_eq!(
        out.total_ms(),
        4345,
        "only the 3ms+1ms gaps stay unattributed"
    );
    assert_eq!(out.compile_ms, 2192);
    assert!(
        out.scripts_ms >= 1800,
        "scripts must capture PreCompile time: {out:?}"
    );
    assert!(out.spm_ms > 200 && out.spm_ms < 366, "{out:?}");
}

#[test]
fn out_of_bounds_intervals_are_clamped_to_wall_ms() {
    let out = attribute_overlapped_wall_ms(
        100,
        ms(100),
        &[
            WallInterval {
                start_us: ms(0),
                end_us: ms(500),
                bucket: PhaseBucket::Compile,
            },
            WallInterval {
                start_us: ms(50),
                end_us: ms(300),
                bucket: PhaseBucket::Scripts,
            },
        ],
    );
    assert_eq!(out.compile_ms, 75);
    assert_eq!(out.scripts_ms, 25);
    assert_eq!(out.total_ms(), 100);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 48,
        max_shrink_iters: 64,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]
    #[test]
    fn attribution_is_bounded_by_wall_and_permutation_invariant(
        wall_ms in 0u64..20_000u64,
        extra_us in 0u64..1000u64,
        raw_ivs in proptest::collection::vec((0u64..25_000_000u64, 0u64..25_000_000u64, 0usize..4usize), 0..24),
    ) {
        let wall_us = wall_ms * 1000 + extra_us;
        let buckets = [
            PhaseBucket::Spm,
            PhaseBucket::Scripts,
            PhaseBucket::Assets,
            PhaseBucket::Compile,
        ];
        let ivs: Vec<WallInterval> = raw_ivs
            .into_iter()
            .map(|(s, e, b)| WallInterval {
                start_us: s,
                end_us: e,
                bucket: buckets[b],
            })
            .collect();
        let out = attribute_overlapped_wall_ms(wall_ms, wall_us, &ivs);
        proptest::prop_assert!(out.total_ms() <= wall_ms);

        let mut rev = ivs.clone();
        rev.reverse();
        let out_rev = attribute_overlapped_wall_ms(wall_ms, wall_us, &rev);
        proptest::prop_assert_eq!(out, out_rev);
    }
}
