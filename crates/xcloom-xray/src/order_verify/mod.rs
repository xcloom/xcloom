//! Startup `-order_file` layout verification, LinkMap package attribution, and cold-launch A/B
//! page-fault benchmarking.

mod layout;
mod linkmap;
mod model;
mod render;
mod runner;

pub use layout::verify_macho_order_layout;
pub use linkmap::{
    analyze_linkmap_file_order_contribution, analyze_linkmap_order_contribution,
    classify_linkmap_object, parse_order_file_symbols,
};
pub use model::{
    build_alternating_schedule, AbArm, AbRoundMeasurement, AbScheduleStep, AbVerifyTarget,
    HotSymbolContribution, LaunchRusageSample, LinkMapOrderAnalysis, MachoOrderLayoutCheck,
    OrderFileEntry, OrderVerifyOptions, OrderVerifyReport, OrderVerifyStatus,
    PackageLaunchContribution, PackageOwnerKind,
};
pub use render::{
    render_linkmap_leaderboard_markdown, render_order_verify_json, render_order_verify_markdown,
};
pub use runner::verify_order_file_ab;
#[cfg(test)]
use runner::{
    classify_order_verify_verdict, median_f64, parse_simctl_launch_pid, read_bundle_id_from_app_dir,
};

#[cfg(test)]
mod tests;
