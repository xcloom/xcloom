//! Declarative YAML E2E flow runner (`xcloom e2e run`) and Maestro YAML migrator
//! (`xcloom e2e import-maestro`).

pub mod maestro;
pub mod runner;
pub mod schema;

pub use maestro::{
    convert_maestro_yaml_str, import_maestro_path, render_maestro_migration_human,
    ConvertedMaestroFlow, MaestroMigrationReport, ManualMigrationItem, MigratedFlowSummary,
};
pub use runner::{
    render_e2e_report_human, run_e2e_path, run_e2e_path_with_driver, DaemonE2eDriver, E2eDriver,
    E2eFlowReport, E2eRunOptions, E2eRunReport, E2eStepReport,
};
pub use schema::{
    discover_e2e_flow_files, load_e2e_flow_file, parse_e2e_flow_yaml, E2eAssertStep, E2eAwaitStep,
    E2eDiffUiStep, E2eFlowSpec, E2eLaunchStep, E2eScreenshotStep, E2eScrollStep, E2eStep,
    E2eSwipeStep, E2eTapStep, E2eTypeStep,
};

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
