//! Scheme contents the Direct engine does not reproduce.
//!
//! `xcodebuild` runs a scheme's pre- and post-actions around the build, the archive and the
//! tests, honors `BuildAction buildImplicitDependencies="NO"`, and applies `<TestAction>`
//! sanitizers, diagnostics, coverage, locale/region, attachment retention, and additional
//! options. The Direct engine natively handles confined default `.xctestplan` files,
//! `<SkippedTests>` / `<SelectedTests>`, and `TestAction`/`LaunchAction` environment variables
//! and arguments (failing closed on unmodeled `.xctestplan` options, multi-configuration fan-out,
//! malformed test identifiers, reserved harness env overrides, omitted
//! `shouldUseLaunchSchemeArgsEnv`, and unresolved macros). Any unmodeled attribute or element
//! remains an unsupported input (`<TestAction>` is checked against an explicit allowlist):
//! `--engine auto` builds or tests with `xcodebuild` instead of dropping it, and an explicit
//! `--engine direct` fails naming it. A scheme file the guard cannot read or parse completely is
//! reported the same way.

use super::{
    parse_xcscheme_xml, resolve_storekit_ref_for_scheme_file, ParsedXcscheme, SchemeExecutionAction,
};
use crate::unsupported::UnsupportedInput;
use std::path::Path;
use xcloom_core::config::ApplePlatform;
use xcloom_core::fs_safe::read_bounded_regular_bytes;

/// What the scheme is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemeUse {
    /// `xcloom build` / `run`: the Build action's pre- and post-actions apply.
    Build,
    /// `xcloom archive`: the Build and Archive actions' pre- and post-actions apply.
    Archive,
    /// `xcloom test`: the Build and Test actions' pre- and post-actions, test plans, test
    /// selection, and the test process's arguments and environment apply.
    Test,
}

impl SchemeUse {
    /// Scheme actions whose pre- and post-actions `xcodebuild` runs for this use.
    fn action_owners(self) -> &'static [&'static str] {
        match self {
            SchemeUse::Build => &["BuildAction"],
            SchemeUse::Archive => &["BuildAction", "ArchiveAction"],
            SchemeUse::Test => &["BuildAction", "TestAction"],
        }
    }
}

pub use xcloom_core::fs_safe::MAX_SCHEME_FILE_BYTES;

/// How many identifiers a reason lists before it says how many more there are.
const LISTED: usize = 3;

fn list(ids: &[String]) -> String {
    let mut out = ids
        .iter()
        .take(LISTED)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if ids.len() > LISTED {
        out.push_str(&format!(" and {} more", ids.len() - LISTED));
    }
    out
}

/// Explicit allowlist of `<TestAction>` XML attributes that Direct tests model faithfully or
/// that are known harmless IDE metadata / runtime-diagnostic logging toggles / explicit off-flags.
/// Any attribute or non-default value outside this list fails closed as `[test-option]`.
fn is_allowed_test_action_attr(key: &str, value: &str) -> bool {
    let val = value.trim();
    if key.eq_ignore_ascii_case("buildConfiguration")
        || key.eq_ignore_ascii_case("selectedDebuggerIdentifier")
        || key.eq_ignore_ascii_case("selectedLauncherIdentifier")
    {
        return true;
    }
    if key.eq_ignore_ascii_case("shouldUseLaunchSchemeArgsEnv")
        || key.eq_ignore_ascii_case("shouldAutocreateTestPlan")
        || key.eq_ignore_ascii_case("disableMainThreadChecker")
        || key.eq_ignore_ascii_case("disablePerformanceAntipatternChecker")
        || key.eq_ignore_ascii_case("enableThreadPerformanceChecker")
    {
        return val.eq_ignore_ascii_case("YES") || val.eq_ignore_ascii_case("NO");
    }
    if key.eq_ignore_ascii_case("codeCoverageEnabled")
        || key.eq_ignore_ascii_case("onlyGenerateCoverageForSpecifiedTargets")
        || key.eq_ignore_ascii_case("enableAddressSanitizer")
        || key.eq_ignore_ascii_case("enableASanStackUseAfterReturn")
        || key.eq_ignore_ascii_case("enableMemoryTaggingAddressSanitizer")
        || key.eq_ignore_ascii_case("enableThreadSanitizer")
        || key.eq_ignore_ascii_case("enableUBSanitizer")
        || key.eq_ignore_ascii_case("useCustomWorkingDirectory")
    {
        return val.eq_ignore_ascii_case("NO");
    }
    if key.eq_ignore_ascii_case("language") || key.eq_ignore_ascii_case("region") {
        return val.is_empty();
    }
    false
}

/// Explicit allowlist of `<TestableReference>` XML attributes on non-skipped testables.
///
/// Xcode `IDEFoundation` parses boolean attributes via `-[NSString boolValue]` (`"1"`, `"true"`,
/// `"t"`, `"y"` = YES), so every allowed attribute validates its trimmed value rather than only
/// its name.
fn is_allowed_testable_attr(key: &str, value: &str) -> bool {
    let val = value.trim();
    if key.eq_ignore_ascii_case("skipped") {
        // Callers filter `!t.skipped`, so non-`"NO"` values (`"1"`, `"true"`, `"maybe"`) fail
        // closed rather than silently running skipped tests. Duplicate attributes on any element
        // fail closed earlier via `parse_error`.
        return val.eq_ignore_ascii_case("NO");
    }
    if key.eq_ignore_ascii_case("useTestSelectionWhitelist")
        || key.eq_ignore_ascii_case("parallelizable")
    {
        return val.eq_ignore_ascii_case("YES") || val.eq_ignore_ascii_case("NO");
    }
    false
}

/// Scheme contents of `parsed` (the scheme `scheme`) the Direct engine would ignore for `use_`.
/// A scheme that did not parse completely is one `scheme-action` input, since the part after the
/// problem can hold actions. Argument values are not quoted (they can carry tokens); environment
/// variables are named by key.
///
/// Because this XML-only entry point has no filesystem path, `<TestPlans>` references cannot be
/// read and fail closed here; use [`scheme_file_unsupported_inputs_for_platform`] to resolve and
/// validate on-disk `.xctestplan` files.
pub fn scheme_unsupported_inputs(
    parsed: &ParsedXcscheme,
    scheme: &str,
    use_: SchemeUse,
) -> Vec<UnsupportedInput> {
    scheme_unsupported_inputs_with_test_config(parsed, scheme, use_, None, false)
}

/// Like [`scheme_unsupported_inputs`], except when `allow_build_shell_actions` is `true`
/// (trusted builds with run scripts enabled), `BuildAction` `<PreActions>`/`<PostActions>`
/// `ShellScriptAction` entries are permitted because the Direct engine executes them natively.
/// Non-`ShellScriptAction` actions (including `SendEmailAction` and custom types), `ArchiveAction`
/// / `TestAction` actions, and untrusted builds (`allow_build_shell_actions == false`) remain
/// fail-closed.
pub fn scheme_unsupported_inputs_for_build(
    parsed: &ParsedXcscheme,
    scheme: &str,
    use_: SchemeUse,
    allow_build_shell_actions: bool,
) -> Vec<UnsupportedInput> {
    scheme_unsupported_inputs_with_test_config(
        parsed,
        scheme,
        use_,
        None,
        allow_build_shell_actions,
    )
}

fn scheme_unsupported_inputs_with_test_config(
    parsed: &ParsedXcscheme,
    scheme: &str,
    use_: SchemeUse,
    resolved_test_cfg: Option<&crate::xctestplan::ResolvedSchemeTestConfig>,
    allow_build_shell_actions: bool,
) -> Vec<UnsupportedInput> {
    if let Some(err) = &parsed.parse_error {
        return vec![UnsupportedInput::new(
            "scheme-action",
            None,
            format!("scheme '{scheme}' could not be parsed: {err}"),
        )];
    }
    let mut out = Vec::new();
    let owners = use_.action_owners();
    for a in &parsed.execution_actions {
        if !owners.contains(&a.owner) {
            continue;
        }
        if allow_build_shell_actions
            && a.owner == "BuildAction"
            && a.action_type == SchemeExecutionAction::SHELL_SCRIPT
        {
            continue;
        }
        if use_ == SchemeUse::Test && a.action_type == SchemeExecutionAction::SEND_EMAIL {
            continue;
        }
        let title = if a.title.is_empty() {
            "untitled"
        } else {
            a.title.as_str()
        };
        let phase = if a.post { "post-action" } else { "pre-action" };
        out.push(UnsupportedInput::new(
            "scheme-action",
            None,
            format!("scheme '{scheme}' {} {phase} '{title}'", a.owner),
        ));
    }
    for val in &parsed.build_implicit_dependencies {
        if !val.eq_ignore_ascii_case("YES") {
            out.push(UnsupportedInput::new(
                "scheme-build-setting",
                None,
                format!("scheme '{scheme}' sets BuildAction buildImplicitDependencies=\"{val}\""),
            ));
        }
    }
    if use_ == SchemeUse::Build {
        for (key, val) in &parsed.launch_sanitizer_attributes {
            if !val.trim().eq_ignore_ascii_case("NO") {
                out.push(UnsupportedInput::new(
                    "scheme-build-setting",
                    None,
                    format!("scheme '{scheme}' sets LaunchAction sanitizer {key}=\"{val}\""),
                ));
            }
        }
    }
    if use_ != SchemeUse::Test {
        return out;
    }
    if let Some(cfg) = resolved_test_cfg {
        out.extend(cfg.unsupported_issues.iter().cloned());
    } else {
        if parsed.has_test_plans_element && parsed.test_plans.is_empty() {
            out.push(UnsupportedInput::new(
                "test-plan",
                None,
                format!(
                    "scheme '{scheme}' declares <TestPlans> with no <TestPlanReference> entries"
                ),
            ));
        }
        for plan in &parsed.test_plans {
            let plan = plan.strip_prefix("container:").unwrap_or(plan);
            out.push(UnsupportedInput::new(
                "test-plan",
                None,
                format!("scheme '{scheme}' tests with test plan '{plan}'"),
            ));
        }
        // Validate inline `<SkippedTests>` / `<SelectedTests>` and `TestAction` env/args when
        // `<TestPlans>` is not present.
        if !parsed.has_test_plans_element && parsed.test_plans.is_empty() {
            let scheme_label = Path::new(scheme);
            let inline_cfg = crate::xctestplan::resolve_scheme_test_config_for_file(
                scheme_label,
                parsed,
                None,
                None,
            );
            out.extend(inline_cfg.unsupported_issues);
        }
    }
    for (key, val) in &parsed.test_action_attributes {
        if !is_allowed_test_action_attr(key, val) {
            out.push(UnsupportedInput::new(
                "test-option",
                None,
                format!("scheme '{scheme}' sets unsupported TestAction attribute {key}=\"{val}\""),
            ));
        }
    }
    for elem in &parsed.test_action_extra_elements {
        out.push(UnsupportedInput::new(
            "test-option",
            None,
            format!("scheme '{scheme}' uses unsupported TestAction element <{elem}>"),
        ));
    }
    if !parsed.test_additional_options.is_empty() {
        out.push(UnsupportedInput::new(
            "test-option",
            None,
            format!(
                "scheme '{scheme}' enables {} TestAction additional option(s): {}",
                parsed.test_additional_options.len(),
                list(&parsed.test_additional_options)
            ),
        ));
    }
    for t in parsed.testables.iter().filter(|t| !t.skipped) {
        let name = t.buildable.blueprint_name.as_str();
        for (key, val) in &t.attributes {
            if !is_allowed_testable_attr(key, val) {
                out.push(UnsupportedInput::new(
                    "test-option",
                    Some(name),
                    format!(
                        "scheme '{scheme}' sets unsupported TestableReference attribute {key}=\"{val}\""
                    ),
                ));
            }
        }
        for elem in &t.extra_elements {
            out.push(UnsupportedInput::new(
                "test-option",
                Some(name),
                format!("scheme '{scheme}' uses unsupported TestableReference element <{elem}>"),
            ));
        }
    }
    out
}

/// [`scheme_unsupported_inputs`] of the scheme file `file` (named after its file stem); empty
/// when there is no file. `root`, when given, is the directory the file must resolve inside (the
/// project's confinement root). A file that is a symbolic link, is not a regular file, is larger
/// than [`MAX_SCHEME_FILE_BYTES`], resolves outside `root`, or cannot be read is reported rather
/// than skipped.
///
/// For `SchemeUse::Test`, also checks declared `<StoreKitConfigurationFileReference>` entries:
/// Direct tests only apply StoreKit configurations on `ios-simulator` and only when the referenced
/// `.storekit` file resolves to a regular confined file inside the project root.
pub fn scheme_file_unsupported_inputs_for_platform(
    file: Option<&Path>,
    root: Option<&Path>,
    use_: SchemeUse,
    platform: Option<ApplePlatform>,
) -> Vec<UnsupportedInput> {
    scheme_file_unsupported_inputs_inner(file, root, use_, platform, false)
}

/// Like [`scheme_file_unsupported_inputs`], permitting trusted `BuildAction` `ShellScriptAction`
/// `<PreActions>`/`<PostActions>` when `allow_build_shell_actions` is `true` while keeping
/// non-`ShellScriptAction` execution actions and untrusted builds fail-closed.
pub fn scheme_file_unsupported_inputs_for_build(
    file: Option<&Path>,
    root: Option<&Path>,
    use_: SchemeUse,
    allow_build_shell_actions: bool,
) -> Vec<UnsupportedInput> {
    scheme_file_unsupported_inputs_inner(file, root, use_, None, allow_build_shell_actions)
}

/// Returns `true` when `file` parses cleanly and declares at least one `BuildAction` `<PreActions>`
/// `ShellScriptAction` (which may download or generate `.xcframework`s or local SwiftPM packages
/// before compilation on a trusted build).
pub fn scheme_file_has_build_pre_shell_actions(file: Option<&Path>, root: Option<&Path>) -> bool {
    let Some(file) = file else {
        return false;
    };
    let Ok(raw) = read_scheme_file(file, root) else {
        return false;
    };
    let parsed = parse_xcscheme_xml(&raw);
    parsed.parse_error.is_none()
        && parsed.execution_actions.iter().any(|a| {
            a.owner == "BuildAction"
                && !a.post
                && a.action_type == SchemeExecutionAction::SHELL_SCRIPT
                && !a.script_text.trim().is_empty()
        })
}

fn scheme_file_unsupported_inputs_inner(
    file: Option<&Path>,
    root: Option<&Path>,
    use_: SchemeUse,
    platform: Option<ApplePlatform>,
    allow_build_shell_actions: bool,
) -> Vec<UnsupportedInput> {
    let Some(file) = file else {
        return Vec::new();
    };
    let scheme = file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("scheme");
    match read_scheme_file(file, root) {
        Ok(raw) => {
            let parsed = parse_xcscheme_xml(&raw);
            let owner_container = file
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .unwrap_or(file);
            let effective_root = root.or_else(|| owner_container.parent());
            let resolved_test_cfg =
                (parsed.parse_error.is_none() && use_ == SchemeUse::Test).then(|| {
                    crate::xctestplan::resolve_scheme_test_config_for_file(
                        file,
                        &parsed,
                        effective_root,
                        None,
                    )
                });
            let mut issues = scheme_unsupported_inputs_with_test_config(
                &parsed,
                scheme,
                use_,
                resolved_test_cfg.as_ref(),
                allow_build_shell_actions,
            );
            if parsed.parse_error.is_none()
                && use_ == SchemeUse::Test
                && let Some(raw_sk) = parsed.declared_test_storekit_ref()
            {
                let trimmed = raw_sk.trim();
                let display_sk = if trimmed.is_empty() {
                    "unnamed"
                } else {
                    trimmed
                };
                if platform.is_some_and(|p| p != ApplePlatform::IosSimulator) {
                    issues.push(UnsupportedInput::new(
                        "test-option",
                        None,
                        format!(
                            "scheme '{scheme}' configures StoreKit file '{display_sk}' (Direct tests only apply StoreKit configurations on ios-simulator)"
                        ),
                    ));
                } else if parsed.test_storekit_configuration.is_none()
                    && parsed.test_uses_launch_args_env.is_none()
                {
                    issues.push(UnsupportedInput::new(
                        "test-option",
                        None,
                        format!(
                            "scheme '{scheme}' does not set shouldUseLaunchSchemeArgsEnv to YES or NO for its LaunchAction StoreKit configuration '{display_sk}'"
                        ),
                    ));
                } else {
                    let storekit_root = effective_root;
                    if resolve_storekit_ref_for_scheme_file(
                        file,
                        owner_container,
                        &parsed,
                        storekit_root,
                    )
                    .is_none()
                    {
                        issues.push(UnsupportedInput::new(
                            "test-option",
                            None,
                            format!(
                                "scheme '{scheme}' references StoreKit configuration '{display_sk}' that could not be resolved inside the project root"
                            ),
                        ));
                    }
                }
            }
            issues
        }
        Err(why) => vec![UnsupportedInput::new(
            "scheme-action",
            None,
            format!("scheme '{scheme}' {why}"),
        )],
    }
}

/// [`scheme_file_unsupported_inputs_for_platform`] without a target platform hint.
pub fn scheme_file_unsupported_inputs(
    file: Option<&Path>,
    root: Option<&Path>,
    use_: SchemeUse,
) -> Vec<UnsupportedInput> {
    scheme_file_unsupported_inputs_for_platform(file, root, use_, None)
}

/// Canonical bounded `.xcscheme` reader shared across the workspace.
///
/// Refuses symbolic links, non-regular files (directories, FIFOs, sockets), files larger than
/// [`MAX_SCHEME_FILE_BYTES`], files that change identity (`(dev, ino)`) while being opened,
/// non-UTF-8 content, and — when `root` is `Some` — files resolving outside `root`. The error
/// string explains why the file was not read.
pub fn read_scheme_file(file: &Path, root: Option<&Path>) -> Result<String, String> {
    let bytes = read_bounded_regular_bytes(file, MAX_SCHEME_FILE_BYTES, root)
        .map_err(|err| err.short_reason())?;
    String::from_utf8(bytes).map_err(|_| "file is not UTF-8".to_string())
}
