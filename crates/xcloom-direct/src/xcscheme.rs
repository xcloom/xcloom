//! Unified pure-Rust `.xcscheme` XML parser and shared scheme discovery.
//!
//! Shared by both the macOS direct build engine (`xcloom-linux`) and the worker
//! scheme-discovery pipeline (`xcloom-worker`). Fixes target resolution when a
//! scheme's `<BuildActionEntries>` lists a framework or helper target ahead of
//! the primary `.app` target by preferring `<LaunchAction>` ->
//! `<BuildableProductRunnable>` and `.app` `BuildableName` entries first, and
//! resolves multi-`.xcodeproj` schemes across `.xcworkspace` containers.

use crate::xctestplan::{resolve_config, PlanUse};
use crate::xcworkspace::{parse_xcworkspace, parse_xcworkspace_confined, ParsedXcWorkspace};
use std::fs;
use std::path::{Path, PathBuf};
use xcloom_core::config::ApplePlatform;

/// Build configuration names declared across the actions of an `.xcscheme`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeBuildConfigurations {
    pub launch: Option<String>,
    pub test: Option<String>,
    pub archive: Option<String>,
    pub profile: Option<String>,
    pub analyze: Option<String>,
}

/// A single `<BuildableReference .../>` element inside an `.xcscheme`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeBuildableRef {
    pub blueprint_name: String,
    pub buildable_name: String,
    pub blueprint_identifier: String,
    pub referenced_container: String,
}

/// An entry in `<BuildActionEntries>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeBuildActionEntry {
    pub buildable: SchemeBuildableRef,
    pub build_for_running: bool,
    pub build_for_archiving: bool,
    pub build_for_testing: bool,
}

/// An entry in `<TestAction><Testables><TestableReference ...>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeTestableRef {
    pub buildable: SchemeBuildableRef,
    pub skipped: bool,
    /// `Identifier`s under `<SkippedTests>`: tests xcodebuild leaves out.
    pub skipped_tests: Vec<String>,
    /// `Identifier`s under `<SelectedTests>`, used when `useTestSelectionWhitelist="YES"`.
    pub selected_tests: Vec<String>,
    /// `useTestSelectionWhitelist="YES"`: only `selected_tests` run.
    pub selection_is_allowlist: bool,
    /// All `(name, value)` attributes on `<TestableReference>` in document order.
    pub attributes: Vec<(String, String)>,
    /// Direct child element names of `<TestableReference>` other than `BuildableReference`,
    /// `SkippedTests`, and `SelectedTests` (such as `LocationScenarioReference`).
    pub extra_elements: Vec<String>,
}

/// One `<ExecutionAction>` under an action's `<PreActions>` or `<PostActions>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeExecutionAction {
    /// The scheme action it belongs to (`BuildAction`, `TestAction`, `LaunchAction`, ...).
    pub owner: &'static str,
    /// `true` for `<PostActions>`, `false` for `<PreActions>`.
    pub post: bool,
    /// `ActionType` (shell script or send email).
    pub action_type: String,
    /// `<ActionContent title>`; empty when untitled.
    pub title: String,
    /// `<ActionContent scriptText>` (XML-unescaped).
    pub script_text: String,
    /// `<ActionContent shellToInvoke>`; empty means `/bin/sh`.
    pub shell_to_invoke: String,
    /// Optional `<EnvironmentBuildable><BuildableReference .../>` target context.
    pub environment_buildable: Option<SchemeBuildableRef>,
}

impl SchemeExecutionAction {
    /// Xcode's shell script action type.
    pub const SHELL_SCRIPT: &'static str =
        "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.ShellScriptAction";
    /// Xcode's send-email action type.
    pub const SEND_EMAIL: &'static str =
        "Xcode.IDEStandardExecutionActionsCore.ExecutionActionType.SendEmailAction";
}

/// One `<TestPlanReference reference="..." default="YES"/>` inside `<TestAction><TestPlans>`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeTestPlanRef {
    pub reference: String,
    pub is_default: bool,
}

/// Enabled `<EnvironmentVariables>` keys/values and `<CommandLineArguments>` of a Launch or Test action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemeArgsEnv {
    pub environment: Vec<String>,
    pub environment_entries: Vec<(String, String)>,
    pub arguments: Vec<String>,
}

/// Structured representation of an Xcode `.xcscheme` XML file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedXcscheme {
    /// Primary runnable from `<LaunchAction><BuildableProductRunnable>`.
    pub launch_runnable: Option<SchemeBuildableRef>,
    /// All `<BuildActionEntry>` items in document order.
    pub build_entries: Vec<SchemeBuildActionEntry>,
    /// All `<TestableReference>` items in document order.
    pub testables: Vec<SchemeTestableRef>,
    /// Fallback list of all `<BuildableReference>` elements seen outside comments.
    pub all_buildables: Vec<SchemeBuildableRef>,
    /// `identifier` attribute of `<StoreKitConfigurationFileReference>` under `<LaunchAction>`.
    pub launch_storekit_configuration: Option<String>,
    /// `identifier` attribute of `<StoreKitConfigurationFileReference>` under `<TestAction>`.
    pub test_storekit_configuration: Option<String>,
    /// `shouldUseLaunchSchemeArgsEnv` of `<TestAction>`: `Some(true)` for `"YES"` (the
    /// tests take `<LaunchAction>`'s arguments, environment and StoreKit file), `Some(false)` for
    /// `"NO"` (the tests take their own), `None` when the attribute is absent or has another value.
    /// The guard reads it through [`ParsedXcscheme::test_process_args_env`].
    pub test_uses_launch_args_env: Option<bool>,
    /// `reference` of each `<TestAction><TestPlans><TestPlanReference>`.
    pub test_plans: Vec<String>,
    /// Whether `<TestAction>` contained a `<TestPlans>` element (even if empty).
    pub has_test_plans_element: bool,
    /// Structured `<TestPlanReference>` entries in document order.
    pub test_plan_refs: Vec<SchemeTestPlanRef>,
    /// `<BuildableReference>` inside `<TestAction><MacroExpansion>` (for build-variable expansion).
    pub test_macro_expansion: Option<SchemeBuildableRef>,
    /// `<BuildableReference>` inside `<LaunchAction><MacroExpansion>`.
    pub launch_macro_expansion: Option<SchemeBuildableRef>,
    /// Pre- and post-actions of every scheme action, in document order.
    pub execution_actions: Vec<SchemeExecutionAction>,
    /// Arguments and environment of `<LaunchAction>`.
    pub launch_args_env: SchemeArgsEnv,
    /// Arguments and environment of `<TestAction>` (used when it does not inherit the launch ones).
    pub test_args_env: SchemeArgsEnv,
    /// `buildConfiguration` attribute of `<LaunchAction>`.
    pub launch_configuration: Option<String>,
    /// `buildConfiguration` attribute of `<TestAction>`.
    pub test_configuration: Option<String>,
    /// `buildConfiguration` attribute of `<ArchiveAction>`.
    pub archive_configuration: Option<String>,
    /// `buildConfiguration` attribute of `<ProfileAction>`.
    pub profile_configuration: Option<String>,
    /// `buildConfiguration` attribute of `<AnalyzeAction>`.
    pub analyze_configuration: Option<String>,
    /// Explicit `buildImplicitDependencies` attribute values observed on `<BuildAction>` in
    /// document order (absent means Xcode's default `YES`).
    pub build_implicit_dependencies: Vec<String>,
    /// Sanitizer `(name, value)` attributes observed on `<LaunchAction>` in document order
    /// (affecting `xcodebuild build` linking).
    pub launch_sanitizer_attributes: Vec<(String, String)>,
    /// All `(name, value)` attributes on `<TestAction>` in document order, checked against an
    /// explicit allowlist by the scheme guard.
    pub test_action_attributes: Vec<(String, String)>,
    /// Direct child element names of `<TestAction>` (and unrecognized children of modeled
    /// `<TestAction>` containers) not covered by the allowlist.
    pub test_action_extra_elements: Vec<String>,
    /// Enabled `<AdditionalOption key="...">` entries under `<TestAction><AdditionalOptions>`.
    pub test_additional_options: Vec<String>,
    /// Why the document is not a complete scheme: malformed XML, malformed or duplicate XML
    /// attributes, an end tag that does not close the open element, an element left open at the
    /// end, a root other than `<Scheme>`, or more than one `<BuildAction>` or `<TestAction>`. The
    /// fields above may then miss what came after the problem, so a caller that must see every
    /// action treats the scheme as unreadable.
    pub parse_error: Option<String>,
}

impl ParsedXcscheme {
    /// The arguments and environment that can reach the test process, each with the scheme
    /// action it comes from: `<LaunchAction>`'s under `shouldUseLaunchSchemeArgsEnv="YES"`,
    /// `<TestAction>`'s under `"NO"`, and both when the attribute is absent (readers of the
    /// format disagree on that default, so neither set may be missed).
    pub fn test_process_args_env(&self) -> Vec<(&'static str, &SchemeArgsEnv)> {
        let launch = ("LaunchAction", &self.launch_args_env);
        let test = ("TestAction", &self.test_args_env);
        match self.test_uses_launch_args_env {
            Some(true) => vec![launch],
            Some(false) => vec![test],
            None => vec![launch, test],
        }
    }

    /// Active `<StoreKitConfigurationFileReference>` identifier declared for the Test action
    /// (directly on `<TestAction>`, or inherited from `<LaunchAction>` unless
    /// `shouldUseLaunchSchemeArgsEnv="NO"`).
    pub(crate) fn declared_test_storekit_ref(&self) -> Option<&str> {
        self.test_storekit_configuration.as_deref().or_else(|| {
            (self.test_uses_launch_args_env != Some(false))
                .then_some(self.launch_storekit_configuration.as_deref())
                .flatten()
        })
    }

    /// Extract the declared `buildConfiguration` names for each scheme action.
    pub fn build_configurations(&self) -> SchemeBuildConfigurations {
        SchemeBuildConfigurations {
            launch: self.launch_configuration.clone(),
            test: self.test_configuration.clone(),
            archive: self.archive_configuration.clone(),
            profile: self.profile_configuration.clone(),
            analyze: self.analyze_configuration.clone(),
        }
    }
}

/// Resolved scheme metadata inside a multi-`.xcodeproj` `.xcworkspace`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedWorkspaceScheme {
    pub scheme_name: String,
    pub scheme_file: PathBuf,
    pub primary_blueprint_name: Option<String>,
    pub primary_xcodeproj: Option<PathBuf>,
    pub testable_names: Vec<String>,
}

/// Strip XML comments (`<!-- ... -->`) while preserving non-comment markup.
pub fn strip_xml_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        match rest[start + 4..].find("-->") {
            Some(end) => rest = &rest[start + 4 + end + 3..],
            None => {
                rest = "";
                break;
            }
        }
    }
    out.push_str(rest);
    out
}

fn collect_qxml_attrs(
    tag_name: &str,
    e: &quick_xml::events::BytesStart<'_>,
) -> (Vec<(String, String)>, Option<String>) {
    let mut attrs: Vec<(String, String)> = Vec::new();
    let mut attr_err: Option<String> = None;
    for res in e.attributes().with_checks(false) {
        let attr = match res {
            Ok(attr) => attr,
            Err(err) => {
                if attr_err.is_none() {
                    attr_err = Some(format!("malformed attribute on <{tag_name}>: {err}"));
                }
                break;
            }
        };
        let key: &str = attr.key.as_ref();
        let val = match attr.normalized_value(quick_xml::XmlVersion::Implicit1_0) {
            Ok(c) => c.trim().to_string(),
            Err(err) => {
                if attr_err.is_none() {
                    attr_err = Some(format!(
                        "malformed attribute value for '{key}' on <{tag_name}>: {err}"
                    ));
                }
                attr.value.trim().to_string()
            }
        };
        if !key.is_empty() {
            if attr_err.is_none()
                && attrs
                    .iter()
                    .any(|(existing, _)| existing.eq_ignore_ascii_case(key))
            {
                attr_err = Some(format!("duplicate attribute '{key}' on <{tag_name}>"));
            }
            attrs.push((key.to_string(), val));
        }
    }
    (attrs, attr_err)
}

fn attr_value<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn attr_yes(attrs: &[(String, String)], key: &str) -> bool {
    attr_value(attrs, key).is_some_and(|v| v.eq_ignore_ascii_case("YES"))
}

/// Whether an entry (`<AdditionalOption>`, `<EnvironmentVariable>`, `<CommandLineArgument>`) is
/// explicitly disabled.
///
/// Xcode `IDEFoundation` parses `isEnabled` via `-[NSString boolValue]` (`"1"`, `"true"`, `"y"` =
/// YES). Fail closed: treat an entry as disabled only when at least one `isEnabled` attribute is
/// present and every `isEnabled` value is `"NO"` (case-insensitive). Missing `isEnabled`, `"1"`,
/// `"true"`, or duplicate `"NO"` + `"YES"` all count as enabled.
fn is_explicitly_disabled(attrs: &[(String, String)]) -> bool {
    let mut saw = false;
    for (k, v) in attrs {
        if k.eq_ignore_ascii_case("isEnabled") {
            saw = true;
            if !v.trim().eq_ignore_ascii_case("NO") {
                return false;
            }
        }
    }
    saw
}

/// Exact `<LaunchAction>` sanitizer XML attributes supported by Xcode `IDEFoundation`
/// (`IDELaunchTestSchemeAction`, verified on Xcode 27.2 `27B52`), which `xcodebuild build`
/// translates to `ENABLE_*_SANITIZER` compile/link settings.
fn is_launch_sanitizer_attr(key: &str) -> bool {
    key.eq_ignore_ascii_case("enableAddressSanitizer")
        || key.eq_ignore_ascii_case("enableASanStackUseAfterReturn")
        || key.eq_ignore_ascii_case("enableMemoryTaggingAddressSanitizer")
        || key.eq_ignore_ascii_case("enableThreadSanitizer")
        || key.eq_ignore_ascii_case("enableUBSanitizer")
}

fn buildable_from_attrs(attrs: &[(String, String)]) -> SchemeBuildableRef {
    SchemeBuildableRef {
        blueprint_name: attr_value(attrs, "BlueprintName").unwrap_or("").to_string(),
        buildable_name: attr_value(attrs, "BuildableName").unwrap_or("").to_string(),
        blueprint_identifier: attr_value(attrs, "BlueprintIdentifier")
            .unwrap_or("")
            .to_string(),
        referenced_container: attr_value(attrs, "ReferencedContainer")
            .unwrap_or("")
            .to_string(),
    }
}

/// Parse an `.xcscheme` XML document into a [`ParsedXcscheme`] via `quick-xml`.
pub fn parse_xcscheme_xml(raw: &str) -> ParsedXcscheme {
    use quick_xml::events::Event;

    let mut reader = quick_xml::Reader::from_str(raw);
    reader.config_mut().check_end_names = false;
    reader.config_mut().check_comments = false;

    let mut parsed = ParsedXcscheme::default();
    let mut stack: Vec<String> = Vec::new();

    let mut cur_build_entry: Option<(bool, bool, bool, Option<SchemeBuildableRef>)> = None;
    let mut cur_testable: Option<SchemeTestableRef> = None;

    // Document structure the per-element handler cannot see: the root element, and how many
    // `<BuildAction>`s / `<TestAction>`s there are (a second one would make `BuildAction`
    // settings or `shouldUseLaunchSchemeArgsEnv` ambiguous, and Xcode never writes one).
    let mut saw_root = false;
    let mut build_actions = 0usize;
    let mut test_actions = 0usize;
    let mut check_structure =
        |tag: &str, attrs: &[(String, String)], parsed: &mut ParsedXcscheme| {
            let mut fail = |why: String| {
                if parsed.parse_error.is_none() {
                    parsed.parse_error = Some(why);
                }
            };
            if !saw_root {
                saw_root = true;
                if !tag.eq_ignore_ascii_case("Scheme") {
                    fail(format!("the root element is <{tag}>, not <Scheme>"));
                }
            }
            if tag.eq_ignore_ascii_case("BuildAction") {
                build_actions += 1;
                if build_actions > 1 {
                    fail("it has more than one <BuildAction>".to_string());
                }
                for (k, v) in attrs {
                    if k.eq_ignore_ascii_case("buildImplicitDependencies") {
                        parsed.build_implicit_dependencies.push(v.clone());
                    }
                }
            }
            if tag.eq_ignore_ascii_case("LaunchAction") {
                for (k, v) in attrs {
                    if is_launch_sanitizer_attr(k) {
                        parsed
                            .launch_sanitizer_attributes
                            .push((k.clone(), v.clone()));
                    }
                }
            }
            if tag.eq_ignore_ascii_case("TestAction") {
                test_actions += 1;
                if test_actions > 1 {
                    fail("it has more than one <TestAction>".to_string());
                } else {
                    parsed.test_action_attributes = attrs.to_vec();
                }
                parsed.test_uses_launch_args_env =
                    match attr_value(attrs, "shouldUseLaunchSchemeArgsEnv") {
                        Some(v) if v.eq_ignore_ascii_case("YES") => Some(true),
                        Some(v) if v.eq_ignore_ascii_case("NO") => Some(false),
                        _ => None,
                    };
            }
        };

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag_name = e.name().as_ref().to_string();
                let (attrs, attr_err) = collect_qxml_attrs(&tag_name, &e);
                if let Some(err) = attr_err
                    && parsed.parse_error.is_none()
                {
                    parsed.parse_error = Some(err);
                }
                check_structure(&tag_name, &attrs, &mut parsed);
                handle_xcscheme_open(
                    &tag_name,
                    &attrs,
                    false,
                    &mut parsed,
                    &stack,
                    &mut cur_build_entry,
                    &mut cur_testable,
                );
                stack.push(tag_name);
            }
            Ok(Event::Empty(e)) => {
                let tag_name = e.name().as_ref().to_string();
                let (attrs, attr_err) = collect_qxml_attrs(&tag_name, &e);
                if let Some(err) = attr_err
                    && parsed.parse_error.is_none()
                {
                    parsed.parse_error = Some(err);
                }
                check_structure(&tag_name, &attrs, &mut parsed);
                handle_xcscheme_open(
                    &tag_name,
                    &attrs,
                    true,
                    &mut parsed,
                    &stack,
                    &mut cur_build_entry,
                    &mut cur_testable,
                );
            }
            Ok(Event::End(e)) => {
                let close_qname = e.name();
                let close_name: &str = close_qname.as_ref();
                // End names are not checked by the reader (so other callers keep reading past a
                // stray tag); a mismatch still means the document is not the scheme Xcode wrote.
                if parsed.parse_error.is_none()
                    && !stack
                        .last()
                        .is_some_and(|open| open.eq_ignore_ascii_case(close_name))
                {
                    parsed.parse_error = Some(match stack.last() {
                        Some(open) => format!("</{close_name}> closes <{open}>"),
                        None => format!("</{close_name}> closes no element"),
                    });
                }
                if close_name.eq_ignore_ascii_case("BuildActionEntry") {
                    if let Some((for_run, for_arch, for_test, Some(buildable))) =
                        cur_build_entry.take()
                    {
                        parsed.build_entries.push(SchemeBuildActionEntry {
                            buildable,
                            build_for_running: for_run,
                            build_for_archiving: for_arch,
                            build_for_testing: for_test,
                        });
                    }
                } else if close_name.eq_ignore_ascii_case("TestableReference")
                    && let Some(testable) = cur_testable.take()
                    && !testable.buildable.blueprint_name.is_empty()
                {
                    parsed.testables.push(testable);
                }
                if let Some(idx) = stack
                    .iter()
                    .rposition(|tag| tag.eq_ignore_ascii_case(close_name))
                {
                    stack.truncate(idx);
                }
            }
            Ok(Event::Eof) => {
                if let Some(open) = stack.last()
                    && parsed.parse_error.is_none()
                {
                    parsed.parse_error = Some(format!("<{open}> is not closed"));
                }
                break;
            }
            Ok(_) => {}
            Err(e) => {
                parsed.parse_error = Some(format!(
                    "malformed XML at byte {}: {e}",
                    reader.error_position()
                ));
                break;
            }
        }
    }
    if !saw_root && parsed.parse_error.is_none() {
        parsed.parse_error = Some("there is no <Scheme> element".to_string());
    }

    parsed
}

fn handle_xcscheme_open(
    tag_name: &str,
    attrs: &[(String, String)],
    self_closing: bool,
    parsed: &mut ParsedXcscheme,
    stack: &[String],
    cur_build_entry: &mut Option<(bool, bool, bool, Option<SchemeBuildableRef>)>,
    cur_testable: &mut Option<SchemeTestableRef>,
) {
    let inside = |name: &str| stack.iter().any(|t| t.eq_ignore_ascii_case(name));
    if stack
        .last()
        .is_some_and(|t| t.eq_ignore_ascii_case("TestAction"))
    {
        const ALLOWED_TEST_ACTION_CHILDREN: &[&str] = &[
            "Testables",
            "MacroExpansion",
            "StoreKitConfigurationFileReference",
            "TestPlans",
            "PreActions",
            "PostActions",
            "CommandLineArguments",
            "EnvironmentVariables",
            "AdditionalOptions",
        ];
        if !ALLOWED_TEST_ACTION_CHILDREN
            .iter()
            .any(|allowed| tag_name.eq_ignore_ascii_case(allowed))
        {
            parsed.test_action_extra_elements.push(tag_name.to_string());
        }
    }
    if stack.len() >= 2 && stack[stack.len() - 2].eq_ignore_ascii_case("TestAction") {
        let parent = stack[stack.len() - 1].as_str();
        if parent.eq_ignore_ascii_case("AdditionalOptions") {
            if tag_name.eq_ignore_ascii_case("AdditionalOption") {
                // Missing `isEnabled`, non-`"NO"` values (`"1"`, `"true"`), or duplicate
                // `"NO"` + `"YES"` fail closed as enabled.
                if !is_explicitly_disabled(attrs) {
                    let key = attr_value(attrs, "key")
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("unnamed");
                    parsed.test_additional_options.push(key.to_string());
                }
            } else {
                parsed
                    .test_action_extra_elements
                    .push(format!("AdditionalOptions/{tag_name}"));
            }
        } else if parent.eq_ignore_ascii_case("TestPlans")
            && !tag_name.eq_ignore_ascii_case("TestPlanReference")
        {
            parsed
                .test_action_extra_elements
                .push(format!("TestPlans/{tag_name}"));
        } else if parent.eq_ignore_ascii_case("Testables")
            && !tag_name.eq_ignore_ascii_case("TestableReference")
        {
            parsed
                .test_action_extra_elements
                .push(format!("Testables/{tag_name}"));
        }
    }
    if let Some(testable) = cur_testable.as_mut()
        && stack
            .last()
            .is_some_and(|t| t.eq_ignore_ascii_case("TestableReference"))
    {
        const ALLOWED_TESTABLE_CHILDREN: &[&str] =
            &["BuildableReference", "SkippedTests", "SelectedTests"];
        if !ALLOWED_TESTABLE_CHILDREN
            .iter()
            .any(|allowed| tag_name.eq_ignore_ascii_case(allowed))
        {
            testable.extra_elements.push(tag_name.to_string());
        }
    }
    if tag_name.eq_ignore_ascii_case("LaunchAction") {
        if parsed.launch_configuration.is_none() {
            parsed.launch_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("TestAction") {
        if parsed.test_configuration.is_none() {
            parsed.test_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("ArchiveAction") {
        if parsed.archive_configuration.is_none() {
            parsed.archive_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("ProfileAction") {
        if parsed.profile_configuration.is_none() {
            parsed.profile_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("AnalyzeAction") {
        if parsed.analyze_configuration.is_none() {
            parsed.analyze_configuration = attr_value(attrs, "buildConfiguration")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
    } else if tag_name.eq_ignore_ascii_case("StoreKitConfigurationFileReference") {
        let ident = attr_value(attrs, "identifier")
            .map(str::trim)
            .unwrap_or("")
            .to_string();
        let in_test = stack.iter().any(|t| t.eq_ignore_ascii_case("TestAction"));
        let in_launch = stack.iter().any(|t| t.eq_ignore_ascii_case("LaunchAction"));
        if in_test && parsed.test_storekit_configuration.is_none() {
            parsed.test_storekit_configuration = Some(ident);
        } else if in_launch && parsed.launch_storekit_configuration.is_none() {
            parsed.launch_storekit_configuration = Some(ident);
        }
    } else if tag_name.eq_ignore_ascii_case("BuildActionEntry") && !self_closing {
        *cur_build_entry = Some((
            attr_yes(attrs, "buildForRunning"),
            attr_yes(attrs, "buildForArchiving"),
            attr_yes(attrs, "buildForTesting"),
            None,
        ));
    } else if tag_name.eq_ignore_ascii_case("TestableReference") && !self_closing {
        *cur_testable = Some(SchemeTestableRef {
            skipped: attr_yes(attrs, "skipped"),
            selection_is_allowlist: attrs.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case("useTestSelectionWhitelist")
                    && v.trim().eq_ignore_ascii_case("YES")
            }),
            attributes: attrs.to_vec(),
            ..SchemeTestableRef::default()
        });
    } else if tag_name.eq_ignore_ascii_case("Test") {
        if let Some(testable) = cur_testable.as_mut()
            && let Some(id) = attr_value(attrs, "Identifier").filter(|s| !s.is_empty())
        {
            if inside("SkippedTests") {
                testable.skipped_tests.push(id.to_string());
            } else if inside("SelectedTests") {
                testable.selected_tests.push(id.to_string());
            }
        }
    } else if tag_name.eq_ignore_ascii_case("TestPlans") {
        if inside("TestAction") {
            parsed.has_test_plans_element = true;
        }
    } else if tag_name.eq_ignore_ascii_case("TestPlanReference") {
        if inside("TestAction") {
            let reference = attr_value(attrs, "reference")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unnamed");
            parsed.test_plans.push(reference.to_string());
            parsed.test_plan_refs.push(SchemeTestPlanRef {
                reference: reference.to_string(),
                is_default: attr_yes(attrs, "default"),
            });
        }
    } else if tag_name.eq_ignore_ascii_case("EnvironmentVariable")
        || tag_name.eq_ignore_ascii_case("CommandLineArgument")
    {
        let slot = match enclosing_scheme_action(stack) {
            Some("TestAction") => &mut parsed.test_args_env,
            Some("LaunchAction") => &mut parsed.launch_args_env,
            _ => return,
        };
        // Fail closed on `isEnabled`: missing, `"1"`, `"true"`, or duplicate `"NO"` + `"YES"`
        // count as enabled. Only explicit `"NO"` on every `isEnabled` attribute disables the entry.
        if is_explicitly_disabled(attrs) {
            return;
        }
        if tag_name.eq_ignore_ascii_case("EnvironmentVariable") {
            if let Some(key) = attr_value(attrs, "key").filter(|s| !s.is_empty()) {
                let value = attr_value(attrs, "value").unwrap_or("").to_string();
                slot.environment.push(key.to_string());
                slot.environment_entries.push((key.to_string(), value));
            }
        } else if let Some(arg) = attr_value(attrs, "argument").filter(|s| !s.is_empty()) {
            slot.arguments.push(arg.to_string());
        }
    } else if tag_name.eq_ignore_ascii_case("ExecutionAction") {
        let post = stack
            .iter()
            .rev()
            .find(|t| t.eq_ignore_ascii_case("PreActions") || t.eq_ignore_ascii_case("PostActions"))
            .map(|t| t.eq_ignore_ascii_case("PostActions"));
        if let (Some(owner), Some(post)) = (enclosing_scheme_action(stack), post) {
            parsed.execution_actions.push(SchemeExecutionAction {
                owner,
                post,
                action_type: attr_value(attrs, "ActionType").unwrap_or("").to_string(),
                ..SchemeExecutionAction::default()
            });
        }
    } else if tag_name.eq_ignore_ascii_case("ActionContent") {
        if inside("ExecutionAction")
            && let Some(action) = parsed.execution_actions.last_mut()
        {
            if action.title.is_empty() {
                action.title = attr_value(attrs, "title").unwrap_or("").to_string();
            }
            if action.script_text.is_empty() {
                action.script_text = attr_value(attrs, "scriptText").unwrap_or("").to_string();
            }
            if action.shell_to_invoke.is_empty() {
                action.shell_to_invoke =
                    attr_value(attrs, "shellToInvoke").unwrap_or("").to_string();
            }
        }
    } else if tag_name.eq_ignore_ascii_case("BuildableReference") {
        let b = buildable_from_attrs(attrs);
        if inside("EnvironmentBuildable") && inside("ExecutionAction") {
            if let Some(action) = parsed.execution_actions.last_mut()
                && action.environment_buildable.is_none()
            {
                action.environment_buildable = Some(b);
            }
            return;
        }
        if !b.blueprint_name.is_empty() {
            parsed.all_buildables.push(b.clone());
        }
        let in_launch_runnable = stack.iter().any(|t| t.eq_ignore_ascii_case("LaunchAction"))
            && stack
                .iter()
                .any(|t| t.eq_ignore_ascii_case("BuildableProductRunnable"));
        if in_launch_runnable && parsed.launch_runnable.is_none() && !b.blueprint_name.is_empty() {
            parsed.launch_runnable = Some(b.clone());
        }
        if !b.blueprint_name.is_empty() && inside("MacroExpansion") {
            if inside("TestAction") && parsed.test_macro_expansion.is_none() {
                parsed.test_macro_expansion = Some(b.clone());
            } else if inside("LaunchAction") && parsed.launch_macro_expansion.is_none() {
                parsed.launch_macro_expansion = Some(b.clone());
            }
        }
        if let Some((_, _, _, slot)) = cur_build_entry
            && slot.is_none()
            && !b.blueprint_name.is_empty()
        {
            *slot = Some(b.clone());
        }
        if let Some(testable) = cur_testable
            && testable.buildable.blueprint_name.is_empty()
            && !b.blueprint_name.is_empty()
        {
            testable.buildable = b;
        }
    }
}

/// The innermost scheme action (`BuildAction`, `TestAction`, ...) open on `stack`.
fn enclosing_scheme_action(stack: &[String]) -> Option<&'static str> {
    const ACTIONS: &[&str] = &[
        "BuildAction",
        "TestAction",
        "LaunchAction",
        "ProfileAction",
        "AnalyzeAction",
        "ArchiveAction",
    ];
    stack
        .iter()
        .rev()
        .find_map(|t| ACTIONS.iter().find(|a| t.eq_ignore_ascii_case(a)).copied())
}

/// Select the primary [`SchemeBuildableRef`] from a parsed `.xcscheme`.
///
/// Priority order:
/// 1. `<LaunchAction><BuildableProductRunnable><BuildableReference BlueprintName="...">`
/// 2. `<BuildActionEntries>` entry whose `BuildableName` ends with `.app` and is built for
///    running or archiving
/// 3. Any `<BuildActionEntries>` entry whose `BuildableName` ends with `.app`
/// 4. First `<BuildActionEntries>` entry with `buildForRunning = "YES"`
/// 5. First `<BuildActionEntries>` entry
/// 6. Fallback: first non-empty `BlueprintName` anywhere in the scheme
pub fn select_primary_buildable(parsed: &ParsedXcscheme) -> Option<&SchemeBuildableRef> {
    if let Some(ref runnable) = parsed.launch_runnable
        && !runnable.blueprint_name.is_empty()
    {
        return Some(runnable);
    }

    let is_app_buildable =
        |b: &SchemeBuildableRef| b.buildable_name.to_ascii_lowercase().ends_with(".app");

    if let Some(entry) = parsed.build_entries.iter().find(|e| {
        !e.buildable.blueprint_name.is_empty()
            && is_app_buildable(&e.buildable)
            && (e.build_for_running || e.build_for_archiving)
    }) {
        return Some(&entry.buildable);
    }

    if let Some(entry) = parsed
        .build_entries
        .iter()
        .find(|e| !e.buildable.blueprint_name.is_empty() && is_app_buildable(&e.buildable))
    {
        return Some(&entry.buildable);
    }

    if let Some(entry) = parsed
        .build_entries
        .iter()
        .find(|e| !e.buildable.blueprint_name.is_empty() && e.build_for_running)
    {
        return Some(&entry.buildable);
    }

    if let Some(entry) = parsed
        .build_entries
        .iter()
        .find(|e| !e.buildable.blueprint_name.is_empty())
    {
        return Some(&entry.buildable);
    }

    parsed
        .all_buildables
        .iter()
        .find(|b| !b.blueprint_name.is_empty())
}

/// Resolve the primary build target `BlueprintName` from raw `.xcscheme` XML.
pub fn resolve_scheme_primary_blueprint(raw: &str) -> Option<String> {
    let parsed = parse_xcscheme_xml(raw);
    select_primary_buildable(&parsed).map(|b| b.blueprint_name.clone())
}

/// Whether `scheme` can name a scheme file: one path component that is not empty, `.` or `..`
/// and holds no `/`, `\` or NUL, so joining it can only name a file inside `xcschemes/`.
/// Xcode's scheme names never are or hold these; such a name names no scheme. Other names,
/// `App..Beta` among them, are file names like any other.
fn is_plain_scheme_name(scheme: &str) -> bool {
    !matches!(scheme, "" | "." | "..") && !scheme.contains(['/', '\\', '\0'])
}

/// Where the shared scheme `scheme` lives inside `container` (an `.xcodeproj` or
/// `.xcworkspace`): `xcshareddata/xcschemes/<scheme>.xcscheme`, whether or not it exists. `None`
/// for a name that is not a single plain path component (see `is_plain_scheme_name`).
pub fn shared_scheme_path(container: &Path, scheme: &str) -> Option<PathBuf> {
    let scheme = scheme.trim();
    is_plain_scheme_name(scheme).then(|| {
        container
            .join("xcshareddata/xcschemes")
            .join(format!("{scheme}.xcscheme"))
    })
}

/// The shared scheme file `scheme` names inside `xcodeproj` ([`shared_scheme_path`]), when an
/// entry exists there. A symbolic link, directory or other entry counts, so the scheme guard
/// reports it instead of the run going on as if there were no scheme.
pub fn xcodeproj_scheme_file(xcodeproj: &Path, scheme: &str) -> Option<PathBuf> {
    shared_scheme_path(xcodeproj, scheme).filter(|file| fs::symlink_metadata(file).is_ok())
}

/// The scheme file at `file`, parsed, when the canonical bounded reader accepts it (a regular
/// file, not a symbolic link, at most 2 MiB, UTF-8, and inside `root` when provided).
fn read_parsed_scheme(file: &Path, root: Option<&Path>) -> Option<ParsedXcscheme> {
    guard::read_scheme_file(file, root)
        .ok()
        .map(|raw| parse_xcscheme_xml(&raw))
}

/// Resolve the primary `BlueprintName` for `scheme` inside `xcodeproj`.
///
/// When `confine_root` is `Some`, the scheme file must resolve inside `confine_root` (matching
/// [`scheme_file_unsupported_inputs`] so an `.xcodeproj/xcshareddata` symlinked to another
/// directory inside the same repository is accepted); otherwise it is confined to `xcodeproj`.
pub fn resolve_scheme_blueprint_name(
    xcodeproj: &Path,
    scheme: &str,
    confine_root: Option<&Path>,
) -> Option<String> {
    let parsed = read_parsed_scheme(
        &xcodeproj_scheme_file(xcodeproj, scheme)?,
        confine_root.or(Some(xcodeproj)),
    )?;
    select_primary_buildable(&parsed).map(|b| b.blueprint_name.clone())
}

/// Resolve all non-skipped testable `BlueprintName`s for `scheme` inside `xcodeproj`
/// (including enabled targets declared by the scheme's default `.xctestplan` when `<TestPlans>` is
/// present).
///
/// When `confine_root` is `Some`, the scheme and any referenced `.xctestplan` must resolve inside
/// `confine_root` (matching [`scheme_file_unsupported_inputs`]); otherwise it is confined to
/// `xcodeproj` / its parent directory.
pub fn resolve_scheme_testable_names(
    xcodeproj: &Path,
    scheme: &str,
    confine_root: Option<&Path>,
) -> Vec<String> {
    let Some(file) = xcodeproj_scheme_file(xcodeproj, scheme) else {
        return Vec::new();
    };
    let Some(parsed) = read_parsed_scheme(&file, confine_root.or(Some(xcodeproj))) else {
        return Vec::new();
    };
    testables_for_file(&file, &parsed, confine_root.or_else(|| xcodeproj.parent()))
}

fn testables_for_file(file: &Path, parsed: &ParsedXcscheme, root: Option<&Path>) -> Vec<String> {
    crate::resolve_scheme_test_config_for_file(file, parsed, root, None).testable_names
}

/// Only narrow affected tests for a unique member scheme. Project and
/// workspace schemes have already been resolved by the graph loader.
pub(crate) fn package_testables(ws: &ParsedXcWorkspace, scheme: &str) -> Vec<String> {
    let mut files = ws.package_scheme_files(scheme);
    let (Some(file), None) = (files.next(), files.next()) else {
        return Vec::new();
    };
    let root = Some(ws.workspace_root.as_path());
    read_parsed_scheme(&file, root)
        .map(|p| testables_for_file(&file, &p, root))
        .unwrap_or_default()
}

fn validate_confined_storekit_file(cand: &Path, confine_root: Option<&Path>) -> Option<PathBuf> {
    let meta = fs::symlink_metadata(cand).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if !cand
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("storekit"))
    {
        return None;
    }
    let canon = fs::canonicalize(cand).ok()?;
    if let Some(root) = confine_root {
        let effective_root = if root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            root
        };
        let canon_root = fs::canonicalize(effective_root).ok()?;
        if !canon.starts_with(&canon_root) || canon == canon_root {
            return None;
        }
    }
    Some(canon)
}

fn resolve_storekit_ref_for_scheme_file(
    scheme_file: &Path,
    owner_container: &Path,
    parsed: &ParsedXcscheme,
    confine_root: Option<&Path>,
) -> Option<PathBuf> {
    let raw = parsed
        .test_storekit_configuration
        .as_deref()
        .or_else(|| {
            (parsed.test_uses_launch_args_env == Some(true))
                .then_some(parsed.launch_storekit_configuration.as_deref())
                .flatten()
        })?
        .trim();
    if raw.is_empty() || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let rel = Path::new(raw);
    if rel.is_absolute() {
        return validate_confined_storekit_file(rel, confine_root);
    }

    let mut bases: Vec<&Path> = Vec::new();
    if let Some(xcschemes_dir) = scheme_file.parent() {
        bases.push(xcschemes_dir);
        if let Some(xcshareddata_dir) = xcschemes_dir.parent() {
            bases.push(xcshareddata_dir);
        }
    }
    bases.push(owner_container);
    if let Some(container_parent) = owner_container.parent() {
        bases.push(container_parent);
    }
    for base in bases {
        let cand = base.join(rel);
        if let Some(valid) = validate_confined_storekit_file(&cand, confine_root) {
            return Some(valid);
        }
    }
    if let Some(container_parent) = owner_container.parent() {
        let mut stripped = raw;
        while let Some(rest) = stripped.strip_prefix("../") {
            stripped = rest;
        }
        if !stripped.is_empty() && stripped != raw {
            let cand = container_parent.join(stripped);
            if let Some(valid) = validate_confined_storekit_file(&cand, confine_root) {
                return Some(valid);
            }
        }
    }
    None
}

fn is_workspace_container(path: &Path) -> bool {
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("xcworkspace"))
}

fn resolve_workspace_scheme_storekit_configuration(
    ws: &ParsedXcWorkspace,
    container_path: &Path,
    scheme: &str,
) -> Option<PathBuf> {
    let (resolved, parsed) = resolve_workspace_scheme_with_parsed(ws, scheme)?;
    let parsed = parsed?;
    let owner = resolved
        .scheme_file
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .unwrap_or(container_path);
    resolve_storekit_ref_for_scheme_file(
        &resolved.scheme_file,
        owner,
        &parsed,
        Some(&ws.workspace_root),
    )
}

/// Resolve the active `.storekit` configuration file declared via
/// `<StoreKitConfigurationFileReference>` in `scheme` inside an `.xcodeproj` or `.xcworkspace`.
///
/// Prefers `<TestAction><StoreKitConfigurationFileReference>`, falling back to
/// `<LaunchAction><StoreKitConfigurationFileReference>` when `shouldUseLaunchSchemeArgsEnv="YES"`.
/// Rejects symlinks and paths escaping `confine_root` when provided.
pub fn resolve_scheme_storekit_configuration(
    container_path: &Path,
    scheme: &str,
    confine_root: Option<&Path>,
) -> Option<PathBuf> {
    let trimmed = scheme.trim();
    if trimmed.is_empty() {
        return None;
    }
    if is_workspace_container(container_path) {
        let ws = match confine_root {
            Some(root) => parse_xcworkspace_confined(container_path, root).ok()?,
            None => parse_xcworkspace(container_path).ok()?,
        };
        return resolve_workspace_scheme_storekit_configuration(&ws, container_path, trimmed);
    }
    let scheme_file = xcodeproj_scheme_file(container_path, trimmed)?;
    let parsed = read_parsed_scheme(&scheme_file, confine_root.or(Some(container_path)))?;
    let storekit_root = confine_root.or_else(|| container_path.parent());
    resolve_storekit_ref_for_scheme_file(&scheme_file, container_path, &parsed, storekit_root)
}

fn match_referenced_container_to_workspace_project(
    referenced_container: &str,
    scheme_owner_container: &Path,
    ws: &ParsedXcWorkspace,
) -> Option<PathBuf> {
    let trimmed = referenced_container.trim();
    if trimmed.is_empty() {
        if scheme_owner_container.extension().and_then(|s| s.to_str()) == Some("xcodeproj") {
            return Some(scheme_owner_container.to_path_buf());
        }
        return None;
    }
    let rel = trimmed
        .strip_prefix("container:")
        .or_else(|| trimmed.strip_prefix("group:"))
        .unwrap_or(trimmed)
        .trim();
    if rel.is_empty() {
        if scheme_owner_container.extension().and_then(|s| s.to_str()) == Some("xcodeproj") {
            return Some(scheme_owner_container.to_path_buf());
        }
        return None;
    }

    let owner_parent = scheme_owner_container
        .parent()
        .unwrap_or(&ws.workspace_root);
    let direct_cand = owner_parent.join(rel);
    if let Some(found) = ws.projects.iter().find(|p| **p == direct_cand) {
        return Some(found.clone());
    }
    if let Ok(canon_cand) = fs::canonicalize(&direct_cand) {
        for p in &ws.projects {
            if fs::canonicalize(p).ok().as_ref() == Some(&canon_cand) {
                return Some(p.clone());
            }
        }
    }
    let ws_rel_cand = ws.workspace_root.join(rel);
    if let Some(found) = ws.projects.iter().find(|p| **p == ws_rel_cand) {
        return Some(found.clone());
    }
    let req_name = Path::new(rel).file_name()?;
    let matches: Vec<&PathBuf> = ws
        .projects
        .iter()
        .filter(|p| p.file_name() == Some(req_name))
        .collect();
    if matches.len() == 1 {
        return Some(matches[0].clone());
    }
    None
}

fn is_pods_xcodeproj(path: &Path) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("xcodeproj"))
        && path
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("pods"))
}

/// Parse `buildConfiguration` attributes from raw `.xcscheme` XML.
pub fn parse_xcscheme_configurations(raw: &str) -> SchemeBuildConfigurations {
    parse_xcscheme_xml(raw).build_configurations()
}

fn clean_pbx_scalar_value(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some(idx) = s.find("/*") {
        s = s[..idx].trim();
    }
    s = s.trim_end_matches(';').trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s = &s[1..s.len() - 1];
    }
    let trimmed = s.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn extract_pbx_block_body(rest: &str) -> &str {
    let bytes = rest.as_bytes();
    let mut depth = 1i32;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_quotes = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &rest[..i];
                }
            }
            _ => {}
        }
        i += 1;
    }
    rest
}

/// Extract the project-level `defaultConfigurationName` from an OpenStep `project.pbxproj`
/// (preferring the `XCConfigurationList` referenced by `PBXProject.buildConfigurationList`,
/// falling back to the first `XCConfigurationList` declaring `defaultConfigurationName`).
pub fn parse_pbxproj_default_configuration_name(pbxproj_raw: &str) -> Option<String> {
    let mut project_cfg_list_id: Option<String> = None;
    for part in pbxproj_raw.split("isa = PBXProject;").skip(1) {
        let body = extract_pbx_block_body(part);
        for stmt in body.split(';') {
            let t = stmt.trim();
            if let Some(rhs) = t.strip_prefix("buildConfigurationList =")
                && let Some(id) = clean_pbx_scalar_value(rhs)
            {
                project_cfg_list_id = Some(id);
                break;
            }
        }
        if project_cfg_list_id.is_some() {
            break;
        }
    }

    let mut fallback: Option<String> = None;
    let mut search_pos = 0usize;
    while let Some(rel_idx) = pbxproj_raw[search_pos..].find("isa = XCConfigurationList;") {
        let abs_idx = search_pos + rel_idx;
        let prefix = &pbxproj_raw[..abs_idx];
        let obj_id = prefix
            .rfind('{')
            .and_then(|brace| prefix[..brace].rfind('='))
            .and_then(|eq| {
                let before_eq = prefix[..eq].trim_end();
                let line = before_eq.rsplit('\n').next().unwrap_or(before_eq).trim();
                clean_pbx_scalar_value(line)
            });
        let after = &pbxproj_raw[abs_idx + "isa = XCConfigurationList;".len()..];
        let body = extract_pbx_block_body(after);
        let mut def_name: Option<String> = None;
        for stmt in body.split(';') {
            let t = stmt.trim();
            if let Some(rhs) = t.strip_prefix("defaultConfigurationName =") {
                def_name = clean_pbx_scalar_value(rhs);
                break;
            }
        }
        if let Some(name) = def_name {
            if project_cfg_list_id.is_some() && obj_id == project_cfg_list_id {
                return Some(name);
            }
            if fallback.is_none() {
                fallback = Some(name);
            }
        }
        search_pos = abs_idx + "isa = XCConfigurationList;".len();
    }
    fallback
}

fn resolve_workspace_scheme_build_configurations(
    ws: &ParsedXcWorkspace,
    scheme: &str,
) -> SchemeBuildConfigurations {
    workspace_scheme_entry(ws, scheme)
        .and_then(|(_, file)| read_parsed_scheme(&file, Some(&ws.workspace_root)))
        .map(|parsed| parsed.build_configurations())
        .unwrap_or_default()
}

/// Resolve the `buildConfiguration` names declared by `scheme` inside an `.xcodeproj` or
/// `.xcworkspace` container (excluding `Pods.xcodeproj`).
pub fn resolve_scheme_build_configurations(
    container_path: &Path,
    scheme: &str,
    confine_root: Option<&Path>,
) -> SchemeBuildConfigurations {
    let trimmed = scheme.trim();
    if trimmed.is_empty() || is_pods_xcodeproj(container_path) {
        return SchemeBuildConfigurations::default();
    }
    if is_workspace_container(container_path) {
        let ws = match confine_root {
            Some(root) => parse_xcworkspace_confined(container_path, root).ok(),
            None => parse_xcworkspace(container_path).ok(),
        };
        return ws
            .map(|ws| resolve_workspace_scheme_build_configurations(&ws, trimmed))
            .unwrap_or_default();
    }
    let xcodeproj_dir =
        if container_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj") {
            container_path.parent().unwrap_or(container_path)
        } else {
            container_path
        };
    if is_pods_xcodeproj(xcodeproj_dir) {
        return SchemeBuildConfigurations::default();
    }
    xcodeproj_scheme_file(xcodeproj_dir, trimmed)
        .and_then(|file| read_parsed_scheme(&file, confine_root.or(Some(xcodeproj_dir))))
        .map(|parsed| parsed.build_configurations())
        .unwrap_or_default()
}

fn read_bounded_pbxproj_utf8(pbx_path: &Path, confine_root: Option<&Path>) -> Option<String> {
    let bytes = xcloom_core::fs_safe::read_bounded_regular_bytes(
        pbx_path,
        crate::pbxproj_build::MAX_PBXPROJ_BYTES as u64,
        confine_root,
    )
    .ok()?;
    String::from_utf8(bytes).ok()
}

/// Resolve the default build configuration for `container_path` (`.xcodeproj`, `.xcworkspace`, or
/// `project.pbxproj`) and optional `scheme`:
/// 1. Matching `.xcscheme` action `buildConfiguration` (`ArchiveAction` when `for_archive`,
///    `TestAction` when `for_test`, else `LaunchAction`, with cross-action fallback).
/// 2. Fallback to `defaultConfigurationName` in the target/workspace's `project.pbxproj`.
pub fn resolve_scheme_default_configuration(
    container_path: &Path,
    scheme: Option<&str>,
    for_test: bool,
    for_archive: bool,
    confine_root: Option<&Path>,
) -> Option<String> {
    if let Some(s) = scheme.map(str::trim).filter(|s| !s.is_empty()) {
        let cfgs = resolve_scheme_build_configurations(container_path, s, confine_root);
        let picked = if for_archive {
            cfgs.archive.or(cfgs.launch)
        } else if for_test {
            cfgs.test.or(cfgs.launch)
        } else {
            cfgs.launch.or(cfgs.test)
        };
        if picked.is_some() {
            return picked;
        }
    }

    if is_workspace_container(container_path) {
        let ws = match confine_root {
            Some(root) => parse_xcworkspace_confined(container_path, root).ok(),
            None => parse_xcworkspace(container_path).ok(),
        };
        if let Some(ws) = ws {
            let pbx_confine = confine_root.or(Some(ws.workspace_root.as_path()));
            if let Some(s) = scheme.map(str::trim).filter(|s| !s.is_empty())
                && let Some(res) = resolve_workspace_scheme(&ws, s)
                && let Some(ref primary_xp) = res.primary_xcodeproj
                && !is_pods_xcodeproj(primary_xp)
                && let Some(raw) =
                    read_bounded_pbxproj_utf8(&primary_xp.join("project.pbxproj"), pbx_confine)
                && let Some(def) = parse_pbxproj_default_configuration_name(&raw)
            {
                return Some(def);
            }
            for proj in &ws.projects {
                if is_pods_xcodeproj(proj) {
                    continue;
                }
                if let Some(raw) =
                    read_bounded_pbxproj_utf8(&proj.join("project.pbxproj"), pbx_confine)
                    && let Some(def) = parse_pbxproj_default_configuration_name(&raw)
                {
                    return Some(def);
                }
            }
        }
        return None;
    }

    let pbx_path = if container_path.file_name().and_then(|s| s.to_str()) == Some("project.pbxproj")
    {
        container_path.to_path_buf()
    } else {
        if is_pods_xcodeproj(container_path) {
            return None;
        }
        container_path.join("project.pbxproj")
    };
    read_bounded_pbxproj_utf8(&pbx_path, confine_root)
        .and_then(|raw| parse_pbxproj_default_configuration_name(&raw))
}

/// Classify a parsed `.xcscheme` into `(is_primary_app, is_extension)`, matching
/// `project_detect.rs` rules: app extension schemes list an `.appex` target in
/// `<BuildActionEntries>` (with `buildForRunning="YES"` or first entry) even when `<LaunchAction>`
/// points to the host `.app`.
pub fn classify_xcscheme_product(parsed: &ParsedXcscheme) -> (bool, bool) {
    let primary = select_primary_buildable(parsed);
    let has_running_appex = parsed.build_entries.iter().any(|e| {
        e.build_for_running
            && e.buildable
                .buildable_name
                .to_ascii_lowercase()
                .ends_with(".appex")
    });
    let first_entry_is_appex = parsed.build_entries.first().is_some_and(|e| {
        e.buildable
            .buildable_name
            .to_ascii_lowercase()
            .ends_with(".appex")
    });
    let primary_is_appex =
        primary.is_some_and(|b| b.buildable_name.to_ascii_lowercase().ends_with(".appex"));
    let is_extension = has_running_appex || first_entry_is_appex || primary_is_appex;

    let launch_is_app = parsed
        .launch_runnable
        .as_ref()
        .is_some_and(|b| b.buildable_name.to_ascii_lowercase().ends_with(".app"));
    let has_running_app = parsed.build_entries.iter().any(|e| {
        e.build_for_running
            && e.buildable
                .buildable_name
                .to_ascii_lowercase()
                .ends_with(".app")
    });
    let primary_is_app =
        primary.is_some_and(|b| b.buildable_name.to_ascii_lowercase().ends_with(".app"));

    let is_primary_app = if is_extension {
        false
    } else if parsed.build_entries.is_empty() {
        launch_is_app
    } else {
        has_running_app && (launch_is_app || primary_is_app)
    };
    (is_primary_app, is_extension)
}

/// Every shared scheme file `scheme` can resolve to inside `ws`, in lookup order: the
/// workspace's own `xcshareddata/xcschemes/`, then each member `.xcodeproj`'s in declaration
/// order, `Pods.xcodeproj` excepted. Each is `(owner container, scheme file path)`, whether or
/// not the file exists; none for a name that is not a plain path component
/// ([`shared_scheme_path`]). [`resolve_workspace_scheme`] takes the first that exists, and a
/// Direct build receipt records the absent ones, so a scheme created later in any of them is
/// seen.
pub fn workspace_scheme_candidates(
    ws: &ParsedXcWorkspace,
    scheme: &str,
) -> Vec<(PathBuf, PathBuf)> {
    std::iter::once(&ws.workspace_dir)
        .chain(ws.projects.iter().filter(|p| !is_pods_xcodeproj(p)))
        .filter_map(|c| shared_scheme_path(c, scheme).map(|file| (c.clone(), file)))
        .collect()
}

fn workspace_scheme_entry(ws: &ParsedXcWorkspace, scheme: &str) -> Option<(PathBuf, PathBuf)> {
    workspace_scheme_candidates(ws, scheme.trim())
        .into_iter()
        .find(|(_, file)| fs::symlink_metadata(file).is_ok())
}

/// Read Xcode's test selection. Direct execution requires the stricter scheme resolver.
pub fn container_test_config(
    container: &Path,
    scheme: &str,
    root: &Path,
) -> Option<crate::ResolvedSchemeTestConfig> {
    let file = if is_workspace_container(container) {
        let ws = parse_xcworkspace_confined(container, root).ok()?;
        workspace_scheme_entry(&ws, scheme)?.1
    } else {
        xcodeproj_scheme_file(container, scheme)?
    };
    let parsed = read_parsed_scheme(&file, Some(root))?;
    parsed
        .parse_error
        .is_none()
        .then(|| resolve_config(&file, &parsed, Some(root), None, PlanUse::XcodeSelection))
}

fn resolve_workspace_scheme_with_parsed(
    ws: &ParsedXcWorkspace,
    scheme: &str,
) -> Option<(ResolvedWorkspaceScheme, Option<ParsedXcscheme>)> {
    let trimmed = scheme.trim();
    let (owner_container, scheme_file) = workspace_scheme_entry(ws, trimmed)?;
    let Some(parsed) = read_parsed_scheme(&scheme_file, Some(&ws.workspace_root)) else {
        return Some((
            ResolvedWorkspaceScheme {
                scheme_name: trimmed.to_string(),
                scheme_file,
                ..Default::default()
            },
            None,
        ));
    };
    let primary = select_primary_buildable(&parsed);
    let primary_blueprint_name = primary.map(|b| b.blueprint_name.clone());
    let primary_xcodeproj = primary
        .and_then(|b| {
            match_referenced_container_to_workspace_project(
                &b.referenced_container,
                &owner_container,
                ws,
            )
        })
        .or_else(|| {
            (owner_container.extension().and_then(|s| s.to_str()) == Some("xcodeproj"))
                .then_some(owner_container)
        });
    let testable_names = testables_for_file(&scheme_file, &parsed, Some(&ws.workspace_root));
    let resolved = ResolvedWorkspaceScheme {
        scheme_name: trimmed.to_string(),
        scheme_file,
        primary_blueprint_name,
        primary_xcodeproj,
        testable_names,
    };
    Some((resolved, Some(parsed)))
}

/// Resolve `scheme` inside an `.xcworkspace`: the first of [`workspace_scheme_candidates`] with an
/// entry on disk. An entry the bounded reader rejects (a symbolic link, a directory, a file over
/// 2 MiB, one that is not UTF-8 or cannot be read) still resolves, with no blueprint, project or
/// testables, so the scheme guard reports it.
pub fn resolve_workspace_scheme(
    ws: &ParsedXcWorkspace,
    scheme: &str,
) -> Option<ResolvedWorkspaceScheme> {
    resolve_workspace_scheme_with_parsed(ws, scheme).map(|(resolved, _)| resolved)
}

fn workspace_member_projects_for_discovery(src_dir: &Path, ws_path: &Path) -> Vec<PathBuf> {
    let mut members: Vec<PathBuf> = Vec::new();
    let parsed_opt = parse_xcworkspace_confined(ws_path, src_dir).ok();
    if let Some(ws) = parsed_opt {
        for p in ws.projects {
            if !is_pods_xcodeproj(&p) && !members.contains(&p) {
                members.push(p);
            }
        }
    }
    if let Some(parent) = ws_path.parent()
        && let Ok(canon_src) = fs::canonicalize(src_dir)
        && let Ok(canon_parent) = fs::canonicalize(parent)
        && canon_parent.starts_with(&canon_src)
        && let Ok(entries) = fs::read_dir(parent)
    {
        let mut sibs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|s| s.to_str()) == Some("xcodeproj")
                    && !is_pods_xcodeproj(p)
                    && fs::canonicalize(p).is_ok_and(|c| c.starts_with(&canon_src))
            })
            .collect();
        sibs.sort();
        for s in sibs {
            if !members.contains(&s) {
                members.push(s);
            }
        }
    }
    members
}

fn normalize_alnum(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn split_scheme_tokens(s: &str) -> Vec<String> {
    let mut raw = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = s.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if !ch.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                raw.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            continue;
        }
        let split_camel = idx > 0
            && !cur.is_empty()
            && ch.is_ascii_uppercase()
            && (chars[idx - 1].is_ascii_lowercase()
                || (chars[idx - 1].is_ascii_uppercase()
                    && chars.get(idx + 1).is_some_and(|n| n.is_ascii_lowercase())));
        if split_camel {
            raw.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        raw.push(cur.to_ascii_lowercase());
    }
    let mut merged = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if i + 1 < raw.len() {
            let joined = match (raw[i].as_str(), raw[i + 1].as_str()) {
                ("i", "os") => Some("ios"),
                ("mac", "os") => Some("macos"),
                ("tv", "os") => Some("tvos"),
                ("watch", "os") => Some("watchos"),
                ("vision", "os") => Some("visionos"),
                ("xr", "os") => Some("xros"),
                ("i", "phone") => Some("iphone"),
                ("i", "pad") => Some("ipad"),
                _ => None,
            };
            if let Some(j) = joined {
                merged.push(j.to_string());
                i += 2;
                continue;
            }
        }
        merged.push(raw[i].clone());
        i += 1;
    }
    merged
}

fn has_any_token(tokens: &[String], targets: &[&str]) -> bool {
    tokens.iter().any(|t| targets.contains(&t.as_str()))
}

fn strip_platform_and_config_tokens(name: &str) -> String {
    const STRIP: [&str; 12] = [
        "ios", "iphone", "ipad", "macos", "mac", "osx", "tvos", "watchos", "watch", "visionos",
        "debug", "release",
    ];
    split_scheme_tokens(name)
        .into_iter()
        .filter(|t| !STRIP.contains(&t.as_str()))
        .collect::<Vec<_>>()
        .join("")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemePlatformCue {
    Ios,
    MacOs,
    TvOs,
    WatchOs,
    VisionOs,
}

impl SchemePlatformCue {
    fn from_apple_platform(p: ApplePlatform) -> Self {
        match p {
            ApplePlatform::Ios | ApplePlatform::IosSimulator => Self::Ios,
            ApplePlatform::MacOs => Self::MacOs,
            ApplePlatform::TvOs => Self::TvOs,
            ApplePlatform::WatchOs => Self::WatchOs,
            ApplePlatform::VisionOs => Self::VisionOs,
        }
    }
}

fn detect_scheme_platform_cue(
    name: &str,
    primary_blueprint: Option<&str>,
) -> Option<SchemePlatformCue> {
    let mut tokens = split_scheme_tokens(name);
    if let Some(bp) = primary_blueprint {
        tokens.extend(split_scheme_tokens(bp));
    }
    if has_any_token(&tokens, &["watch", "watchos", "watchapp", "watchkit"]) {
        return Some(SchemePlatformCue::WatchOs);
    }
    if has_any_token(&tokens, &["tvos", "appletv"]) {
        return Some(SchemePlatformCue::TvOs);
    }
    if has_any_token(&tokens, &["visionos", "xros"]) {
        return Some(SchemePlatformCue::VisionOs);
    }
    if has_any_token(&tokens, &["macos", "mac", "osx"]) {
        return Some(SchemePlatformCue::MacOs);
    }
    if has_any_token(&tokens, &["ios", "iphone", "ipad"]) {
        return Some(SchemePlatformCue::Ios);
    }
    None
}

fn is_non_app_scheme_name(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    let tokens = split_scheme_tokens(name);
    low.contains("test")
        || low.contains("widget")
        || low.contains("extension")
        || low == "pods"
        || low.starts_with("pods-")
        || has_any_token(
            &tokens,
            &[
                "framework",
                "library",
                "package",
                "watch",
                "watchos",
                "watchapp",
                "stickers",
                "nse",
            ],
        )
}

fn score_discovered_app_scheme(
    name: &str,
    primary_blueprint: Option<&str>,
    primary_buildable_name: Option<&str>,
    container_stem: &str,
    platform: Option<ApplePlatform>,
) -> i32 {
    let mut score = 0i32;
    let stem_norm = normalize_alnum(container_stem);
    let name_norm = normalize_alnum(name);
    let stripped_norm = strip_platform_and_config_tokens(name);
    let name_tokens = split_scheme_tokens(name);

    if let Some(target_plat) = platform {
        let want = SchemePlatformCue::from_apple_platform(target_plat);
        if let Some(cue) = detect_scheme_platform_cue(name, primary_blueprint) {
            if cue == want {
                score += 60;
            } else {
                score -= 120;
            }
        }
    }

    if !stem_norm.is_empty() {
        if name.eq_ignore_ascii_case(container_stem) {
            score += 100;
        } else if name_norm == stem_norm {
            score += 95;
        } else if stripped_norm == stem_norm {
            score += 90;
        } else if name_norm.starts_with(&stem_norm) {
            score += 40;
        } else if let Some(bname) = primary_buildable_name {
            let bstem = bname.strip_suffix(".app").unwrap_or(bname);
            let bnorm = normalize_alnum(bstem);
            if bnorm == stem_norm {
                score += 70;
            } else if bnorm.starts_with(&stem_norm) {
                score += 20;
            }
        }
    }

    const NON_PRIMARY_CHANNELS: [&str; 9] = [
        "beta",
        "staging",
        "enterprise",
        "alpha",
        "experimental",
        "nightly",
        "canary",
        "preview",
        "rtl",
    ];
    if has_any_token(&name_tokens, &NON_PRIMARY_CHANNELS) {
        score -= 30;
    }
    const HELPER_APPS: [&str; 7] = [
        "launcher",
        "helper",
        "installer",
        "updater",
        "daemon",
        "agent",
        "service",
    ];
    if has_any_token(&name_tokens, &HELPER_APPS) {
        score -= 40;
    }
    if is_non_app_scheme_name(name) {
        score -= 80;
    }
    if name_tokens.last().is_some_and(|t| t == "debug") {
        score += 20;
    } else if name_tokens.last().is_some_and(|t| t == "release") {
        score -= 10;
    }
    score
}

fn collect_shared_schemes_split(
    src_dir: &Path,
    container_args: &[String],
    platform: Option<ApplePlatform>,
) -> (Vec<String>, Vec<String>, Vec<PathBuf>) {
    let mut scheme_dirs: Vec<PathBuf> = Vec::new();
    let mut ws_members: Vec<PathBuf> = Vec::new();
    let mut container_stem = String::new();

    if container_args.len() == 2 {
        let container_path = src_dir.join(&container_args[1]);
        if !is_pods_xcodeproj(&container_path) {
            container_stem = container_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let container_confined = fs::canonicalize(src_dir)
                .ok()
                .zip(fs::canonicalize(&container_path).ok())
                .is_some_and(|(canon_src, canon_c)| canon_c.starts_with(&canon_src));
            if container_confined {
                scheme_dirs.push(container_path.join("xcshareddata").join("xcschemes"));
            }
            if container_args[0] == "-workspace" {
                ws_members = workspace_member_projects_for_discovery(src_dir, &container_path);
                for p in &ws_members {
                    scheme_dirs.push(p.join("xcshareddata").join("xcschemes"));
                }
            }
        }
    }

    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut app_scored: Vec<(i32, String)> = Vec::new();
    let mut other_non_ext: Vec<String> = Vec::new();
    let mut other_ext: Vec<String> = Vec::new();
    for sdir in scheme_dirs {
        let Ok(entries) = fs::read_dir(&sdir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        files.sort();
        for p in files {
            if p.extension().and_then(|s| s.to_str()) != Some("xcscheme") {
                continue;
            }
            let Some(stem) = p.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let s = stem.to_string();
            if !seen.insert(s.clone()) {
                continue;
            }
            let (is_app, is_ext, bp, bname) = read_parsed_scheme(&p, Some(src_dir))
                .map(|parsed| {
                    let (is_app, is_ext) = classify_xcscheme_product(&parsed);
                    let primary = select_primary_buildable(&parsed);
                    (
                        is_app,
                        is_ext,
                        primary
                            .map(|b| b.blueprint_name.clone())
                            .filter(|v| !v.is_empty()),
                        primary
                            .map(|b| b.buildable_name.clone())
                            .filter(|v| !v.is_empty()),
                    )
                })
                .unwrap_or((false, false, None, None));
            if is_app {
                let score = score_discovered_app_scheme(
                    &s,
                    bp.as_deref(),
                    bname.as_deref(),
                    &container_stem,
                    platform,
                );
                app_scored.push((score, s));
            } else if is_ext {
                other_ext.push(s);
            } else {
                other_non_ext.push(s);
            }
        }
    }
    app_scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let app_schemes = app_scored.into_iter().map(|(_, s)| s).collect();
    other_non_ext.sort();
    other_ext.sort();
    other_non_ext.extend(other_ext);
    (app_schemes, other_non_ext, ws_members)
}

/// Discover only shared `.xcscheme` files whose primary buildable is a runnable `.app` bundle
/// (excluding `.appex` extension schemes and `Pods.xcodeproj`), ranked by stem/platform score.
pub fn discover_shared_app_schemes_in_container_for_platform(
    src_dir: &Path,
    container_args: &[String],
    platform: Option<ApplePlatform>,
) -> Vec<String> {
    collect_shared_schemes_split(src_dir, container_args, platform).0
}

/// Discover only shared `.xcscheme` files whose primary buildable is an `.app` bundle.
/// Used when auto-inferring a default application scheme so sole test/extension schemes are never
/// mistakenly selected as the build/archive scheme.
pub fn discover_shared_app_schemes_in_container(
    src_dir: &Path,
    container_args: &[String],
) -> Vec<String> {
    discover_shared_app_schemes_in_container_for_platform(src_dir, container_args, None)
}

/// Platform-aware variant of [`discover_shared_schemes_in_container`].
pub fn discover_shared_schemes_in_container_for_platform(
    src_dir: &Path,
    container_args: &[String],
    platform: Option<ApplePlatform>,
) -> Vec<String> {
    let (mut app_schemes, other_schemes, ws_members) =
        collect_shared_schemes_split(src_dir, container_args, platform);
    if !app_schemes.is_empty() || !other_schemes.is_empty() {
        app_schemes.extend(other_schemes);
        return app_schemes;
    }

    // Fallback 2: parse application PBXNativeTarget names straight from `project.pbxproj` (< 1 ms, zero network!)
    let mut pbx_paths = Vec::new();
    let mut container_stem = String::new();
    if container_args.len() == 2 && container_args[0] == "-project" {
        let proj = src_dir.join(&container_args[1]);
        if !is_pods_xcodeproj(&proj) {
            container_stem = proj
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            pbx_paths.push(proj.join("project.pbxproj"));
        }
    } else if container_args.len() == 2 && container_args[0] == "-workspace" {
        let ws = src_dir.join(&container_args[1]);
        container_stem = ws
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        for m in &ws_members {
            if !is_pods_xcodeproj(m) {
                pbx_paths.push(m.join("project.pbxproj"));
            }
        }
    }
    let mut schemes = Vec::new();
    for pbx in pbx_paths {
        if let Some(txt) = read_bounded_pbxproj_utf8(&pbx, Some(src_dir)) {
            for block in txt.split("isa = PBXNativeTarget;").skip(1) {
                let body = extract_pbx_block_body(block);
                let mut is_app = false;
                let mut target_name: Option<String> = None;
                for stmt in body.split(';') {
                    let t = stmt.trim();
                    if let Some(rhs) = t.strip_prefix("productType =") {
                        if clean_pbx_scalar_value(rhs).as_deref()
                            == Some("com.apple.product-type.application")
                        {
                            is_app = true;
                        }
                    } else if target_name.is_none()
                        && let Some(rhs) = t.strip_prefix("name =")
                    {
                        target_name = clean_pbx_scalar_value(rhs);
                    }
                }
                if is_app
                    && let Some(n) = target_name
                    && !schemes.contains(&n)
                {
                    schemes.push(n);
                }
            }
        }
    }
    let mut scored: Vec<(i32, String)> = schemes
        .into_iter()
        .map(|s| {
            let sc = score_discovered_app_scheme(&s, Some(&s), None, &container_stem, platform);
            (sc, s)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, s)| s).collect()
}

/// Fast on-disk scheme discovery for a workspace or project (`-workspace`/`-project` container args).
///
/// Reads shared `xcshareddata/xcschemes/*.xcscheme` files across `<Foo>.xcworkspace` and all member
/// `<Member>.xcodeproj` projects (preferring schemes whose parsed XML resolves to a primary `.app`
/// target ahead of framework/extension/helper schemes, ranked by container stem and naming score),
/// and falls back to reading application `PBXNativeTarget` names from `project.pbxproj`.
pub fn discover_shared_schemes_in_container(
    src_dir: &Path,
    container_args: &[String],
) -> Vec<String> {
    discover_shared_schemes_in_container_for_platform(src_dir, container_args, None)
}

mod guard;
pub use guard::{
    read_scheme_file, scheme_file_has_build_pre_shell_actions, scheme_file_unsupported_inputs,
    scheme_file_unsupported_inputs_for_build, scheme_file_unsupported_inputs_for_platform,
    scheme_unsupported_inputs, scheme_unsupported_inputs_for_build, SchemeUse,
    MAX_SCHEME_FILE_BYTES,
};

#[cfg(test)]
mod tests;
