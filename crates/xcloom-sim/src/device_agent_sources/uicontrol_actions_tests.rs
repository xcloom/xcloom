//! Static check over `runtime/*.swift`: no action of the `.dev` runtime may be bound to
//! `.primaryActionTriggered`. A plain `UIControl` subclass sends `.touchUpInside` for a finger
//! tap and never `.primaryActionTriggered` (only `UIButton` and friends send that), so a binding
//! to it leaves the control dead on a real device. Compare, Circle & Pin and Capture 15s Trace
//! shipped that way.

use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Debug, PartialEq, Eq)]
struct Inspection {
    files: usize,
    /// Classes that inherit from `UIControl`, directly or through another custom class.
    control_classes: BTreeSet<String>,
}

/// Code part of a Swift line (drops a `//` comment; good enough for this runtime's sources).
fn code_part(line: &str) -> &str {
    line.find("//").map_or(line, |at| &line[..at])
}

/// `(name, first superclass)` for every `class Name: Base` declaration.
fn class_declarations(src: &str) -> Vec<(String, String)> {
    let ident = |s: &str| -> String {
        s.chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect()
    };
    let mut out = Vec::new();
    for line in src.lines() {
        let code = code_part(line);
        let mut rest = code;
        while let Some(at) = rest.find("class ") {
            let before_ok = at == 0
                || !rest[..at]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            let after = &rest[at + "class ".len()..];
            rest = after;
            if !before_ok {
                continue;
            }
            let name = ident(after.trim_start());
            if name.is_empty() || name == "func" || name == "var" || name == "let" {
                continue;
            }
            let tail = after.trim_start()[name.len()..].trim_start();
            let Some(bases) = tail.strip_prefix(':') else {
                continue;
            };
            let base = ident(bases.trim_start());
            if !base.is_empty() {
                out.push((name, base));
            }
        }
    }
    out
}

fn inspect(files: &[(String, String)]) -> Result<Inspection, Vec<String>> {
    let declared: Vec<(String, String)> = files
        .iter()
        .flat_map(|(_, src)| class_declarations(src))
        .collect();
    let mut controls: BTreeSet<String> = BTreeSet::new();
    loop {
        let before = controls.len();
        for (name, base) in &declared {
            if base == "UIControl" || controls.contains(base) {
                controls.insert(name.clone());
            }
        }
        if controls.len() == before {
            break;
        }
    }
    let mut problems = Vec::new();
    if controls.is_empty() {
        problems.push(format!(
            "found no custom UIControl subclass in {} runtime file(s); the scan inspected nothing",
            files.len()
        ));
    }
    for (name, src) in files {
        for (idx, line) in src.lines().enumerate() {
            if code_part(line).contains(".primaryActionTriggered") {
                problems.push(format!(
                    "{name}:{}: binds `.primaryActionTriggered`; a custom UIControl only sends `.touchUpInside` for a tap: {}",
                    idx + 1,
                    line.trim()
                ));
            }
        }
    }
    if problems.is_empty() {
        Ok(Inspection {
            files: files.len(),
            control_classes: controls,
        })
    } else {
        Err(problems)
    }
}

fn runtime_swift_files() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("runtime");
    let mut files: Vec<(String, String)> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| {
            let path = e.ok()?.path();
            (path.extension()? == "swift").then_some(path)
        })
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            (name, std::fs::read_to_string(&path).unwrap())
        })
        .collect();
    files.sort();
    files
}

#[test]
fn runtime_custom_uicontrols_never_bind_primary_action_triggered() {
    let files = runtime_swift_files();
    let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
    match inspect(&files) {
        Ok(report) => {
            println!(
                "inspected {} runtime Swift files ({}); custom UIControl classes: {:?}",
                report.files,
                names.join(", "),
                report.control_classes
            );
            for expected in [
                "XCLoomDevBentoTile",
                "XCLoomDevActionTile",
                "XCLoomDevHubRowControl",
                "XCLoomDevTracePillView",
                "XCLoomDevEdgeHandleView",
            ] {
                assert!(
                    report.control_classes.contains(expected),
                    "scan missed {expected}: {:?}",
                    report.control_classes
                );
            }
        }
        Err(problems) => panic!(
            "runtime UIControl check failed over {} files:\n{}",
            files.len(),
            problems.join("\n")
        ),
    }
}

#[test]
fn uicontrol_check_rejects_primary_action_bindings_and_empty_scans() {
    // Negative fixture: a subclass of a custom control bound to `.primaryActionTriggered`.
    let bad = r#"
@MainActor
class BaseTile: UIControl {}
final class ActionTile: BaseTile {}
func build() {
    let tile = ActionTile()
    tile.addAction(UIAction { _ in }, for: .primaryActionTriggered) // dead on device
}
"#;
    let problems = inspect(&[("bad.swift".into(), bad.into())]).unwrap_err();
    assert_eq!(problems.len(), 1, "{problems:?}");
    assert!(problems[0].starts_with("bad.swift:7:"), "{problems:?}");

    // The same file bound to `.touchUpInside` passes and finds both classes transitively; a
    // mention in a comment is not a binding.
    let good = bad.replace(
        "for: .primaryActionTriggered) // dead on device",
        "for: .touchUpInside) // not .primaryActionTriggered",
    );
    let report = inspect(&[("good.swift".into(), good)]).unwrap();
    assert_eq!(
        report.control_classes,
        BTreeSet::from(["ActionTile".to_string(), "BaseTile".to_string()])
    );

    // A scan that finds no custom UIControl fails instead of passing vacuously.
    let empty = inspect(&[(
        "plain.swift".into(),
        "final class Box: UIView {}\nclass func make() {}\n".into(),
    )])
    .unwrap_err();
    assert!(
        empty[0].contains("no custom UIControl subclass"),
        "{empty:?}"
    );
}
