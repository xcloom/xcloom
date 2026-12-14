use super::*;

#[test]
fn build_rule_glob_matching_handles_patterns_and_file_types() {
    let rule = PbxBuildRule {
        name: "Proto".into(),
        file_type: "pattern.proxy".into(),
        file_patterns: "*.proto;*.pb".into(),
        compiler_spec: "com.apple.compilers.proxy.script".into(),
        script: "echo ok".into(),
        input_files: Vec::new(),
        output_files: Vec::new(),
        output_files_compiler_flags: Vec::new(),
        run_once_per_architecture: false,
    };
    assert!(pbx_build_rule_matches_path(
        &rule,
        Path::new("Sources/Msg.proto")
    ));
    assert!(pbx_build_rule_matches_path(
        &rule,
        Path::new("Schema/Foo.pb")
    ));
    assert!(!pbx_build_rule_matches_path(
        &rule,
        Path::new("Sources/App.swift")
    ));
}
