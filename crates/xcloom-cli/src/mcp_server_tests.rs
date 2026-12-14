use super::*;

#[tokio::test]
async fn mcp_xcloom_status_rejects_path_traversal_build_id() {
    for bad in [
        "../admin/tokens",
        "..%2fadmin%2ftokens",
        "a/b",
        "id?x=1",
        "id#frag",
    ] {
        let err = dispatch_mcp_tool_call("xcloom_status", json!({ "build_id": bad }))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("invalid build_id"),
            "expected xcloom_status to reject '{bad}', got: {err:#}"
        );
    }
}

#[test]
fn mcp_schema_marks_builds_and_status_non_destructive_without_cloud_server() {
    let tools = mcp_tools_schema();
    let arr = tools.as_array().unwrap();
    let find = |n: &str| {
        arr.iter()
            .find(|t| t["name"].as_str() == Some(n))
            .unwrap_or_else(|| panic!("missing MCP tool {n}"))
    };
    assert_eq!(
        find("xcloom_build")["annotations"]["destructiveHint"],
        json!(false)
    );
    assert_eq!(
        find("xcloom_status")["annotations"]["readOnlyHint"],
        json!(false)
    );
    assert_eq!(
        find("xcloom_status")["annotations"]["destructiveHint"],
        json!(false)
    );
}
