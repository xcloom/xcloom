use super::*;
use crate::tree::UiElementNode;

fn make_node(
    role: &str,
    label: &str,
    id: &str,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
) -> UiElementNode {
    UiElementNode {
        ref_id: "e1".to_string(),
        role: role.to_string(),
        identifier: id.to_string(),
        label: label.to_string(),
        value: String::new(),
        enabled: true,
        focused: false,
        selected: false,
        x,
        y,
        width,
        height,
        depth: 1,
    }
}

fn make_tree(elements: Vec<UiElementNode>) -> UiTreeSnapshot {
    UiTreeSnapshot {
        udid: "00000000-0000-0000-0000-000000000001".to_string(),
        viewport_width: 393.0,
        viewport_height: 852.0,
        element_count: elements.len(),
        elements,
    }
}

fn ready_app_tree() -> UiTreeSnapshot {
    make_tree(vec![
        make_node(
            "Application",
            "EmptyStateApp",
            "com.example.empty",
            0.0,
            0.0,
            393.0,
            852.0,
        ),
        make_node(
            "StaticText",
            "No items yet",
            "empty-label",
            120.0,
            380.0,
            150.0,
            24.0,
        ),
    ])
}

fn springboard_tree() -> UiTreeSnapshot {
    make_tree(vec![
        make_node(
            "Application",
            "SpringBoard",
            "com.apple.springboard",
            0.0,
            0.0,
            393.0,
            852.0,
        ),
        make_node(
            "Icon",
            "Settings",
            "com.apple.Preferences",
            20.0,
            120.0,
            60.0,
            60.0,
        ),
    ])
}

fn empty_tree() -> UiTreeSnapshot {
    make_tree(Vec::new())
}

#[test]
fn root_launch_accepts_sparse_uniform_frame_with_ready_ax_tree_and_rejects_blank_or_springboard() {
    let app = ready_app_tree();
    let sb = springboard_tree();
    let empty = empty_tree();

    // Drawn non-uniform frame passes immediately.
    assert!(
        verify_root_launch_frame_ready(true, false, None, "com.example.app", 8000, "U1").is_ok()
    );

    // Sparse/empty-state first screen (near-uniform pixels + ready non-SpringBoard AX tree) passes.
    assert!(
        verify_root_launch_frame_ready(false, true, Some(&app), "com.example.app", 8000, "U1")
            .is_ok()
    );

    // Near-uniform frame with empty or missing AX tree fails closed.
    assert!(verify_root_launch_frame_ready(
        false,
        true,
        Some(&empty),
        "com.example.app",
        8000,
        "U1"
    )
    .is_err());
    assert!(
        verify_root_launch_frame_ready(false, true, None, "com.example.app", 8000, "U1").is_err()
    );

    // SpringBoard AX root always fails closed even if frame looks uniform or drawn.
    assert!(
        verify_root_launch_frame_ready(false, true, Some(&sb), "com.example.app", 8000, "U1")
            .is_err()
    );

    // Non-uniform frame where content_drawn=false (still showing pre-launch Home Screen) fails closed.
    assert!(verify_root_launch_frame_ready(
        false,
        false,
        Some(&app),
        "com.example.app",
        8000,
        "U1"
    )
    .is_err());
}
