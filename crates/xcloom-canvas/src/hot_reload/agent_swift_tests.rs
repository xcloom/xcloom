use super::*;

#[test]
fn hot_agent_swift_handles_swipe_scroll_and_rejects_unsupported_ops() {
    assert!(
        XCLOOM_HOT_AGENT_SWIFT.contains("case \"swipe\", \"scroll\", \"drag\":"),
        "HotAgent Swift must explicitly dispatch swipe/scroll/drag"
    );
    assert!(
        XCLOOM_HOT_AGENT_SWIFT.contains("setContentOffset(next, animated: false)"),
        "UIKit swipe must adjust UIScrollView contentOffset"
    );
    assert!(
        XCLOOM_HOT_AGENT_SWIFT.contains("clip.scroll(to: next)"),
        "AppKit swipe must scroll NSScrollView contentView"
    );
    assert!(
        XCLOOM_HOT_AGENT_SWIFT.contains("\"error\": \"unsupported_op\""),
        "HotAgent default branch must reject unknown ops instead of silently tapping"
    );
    assert!(
        XCLOOM_HOT_AGENT_SWIFT.contains("case \"tap\", \"press\", \"click\":"),
        "tap must be an explicit switch arm, not default fallthrough"
    );
}

#[test]
fn hot_agent_swift_traverses_swiftui_accessibility_and_activates_ax_objects() {
    for marker in [
        "xcloom_swiftui_enable_accessibility",
        "Selector((\"accessibilityIdentifier\"))",
        "obj.automationElements",
        "roleName.contains(\"UIHostingView\") || roleName.contains(\"PlatformViewHost\")",
        "let axObject: NSObject?",
        "traits.contains(.searchField)",
        "if rawTarget.hasPrefix(\"id:\")",
        "if rawTarget.hasPrefix(\"label~:\")",
        "if rawTarget.hasPrefix(\"label:\")",
        "if rawTarget.hasPrefix(\"text~:\")",
        "if rawTarget.hasPrefix(\"text:\")",
        "hitTestCollectedIOSElement(at:",
        "if let axObj = matched.axObject {",
        "if axObj.accessibilityActivate() {",
        "\"error\": \"action_not_performed\"",
        "\"error\": \"target_not_text_input\"",
    ] {
        assert!(
            XCLOOM_HOT_AGENT_SWIFT.contains(marker),
            "XCLOOM_HOT_AGENT_SWIFT missing SwiftUI accessibility/act marker `{marker}`"
        );
    }
}
