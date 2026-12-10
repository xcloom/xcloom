// xcloom_matrix_probe.m — In-process single-RunLoop UIKit trait/viewport matrix sweeper
// and offscreen accessibility action driver for iOS Simulator.
//
// Loaded via DYLD_INSERT_LIBRARIES (`SIMCTL_CHILD_DYLD_INSERT_LIBRARIES`).
// Binds a local control socket on `127.0.0.1:<port>` (`XCLOOM_MATRIX_PORT`, default 0 = ephemeral)
// and optional `AF_UNIX` socket (`XCLOOM_MATRIX_SOCK`), writing discovery metadata to
// `<NSTemporaryDirectory()>/xcloom_matrix_probe.json` and `XCLOOM_MATRIX_READY_FILE`.

#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#import <os/lock.h>

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

typedef void (*xcloom_feel_pause_fn)(int paused);

static void xcloom_feel_set_paused_if_loaded(int paused) {
    void *pause_sym = dlsym(RTLD_DEFAULT, "xcloom_feel_set_sweep_paused");
    if (pause_sym != NULL) {
        ((xcloom_feel_pause_fn)pause_sym)(paused ? 1 : 0);
    }
}

static UIWindow *xcloom_active_window(void) {
    UIWindow *fallback = nil;
    NSSet<UIScene *> *scenes = UIApplication.sharedApplication.connectedScenes;
    for (UIScene *scene in scenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        UIWindowScene *ws = (UIWindowScene *)scene;
        for (UIWindow *win in ws.windows) {
            if (win.hidden || win.alpha <= 0.01) {
                continue;
            }
            if (win.isKeyWindow) {
                return win;
            }
            if (fallback == nil) {
                fallback = win;
            }
        }
    }
    if (fallback == nil) {
        id<UIApplicationDelegate> del = UIApplication.sharedApplication.delegate;
        if (del != nil && [del respondsToSelector:@selector(window)]) {
            UIWindow *delWin = [del window];
            if (delWin != nil && !delWin.hidden && delWin.alpha > 0.01) {
                fallback = delWin;
            }
        }
    }
    return fallback;
}

static void xcloom_force_recursive_layout_vc(UIViewController *vc) {
    if (vc == nil) {
        return;
    }
    [vc updateTraitsIfNeeded];
    if (vc.isViewLoaded) {
        [vc.view updateTraitsIfNeeded];
        [vc.view setNeedsLayout];
        [vc.view layoutIfNeeded];
    }
    for (UIViewController *child in vc.childViewControllers) {
        xcloom_force_recursive_layout_vc(child);
    }
    if (vc.presentedViewController != nil && vc.presentedViewController != vc) {
        xcloom_force_recursive_layout_vc(vc.presentedViewController);
    }
}

static void xcloom_force_recursive_view_layout(UIView *view, int depth) {
    if (view == nil || depth > 24) {
        return;
    }
    [view updateTraitsIfNeeded];
    UITraitCollection *tc = view.traitCollection;
    [tc performAsCurrentTraitCollection:^{
        if (view.backgroundColor != nil) {
            view.layer.backgroundColor = [view.backgroundColor resolvedColorWithTraitCollection:tc].CGColor;
        }
        if ([view isKindOfClass:[UILabel class]]) {
            [view setNeedsDisplay];
        }
        [view setNeedsLayout];
        [view layoutIfNeeded];
        [view.layer displayIfNeeded];
        for (CALayer *sublayer in view.layer.sublayers) {
            [sublayer displayIfNeeded];
        }
    }];
    for (UIView *sub in view.subviews) {
        xcloom_force_recursive_view_layout(sub, depth + 1);
    }
}

static void xcloom_flush_window_layout(UIWindow *window) {
    if (window == nil) {
        return;
    }
    if (window.rootViewController != nil && window.rootViewController.isViewLoaded) {
        window.rootViewController.view.frame = window.bounds;
    }
    [window updateTraitsIfNeeded];
    xcloom_force_recursive_layout_vc(window.rootViewController);
    xcloom_force_recursive_view_layout(window, 0);
}

// System controls whose size the app does not choose (HIG tap-target check skips them).
static BOOL xcloom_is_system_exempt_control(UIView *view) {
    return [view isKindOfClass:[UISearchTextField class]] ||
           [view isKindOfClass:[UISwitch class]] ||
           [view isKindOfClass:[UISlider class]] ||
           [view isKindOfClass:[UIStepper class]] ||
           [view isKindOfClass:[UISegmentedControl class]] ||
           [view isKindOfClass:[UIPageControl class]];
}

static BOOL xcloom_is_sensitive_text_input(id<UITextInputTraits> traits) {
    if (traits == nil) {
        return NO;
    }
    if ([traits respondsToSelector:@selector(isSecureTextEntry)] && traits.isSecureTextEntry) {
        return YES;
    }
    if ([traits respondsToSelector:@selector(textContentType)]) {
        UITextContentType ct = traits.textContentType;
        if (ct != nil && (
            [ct isEqualToString:UITextContentTypePassword] ||
            [ct isEqualToString:UITextContentTypeNewPassword] ||
            [ct isEqualToString:UITextContentTypeOneTimeCode]
        )) {
            return YES;
        }
    }
    return NO;
}

static NSString *xcloom_view_label(UIView *view) {
    if ([view isKindOfClass:[UITextField class]]) {
        UITextField *tf = (UITextField *)view;
        if (xcloom_is_sensitive_text_input(tf)) {
            return tf.text.length > 0 ? @"[REDACTED]" : (tf.placeholder ?: @"");
        }
        if (view.accessibilityLabel.length > 0) {
            return view.accessibilityLabel;
        }
        if (tf.text.length > 0) {
            return tf.text;
        }
        if (tf.placeholder.length > 0) {
            return tf.placeholder;
        }
        return @"";
    }
    if ([view isKindOfClass:[UITextView class]]) {
        UITextView *tv = (UITextView *)view;
        if (xcloom_is_sensitive_text_input(tv)) {
            return tv.text.length > 0 ? @"[REDACTED]" : @"";
        }
        if (view.accessibilityLabel.length > 0) {
            return view.accessibilityLabel;
        }
        return tv.text ?: @"";
    }
    if (view.accessibilityLabel.length > 0) {
        return view.accessibilityLabel;
    }
    if ([view isKindOfClass:[UILabel class]]) {
        NSString *t = ((UILabel *)view).text;
        if (t.length > 0) {
            return t;
        }
    }
    if ([view isKindOfClass:[UIButton class]]) {
        UIButton *btn = (UIButton *)view;
        NSString *title = btn.currentTitle ?: btn.titleLabel.text;
        if (title.length > 0) {
            return title;
        }
    }
    return @"";
}

// True when `sv` scrolls along the axis. Lists and collection views declare their axis (rows
// below the fold are reachable even while self-sizing cells keep `contentSize` short); any
// other scroll view scrolls when its content plus adjusted insets is larger than its bounds.
// SwiftUI `List` puts the navigation title and tab bar into `adjustedContentInset`, so
// `contentSize` alone can be smaller than the bounds of a list that does scroll.
static BOOL xcloom_scroll_view_scrolls_along_axis(UIScrollView *sv, BOOL horizontal) {
    if (!sv.scrollEnabled) {
        return NO;
    }
    if ([sv isKindOfClass:[UITableView class]]) {
        return !horizontal;
    }
    if ([sv isKindOfClass:[UICollectionView class]]) {
        UICollectionViewLayout *layout = ((UICollectionView *)sv).collectionViewLayout;
        if ([layout isKindOfClass:[UICollectionViewFlowLayout class]]) {
            UICollectionViewScrollDirection dir = ((UICollectionViewFlowLayout *)layout).scrollDirection;
            return horizontal == (dir == UICollectionViewScrollDirectionHorizontal);
        }
        if ([layout isKindOfClass:[UICollectionViewCompositionalLayout class]]) {
            UICollectionViewScrollDirection dir =
                ((UICollectionViewCompositionalLayout *)layout).configuration.scrollDirection;
            return horizontal == (dir == UICollectionViewScrollDirectionHorizontal);
        }
    }
    UIEdgeInsets inset = sv.adjustedContentInset;
    if (horizontal) {
        return sv.contentSize.width + inset.left + inset.right > sv.bounds.size.width + 1.0;
    }
    return sv.contentSize.height + inset.top + inset.bottom > sv.bounds.size.height + 1.0;
}

// A view past the viewport along an axis its scroll container scrolls is scrolled-away
// content, not overflow. The scroll view itself is still checked against its own ancestors.
static BOOL xcloom_has_scrolling_ancestor_along_axis(UIView *view, BOOL horizontal) {
    for (UIView *cur = view.superview; cur != nil; cur = cur.superview) {
        if ([cur isKindOfClass:[UIScrollView class]] &&
            xcloom_scroll_view_scrolls_along_axis((UIScrollView *)cur, horizontal)) {
            return YES;
        }
    }
    return NO;
}

static BOOL xcloom_rect_is_sane(CGRect r) {
    if (CGRectIsNull(r) || CGRectIsInfinite(r)) {
        return NO;
    }
    const double kMaxCoord = 100000.0;
    return isfinite(r.origin.x) && isfinite(r.origin.y) &&
           isfinite(r.size.width) && isfinite(r.size.height) &&
           fabs(r.origin.x) <= kMaxCoord && fabs(r.origin.y) <= kMaxCoord &&
           r.size.width >= 0.0 && r.size.height >= 0.0 &&
           r.size.width <= kMaxCoord && r.size.height <= kMaxCoord;
}

static NSDictionary *xcloom_rect_dict(CGRect r) {
    if (!xcloom_rect_is_sane(r)) {
        return @{ @"x": @(0.0), @"y": @(0.0), @"w": @(0.0), @"h": @(0.0) };
    }
    return @{
        @"x": @(r.origin.x),
        @"y": @(r.origin.y),
        @"w": @(r.size.width),
        @"h": @(r.size.height),
    };
}

static BOOL xcloom_label_is_truncated(UILabel *label) {
    NSString *text = label.text;
    if (text == nil || text.length == 0) {
        return NO;
    }
    CGRect bounds = label.bounds;
    if (bounds.size.width <= 0.5 || bounds.size.height <= 0.5) {
        return NO;
    }
    __block BOOL isTruncated = NO;
    [label.traitCollection performAsCurrentTraitCollection:^{
        if (label.numberOfLines == 1) {
            CGSize ideal = [label sizeThatFits:CGSizeMake(100000.0, bounds.size.height)];
            if (ideal.width > bounds.size.width + 0.5) {
                isTruncated = YES;
            }
        } else {
            CGSize ideal = [label sizeThatFits:CGSizeMake(bounds.size.width, 100000.0)];
            if (ideal.height > bounds.size.height + 0.5) {
                isTruncated = YES;
            } else {
                CGSize unboxed = [label sizeThatFits:CGSizeMake(100000.0, 100000.0)];
                if (label.numberOfLines > 0 &&
                    unboxed.width > bounds.size.width * label.numberOfLines + 1.0 &&
                    ideal.height > bounds.size.height + 0.5) {
                    isTruncated = YES;
                }
            }
        }
    }];
    return isTruncated;
}

// True for WKWebView (looked up at runtime; the probe does not link WebKit).
static BOOL xcloom_is_web_view(UIView *view) {
    static Class webViewClass = Nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        webViewClass = NSClassFromString(@"WKWebView");
    });
    return webViewClass != Nil && [view isKindOfClass:webViewClass];
}

// Collects elements and layout findings. Views inside a WKWebView are listed but raise no
// findings: their geometry is the web page's layout, which the app does not control.
static void xcloom_walk_hierarchy(
    UIView *view,
    UIWindow *window,
    CGSize viewport,
    NSMutableArray<NSDictionary *> *elements,
    NSMutableArray<NSDictionary *> *allFindings,
    NSUInteger *counter,
    int depth,
    BOOL insideWebContent
) {
    if (view == nil || depth > 32 || elements.count >= 2048) {
        return;
    }
    if (view.hidden || view.alpha <= 0.01) {
        return;
    }
    NSMutableArray<NSDictionary *> *findings = insideWebContent ? [NSMutableArray array] : allFindings;

    CGRect winRect = [view convertRect:view.bounds toView:window];
    NSUInteger idx = (*counter)++;
    NSString *rawId = view.accessibilityIdentifier;
    NSString *elemId = (rawId.length > 0) ? rawId : [NSString stringWithFormat:@"@e%lu", (unsigned long)idx];
    NSString *role = NSStringFromClass([view class]) ?: @"UIView";
    NSString *label = xcloom_view_label(view);
    BOOL truncated = NO;

    BOOL saneWinRect = xcloom_rect_is_sane(winRect);
    if (saneWinRect && winRect.size.width > 0.5 && winRect.size.height > 0.5) {
        // 1. UILabel sizeThatFits truncation check
        if ([view isKindOfClass:[UILabel class]]) {
            UILabel *lbl = (UILabel *)view;
            if (xcloom_label_is_truncated(lbl)) {
                truncated = YES;
                [findings addObject:@{
                    @"code": @"TEXT_TRUNCATION",
                    @"severity": @"warning",
                    @"element_id": elemId,
                    @"role": role,
                    @"label": label,
                    @"frame": xcloom_rect_dict(winRect),
                    @"message": [NSString stringWithFormat:@"UILabel '%@' text exceeds %.0fx%.0fpt bounds",
                                 label, winRect.size.width, winRect.size.height],
                    @"suggestion": @"Allow multiline wrapping (numberOfLines = 0) or flexible width constraints",
                }];
            }
        }

        // 2. Interactive UIControl < 44x44pt Apple HIG tap-target check
        if ([view isKindOfClass:[UIControl class]] && view.userInteractionEnabled &&
            !xcloom_is_system_exempt_control(view)) {
            if (winRect.size.width + 0.01 < 44.0 || winRect.size.height + 0.01 < 44.0) {
                [findings addObject:@{
                    @"code": @"HIG_TAP_TARGET_TOO_SMALL",
                    @"severity": @"warning",
                    @"element_id": elemId,
                    @"role": role,
                    @"label": label,
                    @"frame": xcloom_rect_dict(winRect),
                    @"message": [NSString stringWithFormat:@"%@ '%@' measures %.0fx%.0fpt (< 44x44pt minimum hit region)",
                                 role, label, winRect.size.width, winRect.size.height],
                    @"suggestion": @"Expand control hit area to at least 44x44pt",
                }];
            }
        }

        // 3. Viewport & non-scrolling parent bounds overflow checks. Every finding carries the view's
        //    class name in `role`; the host drops private UIKit chrome with the same filter `sim tree` uses.
        if (view != window && view != window.rootViewController.view) {
            BOOL overX = (winRect.origin.x < -0.5) ||
                         ((winRect.origin.x + winRect.size.width) > viewport.width + 0.5);
            BOOL overY = (winRect.origin.y < -0.5) ||
                         ((winRect.origin.y + winRect.size.height) > viewport.height + 0.5);
            if (overX && xcloom_has_scrolling_ancestor_along_axis(view, YES)) {
                overX = NO;
            }
            if (overY && xcloom_has_scrolling_ancestor_along_axis(view, NO)) {
                overY = NO;
            }
            if (overX || overY) {
                [findings addObject:@{
                    @"code": @"VIEWPORT_OVERFLOW",
                    @"severity": @"error",
                    @"element_id": elemId,
                    @"role": role,
                    @"label": label,
                    @"frame": xcloom_rect_dict(winRect),
                    @"message": [NSString stringWithFormat:@"%@ '%@' (%.0f,%.0f %.0fx%.0fpt) overflows %.0fx%.0fpt viewport",
                                 role, label, winRect.origin.x, winRect.origin.y,
                                 winRect.size.width, winRect.size.height,
                                 viewport.width, viewport.height],
                    @"suggestion": @"Constrain view trailing/bottom edges within safe area layout guide",
                }];
            } else if (view.superview != nil && view.superview != window &&
                       ![view.superview isKindOfClass:[UIScrollView class]] &&
                       !xcloom_is_system_exempt_control(view)) {
                CGRect parentBounds = view.superview.bounds;
                CGRect frameInParent = view.frame;
                if (xcloom_rect_is_sane(parentBounds) && xcloom_rect_is_sane(frameInParent) &&
                    parentBounds.size.width > 1.0 && parentBounds.size.height > 1.0) {
                    BOOL childOver = (frameInParent.origin.x < -1.0) ||
                                     (frameInParent.origin.y < -1.0) ||
                                     ((frameInParent.origin.x + frameInParent.size.width) > parentBounds.size.width + 1.0) ||
                                     ((frameInParent.origin.y + frameInParent.size.height) > parentBounds.size.height + 1.0);
                    if (childOver) {
                        [findings addObject:@{
                            @"code": @"CHILD_BOUNDS_OVERFLOW",
                            @"severity": @"warning",
                            @"element_id": elemId,
                            @"role": role,
                            @"label": label,
                            @"frame": xcloom_rect_dict(winRect),
                            @"message": [NSString stringWithFormat:@"%@ '%@' (%.0fx%.0fpt) overflows superview %.0fx%.0fpt bounds",
                                         role, label, frameInParent.size.width, frameInParent.size.height,
                                         parentBounds.size.width, parentBounds.size.height],
                            @"suggestion": @"Pin child view inside superview bounds or allow parent container to expand",
                        }];
                    }
                }
            }
        }
    }

    [elements addObject:@{
        @"id": elemId,
        @"role": role,
        @"label": label,
        @"truncated": truncated ? @YES : @NO,
        @"frame": xcloom_rect_dict(winRect),
    }];

    // Walk subviews recursively (including UIButton's internal UILabel so truncated button titles
    // are caught alongside standalone labels).
    BOOL childInsideWeb = insideWebContent || xcloom_is_web_view(view);
    for (UIView *sub in view.subviews) {
        xcloom_walk_hierarchy(sub, window, viewport, elements, allFindings, counter, depth + 1,
                              childInsideWeb);
    }
}

// ---- Control drawn over text (CONTROL_OVERLAPS_TEXT) ----
//
// SwiftUI `Text` usually has no UIView of its own, so this check reads the accessibility
// elements SwiftUI publishes (`accessibilityFrame` + traits), the data VoiceOver and
// `xcloom sim tree` use, plus UIKit labels and controls from the view tree.

@interface XCLoomAXLeaf : NSObject
@property(nonatomic, copy) NSString *elementId;
@property(nonatomic, copy) NSString *role;
@property(nonatomic, copy) NSString *label;
@property(nonatomic) CGRect frame;          // window coordinates, clipped to what is on screen
@property(nonatomic) CGRect fullFrame;      // window coordinates, unclipped
@property(nonatomic) BOOL isControl;
@property(nonatomic) BOOL isText;
@property(nonatomic) BOOL onScreen;            // some part is visible (`frame` is then non-empty)
@property(nonatomic) BOOL isAccessibilityNode; // an accessibility element, not a UIKit fallback
@property(nonatomic, weak) UIView *hostView;
@property(nonatomic, weak) UIScrollView *scrollContainer;
@end

@implementation XCLoomAXLeaf
@end

static const NSUInteger kXCLoomMaxAXLeaves = 1024;
static const NSUInteger kXCLoomMaxOverlapFindings = 16;
static const CGFloat kXCLoomMinOverlapPt = 4.0;
// Smallest gap next to a control that still shows a line of text (capped by the text height).
static const CGFloat kXCLoomMinRevealSlotPt = 44.0;

// The UIView an accessibility element belongs to (the element itself, or the first view up
// its `accessibilityContainer` chain).
static UIView *xcloom_ax_host_view(id node) {
    id cur = node;
    for (int i = 0; i < 64 && cur != nil; i++) {
        if ([cur isKindOfClass:[UIView class]]) {
            return (UIView *)cur;
        }
        if (![cur respondsToSelector:@selector(accessibilityContainer)]) {
            return nil;
        }
        cur = [cur accessibilityContainer];
    }
    return nil;
}

// Nearest ancestor scroll view that scrolls on either axis. For a UIView element the search
// starts at its superview, since a scroll view does not move with its own content.
static UIScrollView *xcloom_scrolling_container(UIView *host, BOOL hostIsElement) {
    for (UIView *cur = hostIsElement ? host.superview : host; cur != nil; cur = cur.superview) {
        if ([cur isKindOfClass:[UIScrollView class]]) {
            UIScrollView *sv = (UIScrollView *)cur;
            if (xcloom_scroll_view_scrolls_along_axis(sv, NO) ||
                xcloom_scroll_view_scrolls_along_axis(sv, YES)) {
                return sv;
            }
        }
    }
    return nil;
}

// The part of `rect` (window coordinates) left visible by the window and every clipping
// ancestor of `host`.
static CGRect xcloom_visible_rect(CGRect rect, UIView *host, UIWindow *window) {
    CGRect visible = CGRectIntersection(rect, window.bounds);
    for (UIView *cur = host; cur != nil && cur != window; cur = cur.superview) {
        if (cur.clipsToBounds) {
            visible = CGRectIntersection(visible, [cur convertRect:cur.bounds toView:window]);
        }
    }
    return visible;
}

static void xcloom_add_ax_leaf(
    id node,
    BOOL isView,
    BOOL isControl,
    NSString *label,
    CGRect winFrame,
    UIWindow *window,
    NSMutableArray<XCLoomAXLeaf *> *leaves,
    NSUInteger counter
) {
    UIView *host = xcloom_ax_host_view(node);
    if (host == nil || !xcloom_rect_is_sane(winFrame) || winFrame.size.width <= 0.5 ||
        winFrame.size.height <= 0.5) {
        return;
    }
    CGRect visible = xcloom_visible_rect(winFrame, isView ? host.superview : host, window);
    BOOL onScreen = !CGRectIsNull(visible) && visible.size.width > 0.5 && visible.size.height > 0.5;
    XCLoomAXLeaf *leaf = [XCLoomAXLeaf new];
    leaf.onScreen = onScreen;
    leaf.isAccessibilityNode = !isView || [node isAccessibilityElement];
    NSString *axId = [node respondsToSelector:@selector(accessibilityIdentifier)]
        ? [node accessibilityIdentifier] : nil;
    leaf.elementId = axId.length > 0 ? axId : [NSString stringWithFormat:@"@ax%lu", (unsigned long)counter];
    leaf.role = NSStringFromClass([node class]) ?: @"NSObject";
    leaf.label = label ?: @"";
    leaf.frame = onScreen ? visible : CGRectZero;
    leaf.fullFrame = winFrame;
    leaf.isControl = isControl;
    leaf.isText = !isControl;
    leaf.hostView = host;
    leaf.scrollContainer = xcloom_scrolling_container(host, isView);
    [leaves addObject:leaf];
}

// Collects controls and text. Accessibility elements come first (SwiftUI publishes its own
// tree). UIKit views only become accessibility elements once an assistive client loads the
// UIKit accessibility bundle, so without one a visible `UIControl` counts as a control and a
// `UILabel` with text counts as text, the same classes the other probe checks use.
static void xcloom_collect_ax_leaves(
    id node,
    UIWindow *window,
    NSMutableArray<XCLoomAXLeaf *> *leaves,
    NSUInteger *counter,
    int depth
) {
    if (node == nil || depth > 48 || leaves.count >= kXCLoomMaxAXLeaves) {
        return;
    }
    BOOL isView = [node isKindOfClass:[UIView class]];
    if (isView) {
        UIView *v = (UIView *)node;
        if (v.hidden || v.alpha <= 0.01 || xcloom_is_web_view(v)) {
            return;
        }
    }
    if ([node respondsToSelector:@selector(accessibilityElementsHidden)] &&
        [node accessibilityElementsHidden]) {
        return;
    }
    if ([node respondsToSelector:@selector(isAccessibilityElement)] && [node isAccessibilityElement]) {
        UIAccessibilityTraits traits = [node accessibilityTraits];
        NSString *label = [node accessibilityLabel] ?: @"";
        UIAccessibilityTraits controlTraits = UIAccessibilityTraitButton | UIAccessibilityTraitLink;
        BOOL isControl = (traits & controlTraits) != 0;
        BOOL isText = !isControl && label.length > 0 &&
                      (traits & (UIAccessibilityTraitStaticText | UIAccessibilityTraitHeader)) != 0 &&
                      (traits & (UIAccessibilityTraitAdjustable | UIAccessibilityTraitKeyboardKey |
                                 UIAccessibilityTraitSearchField)) == 0;
        if (isControl || isText) {
            CGRect screenFrame = [node accessibilityFrame];
            CGRect winFrame = window.screen != nil
                ? [window convertRect:screenFrame fromCoordinateSpace:window.screen.coordinateSpace]
                : screenFrame;
            xcloom_add_ax_leaf(node, isView, isControl, label, winFrame, window, leaves, *counter);
        }
        (*counter)++;
        return;
    }
    if (isView) {
        UIView *v = (UIView *)node;
        BOOL isControl = [v isKindOfClass:[UIControl class]] && v.userInteractionEnabled &&
                         ((UIControl *)v).enabled;
        BOOL isText = [v isKindOfClass:[UILabel class]] && ((UILabel *)v).text.length > 0;
        if (isControl || isText) {
            CGRect winFrame = [v convertRect:v.bounds toView:window];
            xcloom_add_ax_leaf(v, YES, isControl, xcloom_view_label(v), winFrame, window, leaves, *counter);
            (*counter)++;
            return;
        }
    }
    NSArray *children = [node respondsToSelector:@selector(accessibilityElements)]
        ? [node accessibilityElements] : nil;
    if (children == nil && isView) {
        children = ((UIView *)node).subviews;
    }
    for (id child in children) {
        xcloom_collect_ax_leaves(child, window, leaves, counter, depth + 1);
    }
}

static BOOL xcloom_view_is_descendant(UIView *view, UIView *ancestor) {
    return view != nil && ancestor != nil && [view isDescendantOfView:ancestor];
}

// Range of offsets (window points, `[*dmin, *dmax]`) that scrolling `sv` can add to the
// current position of its content along one axis.
static void xcloom_scroll_shift_range(UIScrollView *sv, BOOL horizontal, CGFloat *dmin, CGFloat *dmax) {
    UIEdgeInsets in = sv.adjustedContentInset;
    CGFloat cur = horizontal ? sv.contentOffset.x : sv.contentOffset.y;
    CGFloat lo = horizontal ? -in.left : -in.top;
    CGFloat hi = horizontal
        ? sv.contentSize.width + in.right - sv.bounds.size.width
        : sv.contentSize.height + in.bottom - sv.bounds.size.height;
    hi = MAX(lo, hi);
    *dmin = cur - hi;
    *dmax = cur - lo;
}

static CGFloat xcloom_axis_min(CGRect r, BOOL horizontal) {
    return horizontal ? CGRectGetMinX(r) : CGRectGetMinY(r);
}

static CGFloat xcloom_axis_max(CGRect r, BOOL horizontal) {
    return horizontal ? CGRectGetMaxX(r) : CGRectGetMaxY(r);
}

// Text that scrolls under a fixed control: true when every line the control can cover can be
// scrolled into the reading area (the scroll view minus `adjustedContentInset`) above or below
// the control (a list scrolling under a floating tab bar, or a pinned button that reserves its
// space with `.safeAreaInset`). A gap smaller than one line next to the control does not count.
static BOOL xcloom_text_scrolls_clear(XCLoomAXLeaf *text, CGRect control, UIWindow *window, BOOL horizontal) {
    UIScrollView *sv = text.scrollContainer;
    CGFloat dmin = 0.0, dmax = 0.0;
    xcloom_scroll_shift_range(sv, horizontal, &dmin, &dmax);
    UIEdgeInsets in = sv.adjustedContentInset;
    CGRect port = CGRectIntersection([sv convertRect:sv.bounds toView:window], window.bounds);
    CGFloat v0 = xcloom_axis_min(port, horizontal) + (horizontal ? in.left : in.top);
    CGFloat v1 = xcloom_axis_max(port, horizontal) - (horizontal ? in.right : in.bottom);
    CGFloat c0 = xcloom_axis_min(control, horizontal), c1 = xcloom_axis_max(control, horizontal);
    CGFloat t0 = xcloom_axis_min(text.fullFrame, horizontal), t1 = xcloom_axis_max(text.fullFrame, horizontal);
    CGFloat tol = kXCLoomMinOverlapPt;
    CGFloat minSlot = MIN(kXCLoomMinRevealSlotPt, t1 - t0);
    // Lines of the text that some scroll position puts under the control.
    CGFloat r0 = MAX(t0, c0 - dmax), r1 = MIN(t1, c1 - dmin);
    if (r1 - r0 < tol) {
        return YES;
    }
    // Lines that can be shown before the control (A) or after it (B).
    BOOL hasA = c0 - v0 >= minSlot, hasB = v1 - c1 >= minSlot;
    CGFloat a0 = v0 - dmax - tol, a1 = c0 - dmin + tol;
    CGFloat b0 = c1 - dmax - tol, b1 = v1 - dmin + tol;
    BOOL inA = hasA && r0 >= a0 && r1 <= a1;
    BOOL inB = hasB && r0 >= b0 && r1 <= b1;
    if (inA || inB) {
        return YES;
    }
    BOOL joined = hasA && hasB && a1 >= b0 && b1 >= a0;
    return joined && r0 >= MIN(a0, b0) && r1 <= MAX(a1, b1);
}

// A control that scrolls over fixed text: true when some scroll position moves it off the text.
static BOOL xcloom_control_scrolls_clear(XCLoomAXLeaf *control, CGRect text, BOOL horizontal) {
    CGFloat dmin = 0.0, dmax = 0.0;
    xcloom_scroll_shift_range(control.scrollContainer, horizontal, &dmin, &dmax);
    CGFloat c0 = xcloom_axis_min(control.fullFrame, horizontal);
    CGFloat c1 = xcloom_axis_max(control.fullFrame, horizontal);
    CGFloat tol = kXCLoomMinOverlapPt;
    return c1 + dmin <= xcloom_axis_min(text, horizontal) + tol ||
           c0 + dmax >= xcloom_axis_max(text, horizontal) - tol;
}

// True when scrolling one side's container uncovers the text. Content that scrolls out from
// under a floating bar or button is not hidden for good.
static BOOL xcloom_overlap_scrolls_clear(XCLoomAXLeaf *control, XCLoomAXLeaf *text, UIWindow *window) {
    if (text.scrollContainer == control.scrollContainer) {
        return NO;
    }
    BOOL textMoves = text.scrollContainer != nil &&
        !xcloom_view_is_descendant(control.hostView, text.scrollContainer);
    BOOL controlMoves = control.scrollContainer != nil &&
        !xcloom_view_is_descendant(text.hostView, control.scrollContainer);
    for (int axis = 0; axis < 2; axis++) {
        BOOL horizontal = axis == 1;
        if (textMoves && xcloom_scroll_view_scrolls_along_axis(text.scrollContainer, horizontal) &&
            xcloom_text_scrolls_clear(text, control.frame, window, horizontal)) {
            return YES;
        }
        if (controlMoves && xcloom_scroll_view_scrolls_along_axis(control.scrollContainer, horizontal) &&
            xcloom_control_scrolls_clear(control, text.frame, horizontal)) {
            return YES;
        }
    }
    return NO;
}

static void xcloom_collect_scroll_views(UIView *view, NSMutableArray<UIScrollView *> *out, int depth) {
    if (view == nil || depth > 48 || view.hidden || view.alpha <= 0.01) {
        return;
    }
    if ([view isKindOfClass:[UIScrollView class]]) {
        [out addObject:(UIScrollView *)view];
    }
    for (UIView *sub in view.subviews) {
        xcloom_collect_scroll_views(sub, out, depth + 1);
    }
}

// True when scrolling some scroll view along the axis can bring `rect` (window coordinates) on
// screen: the rect's center lies inside the scroll view's whole content area (content size plus
// adjusted insets, in window coordinates), lines up with its port on the other axis, and the
// scroll view scrolls along this axis. Geometric, so it also holds for SwiftUI elements whose
// accessibility container is not the scroll view.
static BOOL xcloom_reachable_by_scrolling(CGRect rect, NSArray<UIScrollView *> *scrollViews,
                                          UIWindow *window, BOOL horizontal) {
    CGPoint c = CGPointMake(CGRectGetMidX(rect), CGRectGetMidY(rect));
    for (UIScrollView *sv in scrollViews) {
        if (!xcloom_scroll_view_scrolls_along_axis(sv, horizontal)) {
            continue;
        }
        UIEdgeInsets in = sv.adjustedContentInset;
        CGRect content = CGRectMake(-in.left, -in.top, sv.contentSize.width + in.left + in.right,
                                    sv.contentSize.height + in.top + in.bottom);
        CGRect inWindow = [sv convertRect:content toView:window];
        CGRect port = [sv convertRect:sv.bounds toView:window];
        BOOL across = horizontal ? (c.y >= CGRectGetMinY(port) && c.y <= CGRectGetMaxY(port))
                                 : (c.x >= CGRectGetMinX(port) && c.x <= CGRectGetMaxX(port));
        if (across && CGRectContainsPoint(CGRectInset(inWindow, -1.0, -1.0), c)) {
            return YES;
        }
    }
    return NO;
}

static const NSUInteger kXCLoomMaxAXOverflowFindings = 16;

// VIEWPORT_OVERFLOW for accessibility elements. SwiftUI text and controls have no UIView of their
// own, so the UIView walk never sees them: an element that lies partly or wholly outside the
// window where no scroll view can bring it on screen cannot be read or tapped.
static void xcloom_append_ax_overflow(NSArray<XCLoomAXLeaf *> *leaves, UIWindow *window,
                                      NSMutableArray<NSDictionary *> *findings) {
    NSMutableArray<UIScrollView *> *scrollViews = [NSMutableArray array];
    xcloom_collect_scroll_views(window, scrollViews, 0);
    CGRect port = window.bounds;
    NSUInteger reported = 0;
    for (XCLoomAXLeaf *leaf in leaves) {
        if (!leaf.isAccessibilityNode || [leaf.hostView isKindOfClass:[UILabel class]] ||
            [leaf.hostView isKindOfClass:[UIControl class]] ||
            reported >= kXCLoomMaxAXOverflowFindings) {
            continue;
        }
        CGRect f = leaf.fullFrame;
        BOOL overX = CGRectGetMinX(f) < CGRectGetMinX(port) - 0.5 ||
                     CGRectGetMaxX(f) > CGRectGetMaxX(port) + 0.5;
        BOOL overY = CGRectGetMinY(f) < CGRectGetMinY(port) - 0.5 ||
                     CGRectGetMaxY(f) > CGRectGetMaxY(port) + 0.5;
        if (overX && xcloom_reachable_by_scrolling(f, scrollViews, window, YES)) {
            overX = NO;
        }
        if (overY && xcloom_reachable_by_scrolling(f, scrollViews, window, NO)) {
            overY = NO;
        }
        if (!overX && !overY) {
            continue;
        }
        NSString *what = leaf.isControl ? @"Control" : @"Text";
        NSString *where = leaf.onScreen ? @"extends past" : @"lies entirely outside";
        [findings addObject:@{
            @"code": @"VIEWPORT_OVERFLOW",
            @"severity": @"error",
            @"element_id": leaf.elementId,
            @"role": leaf.role,
            @"label": leaf.label,
            @"frame": xcloom_rect_dict(f),
            @"message": [NSString stringWithFormat:
                @"%@ '%@' (%.0f,%.0f %.0fx%.0fpt) %@ the %.0fx%.0fpt viewport and no scroll view can bring it on screen",
                what, leaf.label, f.origin.x, f.origin.y, f.size.width, f.size.height, where,
                port.size.width, port.size.height],
            @"suggestion": @"Put the content in a ScrollView (or ViewThatFits) so larger text sizes and small screens can reach it",
        }];
        reported++;
    }
}

// Appends CONTROL_OVERLAPS_TEXT findings. `*elementsOut` receives the number of accessibility
// elements (plus UIKit labels and controls) the check read, `*textOut` how many of them are text
// with a visible part, and `*uncheckedTextOut` how many elements with a label (text or control)
// TEXT_TRUNCATION cannot measure: it measures UILabels, including a UIButton's title label, and
// SwiftUI `Text` (alone or merged into a button) publishes an accessibility element only.
static void xcloom_append_control_text_overlaps(
    UIWindow *window,
    NSMutableArray<NSDictionary *> *findings,
    NSMutableDictionary *counts
) {
    NSMutableArray<XCLoomAXLeaf *> *allLeaves = [NSMutableArray array];
    NSUInteger counter = 1;
    xcloom_collect_ax_leaves(window, window, allLeaves, &counter, 0);
    xcloom_append_ax_overflow(allLeaves, window, findings);
    NSMutableArray<XCLoomAXLeaf *> *leaves = [NSMutableArray array];
    NSUInteger axNodes = 0, textCount = 0, unchecked = 0;
    NSMutableArray<NSDictionary *> *ocrTexts = [NSMutableArray array];
    for (XCLoomAXLeaf *leaf in allLeaves) {
        // Elements published by the accessibility runtime (SwiftUI), not UIKit fallbacks.
        if (leaf.isAccessibilityNode && ![leaf.hostView isKindOfClass:[UILabel class]] &&
            ![leaf.hostView isKindOfClass:[UIControl class]]) {
            axNodes++;
        }
        if (!leaf.onScreen) {
            continue;
        }
        [leaves addObject:leaf];
        if (leaf.isText) {
            textCount++;
        }
        BOOL measured = [leaf.hostView isKindOfClass:[UILabel class]] ||
                        [leaf.hostView isKindOfClass:[UIButton class]];
        if (leaf.label.length > 0 && !measured) {
            unchecked++;
            // The host reads these from the screenshot (OCR) to check SwiftUI truncation.
            [ocrTexts addObject:@{
                @"id": leaf.elementId,
                @"label": leaf.label,
                @"x": @(leaf.frame.origin.x),
                @"y": @(leaf.frame.origin.y),
                @"w": @(leaf.frame.size.width),
                @"h": @(leaf.frame.size.height),
                @"is_control": leaf.isControl ? @YES : @NO,
            }];
        }
    }
    counts[@"elements_count"] = @(counter - 1);
    counts[@"text_elements_count"] = @(textCount);
    counts[@"truncation_unchecked_text_count"] = @(unchecked);
    counts[@"accessibility_elements_count"] = @(axNodes);
    counts[@"ocr_texts"] = ocrTexts;
    NSUInteger reported = 0;
    for (XCLoomAXLeaf *control in leaves) {
        if (!control.isControl) {
            continue;
        }
        for (XCLoomAXLeaf *text in leaves) {
            if (!text.isText || reported >= kXCLoomMaxOverlapFindings) {
                continue;
            }
            CGRect ix = CGRectIntersection(control.frame, text.frame);
            if (CGRectIsNull(ix) || ix.size.width < kXCLoomMinOverlapPt ||
                ix.size.height < kXCLoomMinOverlapPt) {
                continue;
            }
            // Text inside the control's own frame, or the control's own title, is its label.
            if (CGRectContainsRect(CGRectInset(control.frame, -1.0, -1.0), text.frame) ||
                [text.label isEqualToString:control.label]) {
                continue;
            }
            if (xcloom_overlap_scrolls_clear(control, text, window)) {
                continue;
            }
            NSString *snippet = text.label.length > 40
                ? [[text.label substringToIndex:40] stringByAppendingString:@"..."]
                : text.label;
            [findings addObject:@{
                @"code": @"CONTROL_OVERLAPS_TEXT",
                @"severity": @"warning",
                @"element_id": control.elementId,
                @"role": control.role,
                @"label": control.label,
                @"frame": xcloom_rect_dict(ix),
                @"message": [NSString stringWithFormat:
                    @"Control '%@' (%.0f,%.0f %.0fx%.0fpt) is drawn over text '%@' (%.0f,%.0f %.0fx%.0fpt), covering %.0fx%.0fpt",
                    control.label, control.frame.origin.x, control.frame.origin.y,
                    control.frame.size.width, control.frame.size.height, snippet,
                    text.frame.origin.x, text.frame.origin.y, text.frame.size.width,
                    text.frame.size.height, ix.size.width, ix.size.height],
                @"suggestion": @"Lay the control out after the text (VStack, or .safeAreaInset for a pinned button) instead of a fixed offset or overlay, so larger text sizes push it down",
            }];
            reported++;
        }
    }
}

// Map canonical `UIContentSizeCategory` strings normalized on the Rust host
// (`simctl_content_size_to_uikit_category`) to UIKit constants. Alias parsing lives solely in
// Rust so there is one cross-language normalization table.
static UIContentSizeCategory xcloom_uikit_content_size_category(NSString *raw) {
    if (![raw isKindOfClass:[NSString class]] || raw.length == 0) {
        return UIContentSizeCategoryLarge;
    }
    if ([raw isEqualToString:UIContentSizeCategoryExtraSmall]) {
        return UIContentSizeCategoryExtraSmall;
    }
    if ([raw isEqualToString:UIContentSizeCategorySmall]) {
        return UIContentSizeCategorySmall;
    }
    if ([raw isEqualToString:UIContentSizeCategoryMedium]) {
        return UIContentSizeCategoryMedium;
    }
    if ([raw isEqualToString:UIContentSizeCategoryLarge]) {
        return UIContentSizeCategoryLarge;
    }
    if ([raw isEqualToString:UIContentSizeCategoryExtraLarge]) {
        return UIContentSizeCategoryExtraLarge;
    }
    if ([raw isEqualToString:UIContentSizeCategoryExtraExtraLarge]) {
        return UIContentSizeCategoryExtraExtraLarge;
    }
    if ([raw isEqualToString:UIContentSizeCategoryExtraExtraExtraLarge]) {
        return UIContentSizeCategoryExtraExtraExtraLarge;
    }
    if ([raw isEqualToString:UIContentSizeCategoryAccessibilityMedium]) {
        return UIContentSizeCategoryAccessibilityMedium;
    }
    if ([raw isEqualToString:UIContentSizeCategoryAccessibilityLarge]) {
        return UIContentSizeCategoryAccessibilityLarge;
    }
    if ([raw isEqualToString:UIContentSizeCategoryAccessibilityExtraLarge]) {
        return UIContentSizeCategoryAccessibilityExtraLarge;
    }
    if ([raw isEqualToString:UIContentSizeCategoryAccessibilityExtraExtraLarge]) {
        return UIContentSizeCategoryAccessibilityExtraExtraLarge;
    }
    if ([raw isEqualToString:UIContentSizeCategoryAccessibilityExtraExtraExtraLarge]) {
        return UIContentSizeCategoryAccessibilityExtraExtraExtraLarge;
    }
    return UIContentSizeCategoryLarge;
}

// Scoped content-size override active ONLY while a matrix cell is applied or rendered offscreen.
// Guarded by `g_xcloom_content_size_lock` so UIFontMetrics calls on any thread capture a single
// consistent `UIContentSizeCategory` snapshot with zero ARC race or TOCTOU double-read.
static os_unfair_lock g_xcloom_content_size_lock = OS_UNFAIR_LOCK_INIT;
static UIContentSizeCategory g_xcloom_override_content_size = nil;

static UIContentSizeCategory xcloom_current_override_content_size(void) {
    os_unfair_lock_lock(&g_xcloom_content_size_lock);
    UIContentSizeCategory cat = g_xcloom_override_content_size;
    os_unfair_lock_unlock(&g_xcloom_content_size_lock);
    return cat;
}

static UIContentSizeCategory xcloom_swap_override_content_size(UIContentSizeCategory nextCat) {
    os_unfair_lock_lock(&g_xcloom_content_size_lock);
    UIContentSizeCategory prev = g_xcloom_override_content_size;
    g_xcloom_override_content_size = nextCat;
    os_unfair_lock_unlock(&g_xcloom_content_size_lock);
    return prev;
}

typedef UIContentSizeCategory (*xcloom_app_cat_imp_t)(id, SEL);
typedef CGFloat (*xcloom_metrics_val_imp_t)(id, SEL, CGFloat);
typedef UIFont *(*xcloom_metrics_font_imp_t)(id, SEL, UIFont *);
typedef UIFont *(*xcloom_metrics_font_max_imp_t)(id, SEL, UIFont *, CGFloat);

static xcloom_app_cat_imp_t g_orig_app_preferred_cat = NULL;
static xcloom_metrics_val_imp_t g_orig_metrics_scaled_value = NULL;
static xcloom_metrics_font_imp_t g_orig_metrics_scaled_font = NULL;
static xcloom_metrics_font_max_imp_t g_orig_metrics_scaled_font_max = NULL;

static UIContentSizeCategory xcloom_system_content_size_category(void) {
    UIApplication *app = UIApplication.sharedApplication;
    if (app == nil) {
        return UIContentSizeCategoryLarge;
    }
    if (g_orig_app_preferred_cat != NULL) {
        return g_orig_app_preferred_cat(app, @selector(preferredContentSizeCategory))
            ?: UIContentSizeCategoryLarge;
    }
    return app.preferredContentSizeCategory ?: UIContentSizeCategoryLarge;
}

static UIContentSizeCategory xcloom_swizzled_app_preferred_cat(id self, SEL _cmd) {
    UIContentSizeCategory overrideCat = xcloom_current_override_content_size();
    if (overrideCat != nil) {
        return overrideCat;
    }
    return g_orig_app_preferred_cat(self, _cmd);
}

static CGFloat xcloom_swizzled_metrics_scaled_value(id self, SEL _cmd, CGFloat value) {
    UIContentSizeCategory overrideCat = xcloom_current_override_content_size();
    if (overrideCat != nil) {
        UITraitCollection *tc =
            [UITraitCollection traitCollectionWithPreferredContentSizeCategory:overrideCat];
        return [(UIFontMetrics *)self scaledValueForValue:value compatibleWithTraitCollection:tc];
    }
    return g_orig_metrics_scaled_value(self, _cmd, value);
}

static UIFont *xcloom_swizzled_metrics_scaled_font(id self, SEL _cmd, UIFont *font) {
    UIContentSizeCategory overrideCat = xcloom_current_override_content_size();
    if (overrideCat != nil) {
        UITraitCollection *tc =
            [UITraitCollection traitCollectionWithPreferredContentSizeCategory:overrideCat];
        return [(UIFontMetrics *)self scaledFontForFont:font compatibleWithTraitCollection:tc];
    }
    return g_orig_metrics_scaled_font(self, _cmd, font);
}

static UIFont *xcloom_swizzled_metrics_scaled_font_max(
    id self,
    SEL _cmd,
    UIFont *font,
    CGFloat maxPointSize
) {
    UIContentSizeCategory overrideCat = xcloom_current_override_content_size();
    if (overrideCat != nil) {
        UITraitCollection *tc =
            [UITraitCollection traitCollectionWithPreferredContentSizeCategory:overrideCat];
        return [(UIFontMetrics *)self scaledFontForFont:font
                                       maximumPointSize:maxPointSize
                          compatibleWithTraitCollection:tc];
    }
    return g_orig_metrics_scaled_font_max(self, _cmd, font, maxPointSize);
}

static void xcloom_install_dynamic_type_swizzles(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        Method appM = class_getInstanceMethod([UIApplication class], @selector(preferredContentSizeCategory));
        if (appM != NULL) {
            g_orig_app_preferred_cat = (xcloom_app_cat_imp_t)method_getImplementation(appM);
            method_setImplementation(appM, (IMP)xcloom_swizzled_app_preferred_cat);
        }
        Method valM = class_getInstanceMethod([UIFontMetrics class], @selector(scaledValueForValue:));
        if (valM != NULL) {
            g_orig_metrics_scaled_value = (xcloom_metrics_val_imp_t)method_getImplementation(valM);
            method_setImplementation(valM, (IMP)xcloom_swizzled_metrics_scaled_value);
        }
        Method fontM = class_getInstanceMethod([UIFontMetrics class], @selector(scaledFontForFont:));
        if (fontM != NULL) {
            g_orig_metrics_scaled_font = (xcloom_metrics_font_imp_t)method_getImplementation(fontM);
            method_setImplementation(fontM, (IMP)xcloom_swizzled_metrics_scaled_font);
        }
        Method fontMaxM = class_getInstanceMethod([UIFontMetrics class], @selector(scaledFontForFont:maximumPointSize:));
        if (fontMaxM != NULL) {
            g_orig_metrics_scaled_font_max = (xcloom_metrics_font_max_imp_t)method_getImplementation(fontMaxM);
            method_setImplementation(fontMaxM, (IMP)xcloom_swizzled_metrics_scaled_font_max);
        }
    });
}

static NSDictionary *xcloom_handle_tree_on_main(void) {
    UIWindow *window = xcloom_active_window();
    if (window == nil) {
        return @{@"ok": @NO, @"error": @"no active UIWindow in foreground scene"};
    }
    NSMutableArray<NSDictionary *> *elements = [NSMutableArray array];
    NSMutableArray<NSDictionary *> *findings = [NSMutableArray array];
    NSUInteger counter = 1;
    CGSize vp = window.bounds.size;
    xcloom_walk_hierarchy(window, window, vp, elements, findings, &counter, 0, NO);
    return @{
        @"ok": @YES,
        @"source": @"uikit_view_hierarchy",
        @"viewport": @{@"width": @(vp.width), @"height": @(vp.height)},
        @"elements": elements,
        @"findings": findings,
    };
}

static UIView *xcloom_find_view_matching(
    UIView *root,
    NSString *targetId,
    NSString *targetLabel
) {
    if (root == nil || root.hidden || root.alpha <= 0.01) {
        return nil;
    }
    if (targetId.length > 0 && [root.accessibilityIdentifier isEqualToString:targetId]) {
        return root;
    }
    if (targetLabel.length > 0) {
        NSString *lbl = xcloom_view_label(root);
        if ([lbl isEqualToString:targetLabel]) {
            return root;
        }
    }
    for (UIView *sub in root.subviews) {
        UIView *found = xcloom_find_view_matching(sub, targetId, targetLabel);
        if (found != nil) {
            return found;
        }
    }
    return nil;
}

static UIView *xcloom_escalate_to_actionable(UIView *view) {
    UIView *cur = view;
    while (cur != nil) {
        if ([cur isKindOfClass:[UIControl class]] || cur.gestureRecognizers.count > 0) {
            return cur;
        }
        cur = cur.superview;
    }
    return view;
}

static NSDictionary *xcloom_handle_accessibility_act_on_main(NSDictionary *req) {
    UIWindow *window = xcloom_active_window();
    if (window == nil) {
        return @{@"ok": @NO, @"error": @"no active UIWindow in foreground scene"};
    }

    NSString *op = [[req[@"op"] description] lowercaseString] ?: @"tap";
    NSString *targetId = [req[@"target_id"] isKindOfClass:[NSString class]] ? req[@"target_id"] : nil;
    NSString *target = [req[@"target"] isKindOfClass:[NSString class]] ? req[@"target"] : nil;
    NSNumber *xNum = [req[@"x"] isKindOfClass:[NSNumber class]] ? req[@"x"] : nil;
    NSNumber *yNum = [req[@"y"] isKindOfClass:[NSNumber class]] ? req[@"y"] : nil;

    UIView *matched = nil;
    NSString *resolvedBy = @"none";
    if (targetId.length > 0) {
        matched = xcloom_find_view_matching(window, targetId, nil);
        if (matched == nil) {
            matched = xcloom_find_view_matching(window, nil, targetId);
        }
        if (matched != nil) {
            resolvedBy = @"accessibility_id";
        }
    }
    if (matched == nil && target.length > 0) {
        matched = xcloom_find_view_matching(window, target, target);
        if (matched != nil) {
            resolvedBy = @"selector";
        }
    }
    if (matched == nil && xNum != nil && yNum != nil) {
        CGPoint pt = CGPointMake(xNum.doubleValue, yNum.doubleValue);
        matched = [window hitTest:pt withEvent:nil];
        if (matched != nil) {
            resolvedBy = @"coordinates";
        }
    }
    if (matched == nil) {
        return @{
            @"ok": @NO,
            @"error": @"no matching UIView found for accessibility_act",
        };
    }

    UIView *actionable = xcloom_escalate_to_actionable(matched);
    CGRect hitFrame = [actionable convertRect:actionable.bounds toView:window];
    NSString *hitId = actionable.accessibilityIdentifier.length > 0
        ? actionable.accessibilityIdentifier
        : (matched.accessibilityIdentifier ?: @"");
    NSString *hitLabel = xcloom_view_label(actionable);
    if (hitLabel.length == 0) {
        hitLabel = xcloom_view_label(matched);
    }
    NSString *hitRole = NSStringFromClass([actionable class]) ?: @"UIView";

    BOOL performed = NO;
    if ([op isEqualToString:@"type"] && [actionable isKindOfClass:[UITextField class]]) {
        UITextField *tf = (UITextField *)actionable;
        NSString *txt = [req[@"text"] isKindOfClass:[NSString class]] ? req[@"text"] : @"";
        tf.text = txt;
        [tf sendActionsForControlEvents:UIControlEventEditingChanged];
        performed = YES;
    } else if ([op isEqualToString:@"scroll"]) {
        UIView *svWalk = actionable;
        while (svWalk != nil && ![svWalk isKindOfClass:[UIScrollView class]]) {
            svWalk = svWalk.superview;
        }
        if ([svWalk isKindOfClass:[UIScrollView class]]) {
            UIScrollView *sv = (UIScrollView *)svWalk;
            double dx = [req[@"delta_x"] isKindOfClass:[NSNumber class]] ? [req[@"delta_x"] doubleValue] : 0.0;
            double dy = [req[@"delta_y"] isKindOfClass:[NSNumber class]] ? [req[@"delta_y"] doubleValue] : 0.0;
            CGPoint next = CGPointMake(MAX(0.0, sv.contentOffset.x + dx), MAX(0.0, sv.contentOffset.y + dy));
            [sv setContentOffset:next animated:NO];
            if ([sv.delegate respondsToSelector:@selector(scrollViewDidScroll:)]) {
                [sv.delegate scrollViewDidScroll:sv];
            }
            performed = YES;
        }
    } else {
        if ([actionable isKindOfClass:[UIControl class]]) {
            UIControl *ctrl = (UIControl *)actionable;
            [ctrl sendActionsForControlEvents:UIControlEventTouchUpInside];
            performed = YES;
        } else if ([actionable accessibilityActivate]) {
            performed = YES;
        } else {
            for (UIGestureRecognizer *gr in actionable.gestureRecognizers) {
                if ([gr isKindOfClass:[UITapGestureRecognizer class]] && gr.isEnabled) {
                    performed = [actionable accessibilityActivate];
                }
            }
        }
    }

    xcloom_flush_window_layout(window);

    return @{
        @"ok": @YES,
        @"performed": performed ? @YES : @NO,
        @"resolved_by": resolvedBy,
        @"hit_element": @{
            @"id": hitId,
            @"role": hitRole,
            @"label": hitLabel,
            @"frame": xcloom_rect_dict(hitFrame),
        },
    };
}

// Window geometry and trait overrides saved before a matrix sweep mutates the active window.
@interface XCLoomMatrixWindowState : NSObject
@property (nonatomic) CGRect frame;
@property (nonatomic) UIUserInterfaceStyle overrideStyle;
@property (nonatomic) UISemanticContentAttribute semantic;
@property (nonatomic) UISemanticContentAttribute rootSemantic;
@property (nonatomic) BOOL hadStyleTrait;
@property (nonatomic) UIUserInterfaceStyle styleTrait;
@property (nonatomic) BOOL hadSizeCatTrait;
@property (nonatomic, copy) UIContentSizeCategory sizeCatTrait;
@property (nonatomic) BOOL hadDirTrait;
@property (nonatomic) UITraitEnvironmentLayoutDirection dirTrait;
@property (nonatomic) BOOL hadHSizeTrait;
@property (nonatomic) UIUserInterfaceSizeClass hSizeTrait;
@end

@implementation XCLoomMatrixWindowState
@end

static XCLoomMatrixWindowState *xcloom_save_window_state(UIWindow *window) {
    XCLoomMatrixWindowState *st = [XCLoomMatrixWindowState new];
    st.frame = window.frame;
    st.overrideStyle = window.overrideUserInterfaceStyle;
    st.semantic = window.semanticContentAttribute;
    st.rootSemantic = window.rootViewController.isViewLoaded
        ? window.rootViewController.view.semanticContentAttribute
        : UISemanticContentAttributeUnspecified;
    st.hadStyleTrait = [window.traitOverrides containsTrait:[UITraitUserInterfaceStyle class]];
    st.styleTrait = st.hadStyleTrait ? window.traitOverrides.userInterfaceStyle
                                     : UIUserInterfaceStyleUnspecified;
    st.hadSizeCatTrait = [window.traitOverrides containsTrait:[UITraitPreferredContentSizeCategory class]];
    st.sizeCatTrait = st.hadSizeCatTrait ? window.traitOverrides.preferredContentSizeCategory
                                         : UIContentSizeCategoryUnspecified;
    st.hadDirTrait = [window.traitOverrides containsTrait:[UITraitLayoutDirection class]];
    st.dirTrait = st.hadDirTrait ? window.traitOverrides.layoutDirection
                                 : UITraitEnvironmentLayoutDirectionUnspecified;
    st.hadHSizeTrait = [window.traitOverrides containsTrait:[UITraitHorizontalSizeClass class]];
    st.hSizeTrait = st.hadHSizeTrait ? window.traitOverrides.horizontalSizeClass
                                     : UIUserInterfaceSizeClassUnspecified;
    return st;
}

static void xcloom_restore_window_state(UIWindow *window, XCLoomMatrixWindowState *st) {
    UIContentSizeCategory prevOverride = xcloom_swap_override_content_size(nil);
    UIContentSizeCategory systemCat = xcloom_system_content_size_category();

    window.frame = st.frame;
    window.overrideUserInterfaceStyle = st.overrideStyle;
    window.semanticContentAttribute = st.semantic;
    if (window.rootViewController.isViewLoaded) {
        window.rootViewController.view.semanticContentAttribute = st.rootSemantic;
    }
    if (st.hadStyleTrait) {
        window.traitOverrides.userInterfaceStyle = st.styleTrait;
    } else {
        [window.traitOverrides removeTrait:[UITraitUserInterfaceStyle class]];
    }
    if (st.hadSizeCatTrait) {
        window.traitOverrides.preferredContentSizeCategory = st.sizeCatTrait;
    } else {
        [window.traitOverrides removeTrait:[UITraitPreferredContentSizeCategory class]];
    }
    if (st.hadDirTrait) {
        window.traitOverrides.layoutDirection = st.dirTrait;
    } else {
        [window.traitOverrides removeTrait:[UITraitLayoutDirection class]];
    }
    if (st.hadHSizeTrait) {
        window.traitOverrides.horizontalSizeClass = st.hSizeTrait;
    } else {
        [window.traitOverrides removeTrait:[UITraitHorizontalSizeClass class]];
    }
    if (prevOverride != nil && ![prevOverride isEqualToString:systemCat]) {
        [[NSNotificationCenter defaultCenter]
            postNotificationName:UIContentSizeCategoryDidChangeNotification
                          object:UIApplication.sharedApplication
                        userInfo:@{ UIContentSizeCategoryNewValueKey: systemCat }];
    }
    xcloom_flush_window_layout(window);
}

static NSString *xcloom_cell_string(NSDictionary *cell, NSString *key, NSString *fallback) {
    id raw = cell[key];
    return [raw isKindOfClass:[NSString class]] && [raw length] > 0 ? (NSString *)raw : fallback;
}

static CGFloat xcloom_cell_dimension(NSDictionary *cell, NSString *key, CGFloat fallback) {
    double raw = [cell[key] isKindOfClass:[NSNumber class]] ? [cell[key] doubleValue] : (double)fallback;
    if (!isfinite(raw) || raw <= 0.0) {
        raw = (double)fallback;
    }
    return (CGFloat)fmin(4096.0, fmax(120.0, raw));
}

// Apply one cell's style, Dynamic Type, layout direction and viewport to `window` and lay it out.
// `fallbackSize` is used for a missing or zero `width_pt` / `height_pt` (the window's native size).
static CGSize xcloom_apply_cell(UIWindow *window, NSDictionary *cell, CGSize fallbackSize) {
    NSString *styleStr = [xcloom_cell_string(cell, @"style", @"light") lowercaseString];
    NSString *dynStr = xcloom_cell_string(cell, @"dynamic_type", @"large");
    NSString *dirStr = [xcloom_cell_string(cell, @"direction", @"ltr") lowercaseString];
    CGFloat cellW = xcloom_cell_dimension(cell, @"width_pt", fallbackSize.width);
    CGFloat cellH = xcloom_cell_dimension(cell, @"height_pt", fallbackSize.height);

    UIUserInterfaceStyle uiStyle = [styleStr isEqualToString:@"dark"]
        ? UIUserInterfaceStyleDark
        : UIUserInterfaceStyleLight;
    BOOL isRtl = [dirStr isEqualToString:@"rtl"];
    UISemanticContentAttribute sem = isRtl
        ? UISemanticContentAttributeForceRightToLeft
        : UISemanticContentAttributeForceLeftToRight;

    NSString *catStr = xcloom_cell_string(cell, @"content_size_category", @"");
    if (catStr.length == 0) {
        catStr = dynStr;
    }
    UIContentSizeCategory targetCat = xcloom_uikit_content_size_category(catStr);
    xcloom_install_dynamic_type_swizzles();
    UIContentSizeCategory prevOverride = xcloom_swap_override_content_size(targetCat);
    UIContentSizeCategory prevEffectiveCat = prevOverride ?: xcloom_system_content_size_category();

    window.frame = CGRectMake(0.0, 0.0, cellW, cellH);
    window.overrideUserInterfaceStyle = uiStyle;
    window.traitOverrides.userInterfaceStyle = uiStyle;
    window.traitOverrides.preferredContentSizeCategory = targetCat;
    window.traitOverrides.layoutDirection = isRtl
        ? UITraitEnvironmentLayoutDirectionRightToLeft
        : UITraitEnvironmentLayoutDirectionLeftToRight;
    window.traitOverrides.horizontalSizeClass = (cellW >= 660.0)
        ? UIUserInterfaceSizeClassRegular
        : UIUserInterfaceSizeClassCompact;
    window.semanticContentAttribute = sem;
    if (window.rootViewController.isViewLoaded) {
        window.rootViewController.view.semanticContentAttribute = sem;
    }
    if (prevEffectiveCat == nil || ![prevEffectiveCat isEqualToString:targetCat]) {
        [[NSNotificationCenter defaultCenter]
            postNotificationName:UIContentSizeCategoryDidChangeNotification
                          object:UIApplication.sharedApplication
                        userInfo:@{ UIContentSizeCategoryNewValueKey: targetCat }];
    }
    xcloom_flush_window_layout(window);
    return CGSizeMake(cellW, cellH);
}

static NSMutableDictionary *xcloom_audit_cell(UIWindow *window, NSDictionary *cell, CGSize size) {
    NSMutableArray<NSDictionary *> *elements = [NSMutableArray array];
    NSMutableArray<NSDictionary *> *findings = [NSMutableArray array];
    NSUInteger counter = 1;
    xcloom_walk_hierarchy(window, window, size, elements, findings, &counter, 0, NO);
    NSMutableDictionary *record = [NSMutableDictionary dictionary];
    xcloom_append_control_text_overlaps(window, findings, record);
    NSString *cellId = xcloom_cell_string(cell, @"id", @"cell");
    BOOL isRtl = [[xcloom_cell_string(cell, @"direction", @"ltr") lowercaseString] isEqualToString:@"rtl"];
    [record addEntriesFromDictionary:@{
        @"id": cellId,
        @"label": xcloom_cell_string(cell, @"label", cellId),
        @"width_pt": @((uint32_t)llround(size.width)),
        @"height_pt": @((uint32_t)llround(size.height)),
        @"style": [xcloom_cell_string(cell, @"style", @"light") lowercaseString],
        @"dynamic_type": xcloom_cell_string(cell, @"dynamic_type", @"large"),
        @"direction": isRtl ? @"rtl" : @"ltr",
        @"uikit_views_count": @(elements.count),
        @"findings": findings,
    }];
    return record;
}

static NSDictionary *xcloom_screen_info(UIWindow *window) {
    UIScreen *screen = window.windowScene.screen;
    CGRect b = screen ? screen.bounds : CGRectZero;
    return @{
        @"width": @(b.size.width),
        @"height": @(b.size.height),
        @"scale": @(screen ? screen.scale : 0.0),
    };
}

// Offscreen sweep: render every cell from the uncommitted CALayer tree inside one run-loop turn.
// Fast and flicker-free, but `renderInContext:` cannot draw out-of-process content (WKWebView) or
// render-server materials (Liquid Glass backdrops), so the host labels these cells `offscreen`.
static NSDictionary *xcloom_handle_matrix_capture_on_main(NSDictionary *req) {
    UIWindow *window = xcloom_active_window();
    if (window == nil) {
        return @{@"ok": @NO, @"error": @"no active UIWindow in foreground scene"};
    }
    NSArray *requestedCells = [req[@"cells"] isKindOfClass:[NSArray class]] ? req[@"cells"] : nil;
    if (requestedCells == nil || requestedCells.count == 0) {
        return @{@"ok": @NO, @"error": @"matrix_capture requires a non-empty `cells` array"};
    }

    XCLoomMatrixWindowState *saved = xcloom_save_window_state(window);
    NSMutableArray<NSDictionary *> *capturedCells =
        [NSMutableArray arrayWithCapacity:requestedCells.count];

    // Pause xcloom_feel counters & scroll CADisplayLink during the synthetic trait sweep so
    // forced layout passes never pollute runtime feel heatmaps.
    xcloom_feel_set_paused_if_loaded(1);

    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    [UIView performWithoutAnimation:^{
        for (id rawCell in requestedCells) {
            if (![rawCell isKindOfClass:[NSDictionary class]]) {
                continue;
            }
            NSDictionary *cell = (NSDictionary *)rawCell;
            CGSize size = xcloom_apply_cell(window, cell, saved.frame.size);

            UIGraphicsImageRendererFormat *fmt = [UIGraphicsImageRendererFormat defaultFormat];
            fmt.scale = 1.0;
            fmt.opaque = YES;
            UIGraphicsImageRenderer *renderer =
                [[UIGraphicsImageRenderer alloc] initWithSize:size format:fmt];
            UIImage *rendered = [renderer imageWithActions:^(UIGraphicsImageRendererContext *ctx) {
                [window.traitCollection performAsCurrentTraitCollection:^{
                    [window.layer renderInContext:ctx.CGContext];
                }];
            }];
            NSData *pngData = UIImagePNGRepresentation(rendered);

            NSMutableDictionary *record = xcloom_audit_cell(window, cell, size);
            record[@"png_base64"] = pngData ? [pngData base64EncodedStringWithOptions:0] : @"";
            [capturedCells addObject:record];
        }
        // Restore original window geometry & traitOverrides BEFORE Core Animation commits.
        xcloom_restore_window_state(window, saved);
    }];
    [CATransaction commit];

    xcloom_feel_set_paused_if_loaded(0);

    return @{
        @"ok": @YES,
        @"single_runloop_turn": @YES,
        @"cells": capturedCells,
    };
}

// Screen sweep state: saved on the first `/matrix_apply` and put back by `/matrix_restore`.
static XCLoomMatrixWindowState *g_xcloom_matrix_saved_state = nil;

// Apply one cell and let Core Animation commit it, so the host can capture the real composited
// frame (`simctl io screenshot`) once the screen stops changing, then call `/matrix_audit`.
static NSDictionary *xcloom_handle_matrix_apply_on_main(NSDictionary *req) {
    UIWindow *window = xcloom_active_window();
    if (window == nil) {
        return @{@"ok": @NO, @"error": @"no active UIWindow in foreground scene"};
    }
    NSDictionary *cell = [req[@"cell"] isKindOfClass:[NSDictionary class]] ? req[@"cell"] : nil;
    if (cell == nil) {
        return @{@"ok": @NO, @"error": @"matrix_apply requires a `cell` object"};
    }
    if (g_xcloom_matrix_saved_state == nil) {
        g_xcloom_matrix_saved_state = xcloom_save_window_state(window);
        xcloom_feel_set_paused_if_loaded(1);
    }
    CGSize size = xcloom_apply_cell(window, cell, g_xcloom_matrix_saved_state.frame.size);
    return @{
        @"ok": @YES,
        @"width_pt": @(size.width),
        @"height_pt": @(size.height),
        @"window_frame": xcloom_rect_dict(window.frame),
        @"screen": xcloom_screen_info(window),
    };
}

static NSDictionary *xcloom_handle_matrix_audit_on_main(NSDictionary *req) {
    UIWindow *window = xcloom_active_window();
    if (window == nil) {
        return @{@"ok": @NO, @"error": @"no active UIWindow in foreground scene"};
    }
    NSDictionary *cell = [req[@"cell"] isKindOfClass:[NSDictionary class]] ? req[@"cell"] : @{};
    NSMutableDictionary *record = xcloom_audit_cell(window, cell, window.bounds.size);
    record[@"ok"] = @YES;
    return record;
}

static NSDictionary *xcloom_handle_matrix_restore_on_main(void) {
    UIWindow *window = xcloom_active_window();
    BOOL restored = NO;
    if (window != nil && g_xcloom_matrix_saved_state != nil) {
        xcloom_restore_window_state(window, g_xcloom_matrix_saved_state);
        restored = YES;
    } else {
        UIContentSizeCategory prevOverride = xcloom_swap_override_content_size(nil);
        UIContentSizeCategory systemCat = xcloom_system_content_size_category();
        if (prevOverride != nil && ![prevOverride isEqualToString:systemCat]) {
            [[NSNotificationCenter defaultCenter]
                postNotificationName:UIContentSizeCategoryDidChangeNotification
                              object:UIApplication.sharedApplication
                            userInfo:@{ UIContentSizeCategoryNewValueKey: systemCat }];
        }
    }
    if (g_xcloom_matrix_saved_state != nil) {
        xcloom_feel_set_paused_if_loaded(0);
    }
    g_xcloom_matrix_saved_state = nil;
    return @{@"ok": @YES, @"restored": restored ? @YES : @NO};
}

static NSDictionary *xcloom_dispatch_on_main(NSDictionary * (^block)(void)) {
    if ([NSThread isMainThread]) {
        return block();
    }
    __block NSDictionary *result = nil;
    dispatch_sync(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            result = block();
        }
    });
    return result ?: @{@"ok": @NO, @"error": @"empty response on main queue"};
}

static void xcloom_write_all(int fd, const uint8_t *bytes, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, bytes + off, len - off, 0);
        if (n <= 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        off += (size_t)n;
    }
}

static NSString *g_xcloom_matrix_runner_token = nil;
static uint16_t g_xcloom_matrix_bound_port = 0;

typedef struct {
    int listen_fd;
    int is_tcp;
} xcloom_accept_ctx_t;

static BOOL xcloom_constant_time_eq_str(NSString *a, NSString *b) {
    if (a == nil || b == nil) {
        return NO;
    }
    NSData *da = [a dataUsingEncoding:NSUTF8StringEncoding];
    NSData *db = [b dataUsingEncoding:NSUTF8StringEncoding];
    if (da == nil || db == nil || da.length != db.length || da.length == 0) {
        return NO;
    }
    const uint8_t *pa = (const uint8_t *)da.bytes;
    const uint8_t *pb = (const uint8_t *)db.bytes;
    uint8_t diff = 0;
    for (NSUInteger i = 0; i < da.length; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0;
}

static NSString *xcloom_extract_request_token(NSDictionary<NSString *, NSString *> *headers) {
    NSString *auth = headers[@"authorization"];
    if (auth.length > 7 && [[[auth substringToIndex:7] lowercaseString] isEqualToString:@"bearer "]) {
        return [[auth substringFromIndex:7]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    NSString *legacy = headers[@"x-xcloom-token"];
    if (legacy.length > 0) {
        return [legacy stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    return @"";
}

static BOOL xcloom_is_allowed_host(NSString *hostHdr, BOOL is_tcp) {
    if (hostHdr.length == 0) {
        return NO;
    }
    NSString *norm = [[hostHdr lowercaseString]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (g_xcloom_matrix_bound_port > 0) {
        NSString *ipPort = [NSString stringWithFormat:@"127.0.0.1:%u", (unsigned)g_xcloom_matrix_bound_port];
        NSString *lhPort = [NSString stringWithFormat:@"localhost:%u", (unsigned)g_xcloom_matrix_bound_port];
        NSString *v6Port = [NSString stringWithFormat:@"[::1]:%u", (unsigned)g_xcloom_matrix_bound_port];
        if ([norm isEqualToString:ipPort] || [norm isEqualToString:lhPort] || [norm isEqualToString:v6Port]) {
            return YES;
        }
    }
    if (!is_tcp) {
        return [norm isEqualToString:@"127.0.0.1"] ||
               [norm isEqualToString:@"localhost"] ||
               [norm isEqualToString:@"[::1]"];
    }
    return NO;
}

static void xcloom_handle_http_client(int client_fd, BOOL is_tcp) {
    @autoreleasepool {
        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        (void)setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        NSMutableData *raw = [NSMutableData dataWithCapacity:4096];
        uint8_t buf[4096];
        NSInteger headerEnd = NSNotFound;
        NSInteger contentLen = 0;

        while (raw.length < 2 * 1024 * 1024) {
            ssize_t n = recv(client_fd, buf, sizeof(buf), 0);
            if (n <= 0) {
                break;
            }
            [raw appendBytes:buf length:(NSUInteger)n];
            if (headerEnd == NSNotFound) {
                const uint8_t *bytes = raw.bytes;
                NSUInteger total = raw.length;
                for (NSUInteger i = 0; i + 3 < total; i++) {
                    if (bytes[i] == '\r' && bytes[i + 1] == '\n' &&
                        bytes[i + 2] == '\r' && bytes[i + 3] == '\n') {
                        headerEnd = (NSInteger)(i + 4);
                        NSString *hdrStr = [[NSString alloc] initWithBytes:bytes
                                                                    length:i
                                                                  encoding:NSISOLatin1StringEncoding];
                        for (NSString *line in [hdrStr componentsSeparatedByString:@"\r\n"]) {
                            if ([[line lowercaseString] hasPrefix:@"content-length:"]) {
                                NSString *val = [[line substringFromIndex:15]
                                    stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                                contentLen = MAX(0, [val integerValue]);
                            }
                        }
                        break;
                    }
                }
            }
            if (headerEnd != NSNotFound &&
                (NSInteger)raw.length >= headerEnd + contentLen) {
                break;
            }
        }

        if (headerEnd == NSNotFound) {
            close(client_fd);
            return;
        }

        NSString *hdrHead = [[NSString alloc] initWithBytes:raw.bytes
                                                     length:(NSUInteger)(headerEnd - 4)
                                                   encoding:NSUTF8StringEncoding];
        NSArray<NSString *> *hdrLines = [hdrHead componentsSeparatedByString:@"\r\n"];
        NSString *firstLine = [hdrLines firstObject] ?: @"";
        NSArray<NSString *> *parts = [firstLine componentsSeparatedByString:@" "];
        NSString *method = parts.count > 0 ? parts[0] : @"GET";
        NSString *rawPath = parts.count > 1 ? parts[1] : @"/";
        NSString *path = [[rawPath componentsSeparatedByString:@"?"] firstObject] ?: @"/";

        NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
        for (NSUInteger li = 1; li < hdrLines.count; li++) {
            NSString *line = hdrLines[li];
            NSRange colon = [line rangeOfString:@":"];
            if (colon.location != NSNotFound) {
                NSString *k = [[[line substringToIndex:colon.location]
                    stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] lowercaseString];
                NSString *v = [[line substringFromIndex:colon.location + 1]
                    stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                if (k.length > 0) {
                    headers[k] = v;
                }
            }
        }

        int statusCode = 200;
        NSDictionary *respObj = nil;

        if (headers[@"origin"] != nil) {
            statusCode = 403;
            respObj = @{
                @"ok": @NO,
                @"error": @"forbidden_origin",
                @"detail": @"Origin header is not allowed on loopback control plane",
            };
        } else if (!xcloom_is_allowed_host(headers[@"host"], is_tcp)) {
            statusCode = 403;
            respObj = @{
                @"ok": @NO,
                @"error": @"forbidden_host",
                @"detail": @"Host header must match 127.0.0.1:<port> or localhost:<port>",
            };
        } else if (g_xcloom_matrix_runner_token.length == 0 ||
                   !xcloom_constant_time_eq_str(
                       xcloom_extract_request_token(headers),
                       g_xcloom_matrix_runner_token
                   )) {
            statusCode = 401;
            respObj = @{
                @"ok": @NO,
                @"error": @"unauthorized",
                @"detail": @"valid Authorization: Bearer or X-XCLoom-Token header required",
            };
        } else {
            NSDictionary *reqJson = @{};
            if (contentLen > 0 && (NSInteger)raw.length >= headerEnd + contentLen) {
                NSData *bodyData = [raw subdataWithRange:NSMakeRange((NSUInteger)headerEnd, (NSUInteger)contentLen)];
                id parsed = [NSJSONSerialization JSONObjectWithData:bodyData options:0 error:nil];
                if ([parsed isKindOfClass:[NSDictionary class]]) {
                    reqJson = (NSDictionary *)parsed;
                }
            }

            if ([path isEqualToString:@"/health"] || [path isEqualToString:@"/status"]) {
                respObj = xcloom_dispatch_on_main(^NSDictionary * {
                    UIWindow *w = xcloom_active_window();
                    CGSize sz = w ? w.bounds.size : CGSizeZero;
                    UIContentSizeCategory sysCat = xcloom_system_content_size_category();
                    UIContentSizeCategory winCat = w ? w.traitCollection.preferredContentSizeCategory : nil;
                    return @{
                        @"ok": @YES,
                        @"pid": @(getpid()),
                        @"bundle_id": NSBundle.mainBundle.bundleIdentifier ?: @"",
                        @"has_window": (w != nil) ? @YES : @NO,
                        @"viewport": @{@"width": @(sz.width), @"height": @(sz.height)},
                        @"screen": w ? xcloom_screen_info(w) : @{},
                        @"application_content_size_category": sysCat ?: @"",
                        @"window_content_size_category": winCat ?: @"",
                    };
                });
            } else if ([path isEqualToString:@"/tree"] && [method isEqualToString:@"GET"]) {
                respObj = xcloom_dispatch_on_main(^NSDictionary * {
                    return xcloom_handle_tree_on_main();
                });
                if (![respObj[@"ok"] boolValue]) {
                    statusCode = 503;
                }
            } else if ([path isEqualToString:@"/accessibility_act"] && [method isEqualToString:@"POST"]) {
                respObj = xcloom_dispatch_on_main(^NSDictionary * {
                    return xcloom_handle_accessibility_act_on_main(reqJson);
                });
                if (![respObj[@"ok"] boolValue]) {
                    statusCode = 422;
                }
            } else if ([path isEqualToString:@"/matrix_capture"] && [method isEqualToString:@"POST"]) {
                respObj = xcloom_dispatch_on_main(^NSDictionary * {
                    return xcloom_handle_matrix_capture_on_main(reqJson);
                });
                if (![respObj[@"ok"] boolValue]) {
                    statusCode = 503;
                }
            } else if ([path isEqualToString:@"/matrix_apply"] && [method isEqualToString:@"POST"]) {
                respObj = xcloom_dispatch_on_main(^NSDictionary * {
                    return xcloom_handle_matrix_apply_on_main(reqJson);
                });
                if (![respObj[@"ok"] boolValue]) {
                    statusCode = 503;
                }
            } else if ([path isEqualToString:@"/matrix_audit"] && [method isEqualToString:@"POST"]) {
                respObj = xcloom_dispatch_on_main(^NSDictionary * {
                    return xcloom_handle_matrix_audit_on_main(reqJson);
                });
                if (![respObj[@"ok"] boolValue]) {
                    statusCode = 503;
                }
            } else if ([path isEqualToString:@"/matrix_restore"] && [method isEqualToString:@"POST"]) {
                respObj = xcloom_dispatch_on_main(^NSDictionary * {
                    return xcloom_handle_matrix_restore_on_main();
                });
            } else {
                statusCode = 404;
                respObj = @{@"ok": @NO, @"error": @"unknown matrix probe route"};
            }
        }

        NSData *respBody = [NSJSONSerialization dataWithJSONObject:respObj options:0 error:nil]
            ?: [@"{\"ok\":false}" dataUsingEncoding:NSUTF8StringEncoding];
        const char *statusText = (statusCode == 200) ? "OK"
                               : (statusCode == 401) ? "Unauthorized"
                               : (statusCode == 403) ? "Forbidden"
                               : (statusCode == 404) ? "Not Found"
                               : (statusCode == 422) ? "Unprocessable Entity"
                                                     : "Service Unavailable";
        NSString *respHeader = [NSString stringWithFormat:
            @"HTTP/1.1 %d %s\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %lu\r\n"
             "Connection: close\r\n\r\n",
            statusCode, statusText, (unsigned long)respBody.length];
        NSData *hdrData = [respHeader dataUsingEncoding:NSUTF8StringEncoding];
        xcloom_write_all(client_fd, hdrData.bytes, hdrData.length);
        xcloom_write_all(client_fd, respBody.bytes, respBody.length);
        close(client_fd);
    }
}

static void *xcloom_accept_loop(void *arg) {
    xcloom_accept_ctx_t *ctx = (xcloom_accept_ctx_t *)arg;
    int listen_fd = ctx->listen_fd;
    BOOL is_tcp = ctx->is_tcp ? YES : NO;
    free(ctx);
    for (;;) {
        int cfd = accept(listen_fd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        int one = 1;
        (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        xcloom_handle_http_client(cfd, is_tcp);
    }
    return NULL;
}

static void xcloom_write_discovery_file(NSString *path, NSDictionary *info) {
    if (path.length == 0) {
        return;
    }
    NSData *data = [NSJSONSerialization dataWithJSONObject:info options:0 error:nil];
    if (data != nil) {
        [data writeToFile:path atomically:YES];
    }
}

static void xcloom_start_matrix_probe_server(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        @autoreleasepool {
            const char *raw_tok = getenv("XCLOOM_RUNNER_TOKEN");
            NSString *trimmedTok = (raw_tok != NULL && raw_tok[0] != '\0')
                ? [[NSString stringWithUTF8String:raw_tok]
                      stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
                : @"";
            if (trimmedTok.length == 0) {
                NSLog(@"[XCLoomMatrixProbe] refusing to start loopback control plane: XCLOOM_RUNNER_TOKEN is not set");
                return;
            }
            g_xcloom_matrix_runner_token = [trimmedTok copy];

            uint16_t requested_port = 0;
            const char *raw_port = getenv("XCLOOM_MATRIX_PORT");
            if (raw_port != NULL && raw_port[0] != '\0') {
                char *endp = NULL;
                long v = strtol(raw_port, &endp, 10);
                if (endp != raw_port && *endp == '\0' && v >= 0 && v <= 65535) {
                    requested_port = (uint16_t)v;
                }
            }

            int tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
            uint16_t bound_port = 0;
            if (tcp_fd >= 0) {
                int yes = 1;
                (void)setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
                struct sockaddr_in sin;
                memset(&sin, 0, sizeof(sin));
                sin.sin_len = sizeof(sin);
                sin.sin_family = AF_INET;
                sin.sin_port = htons(requested_port);
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                if (bind(tcp_fd, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(tcp_fd, 16) == 0) {
                    struct sockaddr_in actual;
                    socklen_t alen = sizeof(actual);
                    if (getsockname(tcp_fd, (struct sockaddr *)&actual, &alen) == 0) {
                        bound_port = ntohs(actual.sin_port);
                    }
                    g_xcloom_matrix_bound_port = bound_port;
                    xcloom_accept_ctx_t *tcp_ctx = (xcloom_accept_ctx_t *)malloc(sizeof(xcloom_accept_ctx_t));
                    if (tcp_ctx != NULL) {
                        tcp_ctx->listen_fd = tcp_fd;
                        tcp_ctx->is_tcp = 1;
                        pthread_t tid;
                        if (pthread_create(&tid, NULL, xcloom_accept_loop, tcp_ctx) == 0) {
                            pthread_detach(tid);
                        } else {
                            free(tcp_ctx);
                            close(tcp_fd);
                            bound_port = 0;
                            g_xcloom_matrix_bound_port = 0;
                        }
                    } else {
                        close(tcp_fd);
                        bound_port = 0;
                        g_xcloom_matrix_bound_port = 0;
                    }
                } else {
                    close(tcp_fd);
                }
            }

            NSString *boundSockPath = @"";
            const char *raw_sock = getenv("XCLOOM_MATRIX_SOCK");
            if (raw_sock != NULL && raw_sock[0] != '\0' && strlen(raw_sock) < 100) {
                unlink(raw_sock);
                int ufd = socket(AF_UNIX, SOCK_STREAM, 0);
                if (ufd >= 0) {
                    struct sockaddr_un sun;
                    memset(&sun, 0, sizeof(sun));
                    sun.sun_len = sizeof(sun);
                    sun.sun_family = AF_UNIX;
                    strncpy(sun.sun_path, raw_sock, sizeof(sun.sun_path) - 1);
                    if (bind(ufd, (struct sockaddr *)&sun, sizeof(sun)) == 0 && listen(ufd, 16) == 0) {
                        boundSockPath = [NSString stringWithUTF8String:raw_sock] ?: @"";
                        xcloom_accept_ctx_t *unix_ctx = (xcloom_accept_ctx_t *)malloc(sizeof(xcloom_accept_ctx_t));
                        if (unix_ctx != NULL) {
                            unix_ctx->listen_fd = ufd;
                            unix_ctx->is_tcp = 0;
                            pthread_t utid;
                            if (pthread_create(&utid, NULL, xcloom_accept_loop, unix_ctx) == 0) {
                                pthread_detach(utid);
                            } else {
                                free(unix_ctx);
                                close(ufd);
                                boundSockPath = @"";
                            }
                        } else {
                            close(ufd);
                            boundSockPath = @"";
                        }
                    } else {
                        close(ufd);
                    }
                }
            }

            if (bound_port == 0 && boundSockPath.length == 0) {
                return;
            }

            NSDictionary *info = @{
                @"pid": @(getpid()),
                @"port": @(bound_port),
                @"socket_path": boundSockPath,
                @"bundle_id": NSBundle.mainBundle.bundleIdentifier ?: @"",
            };

            NSString *tmpProbeJson =
                [NSTemporaryDirectory() stringByAppendingPathComponent:@"xcloom_matrix_probe.json"];
            xcloom_write_discovery_file(tmpProbeJson, info);

            const char *home_env = getenv("HOME");
            if (home_env != NULL && home_env[0] != '\0') {
                NSString *homeTmpJson = [[[NSString stringWithUTF8String:home_env]
                    stringByAppendingPathComponent:@"tmp"]
                    stringByAppendingPathComponent:@"xcloom_matrix_probe.json"];
                if (![homeTmpJson isEqualToString:tmpProbeJson]) {
                    xcloom_write_discovery_file(homeTmpJson, info);
                }
            }

            const char *ready_env = getenv("XCLOOM_MATRIX_READY_FILE");
            if (ready_env != NULL && ready_env[0] != '\0') {
                NSString *readyPath = [NSString stringWithUTF8String:ready_env];
                xcloom_write_discovery_file(readyPath, info);
            }
        }
    });
}

__attribute__((constructor))
static void xcloom_matrix_probe_ctor(void) {
    const char *disabled = getenv("XCLOOM_MATRIX_PROBE_DISABLE");
    if (disabled != NULL && (disabled[0] == '1' || disabled[0] == 't' || disabled[0] == 'T')) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        xcloom_start_matrix_probe_server();
    });
}
