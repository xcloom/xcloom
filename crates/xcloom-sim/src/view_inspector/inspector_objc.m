// inspector_objc.m — Opt-in open-source lightweight UIKit/SwiftUI view-hierarchy inspector
// for iOS Simulator Debug launches (`xcloom sim launch --inspect`).
//
// Injected strictly on demand via `SIMCTL_CHILD_DYLD_INSERT_LIBRARIES`.
// Binds a local-only control server (`AF_UNIX` socket `XCLOOM_INSPECTOR_SOCK` and/or loopback
// `127.0.0.1:<port>` via `XCLOOM_INSPECTOR_PORT`) guarded by a per-launch CSPRNG token
// (`XCLOOM_INSPECTOR_TOKEN`). Exposes:
//   - GET  /health : liveness, PID, bundle_id, active window count, viewport size
//   - GET  /views  : flattened UIKit/SwiftUI view hierarchy across all visible windows
//                    (including custom modals, overlays, non-AX tap-gesture views, and WKWebViews)
//   - POST /tap    : resolves a view by identifier/label/text/point and activates or returns hit coords

#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

static NSString *g_inspector_token = nil;
static uint16_t g_inspector_bound_port = 0;
static volatile int g_app_backgrounded = 0;

typedef struct {
    int listen_fd;
    int is_tcp;
} xcloom_inspector_accept_ctx_t;

static BOOL xcloom_insp_rect_sane(CGRect r) {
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

static BOOL xcloom_insp_is_sensitive(id<UITextInputTraits> traits) {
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

static BOOL xcloom_insp_is_webview(UIView *view) {
    static Class wkClass = Nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        wkClass = NSClassFromString(@"WKWebView");
    });
    return wkClass != Nil && [view isKindOfClass:wkClass];
}

static BOOL xcloom_insp_has_tap_gesture(UIView *view) {
    if (!view.userInteractionEnabled) {
        return NO;
    }
    for (UIGestureRecognizer *gr in view.gestureRecognizers) {
        if (gr.enabled && [gr isKindOfClass:[UITapGestureRecognizer class]]) {
            return YES;
        }
    }
    return NO;
}

static NSString *xcloom_insp_role(UIView *view, BOOL hasTapGesture) {
    if ([view isKindOfClass:[UIButton class]]) {
        return @"Button";
    }
    if ([view isKindOfClass:[UITextField class]]) {
        UITextField *tf = (UITextField *)view;
        return xcloom_insp_is_sensitive(tf) ? @"SecureTextField" : @"TextField";
    }
    if ([view isKindOfClass:[UITextView class]]) {
        return @"TextArea";
    }
    if ([view isKindOfClass:[UISwitch class]]) {
        return @"Switch";
    }
    if ([view isKindOfClass:[UISlider class]]) {
        return @"Slider";
    }
    if ([view isKindOfClass:[UISegmentedControl class]]) {
        return @"SegmentedControl";
    }
    if ([view isKindOfClass:[UILabel class]]) {
        return @"StaticText";
    }
    if ([view isKindOfClass:[UITableViewCell class]] ||
        [view isKindOfClass:[UICollectionViewCell class]]) {
        return @"Cell";
    }
    if (xcloom_insp_is_webview(view)) {
        return @"WebView";
    }
    if ([view isKindOfClass:[UIControl class]]) {
        return @"Button";
    }
    if (hasTapGesture) {
        return @"Button";
    }
    if ([view isKindOfClass:[UIImageView class]]) {
        return @"Image";
    }
    return NSStringFromClass([view class]) ?: @"View";
}

static NSString *xcloom_insp_label(UIView *view) {
    if ([view isKindOfClass:[UITextField class]]) {
        UITextField *tf = (UITextField *)view;
        if (view.accessibilityLabel.length > 0) {
            return view.accessibilityLabel;
        }
        if (tf.placeholder.length > 0) {
            return tf.placeholder;
        }
        if (xcloom_insp_is_sensitive(tf)) {
            return tf.text.length > 0 ? @"[REDACTED]" : @"";
        }
        return tf.text ?: @"";
    }
    if ([view isKindOfClass:[UITextView class]]) {
        UITextView *tv = (UITextView *)view;
        if (view.accessibilityLabel.length > 0) {
            return view.accessibilityLabel;
        }
        if (xcloom_insp_is_sensitive(tv)) {
            return tv.text.length > 0 ? @"[REDACTED]" : @"";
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

static NSString *xcloom_insp_value(UIView *view) {
    if ([view isKindOfClass:[UITextField class]]) {
        UITextField *tf = (UITextField *)view;
        if (xcloom_insp_is_sensitive(tf)) {
            return tf.text.length > 0 ? @"[REDACTED]" : @"";
        }
        return tf.text ?: @"";
    }
    if ([view isKindOfClass:[UITextView class]]) {
        UITextView *tv = (UITextView *)view;
        if (xcloom_insp_is_sensitive(tv)) {
            return tv.text.length > 0 ? @"[REDACTED]" : @"";
        }
        return tv.text ?: @"";
    }
    if ([view isKindOfClass:[UISwitch class]]) {
        return ((UISwitch *)view).isOn ? @"1" : @"0";
    }
    if ([view isKindOfClass:[UISlider class]]) {
        return [NSString stringWithFormat:@"%.2f", ((UISlider *)view).value];
    }
    if (view.accessibilityValue.length > 0) {
        return view.accessibilityValue;
    }
    return @"";
}

static NSArray<UIWindow *> *xcloom_insp_visible_windows(void) {
    NSMutableArray<UIWindow *> *wins = [NSMutableArray array];
    NSSet<UIScene *> *scenes = UIApplication.sharedApplication.connectedScenes;
    for (UIScene *scene in scenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) {
            continue;
        }
        UIWindowScene *ws = (UIWindowScene *)scene;
        for (UIWindow *win in ws.windows) {
            if (!win.hidden && win.alpha > 0.01) {
                [wins addObject:win];
            }
        }
    }
    id<UIApplicationDelegate> del = UIApplication.sharedApplication.delegate;
    if (del != nil && [del respondsToSelector:@selector(window)]) {
        UIWindow *delWin = [del window];
        if (delWin != nil && !delWin.hidden && delWin.alpha > 0.01 && ![wins containsObject:delWin]) {
            [wins addObject:delWin];
        }
    }
    [wins sortUsingComparator:^NSComparisonResult(UIWindow *a, UIWindow *b) {
        if (a.windowLevel < b.windowLevel) {
            return NSOrderedAscending;
        }
        if (a.windowLevel > b.windowLevel) {
            return NSOrderedDescending;
        }
        return NSOrderedSame;
    }];
    return wins;
}

static void xcloom_insp_walk_ax_element(
    id elem,
    UIView *hostView,
    UIWindow *window,
    BOOL isModalWindow,
    int depth,
    NSMutableSet<NSValue *> *seenPtrs,
    NSMutableArray<NSDictionary *> *outNodes
) {
    if (elem == nil || depth > 16 || outNodes.count >= 4000) {
        return;
    }
    NSValue *ptrKey = [NSValue valueWithPointer:(__bridge const void *)elem];
    if ([seenPtrs containsObject:ptrKey]) {
        return;
    }
    [seenPtrs addObject:ptrKey];
    if ([elem isKindOfClass:[UIView class]] && elem != hostView) {
        return;
    }

    NSObject *obj = [elem isKindOfClass:[NSObject class]] ? (NSObject *)elem : nil;
    if (obj == nil) {
        return;
    }
    NSString *label = obj.accessibilityLabel ?: @"";
    NSString *value = obj.accessibilityValue ?: @"";
    NSString *ident = @"";
    if ([obj conformsToProtocol:@protocol(UIAccessibilityIdentification)]) {
        ident = [(id<UIAccessibilityIdentification>)obj accessibilityIdentifier] ?: @"";
    }
    CGRect axRect = obj.accessibilityFrame;
    CGRect screenRect = (xcloom_insp_rect_sane(axRect) && axRect.size.width > 0.5 && axRect.size.height > 0.5)
        ? [window convertRect:axRect fromWindow:nil]
        : [hostView convertRect:hostView.bounds toView:nil];
    if (!xcloom_insp_rect_sane(screenRect) || screenRect.size.width <= 0.5 || screenRect.size.height <= 0.5) {
        screenRect = [hostView convertRect:hostView.bounds toView:nil];
    }

    UIAccessibilityTraits traits = obj.accessibilityTraits;
    BOOL isBtn = (traits & UIAccessibilityTraitButton) != 0;
    BOOL isLink = (traits & UIAccessibilityTraitLink) != 0;
    BOOL isAdj = (traits & UIAccessibilityTraitAdjustable) != 0;
    BOOL isSelected = (traits & UIAccessibilityTraitSelected) != 0;
    BOOL isDisabled = (traits & UIAccessibilityTraitNotEnabled) != 0;
    BOOL isHeader = (traits & UIAccessibilityTraitHeader) != 0;
    BOOL isImage = (traits & UIAccessibilityTraitImage) != 0;
    BOOL interactive = isBtn || isLink || isAdj || obj.isAccessibilityElement;
    NSString *role = isBtn ? @"Button"
                   : isLink ? @"Link"
                   : isAdj ? @"Slider"
                   : isHeader ? @"Heading"
                   : isImage ? @"Image"
                   : (label.length > 0 ? @"StaticText" : (NSStringFromClass([obj class]) ?: @"Element"));

    if (xcloom_insp_rect_sane(screenRect) &&
        screenRect.size.width > 0.5 &&
        screenRect.size.height > 0.5 &&
        (ident.length > 0 || label.length > 0 || value.length > 0 || isBtn || isLink || isAdj)) {
        [outNodes addObject:@{
            @"class_name": NSStringFromClass([obj class]) ?: @"UIAccessibilityElement",
            @"role": role,
            @"identifier": ident,
            @"label": label,
            @"title": label,
            @"value": value,
            @"enabled": @(!isDisabled),
            @"focused": @NO,
            @"selected": @(isSelected),
            @"interactive": @(interactive),
            @"has_tap_gesture": @(isBtn || isLink),
            @"is_modal": @(isModalWindow),
            @"is_web_view": @NO,
            @"x": @(screenRect.origin.x),
            @"y": @(screenRect.origin.y),
            @"width": @(screenRect.size.width),
            @"height": @(screenRect.size.height),
            @"depth": @(depth),
        }];
    }

    NSArray *nested = obj.accessibilityElements;
    if (nested != nil && nested.count > 0) {
        for (id child in nested) {
            xcloom_insp_walk_ax_element(child, hostView, window, isModalWindow, depth + 1, seenPtrs, outNodes);
        }
    } else {
        NSInteger cnt = [obj accessibilityElementCount];
        if (cnt > 0 && cnt != NSNotFound && cnt <= 200) {
            for (NSInteger i = 0; i < cnt; i++) {
                id child = [obj accessibilityElementAtIndex:i];
                if (child != nil) {
                    xcloom_insp_walk_ax_element(child, hostView, window, isModalWindow, depth + 1, seenPtrs, outNodes);
                }
            }
        }
    }
}

static void xcloom_insp_walk_view(
    UIView *view,
    UIWindow *window,
    BOOL isModalWindow,
    int depth,
    NSMutableSet<NSValue *> *seenAxPtrs,
    NSMutableArray<NSDictionary *> *outNodes
) {
    if (view == nil || depth > 40 || outNodes.count >= 4000) {
        return;
    }
    if (view.hidden || view.alpha <= 0.01) {
        return;
    }
    CGRect screenRect = [view convertRect:view.bounds toView:nil];
    if (xcloom_insp_rect_sane(screenRect) &&
        screenRect.size.width > 0.5 &&
        screenRect.size.height > 0.5) {
        BOOL hasTap = xcloom_insp_has_tap_gesture(view);
        BOOL isCtrl = [view isKindOfClass:[UIControl class]];
        BOOL interactive = isCtrl || hasTap || view.isAccessibilityElement;
        NSString *ident = view.accessibilityIdentifier ?: @"";
        NSString *label = xcloom_insp_label(view);
        NSString *value = xcloom_insp_value(view);
        NSString *className = NSStringFromClass([view class]) ?: @"UIView";
        NSString *role = xcloom_insp_role(view, hasTap);
        BOOL isWeb = xcloom_insp_is_webview(view);
        BOOL enabled = isCtrl ? ((UIControl *)view).isEnabled : view.userInteractionEnabled;
        BOOL selected = isCtrl ? ((UIControl *)view).isSelected : NO;
        BOOL focused = [view isFirstResponder];
        BOOL isModal = isModalWindow || [className containsString:@"Alert"] || [className containsString:@"Sheet"];

        if (ident.length > 0 || label.length > 0 || value.length > 0 || interactive || isWeb) {
            [outNodes addObject:@{
                @"class_name": className,
                @"role": role,
                @"identifier": ident,
                @"label": label,
                @"title": label,
                @"value": value,
                @"enabled": @(enabled),
                @"focused": @(focused),
                @"selected": @(selected),
                @"interactive": @(interactive),
                @"has_tap_gesture": @(hasTap),
                @"is_modal": @(isModal),
                @"is_web_view": @(isWeb),
                @"x": @(screenRect.origin.x),
                @"y": @(screenRect.origin.y),
                @"width": @(screenRect.size.width),
                @"height": @(screenRect.size.height),
                @"depth": @(depth),
            }];
        }
    }
    NSArray *axElems = view.accessibilityElements;
    if (axElems != nil && axElems.count > 0) {
        for (id child in axElems) {
            xcloom_insp_walk_ax_element(child, view, window, isModalWindow, depth + 1, seenAxPtrs, outNodes);
        }
    } else {
        NSInteger axCount = [view accessibilityElementCount];
        if (axCount > 0 && axCount != NSNotFound && axCount <= 200) {
            for (NSInteger idx = 0; idx < axCount; idx++) {
                id child = [view accessibilityElementAtIndex:idx];
                if (child != nil) {
                    xcloom_insp_walk_ax_element(child, view, window, isModalWindow, depth + 1, seenAxPtrs, outNodes);
                }
            }
        }
    }
    for (UIView *sub in view.subviews) {
        xcloom_insp_walk_view(sub, window, isModalWindow, depth + 1, seenAxPtrs, outNodes);
    }
}

static void xcloom_insp_find_matching_views(
    UIView *view,
    NSString *ident,
    NSString *label,
    NSString *textSub,
    NSMutableArray<UIView *> *matches,
    int depth
) {
    if (view == nil || depth > 40 || matches.count >= 64) {
        return;
    }
    if (view.hidden || view.alpha <= 0.01) {
        return;
    }
    BOOL matched = NO;
    if (ident.length > 0 && [view.accessibilityIdentifier isEqualToString:ident]) {
        matched = YES;
    } else if (label.length > 0 && [xcloom_insp_label(view) isEqualToString:label]) {
        matched = YES;
    } else if (textSub.length > 0) {
        NSString *l = xcloom_insp_label(view);
        NSString *v = xcloom_insp_value(view);
        if ([l localizedCaseInsensitiveContainsString:textSub] ||
            [v localizedCaseInsensitiveContainsString:textSub]) {
            matched = YES;
        }
    }
    if (matched) {
        [matches addObject:view];
    }
    for (UIView *sub in view.subviews) {
        xcloom_insp_find_matching_views(sub, ident, label, textSub, matches, depth + 1);
    }
}

static NSDictionary *xcloom_insp_dispatch_main(NSDictionary *(^block)(void)) {
    if ([NSThread isMainThread]) {
        return block();
    }
    __block NSDictionary *res = nil;
    dispatch_sync(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            res = block();
        }
    });
    return res ?: @{@"ok": @NO, @"error": @"empty_main_queue_response"};
}

static NSDictionary *xcloom_insp_handle_views_on_main(void) {
    NSArray<UIWindow *> *windows = xcloom_insp_visible_windows();
    NSMutableArray<NSDictionary *> *nodes = [NSMutableArray array];
    CGSize viewport = CGSizeMake(393.0, 852.0);
    if (windows.count > 0) {
        UIWindow *base = windows.firstObject;
        if (base.bounds.size.width > 1.0 && base.bounds.size.height > 1.0) {
            viewport = base.bounds.size;
        }
    }
    NSMutableSet<NSValue *> *seenAxPtrs = [NSMutableSet set];
    for (UIWindow *win in windows) {
        BOOL modalWin = win.windowLevel > UIWindowLevelNormal;
        xcloom_insp_walk_view(win, win, modalWin, 0, seenAxPtrs, nodes);
    }
    return @{
        @"ok": @YES,
        @"pid": @(getpid()),
        @"bundle_id": NSBundle.mainBundle.bundleIdentifier ?: @"",
        @"window_count": @(windows.count),
        @"viewport_width": @(viewport.width),
        @"viewport_height": @(viewport.height),
        @"views": nodes,
    };
}

static NSDictionary *xcloom_insp_handle_tap_on_main(NSDictionary *req) {
    NSArray<UIWindow *> *windows = xcloom_insp_visible_windows();
    if (windows.count == 0) {
        return @{@"ok": @NO, @"error": @"no visible UIWindow"};
    }
    NSString *ident = [req[@"identifier"] isKindOfClass:[NSString class]] ? req[@"identifier"] : @"";
    NSString *label = [req[@"label"] isKindOfClass:[NSString class]] ? req[@"label"] : @"";
    NSString *text = [req[@"text"] isKindOfClass:[NSString class]] ? req[@"text"] : @"";
    BOOL activate = [req[@"activate"] isKindOfClass:[NSNumber class]] ? [req[@"activate"] boolValue] : YES;

    UIView *target = nil;
    if (ident.length > 0 || label.length > 0 || text.length > 0) {
        NSMutableArray<UIView *> *matches = [NSMutableArray array];
        for (UIWindow *win in [windows reverseObjectEnumerator]) {
            xcloom_insp_find_matching_views(win, ident, label, text, matches, 0);
        }
        for (UIView *cand in matches) {
            if ([cand isKindOfClass:[UIControl class]] || xcloom_insp_has_tap_gesture(cand)) {
                target = cand;
                break;
            }
        }
        if (target == nil) {
            target = matches.firstObject;
        }
    } else if ([req[@"x"] isKindOfClass:[NSNumber class]] && [req[@"y"] isKindOfClass:[NSNumber class]]) {
        CGPoint pt = CGPointMake([req[@"x"] doubleValue], [req[@"y"] doubleValue]);
        for (UIWindow *win in [windows reverseObjectEnumerator]) {
            UIView *hit = [win hitTest:pt withEvent:nil];
            if (hit != nil) {
                target = hit;
                break;
            }
        }
    }

    if (target == nil) {
        return @{@"ok": @NO, @"error": @"no matching view found in inspector hierarchy"};
    }

    CGRect rect = [target convertRect:target.bounds toView:nil];
    double cx = rect.origin.x + rect.size.width * 0.5;
    double cy = rect.origin.y + rect.size.height * 0.5;
    BOOL activated = NO;
    NSString *method = @"coords_only";
    if (activate) {
        UIView *cur = target;
        while (cur != nil && !activated) {
            if ([cur isKindOfClass:[UIControl class]]) {
                UIControl *ctrl = (UIControl *)cur;
                if (ctrl.isEnabled) {
                    [ctrl sendActionsForControlEvents:UIControlEventTouchUpInside];
                    activated = YES;
                    method = @"uicontrol_touch_up_inside";
                    break;
                }
            }
            if ([cur accessibilityActivate]) {
                activated = YES;
                method = @"accessibility_activate";
                break;
            }
            cur = cur.superview;
        }
    }

    return @{
        @"ok": @YES,
        @"activated": @(activated),
        @"method": method,
        @"class_name": NSStringFromClass([target class]) ?: @"UIView",
        @"identifier": target.accessibilityIdentifier ?: @"",
        @"label": xcloom_insp_label(target),
        @"center_x": @(cx),
        @"center_y": @(cy),
    };
}

static void xcloom_insp_write_all(int fd, const uint8_t *bytes, size_t len) {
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

static BOOL xcloom_insp_const_eq(NSString *a, NSString *b) {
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

static NSString *xcloom_insp_extract_token(NSDictionary<NSString *, NSString *> *headers) {
    NSString *auth = headers[@"authorization"];
    if (auth.length > 7 && [[[auth substringToIndex:7] lowercaseString] isEqualToString:@"bearer "]) {
        return [[auth substringFromIndex:7]
            stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    NSString *tok = headers[@"x-xcloom-token"];
    if (tok.length > 0) {
        return [tok stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    }
    return @"";
}

static BOOL xcloom_insp_allowed_host(NSString *hostHdr, BOOL isTcp) {
    if (hostHdr.length == 0) {
        return !isTcp;
    }
    NSString *norm = [[hostHdr lowercaseString]
        stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    if (g_inspector_bound_port > 0) {
        NSString *ipP = [NSString stringWithFormat:@"127.0.0.1:%u", (unsigned)g_inspector_bound_port];
        NSString *lhP = [NSString stringWithFormat:@"localhost:%u", (unsigned)g_inspector_bound_port];
        NSString *v6P = [NSString stringWithFormat:@"[::1]:%u", (unsigned)g_inspector_bound_port];
        if ([norm isEqualToString:ipP] || [norm isEqualToString:lhP] || [norm isEqualToString:v6P]) {
            return YES;
        }
    }
    if (!isTcp) {
        return [norm isEqualToString:@"127.0.0.1"] ||
               [norm isEqualToString:@"localhost"] ||
               [norm isEqualToString:@"[::1]"];
    }
    return NO;
}

static void xcloom_insp_handle_client(int cfd, BOOL isTcp) {
    @autoreleasepool {
        struct timeval tv;
        tv.tv_sec = 5;
        tv.tv_usec = 0;
        (void)setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        NSMutableData *raw = [NSMutableData dataWithCapacity:4096];
        uint8_t buf[4096];
        NSInteger headerEnd = NSNotFound;
        NSInteger contentLen = 0;
        while (raw.length < 1024 * 1024) {
            ssize_t n = recv(cfd, buf, sizeof(buf), 0);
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
                                NSString *v = [[line substringFromIndex:15]
                                    stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
                                contentLen = MAX(0, [v integerValue]);
                            }
                        }
                        break;
                    }
                }
            }
            if (headerEnd != NSNotFound && (NSInteger)raw.length >= headerEnd + contentLen) {
                break;
            }
        }
        if (headerEnd == NSNotFound) {
            close(cfd);
            return;
        }
        NSString *hdrHead = [[NSString alloc] initWithBytes:raw.bytes
                                                     length:(NSUInteger)(headerEnd - 4)
                                                   encoding:NSUTF8StringEncoding];
        NSArray<NSString *> *hdrLines = [hdrHead componentsSeparatedByString:@"\r\n"];
        NSArray<NSString *> *parts = [[hdrLines firstObject] componentsSeparatedByString:@" "];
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
            respObj = @{@"ok": @NO, @"error": @"forbidden_origin"};
        } else if (!xcloom_insp_allowed_host(headers[@"host"], isTcp)) {
            statusCode = 403;
            respObj = @{@"ok": @NO, @"error": @"forbidden_host"};
        } else if (g_inspector_token.length == 0 ||
                   !xcloom_insp_const_eq(xcloom_insp_extract_token(headers), g_inspector_token)) {
            statusCode = 401;
            respObj = @{@"ok": @NO, @"error": @"unauthorized"};
        } else {
            NSDictionary *reqJson = @{};
            if (contentLen > 0 && (NSInteger)raw.length >= headerEnd + contentLen) {
                NSData *bodyData = [raw subdataWithRange:NSMakeRange((NSUInteger)headerEnd, (NSUInteger)contentLen)];
                id parsed = [NSJSONSerialization JSONObjectWithData:bodyData options:0 error:nil];
                if ([parsed isKindOfClass:[NSDictionary class]]) {
                    reqJson = (NSDictionary *)parsed;
                }
            }
            if ([path isEqualToString:@"/health"]) {
                respObj = xcloom_insp_dispatch_main(^NSDictionary * {
                    NSArray<UIWindow *> *wins = xcloom_insp_visible_windows();
                    CGSize sz = wins.firstObject ? wins.firstObject.bounds.size : CGSizeZero;
                    return @{
                        @"ok": @YES,
                        @"pid": @(getpid()),
                        @"bundle_id": NSBundle.mainBundle.bundleIdentifier ?: @"",
                        @"window_count": @(wins.count),
                        @"viewport_width": @(sz.width),
                        @"viewport_height": @(sz.height),
                    };
                });
            } else if (([path isEqualToString:@"/views"] ||
                        [path isEqualToString:@"/tree"] ||
                        [path isEqualToString:@"/inspector/tree"]) &&
                       [method isEqualToString:@"GET"]) {
                if (g_app_backgrounded != 0) {
                    respObj = @{@"ok": @NO, @"error": @"app_backgrounded"};
                } else {
                    respObj = xcloom_insp_dispatch_main(^NSDictionary * {
                        return xcloom_insp_handle_views_on_main();
                    });
                }
            } else if ([path isEqualToString:@"/tap"] && [method isEqualToString:@"POST"]) {
                if (g_app_backgrounded != 0) {
                    statusCode = 422;
                    respObj = @{@"ok": @NO, @"error": @"app_backgrounded"};
                } else {
                    respObj = xcloom_insp_dispatch_main(^NSDictionary * {
                        return xcloom_insp_handle_tap_on_main(reqJson);
                    });
                    if (![respObj[@"ok"] boolValue]) {
                        statusCode = 422;
                    }
                }
            } else {
                statusCode = 404;
                respObj = @{@"ok": @NO, @"error": @"unknown_route"};
            }
        }

        NSData *respBody = [NSJSONSerialization dataWithJSONObject:respObj options:0 error:nil]
            ?: [@"{\"ok\":false}" dataUsingEncoding:NSUTF8StringEncoding];
        const char *statusText = (statusCode == 200) ? "OK"
                               : (statusCode == 401) ? "Unauthorized"
                               : (statusCode == 403) ? "Forbidden"
                               : (statusCode == 404) ? "Not Found"
                                                     : "Unprocessable Entity";
        NSString *respHdr = [NSString stringWithFormat:
            @"HTTP/1.1 %d %s\r\n"
             "Content-Type: application/json\r\n"
             "Content-Length: %lu\r\n"
             "Connection: close\r\n\r\n",
            statusCode, statusText, (unsigned long)respBody.length];
        NSData *hdrData = [respHdr dataUsingEncoding:NSUTF8StringEncoding];
        xcloom_insp_write_all(cfd, hdrData.bytes, hdrData.length);
        xcloom_insp_write_all(cfd, respBody.bytes, respBody.length);
        close(cfd);
    }
}

static void *xcloom_insp_accept_loop(void *arg) {
    xcloom_inspector_accept_ctx_t *ctx = (xcloom_inspector_accept_ctx_t *)arg;
    int lfd = ctx->listen_fd;
    BOOL isTcp = ctx->is_tcp ? YES : NO;
    free(ctx);
    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        int one = 1;
        (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        xcloom_insp_handle_client(cfd, isTcp);
    }
    return NULL;
}

static void xcloom_insp_write_json(NSString *path, NSDictionary *info) {
    if (path.length == 0) {
        return;
    }
    NSData *data = [NSJSONSerialization dataWithJSONObject:info options:0 error:nil];
    if (data != nil) {
        [data writeToFile:path atomically:YES];
    }
}

static void xcloom_insp_start_server(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        @autoreleasepool {
            const char *rawTok = getenv("XCLOOM_INSPECTOR_TOKEN");
            NSString *tok = (rawTok != NULL && rawTok[0] != '\0')
                ? [[NSString stringWithUTF8String:rawTok]
                      stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
                : @"";
            if (tok.length == 0) {
                return;
            }
            g_inspector_token = [tok copy];

            uint16_t reqPort = 0;
            const char *rawPort = getenv("XCLOOM_INSPECTOR_PORT");
            if (rawPort != NULL && rawPort[0] != '\0') {
                char *endp = NULL;
                long v = strtol(rawPort, &endp, 10);
                if (endp != rawPort && *endp == '\0' && v >= 0 && v <= 65535) {
                    reqPort = (uint16_t)v;
                }
            }

            uint16_t boundPort = 0;
            int tcpFd = socket(AF_INET, SOCK_STREAM, 0);
            if (tcpFd >= 0) {
                int yes = 1;
                (void)setsockopt(tcpFd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
                struct sockaddr_in sin;
                memset(&sin, 0, sizeof(sin));
                sin.sin_len = sizeof(sin);
                sin.sin_family = AF_INET;
                sin.sin_port = htons(reqPort);
                sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                if (bind(tcpFd, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(tcpFd, 16) == 0) {
                    struct sockaddr_in actual;
                    socklen_t alen = sizeof(actual);
                    if (getsockname(tcpFd, (struct sockaddr *)&actual, &alen) == 0) {
                        boundPort = ntohs(actual.sin_port);
                    }
                    g_inspector_bound_port = boundPort;
                    xcloom_inspector_accept_ctx_t *ctx = malloc(sizeof(xcloom_inspector_accept_ctx_t));
                    if (ctx != NULL) {
                        ctx->listen_fd = tcpFd;
                        ctx->is_tcp = 1;
                        pthread_t tid;
                        if (pthread_create(&tid, NULL, xcloom_insp_accept_loop, ctx) == 0) {
                            pthread_detach(tid);
                        } else {
                            free(ctx);
                            close(tcpFd);
                            boundPort = 0;
                            g_inspector_bound_port = 0;
                        }
                    } else {
                        close(tcpFd);
                        boundPort = 0;
                        g_inspector_bound_port = 0;
                    }
                } else {
                    close(tcpFd);
                }
            }

            NSString *boundSock = @"";
            const char *rawSock = getenv("XCLOOM_INSPECTOR_SOCK");
            if (rawSock != NULL && rawSock[0] != '\0' && strlen(rawSock) < 100) {
                unlink(rawSock);
                int ufd = socket(AF_UNIX, SOCK_STREAM, 0);
                if (ufd >= 0) {
                    struct sockaddr_un sun;
                    memset(&sun, 0, sizeof(sun));
                    sun.sun_len = sizeof(sun);
                    sun.sun_family = AF_UNIX;
                    strncpy(sun.sun_path, rawSock, sizeof(sun.sun_path) - 1);
                    mode_t oldMask = umask(0077);
                    int brc = bind(ufd, (struct sockaddr *)&sun, sizeof(sun));
                    umask(oldMask);
                    if (brc == 0 && listen(ufd, 16) == 0) {
                        chmod(rawSock, 0600);
                        boundSock = [NSString stringWithUTF8String:rawSock] ?: @"";
                        xcloom_inspector_accept_ctx_t *ctx = malloc(sizeof(xcloom_inspector_accept_ctx_t));
                        if (ctx != NULL) {
                            ctx->listen_fd = ufd;
                            ctx->is_tcp = 0;
                            pthread_t tid;
                            if (pthread_create(&tid, NULL, xcloom_insp_accept_loop, ctx) == 0) {
                                pthread_detach(tid);
                            } else {
                                free(ctx);
                                close(ufd);
                                boundSock = @"";
                            }
                        } else {
                            close(ufd);
                            boundSock = @"";
                        }
                    } else {
                        close(ufd);
                    }
                }
            }

            if (boundPort == 0 && boundSock.length == 0) {
                return;
            }

            NSDictionary *info = @{
                @"pid": @(getpid()),
                @"port": @(boundPort),
                @"socket_path": boundSock,
                @"bundle_id": NSBundle.mainBundle.bundleIdentifier ?: @"",
            };

            NSString *tmpJson =
                [NSTemporaryDirectory() stringByAppendingPathComponent:@"xcloom_view_inspector.json"];
            xcloom_insp_write_json(tmpJson, info);

            const char *homeEnv = getenv("HOME");
            if (homeEnv != NULL && homeEnv[0] != '\0') {
                NSString *homeJson = [[[NSString stringWithUTF8String:homeEnv]
                    stringByAppendingPathComponent:@"tmp"]
                    stringByAppendingPathComponent:@"xcloom_view_inspector.json"];
                if (![homeJson isEqualToString:tmpJson]) {
                    xcloom_insp_write_json(homeJson, info);
                }
            }

            NSNotificationCenter *nc = NSNotificationCenter.defaultCenter;
            [nc addObserverForName:UIApplicationDidEnterBackgroundNotification
                            object:nil
                             queue:nil
                        usingBlock:^(NSNotification * _Nonnull note) {
                            (void)note;
                            g_app_backgrounded = 1;
                        }];
            [nc addObserverForName:UIApplicationWillEnterForegroundNotification
                            object:nil
                             queue:nil
                        usingBlock:^(NSNotification * _Nonnull note) {
                            (void)note;
                            g_app_backgrounded = 0;
                        }];
            [nc addObserverForName:UIApplicationDidBecomeActiveNotification
                            object:nil
                             queue:nil
                        usingBlock:^(NSNotification * _Nonnull note) {
                            (void)note;
                            g_app_backgrounded = 0;
                        }];

            const char *readyEnv = getenv("XCLOOM_INSPECTOR_READY_FILE");
            if (readyEnv != NULL && readyEnv[0] != '\0') {
                xcloom_insp_write_json([NSString stringWithUTF8String:readyEnv], info);
            }
        }
    });
}

__attribute__((constructor))
static void xcloom_view_inspector_ctor(void) {
    const char *disabled = getenv("XCLOOM_VIEW_INSPECTOR_DISABLE");
    if (disabled != NULL && (disabled[0] == '1' || disabled[0] == 't' || disabled[0] == 'T')) {
        return;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        xcloom_insp_start_server();
    });
}
