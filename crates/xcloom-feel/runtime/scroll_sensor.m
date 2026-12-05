#include <TargetConditionals.h>

#if defined(__APPLE__) && defined(TARGET_OS_SIMULATOR) && TARGET_OS_SIMULATOR

#import <Foundation/Foundation.h>
#import <QuartzCore/QuartzCore.h>
#import <UIKit/UIKit.h>
#include <math.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define XCLOOM_MAX_TRACKED_SCROLL_VIEWS 32
#define XCLOOM_MAX_ANCHORS_PER_SV 8
#define XCLOOM_MAX_VIEW_WALK_DEPTH 32
#define XCLOOM_MAX_VIEW_WALK_VISITS 1024

extern void xcloom_feel_internal_record_scroll_sample(void);
extern void xcloom_feel_internal_record_scroll_jump(
    const char *scroll_view,
    double delta_pt,
    double delta_x_pt,
    double delta_y_pt,
    double previous_offset_pt,
    double current_offset_pt,
    double content_size_delta_y_pt,
    double frame_timestamp_ms,
    int user_tracking,
    int animated,
    const char *reason
);
extern uint64_t xcloom_feel_begin_interaction_with_attribution(
    const char *target_name,
    const char *hit_view_class,
    const char *accessibility_label,
    const char *occluding_view
);

typedef struct {
    uintptr_t anchor_id;
    double content_origin_y;
} XCLoomScrollAnchor;

typedef struct {
    int in_use;
    int pan_target_attached;
    uintptr_t sv_id;
    uint64_t generation;
    double frame_timestamp_ms;
    double offset_x;
    double offset_y;
    double content_h;
    double inset_top;
    int has_prev_dy;
    double prev_dy;
    int has_prev_dx;
    double prev_dx;
    size_t anchor_count;
    XCLoomScrollAnchor anchors[XCLOOM_MAX_ANCHORS_PER_SV];
} XCLoomTrackedScrollView;

static _Atomic int g_scroll_sensor_stopped = 0;
static _Atomic int g_scroll_sensor_started = 0;
static _Atomic int g_scroll_sensor_idle_paused = 0;
static double g_scroll_jump_threshold_pt = 24.0;
static const double g_scroll_stationary_eps_pt = 1.5;
static const double g_scroll_max_frame_gap_ms = 120.0;
static const double g_scroll_stationary_autopause_ms = 250.0;

static int xcloom_is_scroll_indicator_view(UIView *view) {
    if (!view) return 1;
    CGRect f = view.frame;
    if (f.size.width < 12.0 && f.size.height < 12.0) {
        return 1;
    }
    NSString *cls = NSStringFromClass([view class]);
    if (cls && [cls containsString:@"ScrollIndicator"]) {
        return 1;
    }
    return 0;
}

static size_t xcloom_collect_visible_anchors(
    UIScrollView *sv,
    XCLoomScrollAnchor *out_anchors,
    size_t cap
) {
    if (!sv || !out_anchors || cap == 0) return 0;
    CGRect visibleBounds = sv.bounds;
    if (visibleBounds.size.width < 1.0 || visibleBounds.size.height < 1.0) {
        return 0;
    }

    size_t count = 0;
    NSArray<UIView *> *topSubs = sv.subviews;
    for (UIView *sub in topSubs) {
        if (count >= cap) break;
        if (sub.hidden || sub.alpha <= 0.01 || xcloom_is_scroll_indicator_view(sub)) {
            continue;
        }

        NSArray<UIView *> *children = sub.subviews;
        int descended = 0;
        if (children.count >= 2 &&
            ![sub isKindOfClass:[UITableViewCell class]] &&
            ![sub isKindOfClass:[UICollectionViewCell class]] &&
            sub.bounds.size.height >= visibleBounds.size.height * 0.5) {
            for (UIView *child in children) {
                if (count >= cap) break;
                if (child.hidden || child.alpha <= 0.01 || xcloom_is_scroll_indicator_view(child)) {
                    continue;
                }
                CGRect rectInSv = [child convertRect:child.bounds toView:sv];
                if (rectInSv.size.width >= 24.0 &&
                    rectInSv.size.height >= 12.0 &&
                    CGRectIntersectsRect(rectInSv, visibleBounds) &&
                    isfinite(rectInSv.origin.y)) {
                    out_anchors[count].anchor_id = (uintptr_t)child;
                    out_anchors[count].content_origin_y = (double)rectInSv.origin.y;
                    count++;
                    descended = 1;
                }
            }
        }

        if (!descended && count < cap) {
            CGRect rectInSv = [sub convertRect:sub.bounds toView:sv];
            if (rectInSv.size.width >= 24.0 &&
                rectInSv.size.height >= 12.0 &&
                CGRectIntersectsRect(rectInSv, visibleBounds) &&
                isfinite(rectInSv.origin.y)) {
                out_anchors[count].anchor_id = (uintptr_t)sub;
                out_anchors[count].content_origin_y = (double)rectInSv.origin.y;
                count++;
            }
        }
    }
    return count;
}

@interface XCLoomFeelDisplayLinkSensor : NSObject {
    XCLoomTrackedScrollView _tracked[XCLOOM_MAX_TRACKED_SCROLL_VIEWS];
    uint64_t _generation;
    double _lastMotionTimestampMs;
    uint64_t _framesObservedSinceWake;
}
@property (nonatomic, strong) CADisplayLink *displayLink;
- (void)ensureAttached;
- (void)wakeForInteraction;
- (void)applyIdlePauseState:(BOOL)paused;
- (void)onDisplayLink:(CADisplayLink *)link;
- (void)onScrollPanGesture:(UIPanGestureRecognizer *)gesture;
@end

@implementation XCLoomFeelDisplayLinkSensor

- (instancetype)init {
    self = [super init];
    if (self) {
        memset(_tracked, 0, sizeof(_tracked));
        _generation = 0;
        _lastMotionTimestampMs = 0.0;
        _framesObservedSinceWake = 0;
    }
    return self;
}

- (void)ensureAttached {
    if (atomic_load_explicit(&g_scroll_sensor_stopped, memory_order_acquire) != 0) {
        return;
    }
    if (self.displayLink == nil) {
        CADisplayLink *link = [CADisplayLink displayLinkWithTarget:self selector:@selector(onDisplayLink:)];
        [link addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
        self.displayLink = link;
    }
    BOOL idlePaused = (atomic_load_explicit(&g_scroll_sensor_idle_paused, memory_order_acquire) != 0);
    if (idlePaused) {
        self.displayLink.paused = YES;
    } else {
        _lastMotionTimestampMs = 0.0;
        _framesObservedSinceWake = 0;
        self.displayLink.paused = NO;
    }
}

- (void)wakeForInteraction {
    if (atomic_load_explicit(&g_scroll_sensor_stopped, memory_order_acquire) != 0) {
        return;
    }
    if (atomic_load_explicit(&g_scroll_sensor_idle_paused, memory_order_acquire) != 0) {
        return;
    }
    _lastMotionTimestampMs = 0.0;
    _framesObservedSinceWake = 0;
    if (self.displayLink == nil) {
        [self ensureAttached];
    } else if (self.displayLink.paused) {
        self.displayLink.paused = NO;
    }
}

- (void)applyIdlePauseState:(BOOL)paused {
    if (self.displayLink == nil) {
        if (!paused) {
            [self ensureAttached];
        }
        return;
    }
    if (paused) {
        self.displayLink.paused = YES;
    } else {
        _lastMotionTimestampMs = 0.0;
        _framesObservedSinceWake = 0;
        self.displayLink.paused = NO;
    }
}

- (void)onScrollPanGesture:(__unused UIPanGestureRecognizer *)gesture {
    [self wakeForInteraction];
}

- (XCLoomTrackedScrollView *)findSlotForId:(uintptr_t)svId {
    for (size_t i = 0; i < XCLOOM_MAX_TRACKED_SCROLL_VIEWS; i++) {
        if (_tracked[i].in_use && _tracked[i].sv_id == svId) {
            return &_tracked[i];
        }
    }
    return NULL;
}

- (XCLoomTrackedScrollView *)allocSlotForId:(uintptr_t)svId {
    for (size_t i = 0; i < XCLOOM_MAX_TRACKED_SCROLL_VIEWS; i++) {
        if (!_tracked[i].in_use) {
            memset(&_tracked[i], 0, sizeof(_tracked[i]));
            _tracked[i].in_use = 1;
            _tracked[i].sv_id = svId;
            return &_tracked[i];
        }
    }
    return NULL;
}

- (int)inspectScrollView:(UIScrollView *)sv frameTimestampMs:(double)frameTsMs {
    if (!sv || sv.hidden || sv.alpha <= 0.01 || sv.window == nil) {
        return 0;
    }
    CGRect bounds = sv.bounds;
    if (bounds.size.width < 1.0 || bounds.size.height < 1.0) {
        return 0;
    }

    CGPoint offset = sv.contentOffset;
    CGSize contentSize = sv.contentSize;
    UIEdgeInsets inset = sv.adjustedContentInset;
    double offX = (double)offset.x;
    double offY = (double)offset.y;
    double contentH = (double)contentSize.height;
    double insetTop = (double)inset.top;
    if (!isfinite(frameTsMs) || !isfinite(offX) || !isfinite(offY) ||
        !isfinite(contentH) || !isfinite(insetTop)) {
        return 0;
    }

    xcloom_feel_internal_record_scroll_sample();

    int tracking = sv.isTracking ? 1 : 0;
    int dragging = sv.isDragging ? 1 : 0;
    int decelerating = sv.isDecelerating ? 1 : 0;
    int animated = (sv.layer.animationKeys.count > 0) ? 1 : 0;
    int activeMotion = (tracking || dragging || decelerating || animated) ? 1 : 0;

    XCLoomScrollAnchor curAnchors[XCLOOM_MAX_ANCHORS_PER_SV];
    size_t curAnchorCount = xcloom_collect_visible_anchors(sv, curAnchors, XCLOOM_MAX_ANCHORS_PER_SV);

    uintptr_t svId = (uintptr_t)sv;
    XCLoomTrackedScrollView *slot = [self findSlotForId:svId];
    if (!slot) {
        slot = [self allocSlotForId:svId];
        if (!slot) return activeMotion;
        if (!slot->pan_target_attached && sv.panGestureRecognizer != nil) {
            [sv.panGestureRecognizer addTarget:self action:@selector(onScrollPanGesture:)];
            slot->pan_target_attached = 1;
        }
        slot->generation = _generation;
        slot->frame_timestamp_ms = frameTsMs;
        slot->offset_x = offX;
        slot->offset_y = offY;
        slot->content_h = contentH;
        slot->inset_top = insetTop;
        slot->has_prev_dy = 0;
        slot->has_prev_dx = 0;
        slot->anchor_count = curAnchorCount;
        if (curAnchorCount > 0) {
            memcpy(slot->anchors, curAnchors, curAnchorCount * sizeof(XCLoomScrollAnchor));
        }
        return 1;
    }

    if (!slot->pan_target_attached && sv.panGestureRecognizer != nil) {
        [sv.panGestureRecognizer addTarget:self action:@selector(onScrollPanGesture:)];
        slot->pan_target_attached = 1;
    }

    double dtMs = frameTsMs - slot->frame_timestamp_ms;
    if (!isfinite(dtMs) || dtMs <= 0.0 || dtMs > g_scroll_max_frame_gap_ms) {
        slot->generation = _generation;
        slot->frame_timestamp_ms = frameTsMs;
        slot->offset_x = offX;
        slot->offset_y = offY;
        slot->content_h = contentH;
        slot->inset_top = insetTop;
        slot->has_prev_dy = 0;
        slot->has_prev_dx = 0;
        slot->anchor_count = curAnchorCount;
        if (curAnchorCount > 0) {
            memcpy(slot->anchors, curAnchors, curAnchorCount * sizeof(XCLoomScrollAnchor));
        }
        return activeMotion;
    }

    double threshold = (g_scroll_jump_threshold_pt >= 1.0) ? g_scroll_jump_threshold_pt : 24.0;
    double dx = offX - slot->offset_x;
    double dy = offY - slot->offset_y;
    double dContentH = contentH - slot->content_h;
    double dInsetTop = insetTop - slot->inset_top;
    double expectedDy = slot->has_prev_dy ? slot->prev_dy : 0.0;

    if (fabs(dx) > 0.05 || fabs(dy) > 0.05 || fabs(dContentH) > 0.05) {
        activeMotion = 1;
    }

    int hasAnchorMatch = 0;
    double matchedAnchorDy = 0.0;
    double matchedUncompY = 0.0;
    if (slot->anchor_count > 0 && curAnchorCount > 0) {
        for (size_t i = 0; i < curAnchorCount; i++) {
            for (size_t j = 0; j < slot->anchor_count; j++) {
                if (curAnchors[i].anchor_id == slot->anchors[j].anchor_id) {
                    double anchorDy = curAnchors[i].content_origin_y - slot->anchors[j].content_origin_y;
                    double compensationY = (dy - expectedDy) + dInsetTop;
                    double uncompY = anchorDy - compensationY;
                    if (!hasAnchorMatch || fabs(uncompY) > fabs(matchedUncompY)) {
                        hasAnchorMatch = 1;
                        matchedAnchorDy = anchorDy;
                        matchedUncompY = uncompY;
                    }
                    break;
                }
            }
        }
    }

    int compensatedInsert = (hasAnchorMatch && fabs(matchedAnchorDy) > threshold && fabs(matchedUncompY) <= threshold);
    int jumpDetected = 0;
    double reportDeltaPt = 0.0;
    double reportDeltaX = dx;
    double reportDeltaY = dy;
    const char *reason = NULL;

    if (hasAnchorMatch && fabs(matchedAnchorDy) > threshold && fabs(matchedUncompY) > threshold && !animated) {
        jumpDetected = 1;
        reportDeltaPt = fabs(matchedUncompY);
        reportDeltaX = dx;
        reportDeltaY = matchedUncompY;
        reason = "uncompensated_content_insert";
    } else if (!compensatedInsert && !animated) {
        int stationary = (!tracking && !dragging && !decelerating);
        double mag = hypot(dx, dy);

        if (stationary && (fabs(dy) > threshold || fabs(dx) > threshold)) {
            jumpDetected = 1;
            reportDeltaPt = mag;
            reason = (fabs(dContentH) > threshold)
                ? "uncompensated_content_insert"
                : "stationary_offset_jump";
        } else if (slot->has_prev_dy) {
            double prevDy = slot->prev_dy;
            int reversedY = (fabs(prevDy) > g_scroll_stationary_eps_pt &&
                             fabs(dy) > threshold &&
                             (prevDy * dy < 0.0));
            double accelY = fabs(dy - prevDy);
            if (reversedY && (!tracking || accelY > threshold * 1.5)) {
                jumpDetected = 1;
                reportDeltaPt = mag;
                reason = "velocity_reversal_jump";
            } else if (!tracking &&
                       (decelerating || fabs(prevDy) <= g_scroll_stationary_eps_pt) &&
                       accelY > threshold) {
                jumpDetected = 1;
                reportDeltaPt = mag;
                reason = (fabs(dContentH) > threshold)
                    ? "uncompensated_content_insert"
                    : "mid_scroll_discontinuity_jump";
            }
        } else if (slot->has_prev_dx) {
            double prevDx = slot->prev_dx;
            int reversedX = (fabs(prevDx) > g_scroll_stationary_eps_pt &&
                             fabs(dx) > threshold &&
                             (prevDx * dx < 0.0));
            if (reversedX && !tracking) {
                jumpDetected = 1;
                reportDeltaPt = mag;
                reason = "velocity_reversal_jump";
            }
        }
    }

    if (jumpDetected) {
        NSString *ident = sv.accessibilityIdentifier;
        NSString *labelStr = (ident != nil && ident.length > 0) ? ident : NSStringFromClass([sv class]);
        const char *labelUtf8 = labelStr ? [labelStr UTF8String] : "UIScrollView";
        xcloom_feel_internal_record_scroll_jump(
            labelUtf8,
            reportDeltaPt,
            reportDeltaX,
            reportDeltaY,
            slot->offset_y,
            offY,
            dContentH,
            frameTsMs,
            tracking,
            animated,
            reason
        );
    }

    slot->generation = _generation;
    slot->frame_timestamp_ms = frameTsMs;
    slot->offset_x = offX;
    slot->offset_y = offY;
    slot->content_h = contentH;
    slot->inset_top = insetTop;
    if (!compensatedInsert) {
        slot->has_prev_dy = 1;
        slot->prev_dy = dy;
    }
    slot->has_prev_dx = 1;
    slot->prev_dx = dx;
    slot->anchor_count = curAnchorCount;
    if (curAnchorCount > 0) {
        memcpy(slot->anchors, curAnchors, curAnchorCount * sizeof(XCLoomScrollAnchor));
    }
    return activeMotion;
}

- (void)walkView:(UIView *)view
           depth:(int)depth
          visits:(int *)visits
       sawMotion:(int *)sawMotion
        sawAnySv:(int *)sawAnySv
frameTimestampMs:(double)frameTsMs {
    if (!view || depth > XCLOOM_MAX_VIEW_WALK_DEPTH || *visits >= XCLOOM_MAX_VIEW_WALK_VISITS) {
        return;
    }
    if (view.hidden || view.alpha <= 0.01) {
        return;
    }
    (*visits)++;

    if ([view isKindOfClass:[UIScrollView class]]) {
        *sawAnySv = 1;
        if ([self inspectScrollView:(UIScrollView *)view frameTimestampMs:frameTsMs]) {
            *sawMotion = 1;
        }
    }

    NSArray<UIView *> *subs = view.subviews;
    for (UIView *sub in subs) {
        if (*visits >= XCLOOM_MAX_VIEW_WALK_VISITS) break;
        [self walkView:sub
                 depth:depth + 1
                visits:visits
             sawMotion:sawMotion
              sawAnySv:sawAnySv
      frameTimestampMs:frameTsMs];
    }
}

- (void)onDisplayLink:(CADisplayLink *)link {
    if (atomic_load_explicit(&g_scroll_sensor_stopped, memory_order_acquire) != 0) {
        [link invalidate];
        if (self.displayLink == link) {
            self.displayLink = nil;
        }
        return;
    }
    if (atomic_load_explicit(&g_scroll_sensor_idle_paused, memory_order_acquire) != 0) {
        link.paused = YES;
        return;
    }

    UIApplication *app = [UIApplication sharedApplication];
    if (!app) return;

    double frameTsMs = link.timestamp * 1000.0;
    _generation += 1;
    _framesObservedSinceWake += 1;
    int visits = 0;
    int sawMotion = 0;
    int sawAnySv = 0;

    NSSet<UIScene *> *scenes = app.connectedScenes;
    for (UIScene *scene in scenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *windowScene = (UIWindowScene *)scene;
        for (UIWindow *window in windowScene.windows) {
            if (window.hidden || window.alpha <= 0.01) continue;
            [self walkView:window
                     depth:0
                    visits:&visits
                 sawMotion:&sawMotion
                  sawAnySv:&sawAnySv
          frameTimestampMs:frameTsMs];
        }
    }

    for (size_t i = 0; i < XCLOOM_MAX_TRACKED_SCROLL_VIEWS; i++) {
        if (_tracked[i].in_use && _tracked[i].generation != _generation) {
            memset(&_tracked[i], 0, sizeof(_tracked[i]));
        }
    }

    if (!isfinite(frameTsMs) || frameTsMs <= 0.0) {
        return;
    }
    if (_lastMotionTimestampMs <= 0.0 || sawMotion) {
        _lastMotionTimestampMs = frameTsMs;
    } else if (sawAnySv && _framesObservedSinceWake >= 4 &&
               (frameTsMs - _lastMotionTimestampMs) > g_scroll_stationary_autopause_ms) {
        /* Auto-pause CADisplayLink once all scroll views have been stationary > 250ms
         * so idle_spin observation is never poisoned by display-link self-wakes. */
        link.paused = YES;
    }
}

@end

static XCLoomFeelDisplayLinkSensor *g_scroll_sensor = nil;

static void xcloom_find_occluding_or_disabled_view_in_tree(
    UIView *view,
    UIWindow *window,
    CGPoint windowPt,
    UIView *hitView,
    int depth,
    char *out_buf,
    size_t out_cap
) {
    if (!view || depth > XCLOOM_MAX_VIEW_WALK_DEPTH || out_buf[0] != '\0') {
        return;
    }
    if (view.hidden) {
        return;
    }
    CGRect rectInWin = [view convertRect:view.bounds toView:window];
    if (!CGRectContainsPoint(rectInWin, windowPt)) {
        return;
    }

    NSArray<UIView *> *subs = view.subviews;
    for (UIView *sub in [subs reverseObjectEnumerator]) {
        xcloom_find_occluding_or_disabled_view_in_tree(
            sub,
            window,
            windowPt,
            hitView,
            depth + 1,
            out_buf,
            out_cap
        );
        if (out_buf[0] != '\0') {
            return;
        }
    }

    if (view == window) {
        return;
    }
    if ([view isKindOfClass:[UIControl class]]) {
        UIControl *ctrl = (UIControl *)view;
        if (!ctrl.isEnabled) {
            NSString *cls = NSStringFromClass([ctrl class]) ?: @"UIControl";
            snprintf(out_buf, out_cap, "%s(enabled=false)", [cls UTF8String]);
            return;
        }
    }
    if (view != hitView && (!view.isUserInteractionEnabled || view.alpha <= 0.05)) {
        NSString *cls = NSStringFromClass([view class]) ?: @"UIView";
        snprintf(
            out_buf,
            out_cap,
            "%s(alpha=%.2f,userInteractionEnabled=%s)",
            [cls UTF8String],
            (double)view.alpha,
            view.isUserInteractionEnabled ? "true" : "false"
        );
    } else if (view == hitView && view.superview != nil && ![view isKindOfClass:[UIControl class]]) {
        CGFloat bgAlpha = (view.backgroundColor != nil)
            ? CGColorGetAlpha(view.backgroundColor.CGColor)
            : 0.0;
        if (view.alpha <= 0.05 || bgAlpha <= 0.05) {
            /* Transparent intercepting overlay sitting on top of sibling controls. */
            NSString *cls = NSStringFromClass([view class]) ?: @"UIView";
            snprintf(
                out_buf,
                out_cap,
                "%s(alpha=%.2f,bgAlpha=%.2f,transparent_overlay)",
                [cls UTF8String],
                (double)view.alpha,
                (double)bgAlpha
            );
        }
    }
}

__attribute__((visibility("default")))
uint64_t xcloom_feel_begin_interaction_at_point(
    double x_pt,
    double y_pt,
    const char *fallback_target
) {
    if (g_scroll_sensor != nil && [NSThread isMainThread]) {
        [g_scroll_sensor wakeForInteraction];
    }

    char hit_cls[128] = {0};
    char acc_label[128] = {0};
    char occluding[128] = {0};

    if ([NSThread isMainThread]) {
        UIApplication *app = [UIApplication sharedApplication];
        UIWindow *targetWindow = nil;
        for (UIScene *scene in app.connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            UIWindowScene *ws = (UIWindowScene *)scene;
            for (UIWindow *win in ws.windows) {
                if (!win.hidden && win.alpha > 0.01 && win.isKeyWindow) {
                    targetWindow = win;
                    break;
                }
                if (!win.hidden && win.alpha > 0.01 && targetWindow == nil) {
                    targetWindow = win;
                }
            }
            if (targetWindow != nil) break;
        }

        if (targetWindow != nil) {
            CGPoint pt = CGPointMake((CGFloat)x_pt, (CGFloat)y_pt);
            UIView *hitView = [targetWindow hitTest:pt withEvent:nil];
            if (hitView != nil) {
                NSString *cls = NSStringFromClass([hitView class]);
                if (cls.length > 0) {
                    snprintf(hit_cls, sizeof(hit_cls), "%s", [cls UTF8String]);
                }
                NSString *lbl = hitView.accessibilityLabel;
                if (lbl == nil || lbl.length == 0) {
                    lbl = hitView.accessibilityIdentifier;
                }
                if (lbl.length > 0) {
                    snprintf(acc_label, sizeof(acc_label), "%s", [lbl UTF8String]);
                }
            }
            xcloom_find_occluding_or_disabled_view_in_tree(
                targetWindow,
                targetWindow,
                pt,
                hitView,
                0,
                occluding,
                sizeof(occluding)
            );
        }
    }

    const char *effective_target = (fallback_target && fallback_target[0] != '\0')
        ? fallback_target
        : ((acc_label[0] != '\0') ? acc_label : ((hit_cls[0] != '\0') ? hit_cls : "tap"));
    return xcloom_feel_begin_interaction_with_attribution(
        effective_target,
        hit_cls,
        acc_label,
        occluding
    );
}

__attribute__((visibility("hidden")))
void xcloom_feel_scroll_sensor_set_idle_paused(int paused) {
    atomic_store_explicit(&g_scroll_sensor_idle_paused, paused ? 1 : 0, memory_order_release);
    if ([NSThread isMainThread]) {
        if (g_scroll_sensor != nil) {
            [g_scroll_sensor applyIdlePauseState:(paused != 0)];
        }
    } else {
        BOOL flag = (paused != 0);
        dispatch_async(dispatch_get_main_queue(), ^{
            if (g_scroll_sensor != nil) {
                [g_scroll_sensor applyIdlePauseState:flag];
            }
        });
    }
}

__attribute__((visibility("hidden")))
void xcloom_feel_scroll_sensor_start(double jump_threshold_pt) {
    if (isfinite(jump_threshold_pt) && jump_threshold_pt >= 1.0) {
        g_scroll_jump_threshold_pt = jump_threshold_pt;
    }
    if (atomic_exchange_explicit(&g_scroll_sensor_started, 1, memory_order_acq_rel) != 0) {
        return;
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        if (atomic_load_explicit(&g_scroll_sensor_stopped, memory_order_acquire) != 0) {
            return;
        }
        if (g_scroll_sensor == nil) {
            g_scroll_sensor = [[XCLoomFeelDisplayLinkSensor alloc] init];
        }
        XCLoomFeelDisplayLinkSensor *sensor = g_scroll_sensor;
        NSNotificationCenter *nc = [NSNotificationCenter defaultCenter];
        [nc addObserverForName:UIApplicationDidBecomeActiveNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(__unused NSNotification *note) {
                        [sensor ensureAttached];
                    }];
        [nc addObserverForName:UISceneDidActivateNotification
                        object:nil
                         queue:[NSOperationQueue mainQueue]
                    usingBlock:^(__unused NSNotification *note) {
                        [sensor ensureAttached];
                    }];
        [sensor ensureAttached];
    });
}

__attribute__((visibility("hidden")))
void xcloom_feel_scroll_sensor_stop(void) {
    atomic_store_explicit(&g_scroll_sensor_stopped, 1, memory_order_release);
}

#else

void xcloom_feel_scroll_sensor_start(double jump_threshold_pt) {
    (void)jump_threshold_pt;
}

void xcloom_feel_scroll_sensor_stop(void) {}

void xcloom_feel_scroll_sensor_set_idle_paused(int paused) {
    (void)paused;
}

#endif
