#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <math.h>
#import <objc/message.h>
#import <objc/runtime.h>
#import <pthread.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>

enum {
    XCLOOM_AX_OK = 0,
    XCLOOM_AX_ERR_NOT_BOOTED = 1,
    XCLOOM_AX_ERR_UNAVAILABLE = 2,
    XCLOOM_AX_ERR_TIMEOUT = 3,
    XCLOOM_AX_ERR_FATAL = 4,
};

// Standard AccessibilityPlatformTranslation request / attribute constants (resolved dynamically
// via `_attributeTypeForMacAttribute:` when available, falling back to these verified IDs).
static const uint64_t XCLOOM_AXP_REQ_MULTIPLE_ATTRIBUTES = 5;
static const uint64_t XCLOOM_AXP_ATTR_CHILDREN = 8;
static const uint64_t XCLOOM_AXP_ATTR_FRAME = 21;
static const uint64_t XCLOOM_AXP_ATTR_HELP = 23;
static const uint64_t XCLOOM_AXP_ATTR_IDENTIFIER = 25;
static const uint64_t XCLOOM_AXP_ATTR_IS_ENABLED = 27;
static const uint64_t XCLOOM_AXP_ATTR_IS_FOCUSED = 28;
static const uint64_t XCLOOM_AXP_ATTR_IS_SELECTED = 30;
static const uint64_t XCLOOM_AXP_ATTR_LABEL = 33;
static const uint64_t XCLOOM_AXP_ATTR_PLACEHOLDER = 42;
static const uint64_t XCLOOM_AXP_ATTR_ROLE = 45;
static const uint64_t XCLOOM_AXP_ATTR_SUBROLE = 51;
static const uint64_t XCLOOM_AXP_ATTR_VALUE = 53;

static const int XCLOOM_AX_MAX_DEPTH = 48;
static const NSUInteger XCLOOM_AX_MAX_NODES = 4000;

@protocol XCLoomAxSimServiceContext <NSObject>
@optional
+ (instancetype)sharedServiceContextForDeveloperDir:(NSString *)devDir error:(NSError **)err;
- (id)defaultDeviceSetWithError:(NSError **)err;
@end

@protocol XCLoomAxSimDeviceSet <NSObject>
@optional
- (NSDictionary<NSUUID *, id> *)devicesByUDID;
- (NSArray *)devices;
@end

@protocol XCLoomAxSimDevice <NSObject>
@optional
- (NSString *)stateString;
- (NSUUID *)UDID;
- (id)accessibilityPlatformTranslationToken;
- (void)sendAccessibilityRequestAsync:(id)request
                      completionQueue:(dispatch_queue_t)queue
                    completionHandler:(void (^)(id response))handler;
@end

@protocol XCLoomAxTranslator <NSObject>
@optional
+ (instancetype)sharedmacOSInstance;
+ (instancetype)sharedInstance;
- (void)setSupportsDelegateTokens:(BOOL)supports;
- (void)setBridgeTokenDelegate:(id)delegate;
- (void)enableAccessibility;
- (void)setAccessibilityEnabled:(BOOL)enabled;
- (id)frontmostApplicationWithDisplayId:(uint32_t)displayId bridgeDelegateToken:(id)token;
- (id)objectAtPoint:(CGPoint)point displayId:(uint32_t)displayId bridgeDelegateToken:(id)token;
- (id)macPlatformElementFromTranslation:(id)translation;
@end

@protocol XCLoomAxTranslationObject <NSObject>
@optional
- (int32_t)pid;
- (uint64_t)objectID;
- (id)bridgeDelegateToken;
@end

@protocol XCLoomAxTranslatorRequest <NSObject>
@optional
+ (instancetype)requestWithTranslation:(id)translation;
- (void)setRequestType:(uint64_t)requestType;
- (void)setAttributeType:(uint64_t)attributeType;
- (void)setParameters:(NSDictionary *)parameters;
@end

@protocol XCLoomAxTranslatorResponse <NSObject>
@optional
- (id)resultData;
- (uint64_t)error;
@end

static void ax_write_err(char *err_buf, size_t err_cap, NSString *msg) {
    if (!err_buf || err_cap == 0) {
        return;
    }
    const char *utf8 = msg ? msg.UTF8String : "unknown CoreSimulator accessibility error";
    snprintf(err_buf, err_cap, "%s", utf8 ? utf8 : "unknown CoreSimulator accessibility error");
}

static pthread_mutex_t g_ax_fw_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_ax_fw_loaded = 0;

static int32_t ax_ensure_frameworks_loaded(NSString *devDir, char *err_buf, size_t err_cap) {
    pthread_mutex_lock(&g_ax_fw_lock);
    if (g_ax_fw_loaded) {
        pthread_mutex_unlock(&g_ax_fw_lock);
        return XCLOOM_AX_OK;
    }

    if (NSClassFromString(@"SimServiceContext") == Nil) {
        NSString *privateCand = nil;
        if (devDir.length > 0) {
            NSString *p = [devDir stringByAppendingPathComponent:
                @"Library/PrivateFrameworks/CoreSimulator.framework/CoreSimulator"];
            if ([[NSFileManager defaultManager] fileExistsAtPath:p]) {
                privateCand = p;
            }
        }
        NSString *sharedCand =
            @"/Library/Developer/PrivateFrameworks/CoreSimulator.framework/CoreSimulator";
        void *h = NULL;
        if (privateCand != nil) {
            h = dlopen(privateCand.UTF8String, RTLD_NOW | RTLD_GLOBAL);
        }
        if (!h) {
            h = dlopen(sharedCand.UTF8String, RTLD_NOW | RTLD_GLOBAL);
        }
        if (!h && NSClassFromString(@"SimServiceContext") == Nil) {
            const char *dl = dlerror();
            pthread_mutex_unlock(&g_ax_fw_lock);
            ax_write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"failed to load CoreSimulator.framework: %s",
                                           dl ? dl : "unknown error"]
            );
            return XCLOOM_AX_ERR_UNAVAILABLE;
        }
    }

    if (NSClassFromString(@"AXPTranslator") == Nil) {
        const char *axpPath =
            "/System/Library/PrivateFrameworks/AccessibilityPlatformTranslation.framework/AccessibilityPlatformTranslation";
        void *h = dlopen(axpPath, RTLD_NOW | RTLD_GLOBAL);
        if (!h && NSClassFromString(@"AXPTranslator") == Nil) {
            const char *dl = dlerror();
            pthread_mutex_unlock(&g_ax_fw_lock);
            ax_write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"failed to load AccessibilityPlatformTranslation.framework: %s",
                                           dl ? dl : "unknown error"]
            );
            return XCLOOM_AX_ERR_UNAVAILABLE;
        }
    }

    g_ax_fw_loaded = 1;
    pthread_mutex_unlock(&g_ax_fw_lock);
    return XCLOOM_AX_OK;
}

@interface XCLoomAxTokenDelegate : NSObject {
    pthread_mutex_t _lock;
    NSMutableDictionary<id<NSCopying>, id> *_tokenToDevice;
    NSMutableDictionary<id<NSCopying>, NSNumber *> *_tokenToTimeoutMs;
    NSMutableDictionary<id<NSCopying>, NSNumber *> *_tokenRefCounts;
    NSMutableDictionary<id<NSCopying>, NSNumber *> *_tokenTimedOut;
    dispatch_queue_t _replyQueue;
}
+ (instancetype)sharedDelegate;
- (dispatch_queue_t)replyQueue;
- (void)registerDevice:(id)device forToken:(id)token timeoutMs:(uint64_t)timeoutMs;
- (void)unregisterToken:(id)token;
- (BOOL)consumeTimedOutForToken:(id)token;
- (id (^)(id))accessibilityTranslationDelegateBridgeCallbackWithToken:(id)token;
- (CGRect)accessibilityTranslationConvertPlatformFrameToSystem:(CGRect)rect withToken:(id)token;
- (id)accessibilityTranslationRootParentWithToken:(id)token;
@end

static id<NSCopying> ax_delegate_key_for_token(id token) {
    if (token == nil) {
        return nil;
    }
    if ([token isKindOfClass:[NSString class]]) {
        return (NSString *)token;
    }
    if ([token isKindOfClass:[NSUUID class]]) {
        return [(NSUUID *)token UUIDString];
    }
    return [NSValue valueWithNonretainedObject:token];
}

@implementation XCLoomAxTokenDelegate

+ (instancetype)sharedDelegate {
    static XCLoomAxTokenDelegate *shared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        shared = [[XCLoomAxTokenDelegate alloc] init];
    });
    return shared;
}

- (instancetype)init {
    self = [super init];
    if (self) {
        pthread_mutex_init(&_lock, NULL);
        _tokenToDevice = [NSMutableDictionary dictionary];
        _tokenToTimeoutMs = [NSMutableDictionary dictionary];
        _tokenRefCounts = [NSMutableDictionary dictionary];
        _tokenTimedOut = [NSMutableDictionary dictionary];
        _replyQueue = dispatch_queue_create("com.xcloom.sim.ax.reply", DISPATCH_QUEUE_CONCURRENT);
    }
    return self;
}

- (dispatch_queue_t)replyQueue {
    return _replyQueue;
}

- (void)registerDevice:(id)device forToken:(id)token timeoutMs:(uint64_t)timeoutMs {
    if (device == nil || token == nil) {
        return;
    }
    id<NSCopying> key = ax_delegate_key_for_token(token);
    if (key == nil) {
        return;
    }
    uint64_t clamped = timeoutMs < 500 ? 500 : (timeoutMs > 15000 ? 15000 : timeoutMs);
    pthread_mutex_lock(&_lock);
    _tokenToDevice[key] = device;
    _tokenToTimeoutMs[key] = @(clamped);
    NSUInteger prevCount = [_tokenRefCounts[key] unsignedIntegerValue];
    _tokenRefCounts[key] = @(prevCount + 1);
    _tokenTimedOut[key] = @NO;
    pthread_mutex_unlock(&_lock);
}

- (void)unregisterToken:(id)token {
    if (token == nil) {
        return;
    }
    id<NSCopying> key = ax_delegate_key_for_token(token);
    if (key == nil) {
        return;
    }
    pthread_mutex_lock(&_lock);
    NSUInteger prevCount = [_tokenRefCounts[key] unsignedIntegerValue];
    if (prevCount <= 1) {
        [_tokenToDevice removeObjectForKey:key];
        [_tokenToTimeoutMs removeObjectForKey:key];
        [_tokenRefCounts removeObjectForKey:key];
        [_tokenTimedOut removeObjectForKey:key];
    } else {
        _tokenRefCounts[key] = @(prevCount - 1);
    }
    pthread_mutex_unlock(&_lock);
}

- (BOOL)consumeTimedOutForToken:(id)token {
    if (token == nil) {
        return NO;
    }
    id<NSCopying> key = ax_delegate_key_for_token(token);
    if (key == nil) {
        return NO;
    }
    pthread_mutex_lock(&_lock);
    BOOL timedOut = [_tokenTimedOut[key] boolValue];
    _tokenTimedOut[key] = @NO;
    pthread_mutex_unlock(&_lock);
    return timedOut;
}

- (id)deviceForKey:(id<NSCopying>)key outTimeoutMs:(uint64_t *)outTimeoutMs {
    if (key == nil) {
        return nil;
    }
    pthread_mutex_lock(&_lock);
    id dev = _tokenToDevice[key];
    NSNumber *ms = _tokenToTimeoutMs[key];
    pthread_mutex_unlock(&_lock);
    if (outTimeoutMs) {
        *outTimeoutMs = ms ? ms.unsignedLongLongValue : 5000;
    }
    return dev;
}

- (void)markTimedOutForKey:(id<NSCopying>)key {
    if (key == nil) {
        return;
    }
    pthread_mutex_lock(&_lock);
    if (_tokenToDevice[key] != nil) {
        _tokenTimedOut[key] = @YES;
    }
    pthread_mutex_unlock(&_lock);
}

- (id (^)(id))accessibilityTranslationDelegateBridgeCallbackWithToken:(id)token {
    __weak XCLoomAxTokenDelegate *weakSelf = self;
    id<NSCopying> tokenKey = ax_delegate_key_for_token(token);
    return ^id(id request) {
        XCLoomAxTokenDelegate *strongSelf = weakSelf;
        if (strongSelf == nil || request == nil || tokenKey == nil) {
            return nil;
        }
        uint64_t timeoutMs = 5000;
        id<XCLoomAxSimDevice> dev = [strongSelf deviceForKey:tokenKey outTimeoutMs:&timeoutMs];
        if (dev == nil ||
            ![dev respondsToSelector:@selector(sendAccessibilityRequestAsync:completionQueue:completionHandler:)]) {
            return nil;
        }
        __block id capturedResponse = nil;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        [dev sendAccessibilityRequestAsync:request
                           completionQueue:strongSelf->_replyQueue
                         completionHandler:^(id response) {
                             capturedResponse = response;
                             dispatch_semaphore_signal(sem);
                         }];
        int64_t ns = (int64_t)timeoutMs * (int64_t)NSEC_PER_MSEC;
        long waitRc = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, ns));
        if (waitRc != 0) {
            [strongSelf markTimedOutForKey:tokenKey];
            return nil;
        }
        return capturedResponse;
    };
}

- (CGRect)accessibilityTranslationConvertPlatformFrameToSystem:(CGRect)rect withToken:(id)token {
    (void)token;
    return rect;
}

- (id)accessibilityTranslationRootParentWithToken:(id)token {
    (void)token;
    return nil;
}

@end

static id<XCLoomAxTranslator> ax_shared_translator(char *err_buf, size_t err_cap) {
    Class cls = NSClassFromString(@"AXPTranslator");
    if (cls == Nil) {
        ax_write_err(err_buf, err_cap, @"AXPTranslator class unavailable");
        return nil;
    }
    id<XCLoomAxTranslator> tr = nil;
    if ([cls respondsToSelector:@selector(sharedmacOSInstance)]) {
        tr = [(id)cls sharedmacOSInstance];
    }
    if (tr == nil && [cls respondsToSelector:@selector(sharedInstance)]) {
        tr = [(id)cls sharedInstance];
    }
    if (tr == nil) {
        ax_write_err(err_buf, err_cap, @"AXPTranslator shared instance returned nil");
        return nil;
    }
    static dispatch_once_t setupOnce;
    dispatch_once(&setupOnce, ^{
        XCLoomAxTokenDelegate *del = [XCLoomAxTokenDelegate sharedDelegate];
        if ([tr respondsToSelector:@selector(setSupportsDelegateTokens:)]) {
            [tr setSupportsDelegateTokens:YES];
        }
        if ([tr respondsToSelector:@selector(setBridgeTokenDelegate:)]) {
            [tr setBridgeTokenDelegate:del];
        }
        if ([tr respondsToSelector:@selector(setAccessibilityEnabled:)]) {
            [tr setAccessibilityEnabled:YES];
        } else if ([tr respondsToSelector:@selector(enableAccessibility)]) {
            [tr enableAccessibility];
        }
    });
    return tr;
}

static id<XCLoomAxSimDevice> ax_find_booted_device(
    NSString *canonicalUdid,
    NSString *devDir,
    int32_t *outErrCode,
    char *err_buf,
    size_t err_cap
) {
    Class ctxCls = NSClassFromString(@"SimServiceContext");
    if (ctxCls == Nil) {
        *outErrCode = XCLOOM_AX_ERR_UNAVAILABLE;
        ax_write_err(err_buf, err_cap, @"SimServiceContext class unavailable");
        return nil;
    }
    NSError *err = nil;
    id<XCLoomAxSimServiceContext> ctx =
        [(id)ctxCls sharedServiceContextForDeveloperDir:devDir error:&err];
    if (ctx == nil) {
        *outErrCode = XCLOOM_AX_ERR_UNAVAILABLE;
        ax_write_err(
            err_buf,
            err_cap,
            [NSString stringWithFormat:@"SimServiceContext init failed: %@",
                                       err.localizedDescription ?: @"unknown"]
        );
        return nil;
    }
    id<XCLoomAxSimDeviceSet> devSet = [ctx defaultDeviceSetWithError:&err];
    if (devSet == nil) {
        *outErrCode = XCLOOM_AX_ERR_UNAVAILABLE;
        ax_write_err(
            err_buf,
            err_cap,
            [NSString stringWithFormat:@"defaultDeviceSet failed: %@",
                                       err.localizedDescription ?: @"unknown"]
        );
        return nil;
    }

    NSUUID *targetUUID = [[NSUUID alloc] initWithUUIDString:canonicalUdid];
    if (targetUUID == nil) {
        *outErrCode = XCLOOM_AX_ERR_NOT_BOOTED;
        ax_write_err(
            err_buf,
            err_cap,
            [NSString stringWithFormat:@"invalid simulator UDID '%@'", canonicalUdid]
        );
        return nil;
    }

    id<XCLoomAxSimDevice> device = nil;
    if ([devSet respondsToSelector:@selector(devicesByUDID)]) {
        device = [devSet devicesByUDID][targetUUID];
    }
    if (device == nil && [devSet respondsToSelector:@selector(devices)]) {
        for (id<XCLoomAxSimDevice> cand in [devSet devices]) {
            if ([cand respondsToSelector:@selector(UDID)] && [[cand UDID] isEqual:targetUUID]) {
                device = cand;
                break;
            }
        }
    }
    if (device == nil) {
        *outErrCode = XCLOOM_AX_ERR_NOT_BOOTED;
        ax_write_err(
            err_buf,
            err_cap,
            [NSString stringWithFormat:@"simulator %@ not found in CoreSimulator device set", canonicalUdid]
        );
        return nil;
    }
    NSString *state = [device respondsToSelector:@selector(stateString)] ? [device stateString] : @"";
    if (![state isEqualToString:@"Booted"]) {
        *outErrCode = XCLOOM_AX_ERR_NOT_BOOTED;
        ax_write_err(
            err_buf,
            err_cap,
            [NSString stringWithFormat:@"simulator %@ is %@ (not Booted)", canonicalUdid, state ?: @"unknown"]
        );
        return nil;
    }
    return device;
}

static NSString *ax_string_from_attr(id val) {
    if (val == nil || val == [NSNull null]) {
        return @"";
    }
    if ([val isKindOfClass:[NSString class]]) {
        return (NSString *)val;
    }
    if ([val isKindOfClass:[NSAttributedString class]]) {
        return [(NSAttributedString *)val string] ?: @"";
    }
    if ([val isKindOfClass:[NSNumber class]]) {
        return [(NSNumber *)val stringValue] ?: @"";
    }
    return @"";
}

static BOOL ax_rect_sane(CGRect r) {
    if (CGRectIsNull(r) || CGRectIsInfinite(r)) {
        return NO;
    }
    const double kMax = 100000.0;
    return isfinite(r.origin.x) && isfinite(r.origin.y) &&
           isfinite(r.size.width) && isfinite(r.size.height) &&
           fabs(r.origin.x) <= kMax && fabs(r.origin.y) <= kMax &&
           r.size.width >= 0.0 && r.size.height >= 0.0 &&
           r.size.width <= kMax && r.size.height <= kMax;
}

static NSString *ax_strip_prefix(NSString *rawRole) {
    if (rawRole.length == 0) {
        return @"Group";
    }
    if ([rawRole hasPrefix:@"AX"] && rawRole.length > 2) {
        return [rawRole substringFromIndex:2];
    }
    return rawRole;
}

static NSString *ax_fallback_role_from_number(uint64_t code) {
    switch (code) {
        case 1: return @"AXApplication";
        case 2: return @"AXButton";
        case 3: return @"AXCheckBox";
        case 4: return @"AXGenericElement";
        case 5: return @"AXGroup";
        case 6: return @"AXHeading";
        case 7: return @"AXImage";
        case 8: return @"AXLink";
        case 9: return @"AXRadioButton";
        case 10: return @"AXScrollArea";
        case 11: return @"AXScrollBar";
        case 12: return @"AXTabGroup";
        case 13: return @"AXSlider";
        case 14: return @"AXStaticText";
        case 15: return @"AXTextField";
        case 16: return @"AXWebArea";
        case 17: return @"AXTextArea";
        case 18: return @"AXSplitter";
        case 19: return @"AXPopUpButton";
        case 20: return @"AXSheet";
        case 21: return @"AXGrid";
        default: return @"";
    }
}

static NSString *ax_fallback_subrole_from_number(uint64_t code) {
    switch (code) {
        case 1: return @"AXSearchField";
        case 2: return @"AXTabButton";
        case 3: return @"AXSwitch";
        case 4: return @"AXMapArea";
        case 5: return @"AXSecureTextField";
        case 6: return @"AXMapItem";
        default: return @"";
    }
}

typedef struct {
    uint64_t role;
    uint64_t subrole;
    uint64_t label;
    uint64_t value;
    uint64_t identifier;
    uint64_t help;
    uint64_t placeholder;
    uint64_t frame;
    uint64_t enabled;
    uint64_t focused;
    uint64_t selected;
    uint64_t children;
} XCLoomAxAttrIds;

static uint64_t ax_resolve_attr_id(id helperEl, NSString *macName, uint64_t fallback) {
    if (helperEl == nil) {
        return fallback;
    }
    SEL sel = sel_registerName("_attributeTypeForMacAttribute:");
    if (![helperEl respondsToSelector:sel]) {
        return fallback;
    }
    @try {
        uint64_t resolved = ((uint64_t (*)(id, SEL, NSString *))objc_msgSend)(helperEl, sel, macName);
        return resolved != 0 ? resolved : fallback;
    } @catch (NSException *ex) {
        (void)ex;
        return fallback;
    }
}

static XCLoomAxAttrIds ax_resolve_attr_ids(id helperEl) {
    XCLoomAxAttrIds ids;
    ids.role = ax_resolve_attr_id(helperEl, @"AXRole", XCLOOM_AXP_ATTR_ROLE);
    ids.subrole = ax_resolve_attr_id(helperEl, @"AXSubrole", XCLOOM_AXP_ATTR_SUBROLE);
    ids.label = ax_resolve_attr_id(helperEl, @"AXDescription", XCLOOM_AXP_ATTR_LABEL);
    ids.value = ax_resolve_attr_id(helperEl, @"AXValue", XCLOOM_AXP_ATTR_VALUE);
    ids.identifier = ax_resolve_attr_id(helperEl, @"AXIdentifier", XCLOOM_AXP_ATTR_IDENTIFIER);
    ids.help = ax_resolve_attr_id(helperEl, @"AXHelp", XCLOOM_AXP_ATTR_HELP);
    ids.placeholder = ax_resolve_attr_id(helperEl, @"AXPlaceholderValue", XCLOOM_AXP_ATTR_PLACEHOLDER);
    ids.frame = ax_resolve_attr_id(helperEl, @"AXFrame", XCLOOM_AXP_ATTR_FRAME);
    ids.enabled = ax_resolve_attr_id(helperEl, @"AXEnabled", XCLOOM_AXP_ATTR_IS_ENABLED);
    ids.focused = ax_resolve_attr_id(helperEl, @"AXFocused", XCLOOM_AXP_ATTR_IS_FOCUSED);
    ids.selected = ax_resolve_attr_id(helperEl, @"AXSelected", XCLOOM_AXP_ATTR_IS_SELECTED);
    ids.children = ax_resolve_attr_id(helperEl, @"AXChildren", XCLOOM_AXP_ATTR_CHILDREN);
    return ids;
}

static NSString *ax_convert_role_value(id helperEl, id rawVal, uint64_t attrId, BOOL isSubrole) {
    if (rawVal == nil || rawVal == [NSNull null]) {
        return @"";
    }
    if ([rawVal isKindOfClass:[NSString class]]) {
        return (NSString *)rawVal;
    }
    if ([rawVal isKindOfClass:[NSNumber class]]) {
        if (helperEl != nil) {
            SEL convSel = sel_registerName("_convertTranslatorResponse:forAttribute:");
            if ([helperEl respondsToSelector:convSel]) {
                @try {
                    id converted = ((id (*)(id, SEL, id, uint64_t))objc_msgSend)(
                        helperEl, convSel, rawVal, attrId
                    );
                    if ([converted isKindOfClass:[NSString class]] && ((NSString *)converted).length > 0) {
                        return (NSString *)converted;
                    }
                } @catch (NSException *ex) {
                    (void)ex;
                }
            }
        }
        uint64_t num = [(NSNumber *)rawVal unsignedLongLongValue];
        return isSubrole ? ax_fallback_subrole_from_number(num) : ax_fallback_role_from_number(num);
    }
    return @"";
}

static NSString *ax_object_visit_key(id<XCLoomAxTranslationObject> obj) {
    @try {
        uint64_t oid = [obj respondsToSelector:@selector(objectID)] ? [obj objectID] : 0;
        int32_t pid = [obj respondsToSelector:@selector(pid)] ? [obj pid] : 0;
        if (oid != 0) {
            return [NSString stringWithFormat:@"o:%d:%llu", pid, (unsigned long long)oid];
        }
    } @catch (NSException *ex) {
        (void)ex;
    }
    return [NSString stringWithFormat:@"p:%p", (__bridge const void *)obj];
}

static NSDictionary *ax_fetch_multiple_attributes(
    id<XCLoomAxSimDevice> device,
    dispatch_queue_t replyQueue,
    id<XCLoomAxTranslationObject> obj,
    NSArray<NSNumber *> *attrList,
    double deadlineAbs,
    BOOL *outTimedOut
) {
    if (outTimedOut != NULL) {
        *outTimedOut = NO;
    }
    if (device == nil || obj == nil) {
        return nil;
    }
    double remainingSec = deadlineAbs > 0.0 ? (deadlineAbs - CFAbsoluteTimeGetCurrent()) : 2.0;
    if (remainingSec <= 0.0) {
        if (outTimedOut != NULL) {
            *outTimedOut = YES;
        }
        return nil;
    }
    double waitSec = remainingSec < 2.0 ? remainingSec : 2.0;

    Class reqCls = NSClassFromString(@"AXPTranslatorRequest");
    if (reqCls == Nil || ![reqCls respondsToSelector:@selector(requestWithTranslation:)]) {
        return nil;
    }
    id<XCLoomAxTranslatorRequest> req = [(id)reqCls requestWithTranslation:obj];
    if (req == nil) {
        return nil;
    }
    [req setRequestType:XCLOOM_AXP_REQ_MULTIPLE_ATTRIBUTES];
    [req setParameters:@{@"attributes": attrList}];

    __block id<XCLoomAxTranslatorResponse> captured = nil;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [device sendAccessibilityRequestAsync:req
                          completionQueue:replyQueue
                        completionHandler:^(id resp) {
                            captured = resp;
                            dispatch_semaphore_signal(sem);
                        }];
    int64_t ns = (int64_t)(waitSec * (double)NSEC_PER_SEC);
    if (ns < (int64_t)(50 * NSEC_PER_MSEC)) {
        ns = (int64_t)(50 * NSEC_PER_MSEC);
    }
    long rc = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, ns));
    if (rc != 0) {
        if (outTimedOut != NULL) {
            *outTimedOut = YES;
        }
        return nil;
    }
    if (captured == nil) {
        return nil;
    }
    id data = [captured respondsToSelector:@selector(resultData)] ? [captured resultData] : nil;
    if ([data isKindOfClass:[NSDictionary class]]) {
        return (NSDictionary *)data;
    }
    return nil;
}

static NSMutableDictionary *ax_serialize_translation_object(
    id<XCLoomAxSimDevice> device,
    dispatch_queue_t replyQueue,
    id helperEl,
    const XCLoomAxAttrIds *ids,
    NSArray<NSNumber *> *attrListWithChildren,
    NSArray<NSNumber *> *attrListLeaf,
    id<XCLoomAxTranslationObject> obj,
    int depth,
    BOOL includeChildren,
    double deadlineAbs,
    NSUInteger *nodeCount,
    NSMutableSet<NSString *> *activeStack,
    BOOL *outTruncated,
    BOOL *outTimedOut
) {
    if (obj == nil) {
        return nil;
    }
    if (depth > XCLOOM_AX_MAX_DEPTH || *nodeCount >= XCLOOM_AX_MAX_NODES) {
        if (outTruncated != NULL) {
            *outTruncated = YES;
        }
        return nil;
    }
    if (deadlineAbs > 0.0 && CFAbsoluteTimeGetCurrent() >= deadlineAbs) {
        if (outTruncated != NULL) {
            *outTruncated = YES;
        }
        if (outTimedOut != NULL) {
            *outTimedOut = YES;
        }
        return nil;
    }
    NSString *visitKey = ax_object_visit_key(obj);
    if (activeStack != nil && [activeStack containsObject:visitKey]) {
        return nil;
    }
    *nodeCount += 1;

    BOOL wantKids = includeChildren && depth < XCLOOM_AX_MAX_DEPTH && *nodeCount < XCLOOM_AX_MAX_NODES;
    if (includeChildren && !wantKids && outTruncated != NULL) {
        *outTruncated = YES;
    }

    BOOL fetchTimedOut = NO;
    NSDictionary *attrs = ax_fetch_multiple_attributes(
        device,
        replyQueue,
        obj,
        wantKids ? attrListWithChildren : attrListLeaf,
        deadlineAbs,
        &fetchTimedOut
    );
    if (fetchTimedOut) {
        if (outTimedOut != NULL) {
            *outTimedOut = YES;
        }
        if (outTruncated != NULL) {
            *outTruncated = YES;
        }
    }
    if (attrs == nil) {
        return nil;
    }

    BOOL pushedVisitKey = NO;
    @try {
        NSString *rawRole = ax_convert_role_value(helperEl, attrs[@(ids->role)], ids->role, NO);
        NSString *subrole = ax_convert_role_value(helperEl, attrs[@(ids->subrole)], ids->subrole, YES);
        NSString *typeName = ax_strip_prefix(rawRole);
        if ([subrole isEqualToString:@"AXSecureTextField"]) {
            typeName = @"SecureTextField";
        } else if ([subrole isEqualToString:@"AXSearchField"]) {
            typeName = @"SearchField";
        } else if ([subrole isEqualToString:@"AXSwitch"]) {
            typeName = @"Switch";
        } else if ([subrole isEqualToString:@"AXTabButton"]) {
            typeName = @"Button";
        }

        NSString *label = ax_string_from_attr(attrs[@(ids->label)]);
        NSString *value = ax_string_from_attr(attrs[@(ids->value)]);
        NSString *uniqueId = ax_string_from_attr(attrs[@(ids->identifier)]);
        NSString *help = ax_string_from_attr(attrs[@(ids->help)]);
        NSString *placeholder = ax_string_from_attr(attrs[@(ids->placeholder)]);
        if (label.length == 0 && placeholder.length > 0) {
            label = placeholder;
        }

        BOOL enabled = YES;
        id enabledObj = attrs[@(ids->enabled)];
        if ([enabledObj isKindOfClass:[NSNumber class]]) {
            enabled = [(NSNumber *)enabledObj boolValue];
        }
        BOOL focused = NO;
        id focusedObj = attrs[@(ids->focused)];
        if ([focusedObj isKindOfClass:[NSNumber class]]) {
            focused = [(NSNumber *)focusedObj boolValue];
        }
        BOOL selected = NO;
        id selectedObj = attrs[@(ids->selected)];
        if ([selectedObj isKindOfClass:[NSNumber class]]) {
            selected = [(NSNumber *)selectedObj boolValue];
        }

        CGRect frame = CGRectZero;
        id rawFrame = attrs[@(ids->frame)];
        if ([rawFrame isKindOfClass:[NSValue class]] &&
            ![rawFrame isKindOfClass:[NSNumber class]]) {
            const char *objCType = ((NSValue *)rawFrame).objCType;
            if (objCType != NULL &&
                (strcmp(objCType, @encode(CGRect)) == 0 ||
                 strcmp(objCType, @encode(NSRect)) == 0)) {
                CGRect f = CGRectZero;
                [(NSValue *)rawFrame getValue:&f size:sizeof(CGRect)];
                if (ax_rect_sane(f)) {
                    frame = f;
                }
            }
        }

        int32_t pid = [obj respondsToSelector:@selector(pid)] ? [obj pid] : 0;

        NSMutableDictionary *node = [NSMutableDictionary dictionaryWithCapacity:12];
        node[@"type"] = typeName;
        if (rawRole.length > 0) {
            node[@"role"] = rawRole;
        }
        if (subrole.length > 0) {
            node[@"subrole"] = subrole;
        }
        if (label.length > 0) {
            node[@"AXLabel"] = label;
        }
        if (value.length > 0) {
            node[@"AXValue"] = value;
        }
        if (uniqueId.length > 0) {
            node[@"AXUniqueId"] = uniqueId;
        }
        if (help.length > 0) {
            node[@"help"] = help;
        }
        node[@"enabled"] = @(enabled);
        if (focused) {
            node[@"focused"] = @YES;
        }
        if (selected) {
            node[@"selected"] = @YES;
        }
        if (pid > 0) {
            node[@"pid"] = @(pid);
        }
        node[@"frame"] = @{
            @"x": @(frame.origin.x),
            @"y": @(frame.origin.y),
            @"width": @(frame.size.width),
            @"height": @(frame.size.height),
        };

        if (wantKids) {
            if (activeStack != nil) {
                [activeStack addObject:visitKey];
                pushedVisitKey = YES;
            }
            id rawChildren = attrs[@(ids->children)];
            NSMutableArray *childrenOut = [NSMutableArray array];
            if ([rawChildren isKindOfClass:[NSArray class]]) {
                for (id child in (NSArray *)rawChildren) {
                    if (*nodeCount >= XCLOOM_AX_MAX_NODES) {
                        if (outTruncated != NULL) {
                            *outTruncated = YES;
                        }
                        break;
                    }
                    if (deadlineAbs > 0.0 && CFAbsoluteTimeGetCurrent() >= deadlineAbs) {
                        if (outTruncated != NULL) {
                            *outTruncated = YES;
                        }
                        if (outTimedOut != NULL) {
                            *outTimedOut = YES;
                        }
                        break;
                    }
                    NSDictionary *childDict = ax_serialize_translation_object(
                        device,
                        replyQueue,
                        helperEl,
                        ids,
                        attrListWithChildren,
                        attrListLeaf,
                        child,
                        depth + 1,
                        YES,
                        deadlineAbs,
                        nodeCount,
                        activeStack,
                        outTruncated,
                        outTimedOut
                    );
                    if (childDict != nil) {
                        [childrenOut addObject:childDict];
                    }
                }
            }
            node[@"children"] = childrenOut;
        }

        return node;
    } @catch (NSException *ex) {
        (void)ex;
        return nil;
    } @finally {
        if (pushedVisitKey && activeStack != nil) {
            [activeStack removeObject:visitKey];
        }
    }
}

static char *ax_json_strdup(id jsonObj, char *err_buf, size_t err_cap) {
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:jsonObj options:0 error:&err];
    if (data == nil) {
        ax_write_err(
            err_buf,
            err_cap,
            [NSString stringWithFormat:@"serializing accessibility JSON failed: %@",
                                       err.localizedDescription ?: @"unknown"]
        );
        return NULL;
    }
    char *out = (char *)malloc(data.length + 1);
    if (out == NULL) {
        ax_write_err(err_buf, err_cap, @"out of memory allocating accessibility JSON");
        return NULL;
    }
    if (data.length > 0) {
        memcpy(out, data.bytes, data.length);
    }
    out[data.length] = '\0';
    return out;
}

int32_t xcloom_sim_ax_is_available(const char *dev_dir_cstr) {
    @autoreleasepool {
        @try {
            NSString *devDir = dev_dir_cstr ? [NSString stringWithUTF8String:dev_dir_cstr] : @"";
            char ignored[128] = {0};
            if (ax_ensure_frameworks_loaded(devDir, ignored, sizeof(ignored)) != XCLOOM_AX_OK) {
                return 0;
            }
            return (NSClassFromString(@"AXPTranslator") != Nil &&
                    NSClassFromString(@"AXPTranslatorRequest") != Nil &&
                    NSClassFromString(@"SimServiceContext") != Nil)
                ? 1
                : 0;
        } @catch (NSException *ex) {
            (void)ex;
            return 0;
        }
    }
}

int32_t xcloom_sim_ax_describe_ui(
    const char *canonical_udid_cstr,
    uint32_t display_id,
    const char *dev_dir_cstr,
    uint64_t timeout_ms,
    char **out_json,
    char *err_buf,
    size_t err_cap
) {
    if (out_json == NULL || canonical_udid_cstr == NULL || canonical_udid_cstr[0] == '\0') {
        ax_write_err(err_buf, err_cap, @"invalid arguments to xcloom_sim_ax_describe_ui");
        return XCLOOM_AX_ERR_FATAL;
    }
    *out_json = NULL;

    @autoreleasepool {
        @try {
            NSString *udidStr = [NSString stringWithUTF8String:canonical_udid_cstr];
            NSString *devDir = dev_dir_cstr ? [NSString stringWithUTF8String:dev_dir_cstr] : @"";
            int32_t fwRc = ax_ensure_frameworks_loaded(devDir, err_buf, err_cap);
            if (fwRc != XCLOOM_AX_OK) {
                return fwRc;
            }

            int32_t devErr = XCLOOM_AX_OK;
            id<XCLoomAxSimDevice> device =
                ax_find_booted_device(udidStr, devDir, &devErr, err_buf, err_cap);
            if (device == nil) {
                return devErr;
            }

            id<XCLoomAxTranslator> translator = ax_shared_translator(err_buf, err_cap);
            if (translator == nil) {
                return XCLOOM_AX_ERR_UNAVAILABLE;
            }

            id token = nil;
            if ([device respondsToSelector:@selector(accessibilityPlatformTranslationToken)]) {
                token = [device accessibilityPlatformTranslationToken];
            }
            if (token == nil) {
                token = udidStr;
            }

            uint64_t effectiveMs = timeout_ms == 0 ? 5000 : timeout_ms;
            uint64_t perReqMs = effectiveMs < 4000 ? effectiveMs : 4000;
            XCLoomAxTokenDelegate *delegate = [XCLoomAxTokenDelegate sharedDelegate];
            BOOL registeredSeparateUdid = ![token isEqual:udidStr];
            [delegate registerDevice:device forToken:token timeoutMs:perReqMs];
            if (registeredSeparateUdid) {
                [delegate registerDevice:device forToken:udidStr timeoutMs:perReqMs];
            }

            @try {
                double deadlineAbs = CFAbsoluteTimeGetCurrent() + ((double)effectiveMs / 1000.0);

                id frontmost = nil;
                if ([translator respondsToSelector:@selector(frontmostApplicationWithDisplayId:bridgeDelegateToken:)]) {
                    frontmost = [translator frontmostApplicationWithDisplayId:display_id
                                                          bridgeDelegateToken:token];
                }
                BOOL bridgeTimedOut = [delegate consumeTimedOutForToken:token]
                    || (registeredSeparateUdid && [delegate consumeTimedOutForToken:udidStr]);
                if (frontmost == nil) {
                    if (bridgeTimedOut || CFAbsoluteTimeGetCurrent() >= deadlineAbs) {
                        ax_write_err(err_buf, err_cap, @"CoreSimulator accessibility request timed out");
                        return XCLOOM_AX_ERR_TIMEOUT;
                    }
                    ax_write_err(
                        err_buf,
                        err_cap,
                        [NSString stringWithFormat:@"frontmostApplicationWithDisplayId:%u returned nil on %@",
                                                   display_id, udidStr]
                    );
                    return XCLOOM_AX_ERR_UNAVAILABLE;
                }

                id helperEl = nil;
                if ([translator respondsToSelector:@selector(macPlatformElementFromTranslation:)]) {
                    helperEl = [translator macPlatformElementFromTranslation:frontmost];
                }
                XCLoomAxAttrIds ids = ax_resolve_attr_ids(helperEl);
                NSArray<NSNumber *> *attrLeaf = @[
                    @(ids.role), @(ids.subrole), @(ids.label), @(ids.value),
                    @(ids.identifier), @(ids.help), @(ids.placeholder), @(ids.frame),
                    @(ids.enabled), @(ids.focused), @(ids.selected),
                ];
                NSArray<NSNumber *> *attrWithKids = [attrLeaf arrayByAddingObject:@(ids.children)];

                NSUInteger nodeCount = 0;
                BOOL truncated = NO;
                BOOL timedOut = bridgeTimedOut;
                NSMutableSet<NSString *> *activeStack = [NSMutableSet set];
                NSMutableDictionary *rootDict = ax_serialize_translation_object(
                    device,
                    [delegate replyQueue],
                    helperEl,
                    &ids,
                    attrWithKids,
                    attrLeaf,
                    frontmost,
                    0,
                    YES,
                    deadlineAbs,
                    &nodeCount,
                    activeStack,
                    &truncated,
                    &timedOut
                );
                if (rootDict == nil) {
                    ax_write_err(
                        err_buf,
                        err_cap,
                        timedOut
                            ? @"CoreSimulator accessibility root request timed out"
                            : @"failed serializing root accessibility element"
                    );
                    return timedOut ? XCLOOM_AX_ERR_TIMEOUT : XCLOOM_AX_ERR_UNAVAILABLE;
                }
                if (truncated) {
                    rootDict[@"truncated"] = @YES;
                }
                if (timedOut) {
                    rootDict[@"timedOut"] = @YES;
                }

                char *encoded = ax_json_strdup(@[rootDict], err_buf, err_cap);
                if (encoded == NULL) {
                    return XCLOOM_AX_ERR_FATAL;
                }
                *out_json = encoded;
                return XCLOOM_AX_OK;
            } @finally {
                [delegate unregisterToken:token];
                if (registeredSeparateUdid) {
                    [delegate unregisterToken:udidStr];
                }
            }
        } @catch (NSException *ex) {
            ax_write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"Objective-C exception during native AX tree dump: %@ (%@)",
                                           ex.name ?: @"NSException",
                                           ex.reason ?: @"no reason"]
            );
            return XCLOOM_AX_ERR_FATAL;
        }
    }
}

int32_t xcloom_sim_ax_hit_test(
    const char *canonical_udid_cstr,
    double x,
    double y,
    uint32_t display_id,
    const char *dev_dir_cstr,
    uint64_t timeout_ms,
    char **out_json,
    char *err_buf,
    size_t err_cap
) {
    if (out_json == NULL || canonical_udid_cstr == NULL || canonical_udid_cstr[0] == '\0') {
        ax_write_err(err_buf, err_cap, @"invalid arguments to xcloom_sim_ax_hit_test");
        return XCLOOM_AX_ERR_FATAL;
    }
    *out_json = NULL;

    @autoreleasepool {
        @try {
            NSString *udidStr = [NSString stringWithUTF8String:canonical_udid_cstr];
            NSString *devDir = dev_dir_cstr ? [NSString stringWithUTF8String:dev_dir_cstr] : @"";
            int32_t fwRc = ax_ensure_frameworks_loaded(devDir, err_buf, err_cap);
            if (fwRc != XCLOOM_AX_OK) {
                return fwRc;
            }

            int32_t devErr = XCLOOM_AX_OK;
            id<XCLoomAxSimDevice> device =
                ax_find_booted_device(udidStr, devDir, &devErr, err_buf, err_cap);
            if (device == nil) {
                return devErr;
            }

            id<XCLoomAxTranslator> translator = ax_shared_translator(err_buf, err_cap);
            if (translator == nil) {
                return XCLOOM_AX_ERR_UNAVAILABLE;
            }

            id token = nil;
            if ([device respondsToSelector:@selector(accessibilityPlatformTranslationToken)]) {
                token = [device accessibilityPlatformTranslationToken];
            }
            if (token == nil) {
                token = udidStr;
            }

            uint64_t effectiveMs = timeout_ms == 0 ? 3000 : timeout_ms;
            XCLoomAxTokenDelegate *delegate = [XCLoomAxTokenDelegate sharedDelegate];
            BOOL registeredSeparateUdid = ![token isEqual:udidStr];
            [delegate registerDevice:device forToken:token timeoutMs:effectiveMs];
            if (registeredSeparateUdid) {
                [delegate registerDevice:device forToken:udidStr timeoutMs:effectiveMs];
            }

            @try {
                id hitObj = nil;
                if ([translator respondsToSelector:@selector(objectAtPoint:displayId:bridgeDelegateToken:)]) {
                    hitObj = [translator objectAtPoint:CGPointMake(x, y)
                                             displayId:display_id
                                   bridgeDelegateToken:token];
                }
                BOOL bridgeTimedOut = [delegate consumeTimedOutForToken:token]
                    || (registeredSeparateUdid && [delegate consumeTimedOutForToken:udidStr]);
                if (hitObj == nil) {
                    ax_write_err(
                        err_buf,
                        err_cap,
                        bridgeTimedOut
                            ? @"native accessibility hit test timed out"
                            : @"native accessibility hit test returned nil"
                    );
                    return bridgeTimedOut ? XCLOOM_AX_ERR_TIMEOUT : XCLOOM_AX_ERR_UNAVAILABLE;
                }

                id helperEl = nil;
                if ([translator respondsToSelector:@selector(macPlatformElementFromTranslation:)]) {
                    helperEl = [translator macPlatformElementFromTranslation:hitObj];
                }
                XCLoomAxAttrIds ids = ax_resolve_attr_ids(helperEl);
                NSArray<NSNumber *> *attrLeaf = @[
                    @(ids.role), @(ids.subrole), @(ids.label), @(ids.value),
                    @(ids.identifier), @(ids.help), @(ids.placeholder), @(ids.frame),
                    @(ids.enabled), @(ids.focused), @(ids.selected),
                ];

                NSUInteger nodeCount = 0;
                BOOL truncated = NO;
                BOOL timedOut = bridgeTimedOut;
                double deadlineAbs = CFAbsoluteTimeGetCurrent() + ((double)effectiveMs / 1000.0);
                NSMutableDictionary *dict = ax_serialize_translation_object(
                    device,
                    [delegate replyQueue],
                    helperEl,
                    &ids,
                    attrLeaf,
                    attrLeaf,
                    hitObj,
                    0,
                    NO,
                    deadlineAbs,
                    &nodeCount,
                    nil,
                    &truncated,
                    &timedOut
                );
                if (dict == nil) {
                    ax_write_err(
                        err_buf,
                        err_cap,
                        timedOut
                            ? @"native accessibility hit-test attribute fetch timed out"
                            : @"failed serializing hit-test accessibility element"
                    );
                    return timedOut ? XCLOOM_AX_ERR_TIMEOUT : XCLOOM_AX_ERR_FATAL;
                }
                if (truncated) {
                    dict[@"truncated"] = @YES;
                }

                char *encoded = ax_json_strdup(dict, err_buf, err_cap);
                if (encoded == NULL) {
                    return XCLOOM_AX_ERR_FATAL;
                }
                *out_json = encoded;
                return XCLOOM_AX_OK;
            } @finally {
                [delegate unregisterToken:token];
                if (registeredSeparateUdid) {
                    [delegate unregisterToken:udidStr];
                }
            }
        } @catch (NSException *ex) {
            ax_write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"Objective-C exception during native AX hit test: %@ (%@)",
                                           ex.name ?: @"NSException",
                                           ex.reason ?: @"no reason"]
            );
            return XCLOOM_AX_ERR_FATAL;
        }
    }
}

void xcloom_sim_ax_free_string(char *ptr) {
    if (ptr != NULL) {
        free(ptr);
    }
}
