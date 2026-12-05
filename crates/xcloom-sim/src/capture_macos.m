#import <CoreFoundation/CoreFoundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOSurface/IOSurfaceRef.h>
#import <dlfcn.h>
#import <pthread.h>
#import <stdatomic.h>
#import <stdint.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <xpc/xpc.h>

// Status codes returned to Rust (`capture_macos.rs`).
enum {
    XCLOOM_CAP_OK = 0,
    // Transient / stale handle condition (not booted, port vanished, nil surface, lock error):
    // Rust evicts the cached handle and retries once before falling back to `simctl`.
    XCLOOM_CAP_ERR_STALE = 1,
    // Persistent unsupported condition (landscape orientation, non-sRGB when required, multi-planar
    // or non-32-bit surface, ambiguous default display, conflicting CoreSimulator path):
    // Rust caches a short-TTL negative entry and falls back directly to `simctl`.
    XCLOOM_CAP_ERR_UNSUPPORTED = 2,
    // Fatal / unexpected error or caught NSException.
    XCLOOM_CAP_ERR_FATAL = 3,
};

static const size_t XCLOOM_MAX_SURFACE_DIM = 16384;

typedef struct {
    uint8_t *pixels;
    size_t len;
    uint32_t width;
    uint32_t height;
    size_t bytes_per_row;
    uint32_t pixel_format;
} XCLoomSimRawFrame;

@protocol XCLoomCapSimServiceContext <NSObject>
@optional
+ (instancetype)sharedServiceContextForDeveloperDir:(NSString *)devDir error:(NSError **)err;
- (id)defaultDeviceSetWithError:(NSError **)err;
@end

@protocol XCLoomCapSimDeviceSet <NSObject>
@optional
- (NSDictionary<NSUUID *, id> *)devicesByUDID;
- (NSArray *)devices;
@end

@protocol XCLoomCapSimDevice <NSObject>
@optional
- (NSString *)stateString;
- (NSUUID *)UDID;
- (id)io;
- (uint64_t)bootGeneration;
- (NSUUID *)bootSessionUUID;
- (NSDate *)bootStartedAt;
- (NSDate *)lastBootedAt;
@end

@protocol XCLoomCapSimDeviceIO <NSObject>
@optional
- (void)updateIOPorts;
- (NSArray *)ioPorts;
@end

@protocol XCLoomCapSimIOPort <NSObject>
@optional
- (id)portIdentifier;
- (id)uuid;
- (id)descriptor;
@end

@protocol XCLoomCapSimDisplayDescriptor <NSObject>
@optional
- (id)framebufferSurface;
- (id)screenProperties;
@end

@protocol XCLoomCapSimScreenProperties <NSObject>
@optional
- (NSString *)deviceName;
- (NSString *)name;
- (int32_t)powerState;
- (uint32_t)uiOrientation;
@end

@interface XCLoomSimCaptureHolder : NSObject
@property (nonatomic, strong) id device;
@property (nonatomic, strong) id io;
@property (nonatomic, strong) id port;
@property (nonatomic, strong) id descriptor;
@property (nonatomic, copy) NSString *portUUID;
@property (nonatomic, copy) NSString *bootToken;
@end

@implementation XCLoomSimCaptureHolder
@end

/// ARC-managed XPC error watcher attached to `dtuhidd` XPC connections.
/// Strongly retained by both the XPC event-handler block and Rust (`CFBridgingRetain`) so an
/// asynchronous `XPC_ERROR_CONNECTION_INVALID` callback after connection cancel never UAFs.
@interface XCLoomXpcConnWatcher : NSObject {
@public
    _Atomic uint8_t invalidated;
}
@end

@implementation XCLoomXpcConnWatcher
@end

static void write_err(char *err_buf, size_t err_cap, NSString *msg) {
    if (!err_buf || err_cap == 0) {
        return;
    }
    const char *utf8 = msg ? msg.UTF8String : "unknown CoreSimulator capture error";
    snprintf(err_buf, err_cap, "%s", utf8 ? utf8 : "unknown CoreSimulator capture error");
}

static pthread_mutex_t g_fw_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_loaded_fw_path[1024] = {0};
static int g_loaded_fw_is_dev_private = 0;

/// Load CoreSimulator.framework preferring a `dev_dir`-specific copy ahead of the shared
/// `/Library/Developer/PrivateFrameworks/CoreSimulator.framework/CoreSimulator`.
/// Refuses (`XCLOOM_CAP_ERR_UNSUPPORTED`) if a different dev-dir-private CoreSimulator dylib was
/// already loaded into this process so two Xcode versions are never mixed.
static int32_t ensure_coresim_loaded(NSString *devDir, char *err_buf, size_t err_cap) {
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
    NSString *chosen = privateCand ?: sharedCand;
    int is_dev_private = (privateCand != nil) ? 1 : 0;

    pthread_mutex_lock(&g_fw_lock);
    if (g_loaded_fw_path[0] != '\0') {
        if ((g_loaded_fw_is_dev_private || is_dev_private) &&
            strcmp(g_loaded_fw_path, chosen.UTF8String) != 0) {
            pthread_mutex_unlock(&g_fw_lock);
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:
                    @"CoreSimulator already loaded from %s; refusing to mix with %@",
                    g_loaded_fw_path,
                    chosen]
            );
            return XCLOOM_CAP_ERR_UNSUPPORTED;
        }
        pthread_mutex_unlock(&g_fw_lock);
        return XCLOOM_CAP_OK;
    }

    void *h = dlopen(chosen.UTF8String, RTLD_NOW | RTLD_GLOBAL);
    if (!h && privateCand != nil) {
        chosen = sharedCand;
        is_dev_private = 0;
        h = dlopen(chosen.UTF8String, RTLD_NOW | RTLD_GLOBAL);
    }
    if (!h) {
        const char *dl = dlerror();
        pthread_mutex_unlock(&g_fw_lock);
        write_err(
            err_buf,
            err_cap,
            [NSString stringWithFormat:@"failed to load CoreSimulator.framework: %s",
                                       dl ? dl : "unknown error"]
        );
        return XCLOOM_CAP_ERR_FATAL;
    }
    snprintf(g_loaded_fw_path, sizeof(g_loaded_fw_path), "%s", chosen.UTF8String);
    g_loaded_fw_is_dev_private = is_dev_private;
    pthread_mutex_unlock(&g_fw_lock);
    return XCLOOM_CAP_OK;
}

static id lookup_default_device_set(NSString *devDir, char *err_buf, size_t err_cap) {
    Class ctxClass = NSClassFromString(@"SimServiceContext");
    if (!ctxClass ||
        ![ctxClass respondsToSelector:@selector(sharedServiceContextForDeveloperDir:error:)]) {
        write_err(err_buf, err_cap, @"SimServiceContext unavailable");
        return nil;
    }
    NSError *err = nil;
    id ctx = [(id)ctxClass sharedServiceContextForDeveloperDir:devDir error:&err];
    if (!ctx || ![ctx respondsToSelector:@selector(defaultDeviceSetWithError:)]) {
        write_err(
            err_buf,
            err_cap,
            [NSString stringWithFormat:@"SimServiceContext init failed: %@",
                                       err.localizedDescription ?: @"unknown error"]
        );
        return nil;
    }
    id devSet = [ctx defaultDeviceSetWithError:&err];
    if (!devSet) {
        write_err(
            err_buf,
            err_cap,
            [NSString stringWithFormat:@"defaultDeviceSetWithError failed: %@",
                                       err.localizedDescription ?: @"unknown error"]
        );
        return nil;
    }
    return devSet;
}

static BOOL device_is_booted(id dev) {
    if (!dev || ![dev respondsToSelector:@selector(stateString)]) {
        return NO;
    }
    NSString *st = [dev stateString];
    return [st isKindOfClass:[NSString class]] &&
           [st caseInsensitiveCompare:@"Booted"] == NSOrderedSame;
}

static NSString *device_state_label(id dev) {
    if (!dev || ![dev respondsToSelector:@selector(stateString)]) {
        return @"Unknown";
    }
    NSString *st = [dev stateString];
    return ([st isKindOfClass:[NSString class]] && st.length > 0) ? st : @"Unknown";
}

/// Build a stable per-boot identity token from a live booted `SimDevice`.
/// Uses only stable CoreSimulator per-boot properties (`bootSessionUUID`, `bootGeneration`,
/// `bootStartedAt`, and `lastBootedAt` — the active per-boot timestamp on Xcode 27.x).
/// Returns `nil` when none of those properties are populated so callers distinguish
/// `Unavailable` from a real token instead of synthesizing a constant string.
static NSString *device_boot_token(id dev) {
    if (!dev) {
        return nil;
    }
    NSMutableArray<NSString *> *parts = [NSMutableArray arrayWithCapacity:4];
    if ([dev respondsToSelector:@selector(bootSessionUUID)]) {
        id bs = [dev bootSessionUUID];
        if ([bs isKindOfClass:[NSUUID class]]) {
            NSString *s = [(NSUUID *)bs UUIDString];
            if (s.length > 0) {
                [parts addObject:[NSString stringWithFormat:@"bs=%@", s]];
            }
        }
    }
    if ([dev respondsToSelector:@selector(bootGeneration)]) {
        uint64_t gen = [dev bootGeneration];
        if (gen > 0) {
            [parts addObject:[NSString stringWithFormat:@"gen=%llu", (unsigned long long)gen]];
        }
    }
    if ([dev respondsToSelector:@selector(bootStartedAt)]) {
        id started = [dev bootStartedAt];
        if ([started isKindOfClass:[NSDate class]]) {
            double secs = [(NSDate *)started timeIntervalSince1970];
            if (secs > 0.0) {
                long long us = (long long)(secs * 1000000.0);
                [parts addObject:[NSString stringWithFormat:@"at=%lld", us]];
            }
        }
    }
    if (parts.count == 0 && [dev respondsToSelector:@selector(lastBootedAt)]) {
        id last = [dev lastBootedAt];
        if ([last isKindOfClass:[NSDate class]]) {
            double secs = [(NSDate *)last timeIntervalSince1970];
            if (secs > 0.0) {
                long long us = (long long)(secs * 1000000.0);
                [parts addObject:[NSString stringWithFormat:@"lb=%lld", us]];
            }
        }
    }
    if (parts.count == 0) {
        return nil;
    }
    return [parts componentsJoinedByString:@";"];
}

static NSString *safe_description(id obj) {
    if (!obj) {
        return @"";
    }
    NSString *desc = [obj description];
    return [desc isKindOfClass:[NSString class]] ? desc : @"";
}

/// Resolve a canonical UUID or `"booted"` (strictly requiring exactly one booted simulator) into
/// `out_udid`. Never returns `"booted"` so the caller's cache is strictly keyed by real UDID.
int32_t xcloom_sim_capture_resolve_udid(
    const char *udid_or_booted,
    const char *dev_dir_cstr,
    char *out_udid,
    size_t out_udid_cap,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        @try {
            if (!udid_or_booted || udid_or_booted[0] == '\0' || !out_udid || out_udid_cap < 37) {
                write_err(err_buf, err_cap, @"invalid UDID resolution arguments");
                return XCLOOM_CAP_ERR_FATAL;
            }
            NSString *devDir = (dev_dir_cstr && dev_dir_cstr[0] != '\0')
                ? [NSString stringWithUTF8String:dev_dir_cstr]
                : @"/Applications/Xcode.app/Contents/Developer";
            int32_t fw_rc = ensure_coresim_loaded(devDir, err_buf, err_cap);
            if (fw_rc != XCLOOM_CAP_OK) {
                return fw_rc;
            }
            NSString *query = [[NSString stringWithUTF8String:udid_or_booted]
                stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
            NSUUID *parsed = [[NSUUID alloc] initWithUUIDString:query];
            if (parsed) {
                snprintf(out_udid, out_udid_cap, "%s", parsed.UUIDString.UTF8String);
                return XCLOOM_CAP_OK;
            }
            if ([query caseInsensitiveCompare:@"booted"] != NSOrderedSame) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"native capture requires UUID or 'booted' (got '%@')", query]
                );
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }

            id devSet = lookup_default_device_set(devDir, err_buf, err_cap);
            if (!devSet || ![devSet respondsToSelector:@selector(devices)]) {
                write_err(err_buf, err_cap, @"SimDeviceSet.devices unavailable");
                return XCLOOM_CAP_ERR_FATAL;
            }
            NSArray *rawDevices = [devSet devices];
            NSArray *devices = [rawDevices isKindOfClass:[NSArray class]] ? [rawDevices copy] : @[];
            NSString *foundUdid = nil;
            NSUInteger bootedCount = 0;
            for (id dev in devices) {
                if (!device_is_booted(dev)) {
                    continue;
                }
                if (![dev respondsToSelector:@selector(UDID)]) {
                    continue;
                }
                NSUUID *u = [dev UDID];
                if (![u isKindOfClass:[NSUUID class]]) {
                    continue;
                }
                bootedCount += 1;
                if (bootedCount == 1) {
                    foundUdid = u.UUIDString;
                }
            }
            if (bootedCount == 0) {
                write_err(err_buf, err_cap, @"no booted simulator found in CoreSimulator");
                return XCLOOM_CAP_ERR_STALE;
            }
            if (bootedCount > 1) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:
                        @"%lu simulators booted; explicit UDID required instead of 'booted'",
                        (unsigned long)bootedCount]
                );
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }
            snprintf(out_udid, out_udid_cap, "%s", foundUdid.UTF8String);
            return XCLOOM_CAP_OK;
        } @catch (NSException *ex) {
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"CoreSimulator exception resolving UDID: %@ (%@)",
                                           ex.name ?: @"NSException",
                                           ex.reason ?: @"no reason"]
            );
            return XCLOOM_CAP_ERR_FATAL;
        }
    }
}

/// Open and retain a warm `(device, io, port, descriptor)` handle for a canonical booted UDID
/// and optional display selector (`primary`, `primary-1`, or NULL for default primary).
int32_t xcloom_sim_capture_open(
    const char *canonical_udid_cstr,
    const char *display_opt_cstr,
    const char *dev_dir_cstr,
    void **out_handle,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        @try {
            if (!canonical_udid_cstr || !out_handle) {
                write_err(err_buf, err_cap, @"invalid open arguments");
                return XCLOOM_CAP_ERR_FATAL;
            }
            *out_handle = NULL;
            NSString *devDir = (dev_dir_cstr && dev_dir_cstr[0] != '\0')
                ? [NSString stringWithUTF8String:dev_dir_cstr]
                : @"/Applications/Xcode.app/Contents/Developer";
            int32_t fw_rc = ensure_coresim_loaded(devDir, err_buf, err_cap);
            if (fw_rc != XCLOOM_CAP_OK) {
                return fw_rc;
            }

            NSString *udidStr = [NSString stringWithUTF8String:canonical_udid_cstr];
            NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:udidStr];
            if (!uuid) {
                write_err(err_buf, err_cap, @"invalid canonical simulator UUID");
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }

            id devSet = lookup_default_device_set(devDir, err_buf, err_cap);
            if (!devSet || ![devSet respondsToSelector:@selector(devicesByUDID)]) {
                write_err(err_buf, err_cap, @"SimDeviceSet.devicesByUDID unavailable");
                return XCLOOM_CAP_ERR_FATAL;
            }
            NSDictionary *rawMap = [devSet devicesByUDID];
            NSDictionary *byUdid = [rawMap isKindOfClass:[NSDictionary class]] ? [rawMap copy] : @{};
            id device = byUdid[uuid];
            if (!device) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"simulator %@ not found in default device set", udidStr]
                );
                return XCLOOM_CAP_ERR_STALE;
            }
            if (!device_is_booted(device)) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"simulator %@ is not Booted", udidStr]
                );
                return XCLOOM_CAP_ERR_STALE;
            }
            if (![device respondsToSelector:@selector(io)]) {
                write_err(err_buf, err_cap, @"SimDevice does not expose -io");
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }
            id io = [device io];
            if (!io || ![io respondsToSelector:@selector(ioPorts)]) {
                write_err(err_buf, err_cap, @"SimDevice.io unavailable");
                return XCLOOM_CAP_ERR_STALE;
            }
            if ([io respondsToSelector:@selector(updateIOPorts)]) {
                [io updateIOPorts];
            }
            NSArray *rawPorts = [io ioPorts];
            NSArray *ports = [rawPorts isKindOfClass:[NSArray class]] ? [rawPorts copy] : @[];

            NSString *wantDisp = (display_opt_cstr && display_opt_cstr[0] != '\0')
                ? [[NSString stringWithUTF8String:display_opt_cstr]
                      stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]]
                : nil;
            if (wantDisp.length == 0) {
                wantDisp = nil;
            }

            id chosenPort = nil;
            id chosenDesc = nil;
            NSString *chosenUUID = nil;
            BOOL chosenPowered = NO;
            BOOL chosenHasSurface = NO;
            NSUInteger defaultActiveCount = 0;

            for (id port in ports) {
                if (![port respondsToSelector:@selector(portIdentifier)] ||
                    ![port respondsToSelector:@selector(descriptor)]) {
                    continue;
                }
                NSString *pid = safe_description([port portIdentifier]);
                if (![pid isEqualToString:@"com.apple.framebuffer.display"]) {
                    continue;
                }
                id desc = [port descriptor];
                if (!desc ||
                    ![desc respondsToSelector:@selector(framebufferSurface)] ||
                    ![desc respondsToSelector:@selector(screenProperties)]) {
                    continue;
                }
                id sp = [desc screenProperties];
                if (!sp) {
                    continue;
                }
                NSString *devName = [sp respondsToSelector:@selector(deviceName)]
                    ? safe_description([sp deviceName])
                    : @"";
                NSString *name = [sp respondsToSelector:@selector(name)]
                    ? safe_description([sp name])
                    : @"";
                NSString *pUuid = [port respondsToSelector:@selector(uuid)]
                    ? safe_description([port uuid])
                    : @"";
                BOOL powered = [sp respondsToSelector:@selector(powerState)]
                    ? ([sp powerState] != 0)
                    : NO;
                BOOL hasSurface = ([desc framebufferSurface] != nil);

                if (wantDisp != nil) {
                    BOOL matched = ([devName caseInsensitiveCompare:wantDisp] == NSOrderedSame) ||
                                   ([name caseInsensitiveCompare:wantDisp] == NSOrderedSame) ||
                                   ([pUuid caseInsensitiveCompare:wantDisp] == NSOrderedSame);
                    if (!matched) {
                        continue;
                    }
                    BOOL better = (!chosenPort) ||
                                  (powered && !chosenPowered) ||
                                  (powered == chosenPowered && hasSurface && !chosenHasSurface);
                    if (better) {
                        chosenPort = port;
                        chosenDesc = desc;
                        chosenUUID = pUuid;
                        chosenPowered = powered;
                        chosenHasSurface = hasSurface;
                    }
                } else {
                    if (powered && hasSurface &&
                        [devName caseInsensitiveCompare:@"primary"] == NSOrderedSame) {
                        chosenPort = port;
                        chosenDesc = desc;
                        chosenUUID = pUuid;
                        chosenPowered = YES;
                        chosenHasSurface = YES;
                        defaultActiveCount = 1;
                        break;
                    }
                    if (powered && hasSurface) {
                        defaultActiveCount += 1;
                        if (defaultActiveCount == 1) {
                            chosenPort = port;
                            chosenDesc = desc;
                            chosenUUID = pUuid;
                            chosenPowered = YES;
                            chosenHasSurface = YES;
                        }
                    }
                }
            }

            if (wantDisp == nil && defaultActiveCount > 1 && !chosenPort) {
                write_err(err_buf, err_cap, @"ambiguous default simulator display");
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }
            if (wantDisp == nil && defaultActiveCount > 1) {
                // Only reached if no powered `primary` matched and multiple displays are active.
                id sp = [chosenDesc screenProperties];
                NSString *devName = [sp respondsToSelector:@selector(deviceName)]
                    ? safe_description([sp deviceName])
                    : @"";
                if ([devName caseInsensitiveCompare:@"primary"] != NSOrderedSame) {
                    write_err(err_buf, err_cap, @"multiple active displays without primary");
                    return XCLOOM_CAP_ERR_UNSUPPORTED;
                }
            }
            if (!chosenPort || !chosenDesc) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"display '%@' not found in CoreSimulator ioPorts",
                                               wantDisp ?: @"primary"]
                );
                return XCLOOM_CAP_ERR_STALE;
            }
            if (!chosenHasSurface) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"display '%@' has no active framebufferSurface",
                                               wantDisp ?: @"primary"]
                );
                return XCLOOM_CAP_ERR_STALE;
            }

            id sp = [chosenDesc screenProperties];
            if (sp && [sp respondsToSelector:@selector(uiOrientation)]) {
                uint32_t orient = [sp uiOrientation];
                if (orient != 0 && orient != 1) {
                    write_err(
                        err_buf,
                        err_cap,
                        [NSString stringWithFormat:
                            @"non-upright simulator uiOrientation=%u; falling back to simctl",
                            orient]
                    );
                    return XCLOOM_CAP_ERR_UNSUPPORTED;
                }
            }

            XCLoomSimCaptureHolder *holder = [[XCLoomSimCaptureHolder alloc] init];
            holder.device = device;
            holder.io = io;
            holder.port = chosenPort;
            holder.descriptor = chosenDesc;
            holder.portUUID = chosenUUID ?: @"";
            holder.bootToken = device_boot_token(device) ?: @"";
            *out_handle = (void *)CFBridgingRetain(holder);
            return XCLOOM_CAP_OK;
        } @catch (NSException *ex) {
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"CoreSimulator exception opening display: %@ (%@)",
                                           ex.name ?: @"NSException",
                                           ex.reason ?: @"no reason"]
            );
            return XCLOOM_CAP_ERR_FATAL;
        }
    }
}

static BOOL cached_port_still_live(XCLoomSimCaptureHolder *holder) {
    if (!holder.io || ![holder.io respondsToSelector:@selector(ioPorts)]) {
        return NO;
    }
    NSArray *rawPorts = [holder.io ioPorts];
    if (![rawPorts isKindOfClass:[NSArray class]]) {
        return NO;
    }
    NSArray *ports = [rawPorts copy];
    NSString *wantUUID = holder.portUUID;
    for (id p in ports) {
        if (p == holder.port) {
            return YES;
        }
        if (wantUUID.length > 0 && [p respondsToSelector:@selector(uuid)]) {
            if ([safe_description([p uuid]) caseInsensitiveCompare:wantUUID] == NSOrderedSame) {
                return YES;
            }
        }
    }
    return NO;
}

static BOOL iosurface_is_srgb(IOSurfaceRef surface) {
    CFTypeRef csProp = IOSurfaceCopyValue(surface, kIOSurfaceColorSpace);
    if (!csProp) {
        // Untyped surface: treat as standard sRGB.
        return YES;
    }
    BOOL isSrgb = NO;
    CGColorSpaceRef cs = CGColorSpaceCreateWithPropertyList(csProp);
    if (cs) {
        CFStringRef name = CGColorSpaceGetName(cs);
        if (name && CFEqual(name, kCGColorSpaceSRGB)) {
            isSrgb = YES;
        }
        CFRelease(cs);
    } else if (CFGetTypeID(csProp) == CFStringGetTypeID()) {
        isSrgb = CFEqual((CFStringRef)csProp, kCGColorSpaceSRGB) ? YES : NO;
    }
    CFRelease(csProp);
    return isSrgb;
}

/// Read the current raw framebuffer pixels from a warm `XCLoomSimCaptureHolder`.
/// Immediately `CFRetain`s the nonatomic `IOSurfaceRef` before locking and guarantees
/// `IOSurfaceUnlock` runs strictly before `CFRelease` on every exit path.
int32_t xcloom_sim_capture_read_frame(
    void *raw_handle,
    int32_t require_srgb,
    XCLoomSimRawFrame *out_frame,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        if (!raw_handle || !out_frame) {
            write_err(err_buf, err_cap, @"invalid read_frame arguments");
            return XCLOOM_CAP_ERR_FATAL;
        }
        memset(out_frame, 0, sizeof(*out_frame));

        IOSurfaceRef retainedSurface = NULL;
        BOOL surfaceLocked = NO;

        @try {
            XCLoomSimCaptureHolder *holder = (__bridge XCLoomSimCaptureHolder *)raw_handle;
            if (!device_is_booted(holder.device)) {
                write_err(err_buf, err_cap, @"cached simulator is no longer Booted");
                return XCLOOM_CAP_ERR_STALE;
            }
            if (holder.bootToken.length > 0) {
                NSString *curToken = device_boot_token(holder.device);
                if (!curToken || ![curToken isEqualToString:holder.bootToken]) {
                    write_err(err_buf, err_cap, @"cached simulator boot generation changed");
                    return XCLOOM_CAP_ERR_STALE;
                }
            }
            if (!cached_port_still_live(holder)) {
                write_err(err_buf, err_cap, @"cached display port no longer present in ioPorts");
                return XCLOOM_CAP_ERR_STALE;
            }
            if (!holder.descriptor ||
                ![holder.descriptor respondsToSelector:@selector(screenProperties)] ||
                ![holder.descriptor respondsToSelector:@selector(framebufferSurface)]) {
                write_err(err_buf, err_cap, @"display descriptor missing required selectors");
                return XCLOOM_CAP_ERR_STALE;
            }

            id sp = [holder.descriptor screenProperties];
            if (!sp) {
                write_err(err_buf, err_cap, @"display screenProperties returned nil");
                return XCLOOM_CAP_ERR_STALE;
            }
            if ([sp respondsToSelector:@selector(powerState)] && [sp powerState] == 0) {
                write_err(err_buf, err_cap, @"display is currently powered off");
                return XCLOOM_CAP_ERR_STALE;
            }
            if ([sp respondsToSelector:@selector(uiOrientation)]) {
                uint32_t orient = [sp uiOrientation];
                if (orient != 0 && orient != 1) {
                    write_err(
                        err_buf,
                        err_cap,
                        [NSString stringWithFormat:
                            @"non-upright simulator uiOrientation=%u; falling back to simctl",
                            orient]
                    );
                    return XCLOOM_CAP_ERR_UNSUPPORTED;
                }
            }

            id surfObj = [holder.descriptor framebufferSurface];
            if (!surfObj) {
                write_err(err_buf, err_cap, @"display framebufferSurface returned nil");
                return XCLOOM_CAP_ERR_STALE;
            }
            retainedSurface = (__bridge IOSurfaceRef)surfObj;
            CFRetain(retainedSurface);

            if (require_srgb != 0 && !iosurface_is_srgb(retainedSurface)) {
                write_err(
                    err_buf,
                    err_cap,
                    @"IOSurface uses non-sRGB colorspace; falling back to simctl"
                );
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }

            kern_return_t lockRc =
                IOSurfaceLock(retainedSurface, kIOSurfaceLockReadOnly, NULL);
            if (lockRc != KERN_SUCCESS) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"IOSurfaceLock failed with kern_return=%d", lockRc]
                );
                return XCLOOM_CAP_ERR_STALE;
            }
            surfaceLocked = YES;

            size_t planeCount = IOSurfaceGetPlaneCount(retainedSurface);
            if (planeCount > 1) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"multi-planar IOSurface (%zu planes) unsupported",
                                               planeCount]
                );
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }
            size_t bpe = IOSurfaceGetBytesPerElement(retainedSurface);
            if (bpe != 4) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"IOSurface bytesPerElement=%zu (expected 4)", bpe]
                );
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }
            size_t width = IOSurfaceGetWidth(retainedSurface);
            size_t height = IOSurfaceGetHeight(retainedSurface);
            size_t bpr = IOSurfaceGetBytesPerRow(retainedSurface);
            size_t allocSize = IOSurfaceGetAllocSize(retainedSurface);
            uint32_t pixFmt = IOSurfaceGetPixelFormat(retainedSurface);
            if (width == 0 || height == 0 ||
                width > XCLOOM_MAX_SURFACE_DIM || height > XCLOOM_MAX_SURFACE_DIM) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"invalid IOSurface dimensions %zux%zu", width, height]
                );
                return XCLOOM_CAP_ERR_STALE;
            }
            if (bpr < width * 4 || height > SIZE_MAX / bpr) {
                write_err(err_buf, err_cap, @"IOSurface row stride overflow or too small");
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }
            size_t needed = height * bpr;
            if (allocSize < needed) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"IOSurface allocSize %zu < needed %zu",
                                               allocSize,
                                               needed]
                );
                return XCLOOM_CAP_ERR_STALE;
            }
            const void *base = IOSurfaceGetBaseAddress(retainedSurface);
            if (!base) {
                write_err(err_buf, err_cap, @"IOSurfaceGetBaseAddress returned NULL");
                return XCLOOM_CAP_ERR_STALE;
            }

            uint8_t *copyBuf = (uint8_t *)malloc(needed);
            if (!copyBuf) {
                write_err(err_buf, err_cap, @"malloc failed for IOSurface copy");
                return XCLOOM_CAP_ERR_FATAL;
            }
            memcpy(copyBuf, base, needed);

            out_frame->pixels = copyBuf;
            out_frame->len = needed;
            out_frame->width = (uint32_t)width;
            out_frame->height = (uint32_t)height;
            out_frame->bytes_per_row = bpr;
            out_frame->pixel_format = pixFmt;
            return XCLOOM_CAP_OK;
        } @catch (NSException *ex) {
            if (out_frame->pixels) {
                free(out_frame->pixels);
                memset(out_frame, 0, sizeof(*out_frame));
            }
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"CoreSimulator exception reading frame: %@ (%@)",
                                           ex.name ?: @"NSException",
                                           ex.reason ?: @"no reason"]
            );
            return XCLOOM_CAP_ERR_FATAL;
        } @finally {
            // CRITICAL: ALWAYS unlock BEFORE releasing the retained IOSurfaceRef.
            if (surfaceLocked && retainedSurface) {
                IOSurfaceUnlock(retainedSurface, kIOSurfaceLockReadOnly, NULL);
            }
            if (retainedSurface) {
                CFRelease(retainedSurface);
            }
        }
    }
}

void xcloom_sim_capture_close(void *raw_handle) {
    @autoreleasepool {
        if (raw_handle) {
            (void)CFBridgingRelease(raw_handle);
        }
    }
}

void xcloom_sim_capture_free_buffer(uint8_t *ptr) {
    if (ptr) {
        free(ptr);
    }
}

/// Query a simulator's live boot generation token via CoreSimulator (`< 1ms`, zero subprocesses).
/// Returns `XCLOOM_CAP_OK` only when the simulator exists and its live `stateString` is `Booted`.
/// Returns `XCLOOM_CAP_ERR_STALE` when the simulator is Shutdown/Booting/missing so callers can
/// immediately evict stale sessions, HID handles, and caches.
int32_t xcloom_sim_query_boot_token(
    const char *canonical_udid_cstr,
    const char *dev_dir_cstr,
    char *out_token,
    size_t out_token_cap,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        @try {
            if (!canonical_udid_cstr || canonical_udid_cstr[0] == '\0' || !out_token ||
                out_token_cap < 8) {
                write_err(err_buf, err_cap, @"invalid boot token query arguments");
                return XCLOOM_CAP_ERR_FATAL;
            }
            out_token[0] = '\0';
            NSString *devDir = (dev_dir_cstr && dev_dir_cstr[0] != '\0')
                ? [NSString stringWithUTF8String:dev_dir_cstr]
                : @"/Applications/Xcode.app/Contents/Developer";
            int32_t fw_rc = ensure_coresim_loaded(devDir, err_buf, err_cap);
            if (fw_rc != XCLOOM_CAP_OK) {
                return fw_rc;
            }

            NSString *udidStr = [NSString stringWithUTF8String:canonical_udid_cstr];
            NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:udidStr];
            if (!uuid) {
                write_err(err_buf, err_cap, @"invalid canonical simulator UUID");
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }

            id devSet = lookup_default_device_set(devDir, err_buf, err_cap);
            if (!devSet || ![devSet respondsToSelector:@selector(devicesByUDID)]) {
                write_err(err_buf, err_cap, @"SimDeviceSet.devicesByUDID unavailable");
                return XCLOOM_CAP_ERR_FATAL;
            }
            NSDictionary *rawMap = [devSet devicesByUDID];
            NSDictionary *byUdid =
                [rawMap isKindOfClass:[NSDictionary class]] ? [rawMap copy] : @{};
            id device = byUdid[uuid];
            if (!device) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"simulator %@ not found in default device set",
                                               udidStr]
                );
                return XCLOOM_CAP_ERR_STALE;
            }
            if (!device_is_booted(device)) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:@"simulator %@ is %@ (not Booted)",
                                               udidStr,
                                               device_state_label(device)]
                );
                return XCLOOM_CAP_ERR_STALE;
            }
            NSString *token = device_boot_token(device);
            if (token.length == 0) {
                write_err(
                    err_buf,
                    err_cap,
                    [NSString stringWithFormat:
                        @"CoreSimulator exposed no per-boot identity token for %@",
                        udidStr]
                );
                return XCLOOM_CAP_ERR_UNSUPPORTED;
            }
            snprintf(out_token, out_token_cap, "%s", token.UTF8String);
            return XCLOOM_CAP_OK;
        } @catch (NSException *ex) {
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"CoreSimulator exception querying boot token: %@ (%@)",
                                           ex.name ?: @"NSException",
                                           ex.reason ?: @"no reason"]
            );
            return XCLOOM_CAP_ERR_FATAL;
        }
    }
}

/// Attach an ARC-managed XPC error-tracking event handler to `raw_conn` before resuming it.
/// Returns an owned watcher handle released via `xcloom_xpc_watcher_release`, or `NULL` on error.
void *xcloom_xpc_attach_error_watcher(void *raw_conn) {
    if (!raw_conn) {
        return NULL;
    }
    @autoreleasepool {
        @try {
            XCLoomXpcConnWatcher *watcher = [[XCLoomXpcConnWatcher alloc] init];
            if (!watcher) {
                return NULL;
            }
            atomic_init(&watcher->invalidated, 0);
            xpc_connection_t conn = (__bridge xpc_connection_t)raw_conn;
            xpc_connection_set_event_handler(conn, ^(xpc_object_t event) {
                if (event && xpc_get_type(event) == XPC_TYPE_ERROR) {
                    atomic_store_explicit(&watcher->invalidated, 1, memory_order_release);
                }
            });
            return (void *)CFBridgingRetain(watcher);
        } @catch (NSException *ex) {
            (void)ex;
            return NULL;
        }
    }
}

/// Returns `1` once libxpc has delivered `XPC_TYPE_ERROR` (`CONNECTION_INVALID` /
/// `CONNECTION_INTERRUPTED`) on the watched connection, else `0`.
int32_t xcloom_xpc_watcher_is_invalidated(void *raw_watcher) {
    if (!raw_watcher) {
        return 0;
    }
    XCLoomXpcConnWatcher *watcher = (__bridge XCLoomXpcConnWatcher *)raw_watcher;
    return atomic_load_explicit(&watcher->invalidated, memory_order_acquire) != 0 ? 1 : 0;
}

/// Release a watcher handle previously returned by `xcloom_xpc_attach_error_watcher`.
void xcloom_xpc_watcher_release(void *raw_watcher) {
    if (raw_watcher) {
        @autoreleasepool {
            (void)CFBridgingRelease(raw_watcher);
        }
    }
}
