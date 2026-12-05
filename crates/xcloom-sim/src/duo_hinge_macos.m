#import <Foundation/Foundation.h>
#import <IOKit/IOCFSerialize.h>
#import <dlfcn.h>
#import <mach/mach.h>
#import <stdio.h>
#import <string.h>
#import <unistd.h>
#import <xpc/xpc.h>

typedef xpc_endpoint_t (*xpc_endpoint_create_mach_port_4sim_fn)(mach_port_t port);
typedef void (*xpc_connection_enable_sim2host_4sim_fn)(xpc_connection_t conn);

@protocol XCLoomSimServiceContext <NSObject>
+ (instancetype)sharedServiceContextForDeveloperDir:(NSString *)devDir error:(NSError **)err;
- (id)defaultDeviceSetWithError:(NSError **)err;
@end

@protocol XCLoomSimDeviceSet <NSObject>
- (NSDictionary<NSUUID *, id> *)devicesByUDID;
@end

@protocol XCLoomSimDevice <NSObject>
- (mach_port_t)lookup:(NSString *)serviceName error:(NSError **)err;
@end

static void write_err(char *err_buf, size_t err_cap, NSString *msg) {
    if (!err_buf || err_cap == 0) {
        return;
    }
    const char *utf8 = msg ? msg.UTF8String : "unknown CoreSimulator hinge error";
    snprintf(err_buf, err_cap, "%s", utf8 ? utf8 : "unknown CoreSimulator hinge error");
}

static int send_hinge_sample(xpc_connection_t conn, const char *svc, double angle_deg) {
    NSDictionary *dict = @{
        @"provider": @"com.apple.Virtualization.VirtualMachines",
        @"source": @"hinge-slider-control",
        @"type": @"range",
        @"value": @(angle_deg),
    };
    CFDataRef ser = IOCFSerialize((__bridge CFTypeRef)dict, kIOCFSerializeToBinary);
    if (!ser) {
        return -1;
    }
    xpc_object_t payload = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(payload, "usagePage", 0xFF61);
    xpc_dictionary_set_uint64(payload, "usage", 0x005B);
    xpc_dictionary_set_uint64(payload, "version", 0);
    xpc_dictionary_set_data(payload, "data", CFDataGetBytePtr(ser), (size_t)CFDataGetLength(ser));

    xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(msg, "featureIdentifier", svc);
    xpc_dictionary_set_string(msg, "messageType", "IndigoVendorDefinedEvent");
    xpc_dictionary_set_value(msg, "payload", payload);
    xpc_connection_send_message(conn, msg);
    CFRelease(ser);
    return 0;
}

/// Send a smooth vendor-defined HID hinge-angle sweep to a booted foldable iOS Simulator via
/// CoreSimulator's `com.apple.coredevice.feature.remote.hid.vendordefined` XPC endpoint (`dtuhidd`).
/// Returns 0 on success or a non-zero status with a diagnostic written to `err_buf`.
int xcloom_sim_send_duo_hinge_angle(
    const char *udid_cstr,
    const char *dev_dir_cstr,
    double start_angle_deg,
    double target_angle_deg,
    uint32_t settle_ms,
    char *err_buf,
    size_t err_cap
) {
    @autoreleasepool {
        if (!udid_cstr || udid_cstr[0] == '\0') {
            write_err(err_buf, err_cap, @"missing simulator UDID");
            return 2;
        }
        if (!(target_angle_deg >= 0.0 && target_angle_deg <= 180.0)) {
            write_err(err_buf, err_cap, @"hinge angle must be between 0.0 and 180.0 degrees");
            return 2;
        }

        void *cs_handle = dlopen(
            "/Library/Developer/PrivateFrameworks/CoreSimulator.framework/CoreSimulator",
            RTLD_NOW
        );
        if (!cs_handle) {
            const char *dl_err = dlerror();
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"failed to load CoreSimulator.framework: %s",
                                           dl_err ? dl_err : "unknown error"]
            );
            return 3;
        }

        xpc_endpoint_create_mach_port_4sim_fn create_ep_fn =
            (xpc_endpoint_create_mach_port_4sim_fn)dlsym(
                RTLD_DEFAULT,
                "xpc_endpoint_create_mach_port_4sim"
            );
        xpc_connection_enable_sim2host_4sim_fn enable_sim2host_fn =
            (xpc_connection_enable_sim2host_4sim_fn)dlsym(
                RTLD_DEFAULT,
                "xpc_connection_enable_sim2host_4sim"
            );
        if (!create_ep_fn || !enable_sim2host_fn) {
            write_err(
                err_buf,
                err_cap,
                @"host libxpc does not export CoreSimulator sim2host XPC symbols"
            );
            return 4;
        }

        NSString *udidStr = [NSString stringWithUTF8String:udid_cstr];
        NSUUID *uuid = [[NSUUID alloc] initWithUUIDString:udidStr];
        if (!uuid) {
            write_err(err_buf, err_cap, @"invalid simulator UUID string");
            return 2;
        }
        NSString *devDir = (dev_dir_cstr && dev_dir_cstr[0] != '\0')
            ? [NSString stringWithUTF8String:dev_dir_cstr]
            : @"/Applications/Xcode.app/Contents/Developer";

        Class ctxClass = NSClassFromString(@"SimServiceContext");
        if (!ctxClass) {
            write_err(err_buf, err_cap, @"SimServiceContext class unavailable in CoreSimulator");
            return 5;
        }

        NSError *err = nil;
        id ctx = [(id)ctxClass sharedServiceContextForDeveloperDir:devDir error:&err];
        if (!ctx) {
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"SimServiceContext init failed: %@",
                                           err.localizedDescription ?: @"unknown error"]
            );
            return 6;
        }
        id devSet = [ctx defaultDeviceSetWithError:&err];
        if (!devSet) {
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"defaultDeviceSetWithError failed: %@",
                                           err.localizedDescription ?: @"unknown error"]
            );
            return 7;
        }
        id device = [devSet devicesByUDID][uuid];
        if (!device) {
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"simulator %@ not found in default CoreSimulator set", udidStr]
            );
            return 8;
        }

        NSString *svcName = @"com.apple.coredevice.feature.remote.hid.vendordefined";
        mach_port_t port = [device lookup:svcName error:&err];
        if (port == MACH_PORT_NULL) {
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"lookup(%@) failed (is the simulator booted and running dtuhidd?): %@",
                                           svcName,
                                           err.localizedDescription ?: @"unknown error"]
            );
            return 9;
        }

        xpc_endpoint_t ep = create_ep_fn(port);
        if (!ep) {
            write_err(err_buf, err_cap, @"xpc_endpoint_create_mach_port_4sim returned NULL");
            return 10;
        }

        dispatch_queue_t q = dispatch_queue_create("dev.xcloom.sim.duo_hinge", DISPATCH_QUEUE_SERIAL);
        xpc_connection_t conn = xpc_connection_create_from_endpoint(ep);
        if (!conn) {
            write_err(err_buf, err_cap, @"xpc_connection_create_from_endpoint returned NULL");
            return 11;
        }
        enable_sim2host_fn(conn);
        xpc_connection_set_target_queue(conn, q);

        __block BOOL xpc_failed = NO;
        __block NSString *xpc_err_desc = nil;
        xpc_connection_set_event_handler(conn, ^(xpc_object_t ev) {
            if (xpc_get_type(ev) == XPC_TYPE_ERROR) {
                const char *d = xpc_dictionary_get_string(ev, XPC_ERROR_KEY_DESCRIPTION);
                if (d) {
                    xpc_err_desc = [NSString stringWithUTF8String:d];
                }
                xpc_failed = YES;
            }
        });
        xpc_connection_resume(conn);

        // Give dtuhidd a brief window on cold launch to register VirtualService avpCustom(0x500).
        usleep(250000);

        // When the caller knows the previous angle (`start_angle_deg >= 0`), sweep smoothly from
        // there. When unknown and folding to <= 15°, avoid teleporting up to 180° (which wakes the
        // inner display and can trigger a transient Cover->Inner->Cover WindowServer race if the
        // simulator is already folded): stay within the folded band (`12° -> 0°`) so an already
        // folded device stays calm while an externally unfolded device still folds cleanly to 0°.
        double start_angle = (start_angle_deg >= 0.0 && start_angle_deg <= 180.0)
            ? start_angle_deg
            : ((target_angle_deg <= 15.0) ? 12.0 : ((target_angle_deg < 90.0) ? 180.0 : 0.0));
        const int steps = 6;
        for (int i = 0; i <= steps; i++) {
            double a = start_angle + (target_angle_deg - start_angle) * ((double)i / (double)steps);
            if (send_hinge_sample(conn, svcName.UTF8String, a) != 0) {
                xpc_connection_cancel(conn);
                write_err(err_buf, err_cap, @"IOCFSerialize failed encoding hinge HID payload");
                return 12;
            }
            usleep(55000);
        }

        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        xpc_connection_send_barrier(conn, ^{
            dispatch_semaphore_signal(sem);
        });
        long wait_rc = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC));

        if (settle_ms > 0) {
            uint32_t clamped = settle_ms > 15000 ? 15000 : settle_ms;
            usleep(clamped * 1000);
        }

        BOOL failed_before_cancel = xpc_failed;
        NSString *err_before_cancel = xpc_err_desc;
        xpc_connection_cancel(conn);

        if (wait_rc != 0) {
            write_err(err_buf, err_cap, @"timed out waiting for dtuhidd XPC barrier");
            return 13;
        }
        if (failed_before_cancel) {
            write_err(
                err_buf,
                err_cap,
                [NSString stringWithFormat:@"dtuhidd XPC connection error: %@",
                                           err_before_cancel ?: @"connection invalidated"]
            );
            return 14;
        }
        return 0;
    }
}
