//! Embedded C11 and Objective-C runtime sources for libXCLoomVirtualPeripherals.

/// Public C header for `libXCLoomVirtualPeripherals.dylib`.
pub const XCLOOM_VIRTUAL_PERIPHERALS_H: &str = r#"#ifndef XCLOOM_VIRTUAL_PERIPHERALS_H
#define XCLOOM_VIRTUAL_PERIPHERALS_H

#include <stdint.h>

#ifdef __cplusplus
unsafe extern "C" {
#endif

typedef struct {
    double lat;
    double lon;
    double accuracy_m;
    int32_t signal_lost;
} XCLoomVirtualLocation;

enum {
    XCLOOM_SK_ACTIVE = 1,
    XCLOOM_SK_BILLING_RETRY = 2,
    XCLOOM_SK_EXPIRED = 3,
    XCLOOM_SK_REFUNDED = 4
};

int32_t xcloom_vp_read_pcm_i16(
    const char *vp_dir_override,
    int16_t *out_samples,
    uint32_t max_samples,
    uint32_t *out_sample_rate,
    uint16_t *out_channels
);

int32_t xcloom_vp_read_camera_rgba(
    const char *vp_dir_override,
    uint8_t *out_rgba,
    uint32_t max_bytes,
    uint32_t *out_width,
    uint32_t *out_height
);

int32_t xcloom_vp_get_location(
    const char *vp_dir_override,
    XCLoomVirtualLocation *out_location
);

int32_t xcloom_vp_get_storekit_entitlement(
    const char *vp_dir_override,
    const char *product_id,
    char *out_state_buf,
    uint32_t out_state_buf_len
);

const char *xcloom_vp_runtime_marker(void);

#ifdef __cplusplus
}
#endif

#endif /* XCLOOM_VIRTUAL_PERIPHERALS_H */
"#;

/// C11 source compiled into `libXCLoomVirtualPeripherals.dylib` for macOS / opt-in SDK C APIs.
///
/// Uses strictly ISO C11 / POSIX libc file I/O against `XCLOOM_VP_DIR` and links zero Apple
/// hardware audio/camera/location frameworks.
pub const XCLOOM_VIRTUAL_PERIPHERALS_C: &str = r#"#if !defined(__APPLE__) && defined(__unix__)
#define _POSIX_C_SOURCE 200809L
#endif

#include "xcloom_virtual_peripherals.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define XCLOOM_VP_MAX_PATH 4096
#define XCLOOM_VP_MAX_FILE_BYTES (64UL * 1024UL * 1024UL)

static const char XCLOOM_VP_RUNTIME_MARKER_STR[] =
    "XCLoomVirtualPeripherals:VirtualPeripherals:XCLOOM_VP_CONFIG_PATH:XCLOOM_VP_DIR";

const char *xcloom_vp_runtime_marker(void) {
    return XCLOOM_VP_RUNTIME_MARKER_STR;
}

static const char *resolve_vp_dir(const char *override_dir) {
    if (override_dir != NULL && override_dir[0] != '\0') {
        return override_dir;
    }
    const char *env_dir = getenv("XCLOOM_VP_DIR");
    if (env_dir == NULL || env_dir[0] == '\0') {
        return NULL;
    }
    return env_dir;
}

static int build_fixture_path(
    const char *vp_dir_override,
    const char *filename,
    char *out_path,
    size_t out_cap
) {
    const char *dir = resolve_vp_dir(vp_dir_override);
    if (dir == NULL) {
        return -1;
    }
    int written = snprintf(out_path, out_cap, "%s/%s", dir, filename);
    if (written < 0 || (size_t)written >= out_cap) {
        return -1;
    }
    return 0;
}

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8u));
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
        | ((uint32_t)p[1] << 8u)
        | ((uint32_t)p[2] << 16u)
        | ((uint32_t)p[3] << 24u);
}

static void strip_crlf(char *line) {
    size_t n = strlen(line);
    while (n > 0u && (line[n - 1u] == '\n' || line[n - 1u] == '\r')) {
        line[n - 1u] = '\0';
        n -= 1u;
    }
}

static int parse_double_strict(const char *text, double *out_val) {
    if (text == NULL || text[0] == '\0' || out_val == NULL) {
        return -1;
    }
    errno = 0;
    char *end = NULL;
    double v = strtod(text, &end);
    if (errno != 0 || end == text || *end != '\0' || !isfinite(v)) {
        return -1;
    }
    *out_val = v;
    return 0;
}

static int parse_signal_lost_strict(const char *text, int32_t *out_val) {
    if (text == NULL || text[0] == '\0' || out_val == NULL) {
        return -1;
    }
    errno = 0;
    char *end = NULL;
    long v = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' || (v != 0L && v != 1L)) {
        return -1;
    }
    *out_val = (int32_t)v;
    return 0;
}

static int read_regular_file_nofollow(
    const char *path,
    size_t max_bytes,
    uint8_t **out_buf,
    size_t *out_len
) {
    if (path == NULL || path[0] == '\0' || out_buf == NULL || out_len == NULL) {
        return -1;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return -2;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -2;
    }
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return -3;
    }
    size_t len = (size_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc(len + 1u);
    if (buf == NULL) {
        close(fd);
        return -2;
    }
    size_t got = 0u;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            free(buf);
            close(fd);
            return -2;
        }
        if (n == 0) {
            break;
        }
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';
    *out_buf = buf;
    *out_len = got;
    return 0;
}

static int parse_wav_pcm16_header(
    const uint8_t *buf,
    size_t len,
    uint32_t *out_sample_rate,
    uint16_t *out_channels,
    size_t *out_data_offset,
    uint32_t *out_total_samples
) {
    if (buf == NULL || len < 44u || len > XCLOOM_VP_MAX_FILE_BYTES) {
        return -3;
    }
    if (memcmp(buf, "RIFF", 4u) != 0 || memcmp(buf + 8u, "WAVE", 4u) != 0) {
        return -3;
    }

    int have_fmt = 0;
    int have_data = 0;
    uint16_t channels = 0u;
    uint32_t sample_rate = 0u;
    size_t data_offset = 0u;
    uint32_t data_size = 0u;

    size_t pos = 12u;
    while (pos + 8u <= len) {
        uint32_t chunk_size = read_u32_le(buf + pos + 4u);
        if ((size_t)chunk_size > len - (pos + 8u)) {
            return -3;
        }
        if (memcmp(buf + pos, "fmt ", 4u) == 0) {
            if (chunk_size < 16u) {
                return -3;
            }
            uint16_t audio_fmt = read_u16_le(buf + pos + 8u);
            uint16_t ch = read_u16_le(buf + pos + 10u);
            uint32_t sr = read_u32_le(buf + pos + 12u);
            uint32_t byte_rate = read_u32_le(buf + pos + 16u);
            uint16_t block_align = read_u16_le(buf + pos + 20u);
            uint16_t bps = read_u16_le(buf + pos + 22u);
            if (audio_fmt != 1u || (ch != 1u && ch != 2u) || sr == 0u || bps != 16u) {
                return -3;
            }
            if (block_align != (uint16_t)(ch * 2u)
                || (uint64_t)byte_rate != (uint64_t)sr * (uint64_t)block_align) {
                return -3;
            }
            channels = ch;
            sample_rate = sr;
            have_fmt = 1;
        } else if (memcmp(buf + pos, "data", 4u) == 0) {
            data_offset = pos + 8u;
            data_size = chunk_size;
            have_data = 1;
        }
        pos += 8u + (size_t)chunk_size;
        if ((chunk_size & 1u) != 0u && pos < len) {
            pos += 1u;
        }
    }

    if (!have_fmt || !have_data || (data_size % (uint32_t)(channels * 2u)) != 0u) {
        return -3;
    }

    uint32_t total_samples = data_size / 2u;
    if (total_samples > (uint32_t)INT32_MAX) {
        return -3;
    }

    *out_sample_rate = sample_rate;
    *out_channels = channels;
    *out_data_offset = data_offset;
    *out_total_samples = total_samples;
    return 0;
}

int32_t xcloom_vp_read_pcm_i16(
    const char *vp_dir_override,
    int16_t *out_samples,
    uint32_t max_samples,
    uint32_t *out_sample_rate,
    uint16_t *out_channels
) {
    char path[XCLOOM_VP_MAX_PATH];
    if (build_fixture_path(vp_dir_override, "audio.wav", path, sizeof(path)) != 0) {
        return -1;
    }

    uint8_t *buf = NULL;
    size_t len = 0u;
    int rrc = read_regular_file_nofollow(path, XCLOOM_VP_MAX_FILE_BYTES, &buf, &len);
    if (rrc != 0) {
        return (int32_t)rrc;
    }

    uint32_t sample_rate = 0u;
    uint16_t channels = 0u;
    size_t data_offset = 0u;
    uint32_t total_samples = 0u;
    int prc = parse_wav_pcm16_header(
        buf,
        len,
        &sample_rate,
        &channels,
        &data_offset,
        &total_samples
    );
    if (prc != 0) {
        free(buf);
        return (int32_t)prc;
    }

    if (out_sample_rate != NULL) {
        *out_sample_rate = sample_rate;
    }
    if (out_channels != NULL) {
        *out_channels = channels;
    }

    if (out_samples == NULL && max_samples == 0u) {
        free(buf);
        return (int32_t)total_samples;
    }
    if (out_samples == NULL) {
        free(buf);
        return -1;
    }

    uint32_t to_copy = total_samples < max_samples ? total_samples : max_samples;
    for (uint32_t i = 0u; i < to_copy; i++) {
        uint16_t u = read_u16_le(buf + data_offset + (size_t)i * 2u);
        int16_t sample = (u < 32768u) ? (int16_t)u : (int16_t)((int32_t)u - 65536);
        out_samples[i] = sample;
    }

    free(buf);
    return (int32_t)to_copy;
}

int32_t xcloom_vp_read_camera_rgba(
    const char *vp_dir_override,
    uint8_t *out_rgba,
    uint32_t max_bytes,
    uint32_t *out_width,
    uint32_t *out_height
) {
    char path[XCLOOM_VP_MAX_PATH];
    if (build_fixture_path(vp_dir_override, "camera.rgba", path, sizeof(path)) != 0) {
        return -1;
    }

    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return -2;
    }
    if (fseek(f, 0L, SEEK_END) != 0) {
        fclose(f);
        return -2;
    }
    long raw_size = ftell(f);
    if (raw_size < 16L || (unsigned long)raw_size > (16UL + XCLOOM_VP_MAX_FILE_BYTES)) {
        fclose(f);
        return -3;
    }
    if (fseek(f, 0L, SEEK_SET) != 0) {
        fclose(f);
        return -2;
    }

    uint8_t hdr[16];
    if (fread(hdr, 1u, 16u, f) != 16u) {
        fclose(f);
        return -2;
    }
    if (memcmp(hdr, "XLCM", 4u) != 0) {
        fclose(f);
        return -3;
    }
    uint32_t w = read_u32_le(hdr + 4u);
    uint32_t h = read_u32_le(hdr + 8u);
    uint32_t stride = read_u32_le(hdr + 12u);
    if (w == 0u || h == 0u) {
        fclose(f);
        return -3;
    }

    uint64_t expected_stride = (uint64_t)w * 4u;
    uint64_t total_bytes = expected_stride * (uint64_t)h;
    if ((uint64_t)stride != expected_stride
        || total_bytes > (uint64_t)XCLOOM_VP_MAX_FILE_BYTES
        || total_bytes > (uint64_t)INT32_MAX
        || (uint64_t)raw_size != 16u + total_bytes) {
        fclose(f);
        return -3;
    }

    if (out_width != NULL) {
        *out_width = w;
    }
    if (out_height != NULL) {
        *out_height = h;
    }

    if (out_rgba == NULL && max_bytes == 0u) {
        fclose(f);
        return (int32_t)total_bytes;
    }
    if (out_rgba == NULL) {
        fclose(f);
        return -1;
    }
    if ((uint64_t)max_bytes < total_bytes) {
        fclose(f);
        return -4;
    }

    if (fread(out_rgba, 1u, (size_t)total_bytes, f) != (size_t)total_bytes) {
        fclose(f);
        return -2;
    }
    fclose(f);
    return (int32_t)total_bytes;
}

int32_t xcloom_vp_get_location(
    const char *vp_dir_override,
    XCLoomVirtualLocation *out_location
) {
    if (out_location == NULL) {
        return -1;
    }
    char path[XCLOOM_VP_MAX_PATH];
    if (build_fixture_path(vp_dir_override, "location.txt", path, sizeof(path)) != 0) {
        return -1;
    }

    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return -2;
    }

    double lat = 0.0;
    double lon = 0.0;
    double accuracy_m = 0.0;
    int32_t signal_lost = 0;
    int got_lat = 0;
    int got_lon = 0;
    int got_acc = 0;
    int got_sig = 0;

    char line[512];
    while (fgets(line, (int)sizeof(line), f) != NULL) {
        strip_crlf(line);
        if (strncmp(line, "lat=", 4u) == 0) {
            if (parse_double_strict(line + 4u, &lat) != 0) {
                fclose(f);
                return -3;
            }
            got_lat = 1;
        } else if (strncmp(line, "lon=", 4u) == 0) {
            if (parse_double_strict(line + 4u, &lon) != 0) {
                fclose(f);
                return -3;
            }
            got_lon = 1;
        } else if (strncmp(line, "accuracy_m=", 11u) == 0) {
            if (parse_double_strict(line + 11u, &accuracy_m) != 0) {
                fclose(f);
                return -3;
            }
            got_acc = 1;
        } else if (strncmp(line, "signal_lost=", 12u) == 0) {
            if (parse_signal_lost_strict(line + 12u, &signal_lost) != 0) {
                fclose(f);
                return -3;
            }
            got_sig = 1;
        }
    }
    fclose(f);

    if (!got_lat || !got_lon || !got_acc || !got_sig) {
        return -3;
    }
    if (lat < -90.0 || lat > 90.0 || lon < -180.0 || lon > 180.0 || accuracy_m < 0.0) {
        return -3;
    }

    out_location->lat = lat;
    out_location->lon = lon;
    out_location->accuracy_m = accuracy_m;
    out_location->signal_lost = signal_lost;
    return 0;
}

static int32_t map_storekit_state_code(const char *state) {
    if (strcmp(state, "active") == 0) {
        return XCLOOM_SK_ACTIVE;
    }
    if (strcmp(state, "billing_retry") == 0) {
        return XCLOOM_SK_BILLING_RETRY;
    }
    if (strcmp(state, "expired") == 0) {
        return XCLOOM_SK_EXPIRED;
    }
    if (strcmp(state, "refunded") == 0) {
        return XCLOOM_SK_REFUNDED;
    }
    return -3;
}

int32_t xcloom_vp_get_storekit_entitlement(
    const char *vp_dir_override,
    const char *product_id,
    char *out_state_buf,
    uint32_t out_state_buf_len
) {
    char path[XCLOOM_VP_MAX_PATH];
    if (build_fixture_path(vp_dir_override, "storekit.txt", path, sizeof(path)) != 0) {
        return -1;
    }

    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return -2;
    }

    char default_state[64];
    char matched_state[64];
    default_state[0] = '\0';
    matched_state[0] = '\0';
    int have_default = 0;
    int have_matched = 0;

    char line[512];
    while (fgets(line, (int)sizeof(line), f) != NULL) {
        strip_crlf(line);
        if (strncmp(line, "state=", 6u) == 0) {
            const char *val = line + 6u;
            size_t vlen = strlen(val);
            if (vlen > 0u && vlen < sizeof(default_state)) {
                memcpy(default_state, val, vlen + 1u);
                have_default = 1;
            }
        } else if (product_id != NULL && product_id[0] != '\0'
                   && strncmp(line, "product:", 8u) == 0) {
            const char *eq = strchr(line + 8u, '=');
            if (eq != NULL) {
                size_t pid_len = (size_t)(eq - (line + 8u));
                if (strlen(product_id) == pid_len
                    && strncmp(line + 8u, product_id, pid_len) == 0) {
                    const char *val = eq + 1u;
                    size_t vlen = strlen(val);
                    if (vlen > 0u && vlen < sizeof(matched_state)) {
                        memcpy(matched_state, val, vlen + 1u);
                        have_matched = 1;
                    }
                }
            }
        }
    }
    fclose(f);

    const char *chosen = have_matched ? matched_state : (have_default ? default_state : NULL);
    if (chosen == NULL) {
        return -3;
    }
    int32_t code = map_storekit_state_code(chosen);
    if (code < 0) {
        return code;
    }

    if (out_state_buf != NULL) {
        size_t need = strlen(chosen) + 1u;
        if ((size_t)out_state_buf_len < need) {
            return -4;
        }
        memcpy(out_state_buf, chosen, need);
    }

    return code;
}
"#;

/// Standalone Objective-C runtime bridge compiled into `libXCLoomVirtualPeripherals.dylib` for
/// `iphonesimulator` (`-x objective-c -fobjc-arc -framework Foundation`).
///
/// Contains ZERO opt-in `xcloom_vp_*` C functions (100% zero app-code modification).
///
/// Swizzles `+[NSURLSessionConfiguration defaultSessionConfiguration]`,
/// `+[NSURLSessionConfiguration ephemeralSessionConfiguration]`, and `+[NSURLSession sharedSession]`
/// to prepend `XCLoomChaosURLProtocol` to `protocolClasses`.
///
/// `canInitWithTask:` / `canInitWithRequest:` returns `YES` **ONLY** for requests matching an
/// explicit terminal fault rule (`http-fault`, `blackhole`, `connection-drop`, or the dropped Nth
/// request in `deterministic-drop`, with optional `latency_ms` delay before delivering the fault),
/// and ALWAYS returns `NO` for non-matching requests, `ws://`/`wss://`, `NSURLSessionWebSocketTask`,
/// and `Upgrade: websocket` / `Sec-WebSocket-Key` requests. Non-matching traffic runs 100% natively
/// through iOS `URLSession` (preserving `HTTPCookieStorage.shared`, TLS `ServerTrust` pinning
/// challenges, `URLCache`, WebSockets, and `302` redirects to fault-matching URLs).
///
/// Uses `O_NOFOLLOW | O_NONBLOCK` + `NSJSONSerialization` for strict structured JSON config parsing
/// and appends real app-originated `vp_init` / `vp_net` JSONL events to `XCLOOM_VP_LOG`.
pub const XCLOOM_VIRTUAL_PERIPHERALS_IOS_SIMULATOR_OBJC: &str = r#"
#include <TargetConditionals.h>
#if defined(__APPLE__) && TARGET_OS_SIMULATOR
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <os/lock.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Development-only App Store Guideline 2.5.2 marker (caught even if dylib is renamed).
__attribute__((used, visibility("default")))
const char *XCLoomVirtualPeripheralsMarker(void) {
    return "XCLoomVirtualPeripherals";
}

static os_unfair_lock g_vp_log_lock = OS_UNFAIR_LOCK_INIT;
static NSString *g_vp_log_path = nil;

static BOOL g_chaos_enabled = NO;
static NSString *g_chaos_mode = nil;
static NSSet<NSString *> *g_exact_hosts = nil;
static NSArray<NSString *> *g_wildcard_suffixes = nil;
static NSString *g_path_prefix = @"/api/fault";
static NSInteger g_status_code = 502;
static NSString *g_fault_body = nil;
static uint64_t g_drop_every_nth = 2;
static uint64_t g_latency_ms = 0;
static _Atomic(uint64_t) g_match_seq = 0;

static os_unfair_lock g_det_lock = OS_UNFAIR_LOCK_INIT;
static NSMutableDictionary<NSNumber *, NSNumber *> *g_det_decisions = nil;

static BOOL g_chaos_session_swizzle_installed = NO;

static NSData *xcloom_read_regular_file_nofollow(const char *path, size_t max_bytes) {
    if (path == NULL || path[0] == '\0') {
        return nil;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) {
        return nil;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0
        || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        close(fd);
        return nil;
    }
    size_t sz = (size_t)st.st_size;
    NSMutableData *buf = [NSMutableData dataWithLength:sz];
    uint8_t *dst = (uint8_t *)buf.mutableBytes;
    size_t off = 0u;
    while (off < sz) {
        ssize_t n = read(fd, dst + off, sz - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return nil;
        }
        if (n == 0) {
            break;
        }
        off += (size_t)n;
    }
    close(fd);
    if (off != sz) {
        return nil;
    }
    return buf;
}

static void xcloom_append_jsonl_record(NSDictionary *record) {
    if (g_vp_log_path == nil || g_vp_log_path.length == 0 || record == nil) {
        return;
    }
    NSError *err = nil;
    NSData *jsonData = [NSJSONSerialization dataWithJSONObject:record options:0 error:&err];
    if (jsonData == nil || err != nil) {
        return;
    }
    NSMutableData *lineData = [NSMutableData dataWithData:jsonData];
    const uint8_t nl = '\n';
    [lineData appendBytes:&nl length:1];

    const char *cpath = g_vp_log_path.fileSystemRepresentation;
    os_unfair_lock_lock(&g_vp_log_lock);
    int fd = open(cpath, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0644);
    if (fd >= 0) {
        const uint8_t *bytes = (const uint8_t *)lineData.bytes;
        size_t total = (size_t)lineData.length;
        size_t written = 0u;
        while (written < total) {
            ssize_t n = write(fd, bytes + written, total - written);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            written += (size_t)n;
        }
        (void)fsync(fd);
        close(fd);
    }
    os_unfair_lock_unlock(&g_vp_log_lock);
}

static void xcloom_log_net_event(
    NSURL *url,
    NSString *action,
    NSNumber *statusCode,
    NSNumber *delayMs
) {
    NSString *urlStr = url.absoluteString ?: @"";
    NSString *scheme = url.scheme.lowercaseString ?: @"";
    NSString *host = url.host.lowercaseString ?: @"";
    NSString *path = url.path.length > 0 ? url.path : @"/";
    NSMutableDictionary *rec = [NSMutableDictionary dictionaryWithDictionary:@{
        @"event": @"vp_net",
        @"pid": @((long)getpid()),
        @"url": urlStr,
        @"scheme": scheme,
        @"host": host,
        @"path": path,
        @"action": action,
    }];
    if (statusCode != nil) {
        rec[@"status_code"] = statusCode;
    }
    if (delayMs != nil) {
        rec[@"delay_ms"] = delayMs;
    }
    xcloom_append_jsonl_record(rec);
}

static BOOL xcloom_is_websocket_request(NSURLRequest *request) {
    if (request == nil) {
        return NO;
    }
    NSString *scheme = request.URL.scheme.lowercaseString;
    if ([scheme isEqualToString:@"ws"] || [scheme isEqualToString:@"wss"]) {
        return YES;
    }
    NSDictionary<NSString *, NSString *> *headers = request.allHTTPHeaderFields;
    for (NSString *key in headers) {
        NSString *lowKey = key.lowercaseString;
        if ([lowKey isEqualToString:@"sec-websocket-key"]) {
            return YES;
        }
        if ([lowKey isEqualToString:@"upgrade"]) {
            NSString *val = headers[key].lowercaseString;
            if ([val containsString:@"websocket"]) {
                return YES;
            }
        }
    }
    return NO;
}

static BOOL xcloom_host_matches_rule(NSString *host) {
    if (host == nil || host.length == 0) {
        return NO;
    }
    if (g_exact_hosts != nil && [g_exact_hosts containsObject:host]) {
        return YES;
    }
    if (g_wildcard_suffixes != nil) {
        for (NSString *suffix in g_wildcard_suffixes) {
            if (host.length > suffix.length && [host hasSuffix:suffix]) {
                return YES;
            }
        }
    }
    return NO;
}

static BOOL xcloom_request_matches_fault_rule(NSURLRequest *request) {
    if (!g_chaos_enabled || request == nil || request.URL == nil) {
        return NO;
    }
    if (xcloom_is_websocket_request(request)) {
        return NO;
    }
    NSURL *url = request.URL;
    NSString *scheme = url.scheme.lowercaseString;
    if (!([scheme isEqualToString:@"http"] || [scheme isEqualToString:@"https"])) {
        return NO;
    }
    NSString *host = url.host.lowercaseString;
    if (!xcloom_host_matches_rule(host)) {
        return NO;
    }
    NSString *path = url.path.length > 0 ? url.path : @"/";
    if (g_path_prefix.length > 0 && ![path hasPrefix:g_path_prefix]) {
        return NO;
    }
    return YES;
}

static BOOL xcloom_deterministic_drop_for_task(NSURLSessionTask *task) {
    if (g_drop_every_nth == 0) {
        return NO;
    }
    NSNumber *key = @(task.taskIdentifier);
    os_unfair_lock_lock(&g_det_lock);
    if (g_det_decisions == nil) {
        g_det_decisions = [NSMutableDictionary dictionary];
    }
    NSNumber *cached = g_det_decisions[key];
    if (cached != nil) {
        BOOL decision = cached.boolValue;
        os_unfair_lock_unlock(&g_det_lock);
        return decision;
    }
    uint64_t seq = atomic_fetch_add(&g_match_seq, 1) + 1;
    BOOL shouldDrop = ((seq % g_drop_every_nth) == 0);
    if (g_det_decisions.count > 4096) {
        [g_det_decisions removeAllObjects];
    }
    g_det_decisions[key] = @(shouldDrop);
    os_unfair_lock_unlock(&g_det_lock);
    return shouldDrop;
}

@interface XCLoomChaosURLProtocol : NSURLProtocol
@end

@implementation XCLoomChaosURLProtocol {
    _Atomic(BOOL) _cancelled;
}

+ (BOOL)canInitWithTask:(NSURLSessionTask *)task {
    if (!g_chaos_enabled || task == nil) {
        return NO;
    }
    if ([task isKindOfClass:[NSURLSessionWebSocketTask class]]) {
        return NO;
    }
    NSURLRequest *req = task.currentRequest ?: task.originalRequest;
    if (!xcloom_request_matches_fault_rule(req)) {
        return NO;
    }
    if ([g_chaos_mode isEqualToString:@"deterministic-drop"]) {
        return xcloom_deterministic_drop_for_task(task);
    }
    return [g_chaos_mode isEqualToString:@"http-fault"]
        || [g_chaos_mode isEqualToString:@"blackhole"]
        || [g_chaos_mode isEqualToString:@"connection-drop"];
}

+ (BOOL)canInitWithRequest:(NSURLRequest *)request {
    if (!xcloom_request_matches_fault_rule(request)) {
        return NO;
    }
    if ([g_chaos_mode isEqualToString:@"deterministic-drop"]) {
        if (g_drop_every_nth == 0) {
            return NO;
        }
        uint64_t seq = atomic_fetch_add(&g_match_seq, 1) + 1;
        return ((seq % g_drop_every_nth) == 0);
    }
    return [g_chaos_mode isEqualToString:@"http-fault"]
        || [g_chaos_mode isEqualToString:@"blackhole"]
        || [g_chaos_mode isEqualToString:@"connection-drop"];
}

+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {
    return request;
}

+ (BOOL)requestIsCacheEquivalent:(NSURLRequest *)a toRequest:(NSURLRequest *)b {
    return [super requestIsCacheEquivalent:a toRequest:b];
}

- (void)deliverTerminalFault {
    if (atomic_load(&_cancelled)) {
        return;
    }
    NSURL *url = self.request.URL;
    NSNumber *delayNum = g_latency_ms > 0 ? @(g_latency_ms) : nil;

    if ([g_chaos_mode isEqualToString:@"http-fault"]) {
        NSString *bodyStr = g_fault_body
            ?: [NSString stringWithFormat:@"{\"chaos_fault\":true,\"status\":%ld}", (long)g_status_code];
        NSData *bodyData = [bodyStr dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
        NSDictionary<NSString *, NSString *> *headers = @{
            @"Content-Type": @"application/json",
            @"Content-Length": [NSString stringWithFormat:@"%lu", (unsigned long)bodyData.length],
            @"X-XCLoom-Chaos-Fault": @"1",
        };
        NSHTTPURLResponse *resp = [[NSHTTPURLResponse alloc] initWithURL:url
                                                              statusCode:g_status_code
                                                             HTTPVersion:@"HTTP/1.1"
                                                            headerFields:headers];
        xcloom_log_net_event(url, @"http_fault", @(g_status_code), delayNum);
        [self.client URLProtocol:self
              didReceiveResponse:resp
              cacheStoragePolicy:NSURLCacheStorageNotAllowed];
        [self.client URLProtocol:self didLoadData:bodyData];
        [self.client URLProtocolDidFinishLoading:self];
        return;
    }

    if ([g_chaos_mode isEqualToString:@"connection-drop"]
        || [g_chaos_mode isEqualToString:@"deterministic-drop"]) {
        NSString *action = [g_chaos_mode isEqualToString:@"deterministic-drop"]
            ? @"deterministic_drop"
            : @"connection_drop";
        xcloom_log_net_event(url, action, nil, delayNum);
        NSError *err = [NSError errorWithDomain:NSURLErrorDomain
                                           code:NSURLErrorNetworkConnectionLost
                                       userInfo:@{
                                           NSLocalizedDescriptionKey: @"XCLoom URLProtocol chaos injected fault"
                                       }];
        [self.client URLProtocol:self didFailWithError:err];
        return;
    }
}

- (void)startLoading {
    atomic_store(&_cancelled, NO);
    if ([g_chaos_mode isEqualToString:@"blackhole"]) {
        // Genuine blackhole: record immediately in startLoading and deliver NO response
        // or error so the app's own timeoutIntervalForRequest / cancellation drives the
        // failure until iOS invokes stopLoading.
        xcloom_log_net_event(self.request.URL, @"blackhole_started", nil, nil);
        return;
    }
    if (g_latency_ms > 0) {
        dispatch_time_t when =
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)(g_latency_ms * NSEC_PER_MSEC));
        dispatch_after(when, dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            [self deliverTerminalFault];
        });
        return;
    }
    [self deliverTerminalFault];
}

- (void)stopLoading {
    atomic_store(&_cancelled, YES);
}

@end

static NSURLSessionConfiguration *xcloom_inject_protocol(NSURLSessionConfiguration *cfg) {
    if (cfg == nil) {
        return cfg;
    }
    NSMutableArray<Class> *classes =
        [NSMutableArray arrayWithArray:cfg.protocolClasses ?: @[]];
    Class protoClass = [XCLoomChaosURLProtocol class];
    if (![classes containsObject:protoClass]) {
        [classes insertObject:protoClass atIndex:0];
        cfg.protocolClasses = classes;
    }
    return cfg;
}

@implementation NSURLSessionConfiguration (XCLoomChaosSwizzle)

+ (NSURLSessionConfiguration *)xcloom_swizzled_defaultSessionConfiguration {
    NSURLSessionConfiguration *cfg = [self xcloom_swizzled_defaultSessionConfiguration];
    return xcloom_inject_protocol(cfg);
}

+ (NSURLSessionConfiguration *)xcloom_swizzled_ephemeralSessionConfiguration {
    NSURLSessionConfiguration *cfg = [self xcloom_swizzled_ephemeralSessionConfiguration];
    return xcloom_inject_protocol(cfg);
}

@end

@implementation NSURLSession (XCLoomChaosSwizzle)

+ (NSURLSession *)xcloom_swizzled_sharedSession {
    if (!g_chaos_session_swizzle_installed) {
        return [self xcloom_swizzled_sharedSession];
    }
    static NSURLSession *chaosShared = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration defaultSessionConfiguration];
        chaosShared = [NSURLSession sessionWithConfiguration:cfg];
    });
    return chaosShared;
}

@end

static BOOL xcloom_swizzle_class_method(Class cls, SEL origSel, SEL swizzledSel) {
    Method origMethod = class_getClassMethod(cls, origSel);
    Method swizzledMethod = class_getClassMethod(cls, swizzledSel);
    if (origMethod == NULL || swizzledMethod == NULL) {
        return NO;
    }
    method_exchangeImplementations(origMethod, swizzledMethod);
    return YES;
}

static void __attribute__((constructor)) xcloom_vp_sim_constructor(void) {
    @autoreleasepool {
        const char *cfg_path = getenv("XCLOOM_VP_CONFIG");
        if (cfg_path == NULL || cfg_path[0] == '\0') {
            cfg_path = getenv("XCLOOM_VP_CONFIG_PATH");
        }
        const char *log_path = getenv("XCLOOM_VP_LOG");
        if (log_path != NULL && log_path[0] != '\0') {
            g_vp_log_path = [NSString stringWithUTF8String:log_path];
        }

        BOOL configParsed = NO;
        NSMutableArray<NSString *> *loggedHosts = [NSMutableArray array];

        if (cfg_path != NULL && cfg_path[0] != '\0') {
            NSData *data = xcloom_read_regular_file_nofollow(cfg_path, 1024UL * 1024UL);
            if (data != nil) {
                NSError *jerr = nil;
                id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:&jerr];
                if (jerr == nil && [parsed isKindOfClass:[NSDictionary class]]) {
                    NSDictionary *root = (NSDictionary *)parsed;
                    configParsed = YES;

                    id chaosObj = root[@"network_chaos"];
                    if ([chaosObj isKindOfClass:[NSDictionary class]]) {
                        NSDictionary *chaos = (NSDictionary *)chaosObj;
                        id modeVal = chaos[@"mode"];
                        if ([modeVal isKindOfClass:[NSString class]] && [(NSString *)modeVal length] > 0) {
                            g_chaos_mode = [(NSString *)modeVal lowercaseString];
                        } else {
                            g_chaos_mode = @"http-fault";
                        }

                        id prefixVal = chaos[@"path_prefix"];
                        if ([prefixVal isKindOfClass:[NSString class]]) {
                            g_path_prefix = (NSString *)prefixVal;
                        }

                        id statusVal = chaos[@"status_code"];
                        if ([statusVal isKindOfClass:[NSNumber class]]) {
                            g_status_code = [(NSNumber *)statusVal integerValue];
                        }

                        id bodyVal = chaos[@"body"];
                        if ([bodyVal isKindOfClass:[NSString class]]) {
                            g_fault_body = (NSString *)bodyVal;
                        }

                        id dropVal = chaos[@"drop_every_nth"];
                        if ([dropVal isKindOfClass:[NSNumber class]]) {
                            long long v = [(NSNumber *)dropVal longLongValue];
                            g_drop_every_nth = v > 0 ? (uint64_t)v : 0;
                        }

                        id latencyVal = chaos[@"latency_ms"];
                        if ([latencyVal isKindOfClass:[NSNumber class]]) {
                            long long v = [(NSNumber *)latencyVal longLongValue];
                            g_latency_ms = v > 0 ? (uint64_t)v : 0;
                        }

                        NSMutableSet<NSString *> *exactSet = [NSMutableSet set];
                        NSMutableArray<NSString *> *wildcardList = [NSMutableArray array];
                        id hostsVal = chaos[@"match_hosts"];
                        if ([hostsVal isKindOfClass:[NSArray class]]) {
                            for (id entry in (NSArray *)hostsVal) {
                                if (![entry isKindOfClass:[NSString class]]) {
                                    continue;
                                }
                                NSString *h = [(NSString *)entry lowercaseString];
                                if (h.length == 0 || [h isEqualToString:@"*"]) {
                                    continue;
                                }
                                if ([h hasPrefix:@"*."] && h.length > 2) {
                                    [wildcardList addObject:[h substringFromIndex:1]];
                                } else {
                                    [exactSet addObject:h];
                                }
                                [loggedHosts addObject:h];
                            }
                        }
                        if (exactSet.count > 0) {
                            g_exact_hosts = [exactSet copy];
                        }
                        if (wildcardList.count > 0) {
                            g_wildcard_suffixes = [wildcardList copy];
                        }
                        BOOL isTerminalFaultMode =
                            [g_chaos_mode isEqualToString:@"http-fault"]
                            || [g_chaos_mode isEqualToString:@"blackhole"]
                            || [g_chaos_mode isEqualToString:@"connection-drop"]
                            || [g_chaos_mode isEqualToString:@"deterministic-drop"];
                        g_chaos_enabled = isTerminalFaultMode
                            && (g_exact_hosts.count > 0 || g_wildcard_suffixes.count > 0);
                    }
                }
            }
        }

        if (g_chaos_enabled) {
            BOOL okDef = xcloom_swizzle_class_method(
                [NSURLSessionConfiguration class],
                @selector(defaultSessionConfiguration),
                @selector(xcloom_swizzled_defaultSessionConfiguration)
            );
            BOOL okEph = xcloom_swizzle_class_method(
                [NSURLSessionConfiguration class],
                @selector(ephemeralSessionConfiguration),
                @selector(xcloom_swizzled_ephemeralSessionConfiguration)
            );
            BOOL okShared = xcloom_swizzle_class_method(
                [NSURLSession class],
                @selector(sharedSession),
                @selector(xcloom_swizzled_sharedSession)
            );
            g_chaos_session_swizzle_installed = (okDef && okEph && okShared);
        }

        NSMutableDictionary *rec = [NSMutableDictionary dictionaryWithDictionary:@{
            @"event": @"vp_init",
            @"pid": @((long)getpid()),
            @"platform": @"ios-simulator",
            @"marker": @"XCLoomVirtualPeripherals",
            @"mechanism": @"NSURLSession_protocolClasses_swizzle",
            @"config_parsed": @(configParsed),
            @"session_swizzle_installed": @(g_chaos_session_swizzle_installed),
            @"audio_interception": @"not_injected",
            @"storekit_interception": @"not_injected",
            @"not_injected_stacks": @[
                @"Network.framework",
                @"NWConnection",
                @"WKWebView",
                @"URLSessionBackground",
                @"SwiftNIO/gRPC",
            ],
        }];
        if (g_chaos_enabled && g_chaos_mode != nil) {
            rec[@"chaos_mode"] = g_chaos_mode;
            rec[@"path_prefix"] = g_path_prefix ?: @"";
            rec[@"match_hosts"] = loggedHosts;
        }
        xcloom_append_jsonl_record(rec);
    }
}
#endif
"#;

/// Return self-contained C11 source combining [`XCLOOM_VIRTUAL_PERIPHERALS_H`] and
/// [`XCLOOM_VIRTUAL_PERIPHERALS_C`] (used by the macOS dylib build).
pub fn virtual_peripherals_standalone_c_source() -> String {
    XCLOOM_VIRTUAL_PERIPHERALS_C.replacen(
        "#include \"xcloom_virtual_peripherals.h\"",
        XCLOOM_VIRTUAL_PERIPHERALS_H,
        1,
    )
}

/// Return standalone Objective-C (`.m`) source for `iphonesimulator` containing ONLY the
/// zero-app-modification `XCLoomChaosURLProtocol` / `NSURLSession` runtime bridge and Guideline
/// 2.5.2 marker (zero opt-in `xcloom_vp_*` C functions).
pub fn virtual_peripherals_ios_simulator_objc_source() -> String {
    XCLOOM_VIRTUAL_PERIPHERALS_IOS_SIMULATOR_OBJC.to_string()
}
