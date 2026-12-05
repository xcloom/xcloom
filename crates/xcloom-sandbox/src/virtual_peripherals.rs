use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::f64::consts::PI;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};

/// Environment variable pointing virtual peripheral clients at the isolated sandbox control dir.
pub const VP_ENV_DIR: &str = "XCLOOM_VP_DIR";
/// Environment variable pointing virtual peripheral clients at a JSON peripheral config file.
pub const VP_CONFIG_ENV: &str = "XCLOOM_VP_CONFIG";
/// Environment variable pointing virtual peripheral clients at the live `vp_init` JSONL log path.
pub const VP_LOG_ENV: &str = "XCLOOM_VP_LOG";
pub const AUDIO_WAV_FILENAME: &str = "audio.wav";
pub const CAMERA_RGBA_FILENAME: &str = "camera.rgba";
pub const LOCATION_FILENAME: &str = "location.txt";
pub const STOREKIT_FILENAME: &str = "storekit.txt";
pub const CAMERA_MAGIC: [u8; 4] = *b"XLCM";

/// Maximum WAV file size accepted by the reader (`64 MiB`).
pub const MAX_WAV_BYTES: usize = 64 * 1024 * 1024;
/// Maximum camera RGBA payload accepted (`64 MiB`).
pub const MAX_CAMERA_RGBA_BYTES: usize = 64 * 1024 * 1024;

/// Symbols whose presence in `libXCLoomVirtualPeripherals.dylib` would indicate
/// TCC-guarded hardware media or location framework linkage.
pub const FORBIDDEN_TCC_MEDIA_SYMBOLS: &[&str] = &[
    "AVCapture",
    "AudioUnit",
    "AVAudioRecorder",
    "AVAudioSession",
    "AudioQueue",
    "AudioComponent",
    "AVFoundation",
    "CoreAudio",
    "CLLocationManager",
];

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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

/// Canonical 16-bit PCM RIFF/WAVE audio buffer (mono or stereo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WavPcm16 {
    pub sample_rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}

impl WavPcm16 {
    /// Validate channel count (`1` or `2`), sample rate (`> 0`), and frame alignment.
    pub fn validate(&self) -> Result<()> {
        if self.channels != 1 && self.channels != 2 {
            bail!(
                "WAV PCM supports 1 (mono) or 2 (stereo) channels, got {}",
                self.channels
            );
        }
        if self.sample_rate == 0 {
            bail!("WAV sample_rate must be > 0");
        }
        if !self.samples.len().is_multiple_of(self.channels as usize) {
            bail!(
                "WAV sample count {} is not divisible by channel count {}",
                self.samples.len(),
                self.channels
            );
        }
        Ok(())
    }

    /// Number of multi-channel frames in this buffer.
    pub fn frame_count(&self) -> usize {
        if self.channels == 0 {
            0
        } else {
            self.samples.len() / (self.channels as usize)
        }
    }
}

/// Encode a 16-bit mono/stereo [`WavPcm16`] buffer into a canonical RIFF/WAVE byte vector.
pub fn encode_wav_pcm16(wav: &WavPcm16) -> Result<Vec<u8>> {
    wav.validate()?;

    let data_bytes_usize = wav
        .samples
        .len()
        .checked_mul(2)
        .context("WAV PCM byte length overflow")?;
    let data_bytes =
        u32::try_from(data_bytes_usize).context("WAV PCM payload exceeds 4 GiB RIFF limit")?;
    let riff_chunk_size = 36u32
        .checked_add(data_bytes)
        .context("WAV RIFF chunk size overflow")?;
    let block_align = wav
        .channels
        .checked_mul(2)
        .context("WAV block_align overflow")?;
    let byte_rate = wav
        .sample_rate
        .checked_mul(u32::from(block_align))
        .context("WAV byte_rate overflow")?;

    let mut out = Vec::with_capacity(44 + data_bytes_usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&riff_chunk_size.to_le_bytes());
    out.extend_from_slice(b"WAVE");

    // fmt chunk (16 bytes for PCM)
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&wav.channels.to_le_bytes());
    out.extend_from_slice(&wav.sample_rate.to_le_bytes());
    out.extend_from_slice(&byte_rate.to_le_bytes());
    out.extend_from_slice(&block_align.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes()); // bits_per_sample

    // data chunk
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for &sample in &wav.samples {
        out.extend_from_slice(&sample.to_le_bytes());
    }
    Ok(out)
}

/// Decode a RIFF/WAVE 16-bit mono/stereo PCM file into [`WavPcm16`].
pub fn decode_wav_pcm16(bytes: &[u8]) -> Result<WavPcm16> {
    if bytes.len() < 44 {
        bail!("WAV buffer too short ({} bytes, minimum 44)", bytes.len());
    }
    if bytes.len() > MAX_WAV_BYTES {
        bail!(
            "WAV buffer exceeds maximum allowed size ({} > {})",
            bytes.len(),
            MAX_WAV_BYTES
        );
    }
    if &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        bail!("invalid RIFF/WAVE header");
    }

    let mut pos = 12usize;
    let mut fmt_info: Option<(u32, u16)> = None;
    let mut data_slice: Option<&[u8]> = None;

    while pos.checked_add(8).is_some_and(|end| end <= bytes.len()) {
        let chunk_id = &bytes[pos..pos + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        let payload_start = pos + 8;
        let Some(payload_end) = payload_start.checked_add(chunk_size) else {
            bail!("WAV chunk size overflow at offset {pos}");
        };
        if payload_end > bytes.len() {
            bail!(
                "WAV chunk extends past EOF (end={payload_end}, len={})",
                bytes.len()
            );
        }
        let payload = &bytes[payload_start..payload_end];

        if chunk_id == b"fmt " {
            if payload.len() < 16 {
                bail!("WAV fmt chunk too short ({} bytes)", payload.len());
            }
            let audio_format = u16::from_le_bytes([payload[0], payload[1]]);
            let channels = u16::from_le_bytes([payload[2], payload[3]]);
            let sample_rate = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
            let byte_rate = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
            let block_align = u16::from_le_bytes([payload[12], payload[13]]);
            let bits_per_sample = u16::from_le_bytes([payload[14], payload[15]]);

            if audio_format != 1 {
                bail!("unsupported WAV audio format {audio_format} (expected PCM = 1)");
            }
            if channels != 1 && channels != 2 {
                bail!("unsupported WAV channel count {channels} (expected 1 or 2)");
            }
            if sample_rate == 0 {
                bail!("WAV sample_rate must be > 0");
            }
            if bits_per_sample != 16 {
                bail!("unsupported WAV bit depth {bits_per_sample} (expected 16)");
            }
            let expected_block_align = channels * 2;
            let expected_byte_rate = sample_rate
                .checked_mul(u32::from(expected_block_align))
                .context("WAV byte_rate overflow")?;
            if block_align != expected_block_align || byte_rate != expected_byte_rate {
                bail!(
                    "inconsistent WAV fmt header (block_align={block_align}, byte_rate={byte_rate})"
                );
            }
            fmt_info = Some((sample_rate, channels));
        } else if chunk_id == b"data" {
            data_slice = Some(payload);
        }

        pos = payload_end;
        if (chunk_size & 1) == 1 && pos < bytes.len() {
            pos += 1;
        }
    }

    let (sample_rate, channels) = fmt_info.context("WAV missing fmt chunk")?;
    let data = data_slice.context("WAV missing data chunk")?;
    let frame_bytes = usize::from(channels) * 2;
    if !data.len().is_multiple_of(frame_bytes) {
        bail!(
            "WAV data length {} is not aligned to {}-byte frames",
            data.len(),
            frame_bytes
        );
    }

    let mut samples = Vec::with_capacity(data.len() / 2);
    for pair in data.as_chunks::<2>().0 {
        samples.push(i16::from_le_bytes([pair[0], pair[1]]));
    }

    let wav = WavPcm16 {
        sample_rate,
        channels,
        samples,
    };
    wav.validate()?;
    Ok(wav)
}

/// Synthesize a deterministic 16-bit PCM sine wave (replicated across channels).
pub fn generate_sine_wave_pcm16(
    freq_hz: f64,
    sample_rate: u32,
    channels: u16,
    frames: usize,
    amplitude: f64,
) -> Result<WavPcm16> {
    if !freq_hz.is_finite() || freq_hz <= 0.0 {
        bail!("sine wave frequency must be finite and > 0, got {freq_hz}");
    }
    if sample_rate == 0 {
        bail!("sample_rate must be > 0");
    }
    if channels != 1 && channels != 2 {
        bail!("channels must be 1 or 2, got {channels}");
    }
    if !amplitude.is_finite() || !(0.0..=1.0).contains(&amplitude) {
        bail!("amplitude must be within [0.0, 1.0], got {amplitude}");
    }

    let mut samples = Vec::with_capacity(frames.saturating_mul(usize::from(channels)));
    for frame in 0..frames {
        let phase = 2.0 * PI * freq_hz * (frame as f64) / (sample_rate as f64);
        let scaled = (amplitude * 32767.0 * phase.sin())
            .round()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
        for _ in 0..channels {
            samples.push(scaled);
        }
    }

    Ok(WavPcm16 {
        sample_rate,
        channels,
        samples,
    })
}

/// Deterministic virtual GPS coordinate state, including tunnel signal loss simulation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VirtualLocation {
    pub lat: f64,
    pub lon: f64,
    pub accuracy_m: f64,
    pub signal_lost: bool,
}

impl VirtualLocation {
    /// Validate coordinate bounds and finite floating-point fields.
    pub fn validate(&self) -> Result<()> {
        if !self.lat.is_finite() || !(-90.0..=90.0).contains(&self.lat) {
            bail!("invalid latitude {}", self.lat);
        }
        if !self.lon.is_finite() || !(-180.0..=180.0).contains(&self.lon) {
            bail!("invalid longitude {}", self.lon);
        }
        if !self.accuracy_m.is_finite() || self.accuracy_m < 0.0 {
            bail!("invalid accuracy_m {}", self.accuracy_m);
        }
        Ok(())
    }
}

/// Deterministic StoreKit entitlement state exposed through the virtual peripheral bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKitSimState {
    Active,
    BillingRetry,
    Expired,
    Refunded,
}

impl StoreKitSimState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::BillingRetry => "billing_retry",
            Self::Expired => "expired",
            Self::Refunded => "refunded",
        }
    }

    pub const fn c_code(self) -> i32 {
        match self {
            Self::Active => 1,
            Self::BillingRetry => 2,
            Self::Expired => 3,
            Self::Refunded => 4,
        }
    }
}

impl FromStr for StoreKitSimState {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim() {
            "active" => Ok(Self::Active),
            "billing_retry" => Ok(Self::BillingRetry),
            "expired" => Ok(Self::Expired),
            "refunded" => Ok(Self::Refunded),
            other => bail!("unknown StoreKitSimState '{other}'"),
        }
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .context("atomic_write target has no parent directory")?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("atomic_write target has invalid UTF-8 filename")?;
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    fs::write(&tmp_path, bytes)
        .with_context(|| format!("writing temporary fixture {}", tmp_path.display()))?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err)
            .with_context(|| format!("atomically replacing fixture {}", path.display()));
    }
    Ok(())
}

/// Rust controller that writes and reads deterministic fixture files inside an isolated
/// `XCLOOM_VP_DIR` control directory for zero-prompt virtual peripherals.
#[derive(Debug, Clone)]
pub struct VirtualPeripheralController {
    dir: PathBuf,
}

impl VirtualPeripheralController {
    /// Initialize a controller backed by `vp_dir` (creating the directory if missing).
    pub fn new(vp_dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = vp_dir.into();
        fs::create_dir_all(&dir)
            .with_context(|| format!("creating virtual peripheral dir {}", dir.display()))?;
        Ok(Self { dir })
    }

    /// Control directory path corresponding to `XCLOOM_VP_DIR`.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Environment variable key/value pair to pass to child sandbox processes.
    pub fn env_var(&self) -> (&'static str, String) {
        (VP_ENV_DIR, self.dir.to_string_lossy().into_owned())
    }

    /// Atomically write `<vp_dir>/audio.wav` as a valid RIFF/WAVE 16-bit PCM file.
    pub fn write_audio_wav(&self, wav: &WavPcm16) -> Result<PathBuf> {
        let encoded = encode_wav_pcm16(wav)?;
        let path = self.dir.join(AUDIO_WAV_FILENAME);
        atomic_write(&path, &encoded)?;
        Ok(path)
    }

    /// Read and validate `<vp_dir>/audio.wav`.
    pub fn read_audio_wav(&self) -> Result<WavPcm16> {
        let path = self.dir.join(AUDIO_WAV_FILENAME);
        let bytes =
            fs::read(&path).with_context(|| format!("reading audio fixture {}", path.display()))?;
        decode_wav_pcm16(&bytes)
    }

    /// Atomically write `<vp_dir>/camera.rgba` (`XLCM` header + raw RGBA8888 pixels).
    pub fn write_camera_rgba(&self, width: u32, height: u32, rgba: &[u8]) -> Result<PathBuf> {
        if width == 0 || height == 0 {
            bail!("camera dimensions must be > 0 (got {width}x{height})");
        }
        let stride = width.checked_mul(4).context("camera stride overflow")?;
        let expected_len = (stride as usize)
            .checked_mul(height as usize)
            .context("camera frame byte size overflow")?;
        if expected_len > MAX_CAMERA_RGBA_BYTES {
            bail!("camera frame exceeds max size ({expected_len} > {MAX_CAMERA_RGBA_BYTES})");
        }
        if rgba.len() != expected_len {
            bail!(
                "camera RGBA length mismatch: expected {expected_len} bytes for {width}x{height}, got {}",
                rgba.len()
            );
        }

        let mut buf = Vec::with_capacity(16 + expected_len);
        buf.extend_from_slice(&CAMERA_MAGIC);
        buf.extend_from_slice(&width.to_le_bytes());
        buf.extend_from_slice(&height.to_le_bytes());
        buf.extend_from_slice(&stride.to_le_bytes());
        buf.extend_from_slice(rgba);

        let path = self.dir.join(CAMERA_RGBA_FILENAME);
        atomic_write(&path, &buf)?;
        Ok(path)
    }

    /// Read and validate `<vp_dir>/camera.rgba`.
    pub fn read_camera_rgba(&self) -> Result<(u32, u32, Vec<u8>)> {
        let path = self.dir.join(CAMERA_RGBA_FILENAME);
        let bytes = fs::read(&path)
            .with_context(|| format!("reading camera fixture {}", path.display()))?;
        if bytes.len() < 16 {
            bail!("camera fixture too short ({} bytes)", bytes.len());
        }
        if bytes[0..4] != CAMERA_MAGIC {
            bail!("invalid camera fixture magic");
        }
        let width = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let height = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let stride = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if width == 0 || height == 0 {
            bail!("camera dimensions must be > 0");
        }
        let expected_stride = width.checked_mul(4).context("camera stride overflow")?;
        let expected_len = (expected_stride as usize)
            .checked_mul(height as usize)
            .context("camera byte length overflow")?;
        if stride != expected_stride || bytes.len() != 16 + expected_len {
            bail!("corrupted camera RGBA fixture header/length");
        }
        Ok((width, height, bytes[16..].to_vec()))
    }

    /// Atomically write `<vp_dir>/location.txt`.
    pub fn set_location(&self, location: &VirtualLocation) -> Result<PathBuf> {
        location.validate()?;
        let sig = if location.signal_lost { 1 } else { 0 };
        let body = format!(
            "lat={:.9}\nlon={:.9}\naccuracy_m={:.6}\nsignal_lost={sig}\n",
            location.lat, location.lon, location.accuracy_m
        );
        let path = self.dir.join(LOCATION_FILENAME);
        atomic_write(&path, body.as_bytes())?;
        Ok(path)
    }

    /// Read and parse `<vp_dir>/location.txt`.
    pub fn read_location(&self) -> Result<VirtualLocation> {
        let path = self.dir.join(LOCATION_FILENAME);
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading location fixture {}", path.display()))?;
        let mut lat = None;
        let mut lon = None;
        let mut accuracy_m = None;
        let mut signal_lost = None;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("lat=") {
                lat = Some(v.parse::<f64>().context("parsing lat")?);
            } else if let Some(v) = line.strip_prefix("lon=") {
                lon = Some(v.parse::<f64>().context("parsing lon")?);
            } else if let Some(v) = line.strip_prefix("accuracy_m=") {
                accuracy_m = Some(v.parse::<f64>().context("parsing accuracy_m")?);
            } else if let Some(v) = line.strip_prefix("signal_lost=") {
                signal_lost = Some(match v {
                    "0" => false,
                    "1" => true,
                    other => bail!("invalid signal_lost value '{other}'"),
                });
            }
        }
        let loc = VirtualLocation {
            lat: lat.context("missing lat")?,
            lon: lon.context("missing lon")?,
            accuracy_m: accuracy_m.context("missing accuracy_m")?,
            signal_lost: signal_lost.context("missing signal_lost")?,
        };
        loc.validate()?;
        Ok(loc)
    }

    /// Atomically write `<vp_dir>/storekit.txt` with a single global entitlement state.
    pub fn set_storekit_state(&self, state: StoreKitSimState) -> Result<PathBuf> {
        self.set_storekit_entitlements(state, &BTreeMap::new())
    }

    /// Atomically write `<vp_dir>/storekit.txt` with a default state plus optional per-product overrides.
    pub fn set_storekit_entitlements(
        &self,
        default_state: StoreKitSimState,
        per_product: &BTreeMap<String, StoreKitSimState>,
    ) -> Result<PathBuf> {
        let mut content = format!("state={}\n", default_state.as_str());
        for (product_id, state) in per_product {
            if product_id.is_empty()
                || product_id.contains('=')
                || product_id.contains('\n')
                || product_id.contains('\r')
            {
                bail!("invalid StoreKit product_id '{product_id}'");
            }
            content.push_str(&format!("product:{product_id}={}\n", state.as_str()));
        }
        let path = self.dir.join(STOREKIT_FILENAME);
        atomic_write(&path, content.as_bytes())?;
        Ok(path)
    }

    /// Read `<vp_dir>/storekit.txt` for an optional product identifier.
    pub fn read_storekit_state(&self, product_id: Option<&str>) -> Result<StoreKitSimState> {
        let path = self.dir.join(STOREKIT_FILENAME);
        let text = fs::read_to_string(&path)
            .with_context(|| format!("reading StoreKit fixture {}", path.display()))?;
        let mut default_state = None;
        let mut matched_state = None;
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("state=") {
                default_state = Some(StoreKitSimState::from_str(v)?);
            } else if let Some(rest) = line.strip_prefix("product:")
                && let Some((pid, val)) = rest.split_once('=')
                && product_id == Some(pid)
            {
                matched_state = Some(StoreKitSimState::from_str(val)?);
            }
        }
        matched_state
            .or(default_state)
            .context("StoreKit fixture contained no matching or default state")
    }
}

/// Declarative StoreKit entitlement override for [`VirtualPeripheralConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualPeripheralStoreKitConfig {
    pub state: StoreKitSimState,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub products: BTreeMap<String, StoreKitSimState>,
}

/// Declarative in-process `NSURLProtocol` network chaos configuration for iOS Simulator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualNetworkChaosConfig {
    pub mode: String,
    #[serde(default)]
    pub match_hosts: Vec<String>,
    #[serde(default)]
    pub path_prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub drop_every_nth: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

/// Declarative JSON configuration for virtual peripherals (`SIMCTL_CHILD_XCLOOM_VP_CONFIG`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct VirtualPeripheralConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audio_wav_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<VirtualLocation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storekit: Option<VirtualPeripheralStoreKitConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storekit_state: Option<StoreKitSimState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_chaos: Option<VirtualNetworkChaosConfig>,
}

impl VirtualPeripheralConfig {
    /// Resolve the effective default StoreKit state from either `storekit.state` or `storekit_state`.
    pub fn effective_storekit_state(&self) -> Option<StoreKitSimState> {
        self.storekit
            .as_ref()
            .map(|s| s.state)
            .or(self.storekit_state)
    }

    /// Validate all configured peripheral feeds without touching hardware or following symlinks.
    pub fn validate(&self) -> Result<()> {
        if let Some(ref p) = self.audio_wav_path {
            let raw = p
                .to_str()
                .ok_or_else(|| anyhow::anyhow!("audio_wav_path must be valid UTF-8"))?;
            if raw.trim().is_empty()
                || raw.contains('\n')
                || raw.contains('\r')
                || raw.contains('\0')
            {
                bail!("invalid audio_wav_path '{raw}'");
            }
        }
        if let Some(ref loc) = self.location {
            loc.validate()?;
        }
        if let Some(ref sk) = self.storekit {
            for product_id in sk.products.keys() {
                if product_id.is_empty()
                    || product_id.contains('=')
                    || product_id.contains('\n')
                    || product_id.contains('\r')
                {
                    bail!("invalid StoreKit product_id '{product_id}'");
                }
            }
        }
        if let Some(ref chaos) = self.network_chaos {
            for host in &chaos.match_hosts {
                let h = host.trim();
                if h.is_empty() || h.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    bail!("invalid network_chaos.match_hosts entry '{host}'");
                }
            }
            if let Some(code) = chaos.status_code
                && !(400..=599).contains(&code)
            {
                bail!("invalid network_chaos.status_code {code}: expected 400..=599");
            }
            if chaos.mode.trim().eq_ignore_ascii_case("blackhole")
                && chaos.latency_ms.is_some_and(|ms| ms > 0)
            {
                bail!(
                    "XCLOOM-SANDBOX-CHAOS-INVALID: blackhole mode does not support non-zero latency_ms"
                );
            }
        }
        Ok(())
    }
}

/// Paths produced by compiling [`XCLOOM_VIRTUAL_PERIPHERALS_C`].
#[derive(Debug, Clone)]
pub struct CompiledVirtualPeripherals {
    pub dylib_path: PathBuf,
    pub header_path: PathBuf,
    pub source_path: PathBuf,
}

/// Validate the requested target platform for `libXCLoomVirtualPeripherals.dylib`.
///
/// Supports macOS (`macos`) and iOS Simulator (`ios-simulator`). Requesting `ios`, `ios-device`,
/// or any other target returns `XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED`.
pub fn validate_virtual_peripherals_platform(platform: &str) -> Result<&'static str> {
    match platform.trim().to_ascii_lowercase().as_str() {
        "macos" => Ok("macos"),
        "ios-simulator" => Ok("ios-simulator"),
        "ios" | "ios-device" => bail!(
            "XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED: libXCLoomVirtualPeripherals.dylib supports `--platform macos` and `--platform ios-simulator` only; '{platform}' is not supported"
        ),
        other => bail!(
            "XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED: unsupported target platform '{other}'; libXCLoomVirtualPeripherals.dylib supports `macos` and `ios-simulator` only"
        ),
    }
}

/// Compile `libXCLoomVirtualPeripherals.dylib` for the requested platform (`macos` or `ios-simulator`).
///
/// Fails immediately with `XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED` for any unsupported platform.
pub fn compile_virtual_peripherals_dylib_for_platform(
    output_dir: &Path,
    platform: &str,
) -> Result<CompiledVirtualPeripherals> {
    match validate_virtual_peripherals_platform(platform)? {
        "macos" => compile_virtual_peripherals_dylib(output_dir),
        "ios-simulator" => compile_virtual_peripherals_dylib_ios_simulator(output_dir),
        other => {
            bail!("XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED: unsupported target platform '{other}'")
        }
    }
}

/// Compile `libXCLoomVirtualPeripherals.dylib` for `iphonesimulator` (`LC_BUILD_VERSION platform 7`),
/// ad-hoc sign it, and verify Mach-O platform via `otool -l`.
fn compile_virtual_peripherals_dylib_ios_simulator(
    output_dir: &Path,
) -> Result<CompiledVirtualPeripherals> {
    if !cfg!(target_os = "macos") {
        bail!(
            "compiling iphonesimulator libXCLoomVirtualPeripherals.dylib requires macOS with Xcode"
        );
    }
    fs::create_dir_all(output_dir)
        .with_context(|| format!("creating dylib output dir {}", output_dir.display()))?;

    let header_path = output_dir.join("xcloom_virtual_peripherals.h");
    let source_path = output_dir.join("xcloom_virtual_peripherals.m");
    fs::write(&header_path, XCLOOM_VIRTUAL_PERIPHERALS_H)
        .with_context(|| format!("writing {}", header_path.display()))?;
    fs::write(
        &source_path,
        virtual_peripherals_ios_simulator_objc_source(),
    )
    .with_context(|| format!("writing {}", source_path.display()))?;

    let sdk_out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphonesimulator", "--show-sdk-path"])
        .output()
        .context("resolving iphonesimulator SDK path via xcrun")?;
    if !sdk_out.status.success() {
        bail!(
            "xcrun --sdk iphonesimulator --show-sdk-path failed: {}",
            String::from_utf8_lossy(&sdk_out.stderr).trim()
        );
    }
    let sdk_str = String::from_utf8_lossy(&sdk_out.stdout).trim().to_string();
    if sdk_str.is_empty() || !Path::new(&sdk_str).is_dir() {
        bail!("iphonesimulator SDK directory not found at '{sdk_str}'");
    }

    let arch = match std::env::consts::ARCH {
        "aarch64" => "arm64",
        "x86_64" => "x86_64",
        other => bail!("unsupported host architecture for iOS Simulator: {other}"),
    };
    let target_triple = format!("{arch}-apple-ios17.0-simulator");
    let dylib_path = output_dir.join("libXCLoomVirtualPeripherals.dylib");

    let out = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphonesimulator",
            "clang",
            "-dynamiclib",
            "-x",
            "objective-c",
            "-fobjc-arc",
            "-target",
            &target_triple,
            "-isysroot",
            &sdk_str,
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fno-omit-frame-pointer",
            "-framework",
            "Foundation",
            "-install_name",
            "@rpath/libXCLoomVirtualPeripherals.dylib",
            "-o",
        ])
        .arg(&dylib_path)
        .arg(&source_path)
        .output()
        .context(
            "invoking xcrun --sdk iphonesimulator clang for libXCLoomVirtualPeripherals.dylib",
        )?;
    if !out.status.success() {
        bail!(
            "iphonesimulator clang failed compiling libXCLoomVirtualPeripherals.dylib (status={}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let sign_out = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&dylib_path)
        .output()
        .context("ad-hoc signing iphonesimulator libXCLoomVirtualPeripherals.dylib")?;
    if !sign_out.status.success() {
        bail!(
            "codesign --force --sign - failed on {}: {}",
            dylib_path.display(),
            String::from_utf8_lossy(&sign_out.stderr).trim()
        );
    }

    let otool_out = Command::new("/usr/bin/otool")
        .arg("-l")
        .arg(&dylib_path)
        .output()
        .context("verifying iphonesimulator Mach-O platform with otool -l")?;
    if !otool_out.status.success() {
        bail!(
            "otool -l failed on {}: {}",
            dylib_path.display(),
            String::from_utf8_lossy(&otool_out.stderr).trim()
        );
    }
    let otool_txt = String::from_utf8_lossy(&otool_out.stdout);
    let is_iossim = otool_txt.lines().any(|line| {
        let t = line.trim();
        t == "platform 7"
            || t.starts_with("platform 7 ")
            || t.eq_ignore_ascii_case("platform IOSSIMULATOR")
    });
    if !is_iossim {
        bail!("compiled libXCLoomVirtualPeripherals.dylib did not contain LC_BUILD_VERSION platform 7 (IOSSIMULATOR)");
    }

    Ok(CompiledVirtualPeripherals {
        dylib_path,
        header_path,
        source_path,
    })
}

/// Compile `libXCLoomVirtualPeripherals.dylib` (macOS) or `.so` (other Unix) with
/// `clang -std=c11 -Wall -Wextra -Werror`.
pub fn compile_virtual_peripherals_dylib(output_dir: &Path) -> Result<CompiledVirtualPeripherals> {
    fs::create_dir_all(output_dir)
        .with_context(|| format!("creating dylib output dir {}", output_dir.display()))?;

    let header_path = output_dir.join("xcloom_virtual_peripherals.h");
    let source_path = output_dir.join("xcloom_virtual_peripherals.c");
    fs::write(&header_path, XCLOOM_VIRTUAL_PERIPHERALS_H)
        .with_context(|| format!("writing {}", header_path.display()))?;
    fs::write(&source_path, XCLOOM_VIRTUAL_PERIPHERALS_C)
        .with_context(|| format!("writing {}", source_path.display()))?;

    let dylib_name = if cfg!(target_os = "macos") {
        "libXCLoomVirtualPeripherals.dylib"
    } else {
        "libXCLoomVirtualPeripherals.so"
    };
    let dylib_path = output_dir.join(dylib_name);

    let mut cmd = Command::new("clang");
    cmd.args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIC"]);
    if cfg!(target_os = "macos") {
        cmd.args([
            "-dynamiclib",
            "-install_name",
            "@rpath/libXCLoomVirtualPeripherals.dylib",
        ]);
    } else {
        cmd.arg("-shared");
    }
    cmd.arg("-o").arg(&dylib_path).arg(&source_path);
    if !cfg!(target_os = "macos") {
        cmd.arg("-lm");
    }

    let out = cmd
        .output()
        .context("invoking clang to compile libXCLoomVirtualPeripherals")?;
    if !out.status.success() {
        bail!(
            "clang failed compiling libXCLoomVirtualPeripherals (status={}):\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    Ok(CompiledVirtualPeripherals {
        dylib_path,
        header_path,
        source_path,
    })
}

/// Inspect undefined symbols of a compiled dynamic library via `/usr/bin/nm -u`.
pub fn inspect_undefined_symbols_nm(dylib_path: &Path) -> Result<Vec<String>> {
    let nm_path = if cfg!(target_os = "macos") {
        "/usr/bin/nm"
    } else {
        "nm"
    };
    let out = Command::new(nm_path)
        .arg("-u")
        .arg(dylib_path)
        .output()
        .with_context(|| format!("invoking {nm_path} -u on {}", dylib_path.display()))?;
    if !out.status.success() {
        bail!(
            "{nm_path} -u failed (status={}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let symbols = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    Ok(symbols)
}

/// Assert that an undefined symbol table contains zero references to TCC-guarded
/// macOS/iOS audio, camera, or location frameworks.
pub fn assert_zero_tcc_media_symbols(undefined_symbols: &[String]) -> Result<()> {
    let mut violations = Vec::new();
    for sym in undefined_symbols {
        let lower = sym.to_ascii_lowercase();
        for forbidden in FORBIDDEN_TCC_MEDIA_SYMBOLS {
            if sym.contains(forbidden) || lower.contains(&forbidden.to_ascii_lowercase()) {
                violations.push(format!("{sym} (matched '{forbidden}')"));
            }
        }
    }
    if !violations.is_empty() {
        bail!(
            "forbidden TCC-guarded hardware media/location symbols detected in dylib: {}",
            violations.join(", ")
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use tempfile::TempDir;

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            max_shrink_iters: 64,
            failure_persistence: None,
            .. ProptestConfig::default()
        })]

        #[test]
        fn prop_wav_pcm16_mono_stereo_round_trip(
            sample_rate in prop::sample::select(vec![8_000u32, 16_000, 22_050, 44_100, 48_000]),
            channels in prop::sample::select(vec![1u16, 2u16]),
            frames in 0usize..=512,
            seed in any::<u64>(),
        ) {
            let mut state = seed ^ 0x9e37_79b9_7f4a_7c15;
            let count = frames * usize::from(channels);
            let mut samples = Vec::with_capacity(count);
            for _ in 0..count {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                samples.push((state & 0xffff) as i16);
            }
            let wav = WavPcm16 {
                sample_rate,
                channels,
                samples,
            };
            let encoded = encode_wav_pcm16(&wav).unwrap();
            prop_assert_eq!(&encoded[0..4], b"RIFF");
            prop_assert_eq!(&encoded[8..12], b"WAVE");
            prop_assert_eq!(encoded.len(), 44 + count * 2);

            let decoded = decode_wav_pcm16(&encoded).unwrap();
            prop_assert_eq!(decoded, wav);
        }
    }

    #[test]
    fn sine_wave_generation_and_controller_fixtures_round_trip() {
        let tmp = TempDir::new().unwrap();
        let ctrl = VirtualPeripheralController::new(tmp.path()).unwrap();

        let sine = generate_sine_wave_pcm16(440.0, 16_000, 1, 800, 0.8).unwrap();
        assert_eq!(sine.samples.len(), 800);
        assert!(sine.samples.iter().any(|&s| s > 20_000));
        assert!(sine.samples.iter().any(|&s| s < -20_000));

        ctrl.write_audio_wav(&sine).unwrap();
        assert_eq!(ctrl.read_audio_wav().unwrap(), sine);

        // Camera RGBA round-trip
        let rgba = vec![
            10, 20, 30, 255, 40, 50, 60, 255, // row 0
            70, 80, 90, 255, 100, 110, 120, 255, // row 1
        ];
        ctrl.write_camera_rgba(2, 2, &rgba).unwrap();
        let (w, h, read_rgba) = ctrl.read_camera_rgba().unwrap();
        assert_eq!((w, h, read_rgba), (2, 2, rgba));

        // GPS tunnel -> street transition
        let tunnel = VirtualLocation {
            lat: 37.7749,
            lon: -122.4194,
            accuracy_m: 150.0,
            signal_lost: true,
        };
        ctrl.set_location(&tunnel).unwrap();
        assert_eq!(ctrl.read_location().unwrap(), tunnel);

        let street = VirtualLocation {
            lat: 37.7755,
            lon: -122.4188,
            accuracy_m: 4.5,
            signal_lost: false,
        };
        ctrl.set_location(&street).unwrap();
        assert_eq!(ctrl.read_location().unwrap(), street);

        // StoreKit default + per-product override
        let mut overrides = BTreeMap::new();
        overrides.insert("com.example.yearly".to_string(), StoreKitSimState::Refunded);
        ctrl.set_storekit_entitlements(StoreKitSimState::BillingRetry, &overrides)
            .unwrap();
        assert_eq!(
            ctrl.read_storekit_state(None).unwrap(),
            StoreKitSimState::BillingRetry
        );
        assert_eq!(
            ctrl.read_storekit_state(Some("com.example.monthly"))
                .unwrap(),
            StoreKitSimState::BillingRetry
        );
        assert_eq!(
            ctrl.read_storekit_state(Some("com.example.yearly"))
                .unwrap(),
            StoreKitSimState::Refunded
        );
    }

    #[test]
    fn tcc_symbol_gate_detects_forbidden_symbols_and_accepts_libc() {
        let clean = vec![
            "_fopen".to_string(),
            "_fread".to_string(),
            "_strtod".to_string(),
        ];
        assert!(assert_zero_tcc_media_symbols(&clean).is_ok());

        for bad in [
            "_OBJC_CLASS_$_AVCaptureSession",
            "_AudioUnitInitialize",
            "_AVAudioRecorder",
        ] {
            let syms = vec!["_fopen".to_string(), bad.to_string()];
            assert!(
                assert_zero_tcc_media_symbols(&syms).is_err(),
                "must reject forbidden symbol {bad}"
            );
        }
    }

    #[test]
    fn wav_decoder_rejects_malformed_and_unsupported_inputs() {
        // Truncated header
        assert!(decode_wav_pcm16(b"RIFF").is_err());

        // Valid baseline, then corrupt key fields
        let valid = encode_wav_pcm16(&WavPcm16 {
            sample_rate: 16_000,
            channels: 1,
            samples: vec![100, -100, 200, -200],
        })
        .unwrap();

        // Non-PCM format (IEEE float = 3)
        let mut non_pcm = valid.clone();
        non_pcm[20..22].copy_from_slice(&3u16.to_le_bytes());
        assert!(decode_wav_pcm16(&non_pcm).is_err());

        // Unsupported channel count (3 channels)
        let mut bad_ch = valid.clone();
        bad_ch[22..24].copy_from_slice(&3u16.to_le_bytes());
        assert!(decode_wav_pcm16(&bad_ch).is_err());

        // Unsupported 24-bit depth
        let mut bad_bps = valid.clone();
        bad_bps[34..36].copy_from_slice(&24u16.to_le_bytes());
        assert!(decode_wav_pcm16(&bad_bps).is_err());

        // Unaligned data chunk size (odd byte count)
        let mut bad_data = valid;
        bad_data[40..44].copy_from_slice(&5u32.to_le_bytes());
        assert!(decode_wav_pcm16(&bad_data).is_err());
    }

    #[test]
    fn virtual_peripherals_platform_validation_accepts_macos_and_ios_simulator_only() {
        assert_eq!(
            validate_virtual_peripherals_platform("macos").unwrap(),
            "macos"
        );
        assert_eq!(
            validate_virtual_peripherals_platform("ios-simulator").unwrap(),
            "ios-simulator"
        );
        let td = tempfile::TempDir::new().unwrap();
        for unsupported in ["ios", "ios-device", "visionos"] {
            let err =
                compile_virtual_peripherals_dylib_for_platform(td.path(), unsupported).unwrap_err();
            assert!(
                err.to_string()
                    .contains("XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED"),
                "expected XCLOOM-SANDBOX-PLATFORM-UNSUPPORTED for {unsupported}, got: {err}"
            );
        }
    }

    #[test]
    fn virtual_peripheral_config_rejects_invalid_network_chaos_and_ignores_nested_unrelated_keys() {
        let nested_unrelated: VirtualPeripheralConfig = serde_json::from_str(
            r#"{"unrelated":{"lat":1.23,"lon":4.56,"state":"expired","network_chaos":{"mode":"http-fault"}}}"#,
        )
        .expect("parse unrelated nested config");
        assert!(nested_unrelated.location.is_none());
        assert!(nested_unrelated.effective_storekit_state().is_none());
        assert!(nested_unrelated.network_chaos.is_none());

        let bad_status = VirtualPeripheralConfig {
            network_chaos: Some(VirtualNetworkChaosConfig {
                mode: "http-fault".to_string(),
                match_hosts: vec!["127.0.0.1".to_string()],
                path_prefix: "/api/fault".to_string(),
                status_code: Some(200),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(bad_status.validate().is_err());

        let blackhole_with_latency = VirtualPeripheralConfig {
            network_chaos: Some(VirtualNetworkChaosConfig {
                mode: "blackhole".to_string(),
                match_hosts: vec!["127.0.0.1".to_string()],
                path_prefix: "/api/fault".to_string(),
                latency_ms: Some(1500),
                ..Default::default()
            }),
            ..Default::default()
        };
        let bh_err = blackhole_with_latency
            .validate()
            .expect_err("blackhole + latency_ms > 0 must fail closed");
        assert!(
            bh_err.to_string().contains("XCLOOM-SANDBOX-CHAOS-INVALID"),
            "expected XCLOOM-SANDBOX-CHAOS-INVALID, got: {bh_err}"
        );
    }
}
