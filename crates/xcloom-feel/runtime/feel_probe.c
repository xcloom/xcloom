#ifdef __APPLE__

#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <mach/thread_act.h>
#include <mach/thread_status.h>
#include <math.h>
#include <pthread.h>
#ifdef XCLOOM_FEEL_HAS_QOS_SIGACTION
#include <pthread/qos.h>
#endif
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_feature)
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#endif
#endif

#ifndef MH_DYLIB_IN_CACHE
#define MH_DYLIB_IN_CACHE 0x80000000u
#endif

#define XCLOOM_MAX_STACK_FRAMES 64
#define XCLOOM_MAX_HITCH_STACKS 32
#define XCLOOM_MAX_HITCHES 256
#define XCLOOM_MAX_INTERACTIONS 64
#define XCLOOM_MAX_DEAD_TAPS 256
#define XCLOOM_MAX_IDLE_SPINS 128
#define XCLOOM_MAX_BODY_VIEWS 256
#define XCLOOM_MAX_DISCOVERED_BODIES 256
#define XCLOOM_MAX_TRAIT_STEPS 64
#define XCLOOM_MAX_IMAGE_UUID_CACHE 64
#define XCLOOM_MAX_SANCOV_SNAPSHOT_ENTRIES 4096
#define XCLOOM_SANCOV_SECTION_MAGIC 0x58434c4f4f4d5343ULL
#define XCLOOM_HITCH_SAMPLE_INTERVAL_NS 3000000ULL /* 3ms continuous sampling cadence */
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
#define XCLOOM_MAX_SCROLL_JUMPS 256
#endif
#define XCLOOM_WAKEUP_RING_CAP 512
#define XCLOOM_COMPLETED_RING_CAP 16
#define XCLOOM_LF_RING_CAP 1024
#define XCLOOM_SYM_NAME_LEN 256
#define XCLOOM_IMAGE_NAME_LEN 128
#define XCLOOM_LABEL_LEN 128

typedef struct {
    uintptr_t address;
    uintptr_t image_load_address;
    uint64_t pc_offset;
    char image_uuid[36];
    char symbol[XCLOOM_SYM_NAME_LEN];
    char image[XCLOOM_IMAGE_NAME_LEN];
} XCLoomCapturedFrame;

typedef struct {
    uint32_t sample_count;
    size_t frame_count;
    uintptr_t raw_pcs[XCLOOM_MAX_STACK_FRAMES];
} XCLoomSampledStack;

typedef struct {
    uint64_t seq;
    uint64_t start_ns;
    double duration_ms;
    double budget_ms;
    double sample_overhead_us;
    uint32_t total_samples;
    size_t stack_count;
    size_t dominant_stack_idx;
    XCLoomSampledStack stacks[XCLOOM_MAX_HITCH_STACKS];
} XCLoomHitchRecord;

typedef struct {
    char image_uuid[36];
    uintptr_t image_load_address;
    uint64_t func_pc_offset;
    uint64_t eval_count;
} XCLoomSancovEntry;

typedef size_t (*XCLoomSancovSnapshotFn)(
    XCLoomSancovEntry *out_entries,
    size_t max_entries,
    uint64_t *out_total_hits
);

typedef uint64_t (*XCLoomSancovU64QueryFn)(void);

typedef struct {
    uint64_t magic;
    XCLoomSancovSnapshotFn snapshot_fn;
} XCLoomSancovSectionDescriptorV1;

typedef struct {
    uint64_t magic;
    XCLoomSancovSnapshotFn snapshot_fn;
    XCLoomSancovU64QueryFn last_dropped_fn;
    XCLoomSancovU64QueryFn total_hits_fn;
    XCLoomSancovU64QueryFn main_thread_hits_fn;
} XCLoomSancovSectionDescriptorV2;

typedef struct {
    uintptr_t base;
    char uuid[36];
    char name[XCLOOM_IMAGE_NAME_LEN];
} XCLoomImageUuidCacheSlot;

typedef enum {
    XCLOOM_EVT_NONE = 0,
    XCLOOM_EVT_BODY_EVAL = 1
} XCLoomLockFreeEventKind;

typedef struct {
    _Atomic uint64_t seq;
    uint8_t kind;
    uint64_t ts_ns;
    char label[XCLOOM_LABEL_LEN];
} XCLoomLockFreeEventSlot;

typedef struct {
    uint64_t token;
    int active;
    char target[XCLOOM_LABEL_LEN];
    char hit_view_class[XCLOOM_LABEL_LEN];
    char accessibility_label[XCLOOM_LABEL_LEN];
    char occluding_view[XCLOOM_LABEL_LEN];
    uint64_t start_ns;
    uint64_t touch_up_ns;
    uint64_t deadline_ns;
    uint64_t start_body_evals;
    uint64_t start_sancov_hits;
    uint64_t start_route_events;
    uint64_t start_side_effects;
} XCLoomInteractionWindow;

typedef struct {
    uint64_t ts_ns;
    char target[XCLOOM_LABEL_LEN];
    char hit_view_class[XCLOOM_LABEL_LEN];
    char accessibility_label[XCLOOM_LABEL_LEN];
    char occluding_view[XCLOOM_LABEL_LEN];
    double window_ms;
    uint64_t body_evals;
    uint64_t route_events;
    uint64_t side_effect_signals;
} XCLoomDeadTapRecord;

typedef struct {
    uint64_t ts_ns;
    uint64_t callbacks_in_window;
    double window_ms;
    double settle_ms;
} XCLoomIdleSpinRecord;

typedef struct {
    char view_name[XCLOOM_LABEL_LEN];
    uint64_t count;
} XCLoomBodyViewCounter;

typedef struct {
    uint64_t ts_ns;
    char override_id[XCLOOM_LABEL_LEN];
    char style[32];
    char dynamic_type[48];
    char direction[16];
    uint32_t width_pt;
    uint32_t height_pt;
} XCLoomTraitSweepRecord;

#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
typedef struct {
    uint64_t ts_ns;
    char scroll_view[XCLOOM_LABEL_LEN];
    double delta_pt;
    double delta_x_pt;
    double delta_y_pt;
    double previous_offset_pt;
    double current_offset_pt;
    double content_size_delta_y_pt;
    double frame_timestamp_ms;
    int user_tracking;
    int animated;
    char reason[64];
} XCLoomScrollJumpRecord;

extern void xcloom_feel_scroll_sensor_start(double jump_threshold_pt);
extern void xcloom_feel_scroll_sensor_stop(void);
extern void xcloom_feel_scroll_sensor_set_idle_paused(int paused);
#endif

/* Lock-free state shared between CFRunLoopObservers (main thread) and watcher thread */
static _Atomic mach_port_t g_main_mach_thread = MACH_PORT_NULL;
static pthread_t g_main_pthread;
static uintptr_t g_main_stack_bottom = 0;
static uintptr_t g_main_stack_top = 0;
static CFRunLoopObserverRef g_runloop_begin_observer = NULL;
static CFRunLoopObserverRef g_runloop_end_observer = NULL;
static pthread_t g_watcher_thread;
static int g_watcher_started = 0;
static _Atomic int g_observer_active = 0;
static _Atomic int g_watcher_active = 0;
static _Atomic uint64_t g_probe_init_ns = 0;
static _Atomic uint64_t g_probe_init_epoch_ms = 0;
static _Atomic uint64_t g_runloop_iterations = 0;
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
static _Atomic uint64_t g_scroll_hook_calls = 0;
#endif
static _Atomic uint64_t g_interaction_hook_calls = 0;
static _Atomic int g_probe_enabled = 0;
static _Atomic int g_watcher_stop = 0;
static _Atomic int g_sweep_paused = 0;
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
static _Atomic int g_idle_pause_requested = 0;
static void xcloom_feel_sync_scroll_sensor_pause(void) {
    int paused = (atomic_load_explicit(&g_sweep_paused, memory_order_acquire) != 0) ||
                 (atomic_load_explicit(&g_idle_pause_requested, memory_order_acquire) != 0);
    xcloom_feel_scroll_sensor_set_idle_paused(paused);
}
#endif
static _Atomic int g_shutdown_once = 0;
static volatile sig_atomic_t g_signal_flush_requested = 0;
static _Atomic XCLoomSancovSnapshotFn g_sancov_snapshot_fn = NULL;
static _Atomic XCLoomSancovU64QueryFn g_sancov_last_dropped_fn = NULL;
static _Atomic XCLoomSancovU64QueryFn g_sancov_main_hits_fn = NULL;

#ifdef XCLOOM_FEEL_HAS_QOS_SIGACTION
static struct sigaction g_prev_sigusr2_action;
static int g_has_prev_sigusr2_action = 0;
#endif

/* Parity sequence counter: even = idle, odd = busy */
static _Atomic uint64_t g_busy_seq = 0;
static _Atomic uint64_t g_busy_start_ns = 0;

/* Lock-free single-writer seqlock ring of completed RunLoop bursts (zero torn reads) */
typedef struct {
    _Atomic uint64_t seqlock; /* even = committed, odd = writer active */
    _Atomic uint64_t seq;
    _Atomic uint64_t start_ns;
    _Atomic uint64_t duration_ns;
} XCLoomCompletedSlot;

static XCLoomCompletedSlot g_completed_ring[XCLOOM_COMPLETED_RING_CAP];
static _Atomic uint64_t g_completed_write_idx = 0;

/* Main-thread-only cycle guard to count one wakeup per RunLoop iteration */
static int g_main_counted_this_cycle = 0;

/* Single-producer (main thread) / single-consumer (watcher + flush) wakeup ring */
static _Atomic uint64_t g_wakeup_ring[XCLOOM_WAKEUP_RING_CAP];
static _Atomic uint64_t g_wakeup_write_idx = 0;

/* Interaction activity counters */
static _Atomic uint64_t g_total_body_evals = 0;
static _Atomic uint64_t g_route_events = 0;
static _Atomic uint64_t g_side_effect_signals = 0;

/* Configuration: 2.0s default idle settle window; 300ms post-touch-up dead_tap window */
static double g_hitch_budget_ms = 8.33;
static uint64_t g_hitch_budget_ns = 8330000ULL;
static double g_default_idle_settle_ms = 2000.0;
static uint64_t g_dead_tap_window_ns = 300000000ULL;
static char g_report_path[1024] = {0};

/* Lock-free MPSC event ring */
static XCLoomLockFreeEventSlot g_lf_ring[XCLOOM_LF_RING_CAP];
static _Atomic uint64_t g_lf_tail = 0;
static _Atomic uint64_t g_lf_head = 0;
static _Atomic uint64_t g_lf_dropped = 0;
static _Atomic int g_lf_drop_warned = 0;
static _Atomic int g_lf_ring_ready = 0;

static pthread_mutex_t g_events_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_io_lock = PTHREAD_MUTEX_INITIALIZER;

static XCLoomHitchRecord g_hitches[XCLOOM_MAX_HITCHES];
static size_t g_hitch_count = 0;
static uint64_t g_hitches_dropped = 0;
static XCLoomHitchRecord g_pending_hitch;
static XCLoomHitchRecord g_unsampled_hitch;
static int g_has_pending_hitch = 0;
static uint64_t g_last_recorded_hitch_seq = 0;
static double g_max_hitch_ms = 0.0;
static XCLoomCapturedFrame g_io_sym_frames[XCLOOM_MAX_STACK_FRAMES];

static XCLoomImageUuidCacheSlot g_image_uuid_cache[XCLOOM_MAX_IMAGE_UUID_CACHE];
static size_t g_image_uuid_cache_len = 0;

static XCLoomInteractionWindow g_interactions[XCLOOM_MAX_INTERACTIONS];
static uint64_t g_next_interaction_token = 1;
static XCLoomDeadTapRecord g_dead_taps[XCLOOM_MAX_DEAD_TAPS];
static size_t g_dead_tap_count = 0;

static int g_idle_check_active = 0;
static int g_idle_quiescence_checked = 0;
static int g_idle_spin_reported_this_window = 0;
static uint64_t g_idle_check_start_ns = 0;
static uint64_t g_idle_settle_ns = 2000000000ULL;
static XCLoomIdleSpinRecord g_idle_spins[XCLOOM_MAX_IDLE_SPINS];
static size_t g_idle_spin_count = 0;

static XCLoomBodyViewCounter g_body_views[XCLOOM_MAX_BODY_VIEWS];
static size_t g_body_view_count = 0;
static uint64_t g_explicit_body_eval_calls = 0;
static uint64_t g_discovered_body_symbols = 0;
static uint64_t g_scanned_user_images = 0;
static uint64_t g_skipped_shared_cache_images = 0;
static char g_discovered_body_names[XCLOOM_MAX_DISCOVERED_BODIES][XCLOOM_SYM_NAME_LEN];

static XCLoomTraitSweepRecord g_trait_steps[XCLOOM_MAX_TRAIT_STEPS];
static size_t g_trait_step_count = 0;

#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
static XCLoomScrollJumpRecord g_scroll_jumps[XCLOOM_MAX_SCROLL_JUMPS];
static size_t g_scroll_jump_count = 0;
#endif

static inline uint64_t xcloom_now_ns(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static inline uint64_t xcloom_now_epoch_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0ULL;
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static inline double xcloom_elapsed_ms(uint64_t ts_ns) {
    uint64_t init_ns = atomic_load_explicit(&g_probe_init_ns, memory_order_acquire);
    if (init_ns == 0ULL || ts_ns <= init_ns) {
        return 0.0;
    }
    return (double)(ts_ns - init_ns) / 1000000.0;
}

static inline double xcloom_finite_or_zero(double v) {
    return isfinite(v) ? v : 0.0;
}

static inline uint64_t xcloom_current_sancov_interaction_hits(void) {
    /* Dead-tap liveness MUST check main-thread SanCov hits only (`pthread_main_np()`),
     * never process-wide totals, so background timers/Tasks/network callbacks cannot mask a dead UI tap. */
    XCLoomSancovU64QueryFn main_fn =
        atomic_load_explicit(&g_sancov_main_hits_fn, memory_order_acquire);
    if (main_fn) {
        return main_fn();
    }
    return 0ULL;
}

static void xcloom_capture_main_thread_identity(void) {
    if (atomic_load_explicit(&g_main_mach_thread, memory_order_acquire) != MACH_PORT_NULL) {
        return;
    }
    pthread_t pt = pthread_self();
    uintptr_t stack_top = (uintptr_t)pthread_get_stackaddr_np(pt);
    size_t stack_size = pthread_get_stacksize_np(pt);
    if (stack_top > stack_size && stack_size >= 4096) {
        g_main_pthread = pt;
        g_main_stack_top = stack_top;
        g_main_stack_bottom = stack_top - stack_size;
        mach_port_t port = mach_thread_self();
        atomic_store_explicit(&g_main_mach_thread, port, memory_order_release);
    }
}

static int xcloom_validate_symtab_bounds(
    const struct segment_command_64 *linkedit_seg,
    const struct symtab_command *sym_cmd
) {
    if (!linkedit_seg || !sym_cmd || sym_cmd->nsyms == 0 || sym_cmd->strsize == 0) {
        return 0;
    }
    uint64_t file_start = linkedit_seg->fileoff;
    uint64_t file_end = file_start + linkedit_seg->filesize;
    if (file_end < file_start) return 0;

    uint64_t sym_bytes = (uint64_t)sym_cmd->nsyms * (uint64_t)sizeof(struct nlist_64);
    uint64_t sym_end = (uint64_t)sym_cmd->symoff + sym_bytes;
    uint64_t str_end = (uint64_t)sym_cmd->stroff + (uint64_t)sym_cmd->strsize;
    if (sym_end < (uint64_t)sym_cmd->symoff || str_end < (uint64_t)sym_cmd->stroff) {
        return 0;
    }
    if ((uint64_t)sym_cmd->symoff < file_start || sym_end > file_end) return 0;
    if ((uint64_t)sym_cmd->stroff < file_start || str_end > file_end) return 0;
    return 1;
}

/* Strip PAC & TBI upper bits from an instruction address (`xpaci` / `ptrauth_strip` + 47-bit mask). */
static inline uintptr_t xcloom_strip_pac(uintptr_t ptr) {
    if (ptr == 0) return 0;
#if defined(__arm64__) || defined(__aarch64__)
#if defined(__has_feature)
#if __has_feature(ptrauth_calls)
    ptr = (uintptr_t)ptrauth_strip((void *)ptr, ptrauth_key_return_address);
#endif
#endif
    if ((ptr & 0xffff800000000000ULL) != 0ULL) {
        ptr &= 0x00007fffffffffffULL;
    }
#endif
    return ptr;
}

/* Strip Swift async extended frame marker (bit 60: `1ULL << 60`) and ARM64 data PAC/TBI bits
 * from a frame pointer before checking stack bounds (`next_fp > fp && next_fp <= max_fp`). */
static inline uintptr_t xcloom_clean_fp(uintptr_t raw_fp) {
    if (raw_fp == 0) return 0;
#if defined(__arm64__) || defined(__aarch64__)
    uintptr_t fp = raw_fp & ~(1ULL << 60);
#if defined(__has_feature)
#if __has_feature(ptrauth_calls)
    fp = (uintptr_t)ptrauth_strip((void *)fp, ptrauth_key_frame_pointer);
#endif
#endif
    if ((fp & 0xffff800000000000ULL) != 0ULL) {
        fp &= 0x00007fffffffffffULL;
    }
    return fp;
#else
    return raw_fp;
#endif
}

static void xcloom_copy_str(char *dst, size_t dst_cap, const char *src, const char *fallback) {
    if (!dst || dst_cap == 0) return;
    const char *use = (src && src[0] != '\0') ? src : (fallback ? fallback : "");
    size_t len = strlen(use);
    if (len >= dst_cap) {
        len = dst_cap - 1;
    }
    if (len > 0) {
        memcpy(dst, use, len);
    }
    dst[len] = '\0';
}

static const char *xcloom_path_basename(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

static int xcloom_is_swiftui_body_symbol(const char *sname) {
    if (!sname) return 0;
    size_t len = strlen(sname);
    int has_swift_prefix =
        (strncmp(sname, "_$s", 3) == 0) ||
        (strncmp(sname, "$s", 2) == 0) ||
        (strncmp(sname, "_$e", 3) == 0) ||
        (strncmp(sname, "$e", 2) == 0);
    if (!has_swift_prefix) return 0;
    if (len >= 12 && strcmp(sname + (len - 9), "4bodyQrvg") == 0) {
        return 1;
    }
    /* Also detect SwiftUI.View / ViewModifier protocol witness thunks (`...7SwiftUI...4body...TW`). */
    if (len >= 20 && strcmp(sname + (len - 2), "TW") == 0 &&
        strstr(sname, "7SwiftUI") != NULL && strstr(sname, "4body") != NULL) {
        return 1;
    }
    return 0;
}

static int xcloom_is_user_image(
    uint32_t img_idx,
    const struct mach_header_64 *mh,
    const struct mach_header_64 *self_mh
) {
    if (!mh || mh == self_mh || mh->magic != MH_MAGIC_64) return 0;
    if ((mh->flags & MH_DYLIB_IN_CACHE) != 0) {
        g_skipped_shared_cache_images++;
        return 0;
    }
    const char *img_name = _dyld_get_image_name(img_idx);
    if (img_name) {
        if (strncmp(img_name, "/System/", 8) == 0 ||
            strncmp(img_name, "/usr/lib/", 9) == 0 ||
            strncmp(img_name, "/Library/Apple/", 15) == 0 ||
            strncmp(img_name, "/Developer/", 11) == 0 ||
            strstr(img_name, ".simruntime/") != NULL ||
            strstr(img_name, "/CoreSimulator/Profiles/Runtimes/") != NULL ||
            strstr(img_name, "libXCLoomFeelProbe") != NULL) {
            return 0;
        }
    }
    return 1;
}

static void xcloom_extract_macho_uuid_str(const struct mach_header_64 *mh, char out_uuid[36]) {
    out_uuid[0] = '\0';
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const uint8_t *cmd_ptr = (const uint8_t *)(mh + 1);
    const uint8_t *cmd_end = cmd_ptr + mh->sizeofcmds;
    static const char HEX[] = "0123456789ABCDEF";
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (cmd_ptr + sizeof(struct load_command) > cmd_end) break;
        const struct load_command *lc = (const struct load_command *)cmd_ptr;
        if (lc->cmdsize < sizeof(struct load_command) || cmd_ptr + lc->cmdsize > cmd_end) break;
        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            const struct uuid_command *uc = (const struct uuid_command *)lc;
            for (size_t b = 0; b < 16; b++) {
                out_uuid[b * 2] = HEX[(uc->uuid[b] >> 4) & 0x0f];
                out_uuid[b * 2 + 1] = HEX[uc->uuid[b] & 0x0f];
            }
            out_uuid[32] = '\0';
            return;
        }
        cmd_ptr += lc->cmdsize;
    }
}

static void xcloom_scan_image_for_body_getters(const struct mach_header_64 *mh) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const uint8_t *cmd_start = (const uint8_t *)(mh + 1);
    const uint8_t *cmd_end = cmd_start + mh->sizeofcmds;
    const uint8_t *cmd_ptr = cmd_start;

    const struct segment_command_64 *text_seg = NULL;
    const struct segment_command_64 *data_seg = NULL;
    const struct segment_command_64 *linkedit_seg = NULL;
    const struct symtab_command *sym_cmd = NULL;

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (cmd_ptr + sizeof(struct load_command) > cmd_end) break;
        const struct load_command *lc = (const struct load_command *)cmd_ptr;
        if (lc->cmdsize < sizeof(struct load_command) || cmd_ptr + lc->cmdsize > cmd_end) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                text_seg = seg;
            } else if (strncmp(seg->segname, "__DATA", 16) == 0) {
                data_seg = seg;
            } else if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) {
                linkedit_seg = seg;
            }
        } else if (lc->cmd == LC_SYMTAB && lc->cmdsize >= sizeof(struct symtab_command)) {
            sym_cmd = (const struct symtab_command *)lc;
        }
        cmd_ptr += lc->cmdsize;
    }

    if (!text_seg) {
        return;
    }
    intptr_t slide = (intptr_t)mh - (intptr_t)text_seg->vmaddr;

    /* Discover embedded `sancov_body_rt.c` descriptor in `__DATA,__xcloom_scov` without `_dlsym`. */
    if (data_seg &&
        (atomic_load_explicit(&g_sancov_snapshot_fn, memory_order_acquire) == NULL ||
         atomic_load_explicit(&g_sancov_main_hits_fn, memory_order_acquire) == NULL)) {
        const struct section_64 *sects = (const struct section_64 *)(data_seg + 1);
        const uint8_t *seg_end = (const uint8_t *)data_seg + data_seg->cmdsize;
        for (uint32_t s = 0; s < data_seg->nsects; s++) {
            if ((const uint8_t *)(&sects[s + 1]) > seg_end) break;
            if (strncmp(sects[s].sectname, "__xcloom_scov", 16) == 0 &&
                sects[s].size >= sizeof(XCLoomSancovSectionDescriptorV1)) {
                const XCLoomSancovSectionDescriptorV1 *desc =
                    (const XCLoomSancovSectionDescriptorV1 *)((intptr_t)sects[s].addr + slide);
                if (desc->magic == XCLOOM_SANCOV_SECTION_MAGIC && desc->snapshot_fn != NULL) {
                    if (sects[s].size >= sizeof(XCLoomSancovSectionDescriptorV2)) {
                        const XCLoomSancovSectionDescriptorV2 *desc2 =
                            (const XCLoomSancovSectionDescriptorV2 *)desc;
                        if (desc2->last_dropped_fn != NULL) {
                            atomic_store_explicit(
                                &g_sancov_last_dropped_fn,
                                desc2->last_dropped_fn,
                                memory_order_release
                            );
                        }
                        if (desc2->main_thread_hits_fn != NULL) {
                            atomic_store_explicit(
                                &g_sancov_main_hits_fn,
                                desc2->main_thread_hits_fn,
                                memory_order_release
                            );
                        }
                    }
                    atomic_store_explicit(&g_sancov_snapshot_fn, desc->snapshot_fn, memory_order_release);
                }
                break;
            }
        }
    }

    if (!xcloom_validate_symtab_bounds(linkedit_seg, sym_cmd)) {
        return;
    }

    uintptr_t linkedit_base = (uintptr_t)(
        (intptr_t)linkedit_seg->vmaddr + slide - (intptr_t)linkedit_seg->fileoff
    );
    const struct nlist_64 *syms = (const struct nlist_64 *)(linkedit_base + sym_cmd->symoff);
    const char *strs = (const char *)(linkedit_base + sym_cmd->stroff);

    for (uint32_t i = 0; i < sym_cmd->nsyms; i++) {
        if ((syms[i].n_type & N_STAB) != 0) continue;
        if ((syms[i].n_type & N_TYPE) != N_SECT) continue;
        uint32_t strx = syms[i].n_un.n_strx;
        if (strx == 0 || strx >= sym_cmd->strsize) continue;
        const char *sname = strs + strx;
        if (xcloom_is_swiftui_body_symbol(sname)) {
            if (g_discovered_body_symbols < XCLOOM_MAX_DISCOVERED_BODIES) {
                xcloom_copy_str(
                    g_discovered_body_names[g_discovered_body_symbols],
                    XCLOOM_SYM_NAME_LEN,
                    sname,
                    ""
                );
            }
            g_discovered_body_symbols++;
        }
    }
}

static void xcloom_feel_scan_user_images(void) {
    Dl_info self_info;
    const struct mach_header_64 *self_mh = NULL;
    if (dladdr((const void *)&xcloom_feel_scan_user_images, &self_info) && self_info.dli_fbase) {
        self_mh = (const struct mach_header_64 *)self_info.dli_fbase;
    }

    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const struct mach_header_64 *mh = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (xcloom_is_user_image(i, mh, self_mh)) {
            g_scanned_user_images++;
            xcloom_scan_image_for_body_getters(mh);
        }
    }
}

/* Lock-free, allocation-free Mach thread_suspend + ARM_THREAD_STATE64 FP walk + thread_resume.
 * Masks Swift async bit 60 (`1ULL << 60`) and ARM64 PAC/TBI bits on every frame pointer. */
static size_t xcloom_capture_main_stack_lockfree(
    uintptr_t *out_pcs,
    size_t max_frames,
    double *out_overhead_us
) {
    if (!out_pcs || max_frames == 0) return 0;
    mach_port_t target = atomic_load_explicit(&g_main_mach_thread, memory_order_acquire);
    if (target == MACH_PORT_NULL) return 0;
    if (pthread_equal(pthread_self(), g_main_pthread)) return 0;

    uintptr_t stack_bottom = g_main_stack_bottom;
    uintptr_t stack_top = g_main_stack_top;
    if (stack_bottom == 0 || stack_top <= stack_bottom + 2u * sizeof(uintptr_t)) {
        return 0;
    }

    uint64_t t0 = xcloom_now_ns();
    if (thread_suspend(target) != KERN_SUCCESS) {
        return 0;
    }

    size_t count = 0;
    /* No malloc, locks, dladdr, or stdio calls permitted before thread_resume below. */
#if defined(__arm64__) || defined(__aarch64__)
    arm_thread_state64_t state;
    mach_msg_type_number_t state_count = ARM_THREAD_STATE64_COUNT;
    if (thread_get_state(
            target,
            ARM_THREAD_STATE64,
            (thread_state_t)&state,
            &state_count
        ) == KERN_SUCCESS) {
        uintptr_t pc = xcloom_strip_pac((uintptr_t)__darwin_arm_thread_state64_get_pc(state));
        uintptr_t lr = xcloom_strip_pac((uintptr_t)__darwin_arm_thread_state64_get_lr(state));
        uintptr_t fp = xcloom_clean_fp((uintptr_t)__darwin_arm_thread_state64_get_fp(state));
        uintptr_t sp = xcloom_clean_fp((uintptr_t)__darwin_arm_thread_state64_get_sp(state));

        if (pc != 0 && count < max_frames) {
            out_pcs[count++] = pc;
        }
        if (lr != 0 && lr != pc && count < max_frames) {
            out_pcs[count++] = lr;
        }

        if (sp >= stack_bottom && sp < stack_top) {
            uintptr_t max_fp = stack_top - (2u * sizeof(uintptr_t));
            for (size_t depth = 0; depth < max_frames && count < max_frames; depth++) {
                if (fp == 0) break;
                if ((fp & (uintptr_t)0x7u) != 0u) break;
                if (fp < sp || fp > max_fp) break;

                const uintptr_t *frame = (const uintptr_t *)fp;
                uintptr_t raw_fp = frame[0];
                uintptr_t next_fp = xcloom_clean_fp(raw_fp);
                uintptr_t saved_lr = xcloom_strip_pac(frame[1]);
                if (saved_lr != 0) {
                    if (!(depth == 0 && count >= 2 && saved_lr == out_pcs[1])) {
                        out_pcs[count++] = saved_lr;
                    }
                }
                if (next_fp <= fp || next_fp > max_fp) break;
                fp = next_fp;
            }
        }
    }
#elif defined(__x86_64__)
    x86_thread_state64_t state;
    mach_msg_type_number_t state_count = x86_THREAD_STATE64_COUNT;
    if (thread_get_state(
            target,
            x86_THREAD_STATE64,
            (thread_state_t)&state,
            &state_count
        ) == KERN_SUCCESS) {
        uintptr_t pc = (uintptr_t)state.__rip;
        uintptr_t fp = (uintptr_t)state.__rbp;
        uintptr_t sp = (uintptr_t)state.__rsp;
        if (pc != 0 && count < max_frames) {
            out_pcs[count++] = pc;
        }
        if (sp >= stack_bottom && sp < stack_top) {
            uintptr_t max_fp = stack_top - (2u * sizeof(uintptr_t));
            for (size_t depth = 0; depth < max_frames && count < max_frames; depth++) {
                if (fp == 0) break;
                if ((fp & (uintptr_t)0x7u) != 0u) break;
                if (fp < sp || fp > max_fp) break;

                const uintptr_t *frame = (const uintptr_t *)fp;
                uintptr_t next_fp = frame[0];
                uintptr_t saved_rip = frame[1];
                if (saved_rip != 0) {
                    out_pcs[count++] = saved_rip;
                }
                if (next_fp <= fp || next_fp > max_fp) break;
                fp = next_fp;
            }
        }
    }
#endif

    (void)thread_resume(target);
    uint64_t t1 = xcloom_now_ns();
    if (out_overhead_us) {
        *out_overhead_us = (t1 > t0) ? ((double)(t1 - t0) / 1000.0) : 0.0;
    }
    return count;
}

static void xcloom_lookup_cached_image_uuid(
    const struct mach_header_64 *mh,
    const char *dli_fname,
    char out_uuid[36],
    char out_name[XCLOOM_IMAGE_NAME_LEN]
) {
    out_uuid[0] = '\0';
    out_name[0] = '\0';
    if (!mh) {
        if (dli_fname) {
            xcloom_copy_str(out_name, XCLOOM_IMAGE_NAME_LEN, xcloom_path_basename(dli_fname), "");
        }
        return;
    }
    uintptr_t key = (uintptr_t)mh;
    for (size_t i = 0; i < g_image_uuid_cache_len; i++) {
        if (g_image_uuid_cache[i].base == key) {
            xcloom_copy_str(out_uuid, 36, g_image_uuid_cache[i].uuid, "");
            xcloom_copy_str(out_name, XCLOOM_IMAGE_NAME_LEN, g_image_uuid_cache[i].name, "");
            return;
        }
    }

    xcloom_extract_macho_uuid_str(mh, out_uuid);
    xcloom_copy_str(
        out_name,
        XCLOOM_IMAGE_NAME_LEN,
        dli_fname ? xcloom_path_basename(dli_fname) : "",
        ""
    );

    if (g_image_uuid_cache_len < XCLOOM_MAX_IMAGE_UUID_CACHE) {
        XCLoomImageUuidCacheSlot *slot = &g_image_uuid_cache[g_image_uuid_cache_len++];
        slot->base = key;
        xcloom_copy_str(slot->uuid, sizeof(slot->uuid), out_uuid, "");
        xcloom_copy_str(slot->name, sizeof(slot->name), out_name, "");
    }
}

/* Watcher-thread PC metadata capture: O(1) `dladdr` + cached `LC_UUID` + `pc_offset` (`pc - base`).
 * Never linear-scans `LC_SYMTAB` on the watcher thread; unexported symbols resolve host-side via DWARF. */
static void xcloom_symbolicate_pcs(
    const uintptr_t *pcs,
    size_t count,
    XCLoomCapturedFrame *out_frames
) {
    for (size_t i = 0; i < count; i++) {
        uintptr_t clean_pc = xcloom_strip_pac(pcs[i]);
        out_frames[i].address = clean_pc;
        out_frames[i].image_load_address = 0;
        out_frames[i].pc_offset = 0;
        out_frames[i].image_uuid[0] = '\0';
        out_frames[i].symbol[0] = '\0';
        out_frames[i].image[0] = '\0';

        Dl_info dli;
        memset(&dli, 0, sizeof(dli));
        if (dladdr((const void *)clean_pc, &dli)) {
            const struct mach_header_64 *mh = (const struct mach_header_64 *)dli.dli_fbase;
            if (mh) {
                uintptr_t load_addr = (uintptr_t)mh;
                out_frames[i].image_load_address = load_addr;
                if (clean_pc >= load_addr) {
                    out_frames[i].pc_offset = (uint64_t)(clean_pc - load_addr);
                }
            }
            xcloom_lookup_cached_image_uuid(
                mh,
                dli.dli_fname,
                out_frames[i].image_uuid,
                out_frames[i].image
            );
            if (dli.dli_sname && dli.dli_sname[0] != '\0') {
                xcloom_copy_str(out_frames[i].symbol, XCLOOM_SYM_NAME_LEN, dli.dli_sname, "");
            }
        }
    }
}

static void xcloom_select_dominant_hitch_stack(XCLoomHitchRecord *rec) {
    if (!rec || rec->stack_count == 0) {
        if (rec) rec->dominant_stack_idx = 0;
        return;
    }
    size_t best_idx = 0;
    uint32_t best_samples = rec->stacks[0].sample_count;
    for (size_t i = 1; i < rec->stack_count; i++) {
        if (rec->stacks[i].sample_count > best_samples) {
            best_samples = rec->stacks[i].sample_count;
            best_idx = i;
        }
    }
    rec->dominant_stack_idx = best_idx;
}

static void xcloom_commit_hitch_locked(XCLoomHitchRecord *rec) {
    if (!rec) return;
    xcloom_select_dominant_hitch_stack(rec);
    if (rec->seq > g_last_recorded_hitch_seq) {
        g_last_recorded_hitch_seq = rec->seq;
    }
    if (rec->duration_ms > g_max_hitch_ms) {
        g_max_hitch_ms = rec->duration_ms;
    }
    if (g_hitch_count < XCLOOM_MAX_HITCHES) {
        g_hitches[g_hitch_count++] = *rec;
    } else {
        g_hitches_dropped++;
    }
}

static void xcloom_record_completed_burst_waitfree(
    uint64_t seq,
    uint64_t start_ns,
    uint64_t dur_ns
) {
    uint64_t w = atomic_load_explicit(&g_completed_write_idx, memory_order_relaxed);
    XCLoomCompletedSlot *slot = &g_completed_ring[w & (XCLOOM_COMPLETED_RING_CAP - 1)];
    uint64_t g = atomic_load_explicit(&slot->seqlock, memory_order_relaxed);
    atomic_store_explicit(&slot->seqlock, g + 1, memory_order_relaxed);
    atomic_thread_fence(memory_order_release);
    atomic_store_explicit(&slot->seq, seq, memory_order_relaxed);
    atomic_store_explicit(&slot->start_ns, start_ns, memory_order_relaxed);
    atomic_store_explicit(&slot->duration_ns, dur_ns, memory_order_relaxed);
    atomic_store_explicit(&slot->seqlock, g + 2, memory_order_release);
    atomic_store_explicit(&g_completed_write_idx, w + 1, memory_order_release);
}

static int xcloom_read_completed_slot(
    uint64_t idx,
    uint64_t *out_seq,
    uint64_t *out_start_ns,
    uint64_t *out_dur_ns
) {
    const XCLoomCompletedSlot *slot = &g_completed_ring[idx & (XCLOOM_COMPLETED_RING_CAP - 1)];
    for (int attempt = 0; attempt < 64; attempt++) {
        uint64_t g1 = atomic_load_explicit(&slot->seqlock, memory_order_acquire);
        if ((g1 & 1ULL) != 0ULL) {
            continue;
        }
        uint64_t seq = atomic_load_explicit(&slot->seq, memory_order_relaxed);
        uint64_t start_ns = atomic_load_explicit(&slot->start_ns, memory_order_relaxed);
        uint64_t dur = atomic_load_explicit(&slot->duration_ns, memory_order_relaxed);
        atomic_thread_fence(memory_order_acquire);
        uint64_t g2 = atomic_load_explicit(&slot->seqlock, memory_order_acquire);
        if (g1 == g2) {
            *out_seq = seq;
            if (out_start_ns) *out_start_ns = start_ns;
            *out_dur_ns = dur;
            return 1;
        }
    }
    return 0;
}

static int xcloom_lookup_completed_duration(uint64_t target_seq, uint64_t *out_dur_ns) {
    uint64_t w = atomic_load_explicit(&g_completed_write_idx, memory_order_acquire);
    uint64_t count = (w < XCLOOM_COMPLETED_RING_CAP) ? w : XCLOOM_COMPLETED_RING_CAP;
    uint64_t start = w - count;
    for (uint64_t idx = w; idx > start; idx--) {
        uint64_t seq = 0;
        uint64_t start_ns = 0;
        uint64_t dur = 0;
        if (xcloom_read_completed_slot(idx - 1, &seq, &start_ns, &dur) && seq == target_seq) {
            *out_dur_ns = dur;
            return 1;
        }
    }
    return 0;
}

static void xcloom_finalize_pending_hitch_locked(uint64_t now_ns, int force_commit) {
    if (!g_has_pending_hitch) return;
    uint64_t current_seq = atomic_load_explicit(&g_busy_seq, memory_order_acquire);
    if (current_seq != g_pending_hitch.seq || force_commit) {
        uint64_t exact_ns = 0;
        if (xcloom_lookup_completed_duration(g_pending_hitch.seq, &exact_ns)) {
            double exact_ms = (double)exact_ns / 1000000.0;
            if (exact_ms > g_pending_hitch.duration_ms) {
                g_pending_hitch.duration_ms = exact_ms;
            }
        } else if (now_ns > g_pending_hitch.start_ns) {
            double live_ms = (double)(now_ns - g_pending_hitch.start_ns) / 1000000.0;
            if (live_ms > g_pending_hitch.duration_ms) {
                g_pending_hitch.duration_ms = live_ms;
            }
        }
        xcloom_commit_hitch_locked(&g_pending_hitch);
        g_has_pending_hitch = 0;
    } else if (now_ns > g_pending_hitch.start_ns) {
        double live_ms = (double)(now_ns - g_pending_hitch.start_ns) / 1000000.0;
        if (live_ms > g_pending_hitch.duration_ms) {
            g_pending_hitch.duration_ms = live_ms;
        }
    }
}

static void xcloom_evaluate_expired_interactions_locked(uint64_t now_ns) {
    int has_expired = 0;
    for (size_t i = 0; i < XCLOOM_MAX_INTERACTIONS; i++) {
        if (g_interactions[i].active && now_ns >= g_interactions[i].deadline_ns) {
            has_expired = 1;
            break;
        }
    }
    if (!has_expired) {
        return;
    }

    uint64_t cur_body = atomic_load_explicit(&g_total_body_evals, memory_order_acquire);
    uint64_t cur_sancov = xcloom_current_sancov_interaction_hits();
    uint64_t cur_route = atomic_load_explicit(&g_route_events, memory_order_acquire);
    uint64_t cur_side = atomic_load_explicit(&g_side_effect_signals, memory_order_acquire);

    for (size_t i = 0; i < XCLOOM_MAX_INTERACTIONS; i++) {
        if (!g_interactions[i].active) continue;
        if (now_ns < g_interactions[i].deadline_ns) continue;

        uint64_t d_body = (cur_body - g_interactions[i].start_body_evals) +
                          (cur_sancov >= g_interactions[i].start_sancov_hits
                               ? (cur_sancov - g_interactions[i].start_sancov_hits)
                               : 0ULL);
        uint64_t d_route = cur_route - g_interactions[i].start_route_events;
        uint64_t d_side = cur_side - g_interactions[i].start_side_effects;
        if (d_body == 0 && d_route == 0 && d_side == 0) {
            if (g_dead_tap_count < XCLOOM_MAX_DEAD_TAPS) {
                XCLoomDeadTapRecord *rec = &g_dead_taps[g_dead_tap_count++];
                rec->ts_ns = now_ns;
                xcloom_copy_str(rec->target, XCLOOM_LABEL_LEN, g_interactions[i].target, "unknown");
                xcloom_copy_str(
                    rec->hit_view_class,
                    XCLOOM_LABEL_LEN,
                    g_interactions[i].hit_view_class,
                    ""
                );
                xcloom_copy_str(
                    rec->accessibility_label,
                    XCLOOM_LABEL_LEN,
                    g_interactions[i].accessibility_label,
                    ""
                );
                xcloom_copy_str(
                    rec->occluding_view,
                    XCLOOM_LABEL_LEN,
                    g_interactions[i].occluding_view,
                    ""
                );
                uint64_t base_ns = (g_interactions[i].touch_up_ns > 0)
                    ? g_interactions[i].touch_up_ns
                    : g_interactions[i].start_ns;
                rec->window_ms = (now_ns > base_ns)
                    ? ((double)(now_ns - base_ns) / 1000000.0)
                    : ((double)g_dead_tap_window_ns / 1000000.0);
                rec->body_evals = 0;
                rec->route_events = 0;
                rec->side_effect_signals = 0;
            }
        }
        g_interactions[i].active = 0;
    }
}

static void xcloom_evaluate_idle_locked(uint64_t now_ns, int force_eval) {
    if (!g_idle_check_active || g_idle_spin_reported_this_window) return;
    uint64_t after_settle_ns = g_idle_check_start_ns + g_idle_settle_ns;
    if (now_ns <= after_settle_ns) return;
    if (!force_eval && now_ns < after_settle_ns + 100000000ULL) return;
    g_idle_quiescence_checked = 1;

    uint64_t write_idx = atomic_load_explicit(&g_wakeup_write_idx, memory_order_acquire);
    uint64_t total_stored = (write_idx < XCLOOM_WAKEUP_RING_CAP) ? write_idx : XCLOOM_WAKEUP_RING_CAP;
    uint64_t start_idx = write_idx - total_stored;

    uint64_t ts[XCLOOM_WAKEUP_RING_CAP];
    size_t n = 0;
    for (uint64_t idx = start_idx; idx < write_idx && n < XCLOOM_WAKEUP_RING_CAP; idx++) {
        uint64_t val = atomic_load_explicit(
            &g_wakeup_ring[idx & (XCLOOM_WAKEUP_RING_CAP - 1)],
            memory_order_acquire
        );
        if (val >= after_settle_ns && val <= now_ns) {
            if (n == 0 || val >= ts[n - 1]) {
                ts[n++] = val;
            }
        }
    }

    size_t left = 0;
    size_t max_in_window = 0;
    for (size_t right = 0; right < n; right++) {
        while (left <= right && ts[right] - ts[left] > 100000000ULL) {
            left++;
        }
        size_t window_count = right - left + 1;
        if (window_count > max_in_window) {
            max_in_window = window_count;
        }
    }

    if (max_in_window > 2) {
        if (g_idle_spin_count < XCLOOM_MAX_IDLE_SPINS) {
            XCLoomIdleSpinRecord *rec = &g_idle_spins[g_idle_spin_count++];
            rec->ts_ns = now_ns;
            rec->callbacks_in_window = (uint64_t)max_in_window;
            rec->window_ms = 100.0;
            rec->settle_ms = (double)g_idle_settle_ns / 1000000.0;
        }
        g_idle_spin_reported_this_window = 1;
    }
}

static void xcloom_fprint_json_str(FILE *fp, const char *s) {
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
            unsigned char c = *p;
            if (c == '"') {
                fputs("\\\"", fp);
            } else if (c == '\\') {
                fputs("\\\\", fp);
            } else if (c == '\b') {
                fputs("\\b", fp);
            } else if (c == '\f') {
                fputs("\\f", fp);
            } else if (c == '\n') {
                fputs("\\n", fp);
            } else if (c == '\r') {
                fputs("\\r", fp);
            } else if (c == '\t') {
                fputs("\\t", fp);
            } else if (c < 0x20) {
                fprintf(fp, "\\u%04x", (unsigned int)c);
            } else {
                fputc((int)c, fp);
            }
        }
    }
    fputc('"', fp);
}

static void xcloom_fprint_frame_json(FILE *fp, const XCLoomCapturedFrame *fr) {
    fprintf(fp, "{\"address\":\"0x%llx\",\"symbol\":", (unsigned long long)fr->address);
    if (fr->symbol[0] != '\0') {
        xcloom_fprint_json_str(fp, fr->symbol);
    } else {
        fputs("null", fp);
    }
    fputs(",\"image\":", fp);
    if (fr->image[0] != '\0') {
        xcloom_fprint_json_str(fp, fr->image);
    } else {
        fputs("null", fp);
    }
    if (fr->image_uuid[0] != '\0') {
        fputs(",\"image_uuid\":", fp);
        xcloom_fprint_json_str(fp, fr->image_uuid);
    }
    if (fr->image_load_address != 0) {
        fprintf(
            fp,
            ",\"image_load_address\":\"0x%llx\",\"pc_offset\":%llu",
            (unsigned long long)fr->image_load_address,
            (unsigned long long)fr->pc_offset
        );
    }
    fputc('}', fp);
}

static void xcloom_lf_init_ring(void) {
    if (atomic_load_explicit(&g_lf_ring_ready, memory_order_acquire) != 0) {
        return;
    }
    for (uint64_t i = 0; i < XCLOOM_LF_RING_CAP; i++) {
        atomic_store_explicit(&g_lf_ring[i].seq, i, memory_order_relaxed);
    }
    atomic_store_explicit(&g_lf_tail, 0, memory_order_relaxed);
    atomic_store_explicit(&g_lf_head, 0, memory_order_relaxed);
    atomic_store_explicit(&g_lf_ring_ready, 1, memory_order_release);
}

static int xcloom_lf_enqueue(uint8_t kind, uint64_t ts_ns, const char *label) {
    if (atomic_load_explicit(&g_lf_ring_ready, memory_order_acquire) == 0) {
        xcloom_lf_init_ring();
    }
    uint64_t pos = atomic_load_explicit(&g_lf_tail, memory_order_relaxed);
    for (int tries = 0; tries < 64; tries++) {
        XCLoomLockFreeEventSlot *slot = &g_lf_ring[pos & (XCLOOM_LF_RING_CAP - 1)];
        uint64_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        int64_t diff = (int64_t)seq - (int64_t)pos;
        if (diff == 0) {
            if (atomic_compare_exchange_weak_explicit(
                    &g_lf_tail,
                    &pos,
                    pos + 1,
                    memory_order_relaxed,
                    memory_order_relaxed
                )) {
                slot->kind = kind;
                slot->ts_ns = ts_ns;
                xcloom_copy_str(slot->label, XCLOOM_LABEL_LEN, label, "");
                atomic_store_explicit(&slot->seq, pos + 1, memory_order_release);
                return 1;
            }
        } else if (diff < 0) {
            atomic_fetch_add_explicit(&g_lf_dropped, 1, memory_order_relaxed);
            return 0;
        } else {
            pos = atomic_load_explicit(&g_lf_tail, memory_order_relaxed);
        }
    }
    atomic_fetch_add_explicit(&g_lf_dropped, 1, memory_order_relaxed);
    return 0;
}

static void xcloom_lf_drain_locked(void) {
    if (atomic_load_explicit(&g_lf_ring_ready, memory_order_acquire) == 0) {
        return;
    }
    uint64_t head = atomic_load_explicit(&g_lf_head, memory_order_relaxed);
    for (size_t drained = 0; drained < XCLOOM_LF_RING_CAP; drained++) {
        XCLoomLockFreeEventSlot *slot = &g_lf_ring[head & (XCLOOM_LF_RING_CAP - 1)];
        uint64_t seq = atomic_load_explicit(&slot->seq, memory_order_acquire);
        if (seq != head + 1) {
            break;
        }

        uint8_t kind = slot->kind;
        char label[XCLOOM_LABEL_LEN];
        memcpy(label, slot->label, XCLOOM_LABEL_LEN);

        atomic_store_explicit(&slot->seq, head + XCLOOM_LF_RING_CAP, memory_order_release);
        head++;
        atomic_store_explicit(&g_lf_head, head, memory_order_relaxed);

        if (kind == XCLOOM_EVT_BODY_EVAL) {
            const char *name = (label[0] != '\0') ? label : "UnnamedView";
            g_explicit_body_eval_calls++;
            int found = 0;
            for (size_t i = 0; i < g_body_view_count; i++) {
                if (strcmp(g_body_views[i].view_name, name) == 0) {
                    g_body_views[i].count++;
                    found = 1;
                    break;
                }
            }
            if (!found && g_body_view_count < XCLOOM_MAX_BODY_VIEWS) {
                xcloom_copy_str(
                    g_body_views[g_body_view_count].view_name,
                    XCLOOM_LABEL_LEN,
                    name,
                    "UnnamedView"
                );
                g_body_views[g_body_view_count].count = 1;
                g_body_view_count++;
            }
        }
    }
}

typedef struct {
    size_t hitch_count;
    uint64_t hitches_dropped;
    uint64_t ring_dropped;
    double max_hitch_ms;
    XCLoomHitchRecord hitches[XCLOOM_MAX_HITCHES];

    size_t dead_tap_count;
    XCLoomDeadTapRecord dead_taps[XCLOOM_MAX_DEAD_TAPS];

    int idle_quiescence_checked;
    size_t idle_spin_count;
    XCLoomIdleSpinRecord idle_spins[XCLOOM_MAX_IDLE_SPINS];

    size_t body_view_count;
    uint64_t explicit_body_eval_calls;
    uint64_t discovered_body_symbols;
    uint64_t scanned_user_images;
    uint64_t skipped_shared_cache_images;
    XCLoomBodyViewCounter body_views[XCLOOM_MAX_BODY_VIEWS];

    int has_sancov_provider;
    size_t sancov_entry_count;
    uint64_t sancov_total_hits;
    uint64_t sancov_dropped;
    XCLoomSancovEntry sancov_entries[XCLOOM_MAX_SANCOV_SNAPSHOT_ENTRIES];

    size_t trait_step_count;
    XCLoomTraitSweepRecord trait_steps[XCLOOM_MAX_TRAIT_STEPS];

#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    size_t scroll_jump_count;
    XCLoomScrollJumpRecord scroll_jumps[XCLOOM_MAX_SCROLL_JUMPS];
#endif
} XCLoomReportSnapshot;

static XCLoomReportSnapshot g_report_snapshot;

static void xcloom_capture_snapshot_locked(XCLoomReportSnapshot *snap) {
    xcloom_lf_drain_locked();

    snap->hitch_count = g_hitch_count;
    snap->hitches_dropped = g_hitches_dropped;
    snap->ring_dropped = atomic_load_explicit(&g_lf_dropped, memory_order_acquire);
    snap->max_hitch_ms = g_max_hitch_ms;
    if (g_hitch_count > 0) {
        memcpy(snap->hitches, g_hitches, g_hitch_count * sizeof(XCLoomHitchRecord));
    }

    snap->dead_tap_count = g_dead_tap_count;
    if (g_dead_tap_count > 0) {
        memcpy(snap->dead_taps, g_dead_taps, g_dead_tap_count * sizeof(XCLoomDeadTapRecord));
    }

    snap->idle_quiescence_checked = g_idle_quiescence_checked;
    snap->idle_spin_count = g_idle_spin_count;
    if (g_idle_spin_count > 0) {
        memcpy(snap->idle_spins, g_idle_spins, g_idle_spin_count * sizeof(XCLoomIdleSpinRecord));
    }

    snap->body_view_count = g_body_view_count;
    snap->explicit_body_eval_calls = g_explicit_body_eval_calls;
    snap->discovered_body_symbols = g_discovered_body_symbols;
    snap->scanned_user_images = g_scanned_user_images;
    snap->skipped_shared_cache_images = g_skipped_shared_cache_images;
    if (g_body_view_count > 0) {
        memcpy(snap->body_views, g_body_views, g_body_view_count * sizeof(XCLoomBodyViewCounter));
    }

    snap->has_sancov_provider = 0;
    snap->sancov_entry_count = 0;
    snap->sancov_total_hits = 0;
    snap->sancov_dropped = 0;

    snap->trait_step_count = g_trait_step_count;
    if (g_trait_step_count > 0) {
        memcpy(snap->trait_steps, g_trait_steps, g_trait_step_count * sizeof(XCLoomTraitSweepRecord));
    }

#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    snap->scroll_jump_count = g_scroll_jump_count;
    if (g_scroll_jump_count > 0) {
        memcpy(snap->scroll_jumps, g_scroll_jumps, g_scroll_jump_count * sizeof(XCLoomScrollJumpRecord));
    }
#endif
}

static void xcloom_write_snapshot_to_disk(const char *path, XCLoomReportSnapshot *snap) {
    if (!path || path[0] == '\0' || !snap) return;

    XCLoomSancovSnapshotFn sancov_fn =
        atomic_load_explicit(&g_sancov_snapshot_fn, memory_order_acquire);
    if (sancov_fn) {
        snap->has_sancov_provider = 1;
        snap->sancov_entry_count = sancov_fn(
            snap->sancov_entries,
            XCLOOM_MAX_SANCOV_SNAPSHOT_ENTRIES,
            &snap->sancov_total_hits
        );
        XCLoomSancovU64QueryFn dropped_fn =
            atomic_load_explicit(&g_sancov_last_dropped_fn, memory_order_acquire);
        if (dropped_fn) {
            snap->sancov_dropped = dropped_fn();
        }
    }

    char tmp_path[1088];
    int n = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", path, (int)getpid());
    if (n <= 0 || (size_t)n >= sizeof(tmp_path)) return;

    FILE *fp = fopen(tmp_path, "w");
    if (!fp) return;

    const char *body_state = "unsupported_abi";
    const char *body_reason = NULL;
    if (snap->explicit_body_eval_calls > 0) {
        body_state = "measured";
    } else if (snap->has_sancov_provider && snap->sancov_entry_count > 0) {
        body_state = "sancov_raw";
        body_reason = "compiler SanitizerCoverage PC counters recorded; resolve against .dSYM / Mach-O via xcloom-sym to filter SwiftUI.View.body witnesses";
    } else if (snap->discovered_body_symbols == 0) {
        body_reason = "no SwiftUI body.getter (_$s...4bodyQrvg) symbols, SanitizerCoverage counters, or explicit xcloom_feel_record_body_eval calls observed in user images";
    } else {
        body_reason = "discovered static SwiftUI body symbols; build with feel_body_coverage_swift_flags() or call xcloom_feel_record_body_eval to measure evaluations";
    }

#if defined(__arm64__) || defined(__aarch64__)
    const char *mach_arch = "arm64";
#elif defined(__x86_64__)
    const char *mach_arch = "x86_64";
#else
    const char *mach_arch = "unknown";
#endif

    int observer_active = atomic_load_explicit(&g_observer_active, memory_order_acquire) != 0;
    int watcher_active = atomic_load_explicit(&g_watcher_active, memory_order_acquire) != 0;
    uint64_t runloop_iterations = atomic_load_explicit(&g_runloop_iterations, memory_order_acquire);
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    uint64_t scroll_hook_calls = atomic_load_explicit(&g_scroll_hook_calls, memory_order_acquire);
#endif
    uint64_t interaction_hook_calls = atomic_load_explicit(&g_interaction_hook_calls, memory_order_acquire);
    uint64_t init_epoch_ms = atomic_load_explicit(&g_probe_init_epoch_ms, memory_order_acquire);
    double flush_ts_ms = xcloom_elapsed_ms(xcloom_now_ns());

    /* 1. probe_init */
    fprintf(
        fp,
        "{\"event\":\"probe_init\",\"ts_ms\":0.000,\"epoch_ms\":%llu,"
        "\"pid\":%d,\"hitch_budget_ms\":%.3f,\"idle_settle_ms\":%.3f,"
        "\"body_counter_state\":",
        (unsigned long long)init_epoch_ms,
        (int)getpid(),
        xcloom_finite_or_zero(g_hitch_budget_ms),
        xcloom_finite_or_zero(g_default_idle_settle_ms)
    );
    xcloom_fprint_json_str(fp, body_state);
    fprintf(
        fp,
        ",\"discovered_body_symbols\":%llu,\"scanned_user_images\":%llu,"
        "\"skipped_shared_cache_images\":%llu,\"mach_arch\":",
        (unsigned long long)snap->discovered_body_symbols,
        (unsigned long long)snap->scanned_user_images,
        (unsigned long long)snap->skipped_shared_cache_images
    );
    xcloom_fprint_json_str(fp, mach_arch);
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    fprintf(
        fp,
        ",\"observer_active\":%s,\"watcher_active\":%s,"
        "\"runloop_iterations\":%llu,\"scroll_hook_calls\":%llu,\"interaction_hook_calls\":%llu}\n",
        observer_active ? "true" : "false",
        watcher_active ? "true" : "false",
        (unsigned long long)runloop_iterations,
        (unsigned long long)scroll_hook_calls,
        (unsigned long long)interaction_hook_calls
    );
#else
    fprintf(
        fp,
        ",\"observer_active\":%s,\"watcher_active\":%s,"
        "\"runloop_iterations\":%llu,\"interaction_hook_calls\":%llu}\n",
        observer_active ? "true" : "false",
        watcher_active ? "true" : "false",
        (unsigned long long)runloop_iterations,
        (unsigned long long)interaction_hook_calls
    );
#endif

    /* 2. hitches */
    for (size_t i = 0; i < snap->hitch_count; i++) {
        const XCLoomHitchRecord *h = &snap->hitches[i];
        const XCLoomSampledStack *dom =
            (h->stack_count > 0 && h->dominant_stack_idx < h->stack_count)
                ? &h->stacks[h->dominant_stack_idx]
                : NULL;
        size_t dom_frame_count = dom ? dom->frame_count : 0;
        uint32_t sample_cnt =
            (h->total_samples > 0) ? h->total_samples : (dom_frame_count > 0 ? 1u : 0u);
        fprintf(
            fp,
            "{\"event\":\"hitch\",\"ts_ms\":%.3f,\"code\":\"MAIN_THREAD_HITCH\",\"duration_ms\":%.3f,"
            "\"budget_ms\":%.3f,\"sample_overhead_us\":%.3f,\"sample_count\":%u,\"frames\":[",
            xcloom_finite_or_zero(xcloom_elapsed_ms(h->start_ns)),
            xcloom_finite_or_zero(h->duration_ms),
            xcloom_finite_or_zero(h->budget_ms),
            xcloom_finite_or_zero(h->sample_overhead_us),
            (unsigned int)sample_cnt
        );
        if (dom && dom_frame_count > 0) {
            xcloom_symbolicate_pcs(dom->raw_pcs, dom_frame_count, g_io_sym_frames);
            for (size_t f = 0; f < dom_frame_count; f++) {
                if (f > 0) fputc(',', fp);
                xcloom_fprint_frame_json(fp, &g_io_sym_frames[f]);
            }
        }
        fputs("]", fp);
        if (h->stack_count > 0) {
            fputs(",\"sampled_stacks\":[", fp);
            for (size_t s = 0; s < h->stack_count; s++) {
                if (s > 0) fputc(',', fp);
                fprintf(
                    fp,
                    "{\"sample_count\":%u,\"frames\":[",
                    (unsigned int)h->stacks[s].sample_count
                );
                if (h->stacks[s].frame_count > 0) {
                    xcloom_symbolicate_pcs(
                        h->stacks[s].raw_pcs,
                        h->stacks[s].frame_count,
                        g_io_sym_frames
                    );
                    for (size_t f = 0; f < h->stacks[s].frame_count; f++) {
                        if (f > 0) fputc(',', fp);
                        xcloom_fprint_frame_json(fp, &g_io_sym_frames[f]);
                    }
                }
                fputs("]}", fp);
            }
            fputs("]", fp);
        }
        fputs("}\n", fp);
    }

    /* 3. body_eval_summary */
    fprintf(
        fp,
        "{\"event\":\"body_eval_summary\",\"ts_ms\":%.3f,\"state\":",
        xcloom_finite_or_zero(flush_ts_ms)
    );
    xcloom_fprint_json_str(fp, body_state);
    fputs(",\"reason\":", fp);
    if (body_reason) {
        xcloom_fprint_json_str(fp, body_reason);
    } else {
        fputs("null", fp);
    }
    fprintf(
        fp,
        ",\"total_evals\":%llu,\"discovered_body_symbols\":%llu,\"discovered_body_symbol_names\":[",
        (unsigned long long)atomic_load_explicit(&g_total_body_evals, memory_order_acquire),
        (unsigned long long)snap->discovered_body_symbols
    );
    size_t emit_discovered = (snap->discovered_body_symbols < XCLOOM_MAX_DISCOVERED_BODIES)
        ? (size_t)snap->discovered_body_symbols
        : XCLOOM_MAX_DISCOVERED_BODIES;
    for (size_t i = 0; i < emit_discovered; i++) {
        if (i > 0) fputc(',', fp);
        xcloom_fprint_json_str(fp, g_discovered_body_names[i]);
    }
    fputs("],\"per_view\":{", fp);
    for (size_t i = 0; i < snap->body_view_count; i++) {
        if (i > 0) fputc(',', fp);
        xcloom_fprint_json_str(fp, snap->body_views[i].view_name);
        fprintf(fp, ":%llu", (unsigned long long)snap->body_views[i].count);
    }
    fputc('}', fp);
    if (snap->has_sancov_provider) {
        fprintf(
            fp,
            ",\"sancov_truncated\":%s,\"sancov_dropped\":%llu",
            (snap->sancov_dropped > 0) ? "true" : "false",
            (unsigned long long)snap->sancov_dropped
        );
    }
    if (snap->has_sancov_provider && snap->sancov_entry_count > 0) {
        fputs(",\"sancov_counts\":[", fp);
        for (size_t i = 0; i < snap->sancov_entry_count; i++) {
            if (i > 0) fputc(',', fp);
            const XCLoomSancovEntry *se = &snap->sancov_entries[i];
            fputs("{\"image_uuid\":", fp);
            xcloom_fprint_json_str(fp, se->image_uuid);
            fprintf(
                fp,
                ",\"image_load_address\":\"0x%llx\",\"func_pc_offset\":%llu,\"eval_count\":%llu}",
                (unsigned long long)se->image_load_address,
                (unsigned long long)se->func_pc_offset,
                (unsigned long long)se->eval_count
            );
        }
        fputc(']', fp);
    }
    fputs("}\n", fp);

    /* 4. scroll_anchor_jump events */
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    for (size_t i = 0; i < snap->scroll_jump_count; i++) {
        const XCLoomScrollJumpRecord *j = &snap->scroll_jumps[i];
        fprintf(
            fp,
            "{\"event\":\"scroll_anchor_jump\",\"ts_ms\":%.3f,\"code\":\"SCROLL_ANCHOR_JUMP\",\"scroll_view\":",
            xcloom_finite_or_zero(xcloom_elapsed_ms(j->ts_ns))
        );
        xcloom_fprint_json_str(fp, j->scroll_view);
        fprintf(
            fp,
            ",\"delta_pt\":%.3f,\"delta_x_pt\":%.3f,\"delta_y_pt\":%.3f,"
            "\"previous_offset_pt\":%.3f,\"current_offset_pt\":%.3f,"
            "\"content_size_delta_y_pt\":%.3f,\"frame_timestamp_ms\":%.3f,"
            "\"user_tracking\":%s,\"animated\":%s,\"reason\":",
            xcloom_finite_or_zero(j->delta_pt),
            xcloom_finite_or_zero(j->delta_x_pt),
            xcloom_finite_or_zero(j->delta_y_pt),
            xcloom_finite_or_zero(j->previous_offset_pt),
            xcloom_finite_or_zero(j->current_offset_pt),
            xcloom_finite_or_zero(j->content_size_delta_y_pt),
            xcloom_finite_or_zero(j->frame_timestamp_ms),
            j->user_tracking ? "true" : "false",
            j->animated ? "true" : "false"
        );
        xcloom_fprint_json_str(fp, j->reason);
        fputs("}\n", fp);
    }
#endif

    /* 5. dead_interaction_target events */
    for (size_t i = 0; i < snap->dead_tap_count; i++) {
        const XCLoomDeadTapRecord *d = &snap->dead_taps[i];
        fprintf(
            fp,
            "{\"event\":\"dead_interaction_target\",\"ts_ms\":%.3f,\"code\":\"DEAD_INTERACTION_TARGET\",\"target\":",
            xcloom_finite_or_zero(xcloom_elapsed_ms(d->ts_ns))
        );
        xcloom_fprint_json_str(fp, d->target);
        fprintf(
            fp,
            ",\"window_ms\":%.3f,\"body_evals\":%llu,\"scroll_or_route_events\":%llu,"
            "\"side_effect_signals\":%llu",
            xcloom_finite_or_zero(d->window_ms),
            (unsigned long long)d->body_evals,
            (unsigned long long)d->route_events,
            (unsigned long long)d->side_effect_signals
        );
        if (d->hit_view_class[0] != '\0') {
            fputs(",\"hit_view_class\":", fp);
            xcloom_fprint_json_str(fp, d->hit_view_class);
        }
        if (d->accessibility_label[0] != '\0') {
            fputs(",\"accessibility_label\":", fp);
            xcloom_fprint_json_str(fp, d->accessibility_label);
        }
        if (d->occluding_view[0] != '\0') {
            fputs(",\"occluding_view\":", fp);
            xcloom_fprint_json_str(fp, d->occluding_view);
        }
        fputs("}\n", fp);
    }

    /* 6. idle_cpu_spin events */
    for (size_t i = 0; i < snap->idle_spin_count; i++) {
        const XCLoomIdleSpinRecord *s = &snap->idle_spins[i];
        fprintf(
            fp,
            "{\"event\":\"idle_cpu_spin\",\"ts_ms\":%.3f,\"code\":\"IDLE_CPU_SPIN\","
            "\"callbacks_in_window\":%llu,\"window_ms\":%.3f,\"settle_ms\":%.3f}\n",
            xcloom_finite_or_zero(xcloom_elapsed_ms(s->ts_ns)),
            (unsigned long long)s->callbacks_in_window,
            xcloom_finite_or_zero(s->window_ms),
            xcloom_finite_or_zero(s->settle_ms)
        );
    }

    /* 7. trait_sweep_step events */
    for (size_t i = 0; i < snap->trait_step_count; i++) {
        const XCLoomTraitSweepRecord *t = &snap->trait_steps[i];
        fprintf(
            fp,
            "{\"event\":\"trait_sweep_step\",\"ts_ms\":%.3f,\"override_id\":",
            xcloom_finite_or_zero(xcloom_elapsed_ms(t->ts_ns))
        );
        xcloom_fprint_json_str(fp, t->override_id);
        fputs(",\"style\":", fp);
        xcloom_fprint_json_str(fp, t->style);
        fputs(",\"dynamic_type\":", fp);
        xcloom_fprint_json_str(fp, t->dynamic_type);
        fputs(",\"direction\":", fp);
        xcloom_fprint_json_str(fp, t->direction);
        fprintf(fp, ",\"width_pt\":%u,\"height_pt\":%u}\n", t->width_pt, t->height_pt);
    }

    if (snap->ring_dropped > 0 &&
        atomic_exchange_explicit(&g_lf_drop_warned, 1, memory_order_acq_rel) == 0) {
        fprintf(
            stderr,
            "xcloom-feel: lock-free event ring overflowed (ring_dropped=%llu)\n",
            (unsigned long long)snap->ring_dropped
        );
    }

    /* 8. probe_summary */
    fprintf(
        fp,
        "{\"event\":\"probe_summary\",\"ts_ms\":%.3f,\"epoch_ms\":%llu,"
        "\"total_hitches\":%zu,\"hitches_truncated\":%s,\"hitches_dropped\":%llu,"
        "\"ring_dropped\":%llu,\"sancov_truncated\":%s,\"sancov_dropped\":%llu,"
        "\"max_hitch_ms\":%.3f,\"body_counter_state\":",
        xcloom_finite_or_zero(flush_ts_ms),
        (unsigned long long)xcloom_now_epoch_ms(),
        snap->hitch_count,
        (snap->hitches_dropped > 0) ? "true" : "false",
        (unsigned long long)snap->hitches_dropped,
        (unsigned long long)snap->ring_dropped,
        (snap->sancov_dropped > 0) ? "true" : "false",
        (unsigned long long)snap->sancov_dropped,
        xcloom_finite_or_zero(snap->max_hitch_ms)
    );
    xcloom_fprint_json_str(fp, body_state);
    fputs(",\"body_counter_reason\":", fp);
    if (body_reason) {
        xcloom_fprint_json_str(fp, body_reason);
    } else {
        fputs("null", fp);
    }
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    fprintf(
        fp,
        ",\"total_body_evals\":%llu,\"discovered_body_symbols\":%llu,"
        "\"scroll_jump_count\":%zu,\"dead_tap_count\":%zu,\"idle_spin_count\":%zu,"
        "\"idle_quiescence_checked\":%s,\"idle_quiescent\":%s,"
        "\"observer_active\":%s,\"watcher_active\":%s,"
        "\"runloop_iterations\":%llu,\"scroll_hook_calls\":%llu,\"interaction_hook_calls\":%llu}\n",
        (unsigned long long)atomic_load_explicit(&g_total_body_evals, memory_order_acquire),
        (unsigned long long)snap->discovered_body_symbols,
        snap->scroll_jump_count,
        snap->dead_tap_count,
        snap->idle_spin_count,
        snap->idle_quiescence_checked ? "true" : "false",
        (snap->idle_quiescence_checked && snap->idle_spin_count == 0) ? "true" : "false",
        observer_active ? "true" : "false",
        watcher_active ? "true" : "false",
        (unsigned long long)runloop_iterations,
        (unsigned long long)scroll_hook_calls,
        (unsigned long long)interaction_hook_calls
    );
#else
    fprintf(
        fp,
        ",\"total_body_evals\":%llu,\"discovered_body_symbols\":%llu,"
        "\"dead_tap_count\":%zu,\"idle_spin_count\":%zu,"
        "\"idle_quiescence_checked\":%s,\"idle_quiescent\":%s,"
        "\"observer_active\":%s,\"watcher_active\":%s,"
        "\"runloop_iterations\":%llu,\"interaction_hook_calls\":%llu}\n",
        (unsigned long long)atomic_load_explicit(&g_total_body_evals, memory_order_acquire),
        (unsigned long long)snap->discovered_body_symbols,
        snap->dead_tap_count,
        snap->idle_spin_count,
        snap->idle_quiescence_checked ? "true" : "false",
        (snap->idle_quiescence_checked && snap->idle_spin_count == 0) ? "true" : "false",
        observer_active ? "true" : "false",
        watcher_active ? "true" : "false",
        (unsigned long long)runloop_iterations,
        (unsigned long long)interaction_hook_calls
    );
#endif

    fflush(fp);
    fclose(fp);
    (void)rename(tmp_path, path);
}

static void xcloom_write_report_unlocked(const char *path) {
    if (!path || path[0] == '\0') return;
    pthread_mutex_lock(&g_io_lock);
    pthread_mutex_lock(&g_events_lock);
    xcloom_capture_snapshot_locked(&g_report_snapshot);
    pthread_mutex_unlock(&g_events_lock);
    xcloom_write_snapshot_to_disk(path, &g_report_snapshot);
    pthread_mutex_unlock(&g_io_lock);
}

/* Dual CFRunLoopObserver callbacks:
 * - `g_runloop_begin_observer` at `order = -2147483647` starts timing BEFORE timers/sources/wakeups.
 * - `g_runloop_end_observer` at `order = 2147483647` stops timing AFTER Core Animation's
 *   `CA::Transaction::observer_callback` at `order = 2000000` on `BeforeWaiting | Exit`. */
static void xcloom_runloop_begin_observer_cb(
    CFRunLoopObserverRef observer,
    CFRunLoopActivity activity,
    void *info
) {
    (void)observer;
    (void)info;
    if (atomic_load_explicit(&g_sweep_paused, memory_order_acquire) != 0) {
        return;
    }
    if (atomic_load_explicit(&g_main_mach_thread, memory_order_relaxed) == MACH_PORT_NULL) {
        xcloom_capture_main_thread_identity();
    }
    uint64_t now_ns = xcloom_now_ns();

    if (!g_main_counted_this_cycle &&
        (activity == kCFRunLoopBeforeTimers ||
         activity == kCFRunLoopBeforeSources ||
         activity == kCFRunLoopAfterWaiting)) {
        uint64_t idx = atomic_load_explicit(&g_wakeup_write_idx, memory_order_relaxed);
        atomic_store_explicit(
            &g_wakeup_ring[idx & (XCLOOM_WAKEUP_RING_CAP - 1)],
            now_ns,
            memory_order_release
        );
        atomic_store_explicit(&g_wakeup_write_idx, idx + 1, memory_order_release);
        atomic_fetch_add_explicit(&g_runloop_iterations, 1, memory_order_release);
        g_main_counted_this_cycle = 1;
    }

    uint64_t seq = atomic_load_explicit(&g_busy_seq, memory_order_relaxed);
    if ((seq & 1ULL) == 0ULL) {
        atomic_store_explicit(&g_busy_start_ns, now_ns, memory_order_relaxed);
        atomic_thread_fence(memory_order_release);
        atomic_store_explicit(&g_busy_seq, seq + 1, memory_order_release);
    }
}

static void xcloom_runloop_end_observer_cb(
    CFRunLoopObserverRef observer,
    CFRunLoopActivity activity,
    void *info
) {
    (void)observer;
    (void)activity;
    (void)info;
    uint64_t now_ns = xcloom_now_ns();
    g_main_counted_this_cycle = 0;
    uint64_t seq = atomic_load_explicit(&g_busy_seq, memory_order_relaxed);
    if ((seq & 1ULL) == 1ULL) {
        if (atomic_load_explicit(&g_sweep_paused, memory_order_acquire) == 0) {
            uint64_t start_ns = atomic_load_explicit(&g_busy_start_ns, memory_order_relaxed);
            uint64_t dur_ns = (now_ns > start_ns) ? (now_ns - start_ns) : 0ULL;
            xcloom_record_completed_burst_waitfree(seq, start_ns, dur_ns);
        }
        atomic_store_explicit(&g_busy_seq, seq + 1, memory_order_release);
    }
}

static int xcloom_pcs_equal(const uintptr_t *a, const uintptr_t *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

/* Aggregate CPU-bound hitch samples on stable caller frames (`>= 2`), falling back
 * to frames 0/1 only when stack depth <= 2, so varying leaf PCs/LRs merge logically. */
static int xcloom_hitch_stacks_match(
    const uintptr_t *a,
    size_t na,
    const uintptr_t *b,
    size_t nb
) {
    if (na != nb) {
        return 0;
    }
    if (na == 0) {
        return 1;
    }
    if (na > 2) {
        return xcloom_pcs_equal(a + 2, b + 2, na - 2);
    }
    return xcloom_pcs_equal(a, b, na);
}

static void xcloom_merge_hitch_sample_locked(
    uint64_t seq,
    uint64_t busy_start_ns,
    uint64_t now_ns,
    double overhead_us,
    const uintptr_t *raw_pcs,
    size_t frame_count
) {
    if (!g_has_pending_hitch || g_pending_hitch.seq != seq) {
        xcloom_finalize_pending_hitch_locked(now_ns, 1);
        memset(&g_pending_hitch, 0, sizeof(g_pending_hitch));
        g_pending_hitch.seq = seq;
        g_pending_hitch.start_ns = busy_start_ns;
        g_pending_hitch.budget_ms = g_hitch_budget_ms;
        g_pending_hitch.sample_overhead_us = overhead_us;
        g_has_pending_hitch = 1;
    } else if (overhead_us > g_pending_hitch.sample_overhead_us) {
        g_pending_hitch.sample_overhead_us = overhead_us;
    }

    if (now_ns > busy_start_ns) {
        double live_ms = (double)(now_ns - busy_start_ns) / 1000000.0;
        if (live_ms > g_pending_hitch.duration_ms) {
            g_pending_hitch.duration_ms = live_ms;
        }
    }
    g_pending_hitch.total_samples++;

    if (frame_count == 0) {
        return;
    }

    /* Aggregate logically identical call stacks without running `dladdr` under g_events_lock. */
    for (size_t s = 0; s < g_pending_hitch.stack_count; s++) {
        XCLoomSampledStack *st = &g_pending_hitch.stacks[s];
        if (xcloom_hitch_stacks_match(st->raw_pcs, st->frame_count, raw_pcs, frame_count)) {
            st->sample_count++;
            return;
        }
    }

    if (g_pending_hitch.stack_count < XCLOOM_MAX_HITCH_STACKS) {
        XCLoomSampledStack *st = &g_pending_hitch.stacks[g_pending_hitch.stack_count++];
        st->sample_count = 1u;
        st->frame_count = frame_count;
        memcpy(st->raw_pcs, raw_pcs, frame_count * sizeof(uintptr_t));
    }
}

static void *xcloom_watcher_thread_main(void *arg) {
    (void)arg;
    uint64_t active_sample_seq = 0;
    uint64_t last_sample_ns = 0;
    uint64_t last_seen_completed_seq = 0;
    uint64_t last_drained_completed_idx = 0;
    uint64_t last_periodic_flush_ns = 0;

    while (!atomic_load_explicit(&g_watcher_stop, memory_order_acquire)) {
        uint64_t pre_seq = atomic_load_explicit(&g_busy_seq, memory_order_relaxed);
        struct timespec sleep_ts;
        sleep_ts.tv_sec = 0;
        sleep_ts.tv_nsec = ((pre_seq & 1ULL) != 0ULL) ? 1000000L : 2000000L;
        nanosleep(&sleep_ts, NULL);

        uint64_t now_ns = xcloom_now_ns();
        int sweep_paused = atomic_load_explicit(&g_sweep_paused, memory_order_acquire) != 0;
        uint64_t seq = atomic_load_explicit(&g_busy_seq, memory_order_acquire);

        /* 1. Continuous 3ms sampling while a main-thread stall exceeds the hitch budget */
        int should_sample = 0;
        uint64_t busy_start = 0;
        if (!sweep_paused && (seq & 1ULL) == 1ULL) {
            busy_start = atomic_load_explicit(&g_busy_start_ns, memory_order_relaxed);
            atomic_thread_fence(memory_order_acquire);
            if (atomic_load_explicit(&g_busy_seq, memory_order_acquire) == seq) {
                if (now_ns > busy_start && (now_ns - busy_start) >= g_hitch_budget_ns) {
                    if (seq != active_sample_seq ||
                        last_sample_ns == 0ULL ||
                        (now_ns > last_sample_ns &&
                         (now_ns - last_sample_ns) >= XCLOOM_HITCH_SAMPLE_INTERVAL_NS)) {
                        should_sample = 1;
                    }
                }
            }
        }

        if (should_sample) {
            uintptr_t raw_pcs[XCLOOM_MAX_STACK_FRAMES];
            double overhead_us = 0.0;
            size_t frame_count = xcloom_capture_main_stack_lockfree(
                raw_pcs,
                XCLOOM_MAX_STACK_FRAMES,
                &overhead_us
            );
            uint64_t post_sample_ns = xcloom_now_ns();

            pthread_mutex_lock(&g_events_lock);
            xcloom_merge_hitch_sample_locked(
                seq,
                busy_start,
                post_sample_ns,
                overhead_us,
                raw_pcs,
                frame_count
            );
            pthread_mutex_unlock(&g_events_lock);

            active_sample_seq = seq;
            last_sample_ns = post_sample_ns;
            now_ns = post_sample_ns;
        }

        /* 2. Finalize completed hitches, drain rings, check dead taps and idle */
        pthread_mutex_lock(&g_events_lock);
        xcloom_finalize_pending_hitch_locked(now_ns, 0);

        uint64_t completed_w = atomic_load_explicit(&g_completed_write_idx, memory_order_acquire);
        if (completed_w > last_drained_completed_idx + XCLOOM_COMPLETED_RING_CAP) {
            last_drained_completed_idx = completed_w - XCLOOM_COMPLETED_RING_CAP;
        }
        while (last_drained_completed_idx < completed_w) {
            uint64_t completed_seq = 0;
            uint64_t completed_start_ns = 0;
            uint64_t completed_dur_ns = 0;
            if (xcloom_read_completed_slot(
                    last_drained_completed_idx,
                    &completed_seq,
                    &completed_start_ns,
                    &completed_dur_ns
                )) {
                if (!sweep_paused &&
                    completed_seq != 0 &&
                    completed_seq != active_sample_seq &&
                    completed_seq > last_seen_completed_seq &&
                    completed_seq > g_last_recorded_hitch_seq &&
                    !(g_has_pending_hitch && completed_seq == g_pending_hitch.seq) &&
                    completed_dur_ns >= g_hitch_budget_ns) {
                    memset(&g_unsampled_hitch, 0, sizeof(g_unsampled_hitch));
                    g_unsampled_hitch.seq = completed_seq;
                    g_unsampled_hitch.start_ns = completed_start_ns;
                    g_unsampled_hitch.duration_ms = (double)completed_dur_ns / 1000000.0;
                    g_unsampled_hitch.budget_ms = g_hitch_budget_ms;
                    g_unsampled_hitch.sample_overhead_us = 0.0;
                    g_unsampled_hitch.total_samples = 0;
                    g_unsampled_hitch.stack_count = 0;
                    g_unsampled_hitch.dominant_stack_idx = 0;
                    xcloom_commit_hitch_locked(&g_unsampled_hitch);
                }
                if (completed_seq > last_seen_completed_seq) {
                    last_seen_completed_seq = completed_seq;
                }
            }
            last_drained_completed_idx++;
        }

        xcloom_lf_drain_locked();
        xcloom_evaluate_expired_interactions_locked(now_ns);
        if (!sweep_paused) {
            xcloom_evaluate_idle_locked(now_ns, 0);
        }

        int should_flush_now = 0;
        if (g_signal_flush_requested) {
            g_signal_flush_requested = 0;
            xcloom_finalize_pending_hitch_locked(now_ns, 1);
            should_flush_now = 1;
        } else if (g_report_path[0] != '\0') {
            if (last_periodic_flush_ns == 0) {
                if (atomic_load_explicit(&g_runloop_iterations, memory_order_acquire) > 0) {
                    should_flush_now = 1;
                }
            } else if (now_ns > last_periodic_flush_ns &&
                       (now_ns - last_periodic_flush_ns) >= 250000000ULL) {
                should_flush_now = 1;
            }
        }
        pthread_mutex_unlock(&g_events_lock);

        if (should_flush_now && g_report_path[0] != '\0') {
            xcloom_write_report_unlocked(g_report_path);
            last_periodic_flush_ns = now_ns;
        }
    }

    return NULL;
}

#ifdef XCLOOM_FEEL_HAS_QOS_SIGACTION
static void xcloom_sigaction_handler(int sig, siginfo_t *info, void *uap) {
    g_signal_flush_requested = 1;
    if (g_has_prev_sigusr2_action) {
        if ((g_prev_sigusr2_action.sa_flags & SA_SIGINFO) != 0 &&
            g_prev_sigusr2_action.sa_sigaction != NULL) {
            g_prev_sigusr2_action.sa_sigaction(sig, info, uap);
        } else if (g_prev_sigusr2_action.sa_handler != NULL &&
                   g_prev_sigusr2_action.sa_handler != SIG_DFL &&
                   g_prev_sigusr2_action.sa_handler != SIG_IGN) {
            g_prev_sigusr2_action.sa_handler(sig);
        }
    }
}
#else
static void xcloom_signal_handler(int sig) {
    (void)sig;
    g_signal_flush_requested = 1;
}
#endif

/* Public exported C hooks (`xcloom_feel_*`) */

__attribute__((visibility("default")))
void xcloom_feel_register_sancov_snapshot(XCLoomSancovSnapshotFn fn) {
    if (fn) {
        atomic_store_explicit(&g_sancov_snapshot_fn, fn, memory_order_release);
    }
}

__attribute__((visibility("default")))
void xcloom_feel_register_sancov_providers(
    XCLoomSancovSnapshotFn snapshot_fn,
    XCLoomSancovU64QueryFn last_dropped_fn,
    XCLoomSancovU64QueryFn total_hits_fn,
    XCLoomSancovU64QueryFn main_thread_hits_fn
) {
    if (last_dropped_fn) {
        atomic_store_explicit(&g_sancov_last_dropped_fn, last_dropped_fn, memory_order_release);
    }
    (void)total_hits_fn;
    if (main_thread_hits_fn) {
        atomic_store_explicit(&g_sancov_main_hits_fn, main_thread_hits_fn, memory_order_release);
    }
    if (snapshot_fn) {
        atomic_store_explicit(&g_sancov_snapshot_fn, snapshot_fn, memory_order_release);
    }
}

__attribute__((visibility("default")))
void xcloom_feel_record_body_eval(const char *view_name) {
    atomic_fetch_add_explicit(&g_total_body_evals, 1, memory_order_release);
    const char *name = (view_name && view_name[0] != '\0') ? view_name : "UnnamedView";
    (void)xcloom_lf_enqueue(XCLOOM_EVT_BODY_EVAL, xcloom_now_ns(), name);
}

__attribute__((visibility("default")))
void xcloom_feel_record_route_event(const char *route_name) {
    (void)route_name;
    atomic_fetch_add_explicit(&g_route_events, 1, memory_order_release);
}

__attribute__((visibility("default")))
void xcloom_feel_record_side_effect(const char *kind) {
    (void)kind;
    atomic_fetch_add_explicit(&g_side_effect_signals, 1, memory_order_release);
}

__attribute__((visibility("default")))
uint64_t xcloom_feel_begin_interaction_with_attribution(
    const char *target_name,
    const char *hit_view_class,
    const char *accessibility_label,
    const char *occluding_view
) {
    atomic_fetch_add_explicit(&g_interaction_hook_calls, 1, memory_order_release);
    uint64_t now_ns = xcloom_now_ns();
    uint64_t cur_body = atomic_load_explicit(&g_total_body_evals, memory_order_acquire);
    uint64_t cur_sancov = xcloom_current_sancov_interaction_hits();
    uint64_t cur_route = atomic_load_explicit(&g_route_events, memory_order_acquire);
    uint64_t cur_side = atomic_load_explicit(&g_side_effect_signals, memory_order_acquire);

    pthread_mutex_lock(&g_events_lock);
    uint64_t token = g_next_interaction_token++;
    for (size_t i = 0; i < XCLOOM_MAX_INTERACTIONS; i++) {
        if (!g_interactions[i].active) {
            g_interactions[i].token = token;
            g_interactions[i].active = 1;
            xcloom_copy_str(g_interactions[i].target, XCLOOM_LABEL_LEN, target_name, "unknown");
            xcloom_copy_str(
                g_interactions[i].hit_view_class,
                XCLOOM_LABEL_LEN,
                hit_view_class,
                ""
            );
            xcloom_copy_str(
                g_interactions[i].accessibility_label,
                XCLOOM_LABEL_LEN,
                accessibility_label,
                ""
            );
            xcloom_copy_str(
                g_interactions[i].occluding_view,
                XCLOOM_LABEL_LEN,
                occluding_view,
                ""
            );
            g_interactions[i].start_ns = now_ns;
            g_interactions[i].touch_up_ns = 0;
            g_interactions[i].deadline_ns = now_ns + g_dead_tap_window_ns;
            g_interactions[i].start_body_evals = cur_body;
            g_interactions[i].start_sancov_hits = cur_sancov;
            g_interactions[i].start_route_events = cur_route;
            g_interactions[i].start_side_effects = cur_side;
            break;
        }
    }
    pthread_mutex_unlock(&g_events_lock);
    return token;
}

__attribute__((visibility("default")))
uint64_t xcloom_feel_begin_interaction(const char *target_name) {
    return xcloom_feel_begin_interaction_with_attribution(target_name, NULL, NULL, NULL);
}

/* Evaluate `dead_tap` 300ms AFTER touch-up (`end_interaction`):
 * - If side effects already occurred during the press, close immediately as alive.
 * - Otherwise extend `deadline_ns = now_ns + g_dead_tap_window_ns` (300ms post touch-up)
 *   so 50ms async Task / state updates are never falsely flagged as dead taps. */
__attribute__((visibility("default")))
void xcloom_feel_end_interaction(uint64_t token) {
    uint64_t now_ns = xcloom_now_ns();
    uint64_t cur_body = atomic_load_explicit(&g_total_body_evals, memory_order_acquire);
    uint64_t cur_sancov = xcloom_current_sancov_interaction_hits();
    uint64_t cur_route = atomic_load_explicit(&g_route_events, memory_order_acquire);
    uint64_t cur_side = atomic_load_explicit(&g_side_effect_signals, memory_order_acquire);

    pthread_mutex_lock(&g_events_lock);
    for (size_t i = 0; i < XCLOOM_MAX_INTERACTIONS; i++) {
        if (g_interactions[i].active && g_interactions[i].token == token) {
            uint64_t d_body = (cur_body - g_interactions[i].start_body_evals) +
                              (cur_sancov >= g_interactions[i].start_sancov_hits
                                   ? (cur_sancov - g_interactions[i].start_sancov_hits)
                                   : 0ULL);
            uint64_t d_route = cur_route - g_interactions[i].start_route_events;
            uint64_t d_side = cur_side - g_interactions[i].start_side_effects;
            if (d_body > 0 || d_route > 0 || d_side > 0) {
                g_interactions[i].active = 0;
            } else {
                g_interactions[i].touch_up_ns = now_ns;
                g_interactions[i].deadline_ns = now_ns + g_dead_tap_window_ns;
            }
            break;
        }
    }
    pthread_mutex_unlock(&g_events_lock);
}

__attribute__((visibility("default")))
void xcloom_feel_record_tap(const char *target_name) {
    (void)xcloom_feel_begin_interaction(target_name);
}

__attribute__((visibility("default")))
void xcloom_feel_set_sweep_paused(int paused) {
    int flag = paused ? 1 : 0;
    atomic_store_explicit(&g_sweep_paused, flag, memory_order_release);
    if (flag) {
        uint64_t seq = atomic_load_explicit(&g_busy_seq, memory_order_acquire);
        if ((seq & 1ULL) == 1ULL) {
            atomic_store_explicit(&g_busy_seq, seq + 1, memory_order_release);
        }
        pthread_mutex_lock(&g_events_lock);
        g_has_pending_hitch = 0;
        pthread_mutex_unlock(&g_events_lock);
    }
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    xcloom_feel_sync_scroll_sensor_pause();
#endif
}

__attribute__((visibility("default")))
int xcloom_feel_is_sweep_paused(void) {
    return atomic_load_explicit(&g_sweep_paused, memory_order_acquire) != 0 ? 1 : 0;
}

__attribute__((visibility("default")))
void xcloom_feel_begin_idle_check(double settle_ms) {
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    /* Pause scroll sensor CADisplayLink so its 60/120Hz frame callbacks do not self-wake idle_spin. */
    atomic_store_explicit(&g_idle_pause_requested, 1, memory_order_release);
    xcloom_feel_sync_scroll_sensor_pause();
#endif
    uint64_t now_ns = xcloom_now_ns();
    double effective_ms = (isfinite(settle_ms) && settle_ms > 0.0)
        ? settle_ms
        : g_default_idle_settle_ms;

    pthread_mutex_lock(&g_events_lock);
    g_idle_check_start_ns = now_ns;
    g_idle_settle_ns = (uint64_t)(effective_ms * 1000000.0);
    g_idle_check_active = 1;
    g_idle_spin_reported_this_window = 0;
    pthread_mutex_unlock(&g_events_lock);
}

__attribute__((visibility("default")))
void xcloom_feel_end_idle_check(void) {
    uint64_t now_ns = xcloom_now_ns();
    pthread_mutex_lock(&g_events_lock);
    xcloom_evaluate_idle_locked(now_ns, 1);
    g_idle_check_active = 0;
    pthread_mutex_unlock(&g_events_lock);
#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    atomic_store_explicit(&g_idle_pause_requested, 0, memory_order_release);
    xcloom_feel_sync_scroll_sensor_pause();
#endif
}

__attribute__((visibility("default")))
void xcloom_feel_record_trait_sweep_step(
    const char *override_id,
    const char *style,
    const char *dynamic_type,
    const char *direction,
    uint32_t width_pt,
    uint32_t height_pt
) {
    uint64_t now_ns = xcloom_now_ns();
    pthread_mutex_lock(&g_events_lock);
    if (g_trait_step_count < XCLOOM_MAX_TRAIT_STEPS) {
        XCLoomTraitSweepRecord *rec = &g_trait_steps[g_trait_step_count++];
        rec->ts_ns = now_ns;
        xcloom_copy_str(rec->override_id, XCLOOM_LABEL_LEN, override_id, "step");
        xcloom_copy_str(rec->style, sizeof(rec->style), style, "light");
        xcloom_copy_str(rec->dynamic_type, sizeof(rec->dynamic_type), dynamic_type, "large");
        xcloom_copy_str(rec->direction, sizeof(rec->direction), direction, "ltr");
        rec->width_pt = width_pt;
        rec->height_pt = height_pt;
    }
    pthread_mutex_unlock(&g_events_lock);
}

#ifdef XCLOOM_FEEL_TEST_HOOKS
__attribute__((visibility("default")))
void xcloom_feel_test_hold_events_lock_ms(uint32_t hold_ms) {
    if (hold_ms == 0 || hold_ms > 2000) return;
    pthread_mutex_lock(&g_events_lock);
    struct timespec ts;
    ts.tv_sec = (time_t)(hold_ms / 1000u);
    ts.tv_nsec = (long)((hold_ms % 1000u) * 1000000L);
    nanosleep(&ts, NULL);
    pthread_mutex_unlock(&g_events_lock);
}
#endif

#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
__attribute__((visibility("hidden")))
void xcloom_feel_internal_record_scroll_sample(void) {
    atomic_fetch_add_explicit(&g_scroll_hook_calls, 1, memory_order_release);
}

__attribute__((visibility("hidden")))
void xcloom_feel_internal_record_scroll_jump(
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
) {
    if (atomic_load_explicit(&g_sweep_paused, memory_order_acquire) != 0) {
        return;
    }
    uint64_t now_ns = xcloom_now_ns();
    pthread_mutex_lock(&g_events_lock);
    if (g_scroll_jump_count < XCLOOM_MAX_SCROLL_JUMPS) {
        XCLoomScrollJumpRecord *rec = &g_scroll_jumps[g_scroll_jump_count++];
        rec->ts_ns = now_ns;
        xcloom_copy_str(rec->scroll_view, XCLOOM_LABEL_LEN, scroll_view, "UIScrollView");
        rec->delta_pt = delta_pt;
        rec->delta_x_pt = delta_x_pt;
        rec->delta_y_pt = delta_y_pt;
        rec->previous_offset_pt = previous_offset_pt;
        rec->current_offset_pt = current_offset_pt;
        rec->content_size_delta_y_pt = content_size_delta_y_pt;
        rec->frame_timestamp_ms = frame_timestamp_ms;
        rec->user_tracking = user_tracking ? 1 : 0;
        rec->animated = animated ? 1 : 0;
        xcloom_copy_str(rec->reason, sizeof(rec->reason), reason, "uncompensated_content_insert");
    }
    pthread_mutex_unlock(&g_events_lock);
}
#endif

__attribute__((visibility("default")))
void xcloom_feel_flush_report(const char *override_path) {
    uint64_t now_ns = xcloom_now_ns();
    const char *path = (override_path && override_path[0] != '\0') ? override_path : g_report_path;

    pthread_mutex_lock(&g_events_lock);
    xcloom_lf_drain_locked();
    xcloom_finalize_pending_hitch_locked(now_ns, 1);
    xcloom_evaluate_expired_interactions_locked(now_ns);
    xcloom_evaluate_idle_locked(now_ns, 1);
    pthread_mutex_unlock(&g_events_lock);

    xcloom_write_report_unlocked(path);
}

static void xcloom_feel_shutdown(void) {
    if (!atomic_load_explicit(&g_probe_enabled, memory_order_acquire)) {
        return;
    }
    if (atomic_exchange_explicit(&g_shutdown_once, 1, memory_order_acq_rel) != 0) {
        return;
    }

#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    xcloom_feel_scroll_sensor_stop();
#endif

    atomic_store_explicit(&g_watcher_stop, 1, memory_order_release);
    if (g_watcher_started) {
        pthread_join(g_watcher_thread, NULL);
        g_watcher_started = 0;
    }

    if (g_runloop_begin_observer) {
        CFRunLoopRemoveObserver(CFRunLoopGetMain(), g_runloop_begin_observer, kCFRunLoopCommonModes);
        CFRelease(g_runloop_begin_observer);
        g_runloop_begin_observer = NULL;
    }
    if (g_runloop_end_observer) {
        CFRunLoopRemoveObserver(CFRunLoopGetMain(), g_runloop_end_observer, kCFRunLoopCommonModes);
        CFRelease(g_runloop_end_observer);
        g_runloop_end_observer = NULL;
    }

    xcloom_feel_flush_report(NULL);

    mach_port_t main_port = atomic_exchange_explicit(
        &g_main_mach_thread,
        MACH_PORT_NULL,
        memory_order_acq_rel
    );
    if (main_port != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), main_port);
    }
}

static double xcloom_env_double(const char *key, double fallback, double min_val) {
    const char *raw = getenv(key);
    if (!raw || raw[0] == '\0') return fallback;
    char *endptr = NULL;
    double val = strtod(raw, &endptr);
    if (endptr == raw || !isfinite(val) || val < min_val) return fallback;
    return val;
}

__attribute__((visibility("default")))
const char *xcloom_feel_probe_dev_marker(void) {
    return "XCLoomFeelProbe";
}

__attribute__((constructor))
static void xcloom_feel_probe_init(void) {
    const char *disabled = getenv("XCLOOM_FEEL_DISABLE");
    if (disabled && (disabled[0] == '1' || disabled[0] == 't' || disabled[0] == 'T')) {
        return;
    }

    xcloom_lf_init_ring();
    atomic_store_explicit(&g_probe_init_ns, xcloom_now_ns(), memory_order_release);
    atomic_store_explicit(&g_probe_init_epoch_ms, xcloom_now_epoch_ms(), memory_order_release);
    atomic_store_explicit(&g_probe_enabled, 1, memory_order_release);

    const char *report_path = getenv("XCLOOM_FEEL_REPORT_PATH");
    if (!report_path || report_path[0] == '\0') {
        report_path = getenv("XCLOOM_FEEL_LOG");
    }
    if (!report_path || report_path[0] == '\0') {
        report_path = getenv("XCLOOM_FEEL_LOG_PATH");
    }
    if (report_path && report_path[0] != '\0') {
        xcloom_copy_str(g_report_path, sizeof(g_report_path), report_path, "");
    }

    double hitch_fallback = xcloom_env_double("XCLOOM_FEEL_HITCH_MS", 8.33, 1.0);
    g_hitch_budget_ms = xcloom_env_double("XCLOOM_HITCH_BUDGET_MS", hitch_fallback, 1.0);
    g_hitch_budget_ns = (uint64_t)(g_hitch_budget_ms * 1000000.0);
    g_default_idle_settle_ms = xcloom_env_double("XCLOOM_IDLE_SETTLE_MS", 2000.0, 20.0);
    g_idle_settle_ns = (uint64_t)(g_default_idle_settle_ms * 1000000.0);
    double dead_tap_ms = xcloom_env_double("XCLOOM_DEAD_TAP_WINDOW_MS", 300.0, 20.0);
    g_dead_tap_window_ns = (uint64_t)(dead_tap_ms * 1000000.0);

    if (pthread_main_np() != 0) {
        xcloom_capture_main_thread_identity();
    }

    xcloom_feel_scan_user_images();

    /* Attach dual lock-free observers to kCFRunLoopMain:
     * 1) `order = -2147483647` (before app/UIKit/CA observers) for RunLoop work start.
     * 2) `order =  2147483647` (after CA::Transaction::observer_callback at 2000000) for work end. */
    CFRunLoopObserverContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    g_runloop_begin_observer = CFRunLoopObserverCreate(
        kCFAllocatorDefault,
        kCFRunLoopEntry |
            kCFRunLoopBeforeTimers |
            kCFRunLoopBeforeSources |
            kCFRunLoopAfterWaiting,
        true,
        (CFIndex)(-2147483647L),
        xcloom_runloop_begin_observer_cb,
        &ctx
    );
    g_runloop_end_observer = CFRunLoopObserverCreate(
        kCFAllocatorDefault,
        kCFRunLoopBeforeWaiting | kCFRunLoopExit,
        true,
        (CFIndex)2147483647L,
        xcloom_runloop_end_observer_cb,
        &ctx
    );
    if (g_runloop_begin_observer && g_runloop_end_observer) {
        CFRunLoopAddObserver(CFRunLoopGetMain(), g_runloop_begin_observer, kCFRunLoopCommonModes);
        CFRunLoopAddObserver(CFRunLoopGetMain(), g_runloop_end_observer, kCFRunLoopCommonModes);
        atomic_store_explicit(&g_observer_active, 1, memory_order_release);
    }

    /* Start high-QoS (`QOS_CLASS_USER_INTERACTIVE`) Mach stall-sampler watcher thread */
#ifdef XCLOOM_FEEL_HAS_QOS_SIGACTION
    pthread_attr_t watcher_attr;
    int has_attr = (pthread_attr_init(&watcher_attr) == 0);
    if (has_attr) {
        (void)pthread_attr_set_qos_class_np(&watcher_attr, QOS_CLASS_USER_INTERACTIVE, 0);
    }
    if (pthread_create(
            &g_watcher_thread,
            has_attr ? &watcher_attr : NULL,
            xcloom_watcher_thread_main,
            NULL
        ) == 0) {
        g_watcher_started = 1;
        atomic_store_explicit(&g_watcher_active, 1, memory_order_release);
    }
    if (has_attr) {
        (void)pthread_attr_destroy(&watcher_attr);
    }
#else
    if (pthread_create(&g_watcher_thread, NULL, xcloom_watcher_thread_main, NULL) == 0) {
        g_watcher_started = 1;
        atomic_store_explicit(&g_watcher_active, 1, memory_order_release);
    }
#endif

#ifdef XCLOOM_FEEL_ENABLE_SCROLL_SENSOR
    double scroll_jump_pt = xcloom_env_double("XCLOOM_FEEL_SCROLL_JUMP_PT", 24.0, 1.0);
    xcloom_feel_scroll_sensor_start(scroll_jump_pt);
#endif

    /* Install SIGUSR2 flush trigger without clobbering pre-existing app signal handlers. */
#ifdef XCLOOM_FEEL_HAS_QOS_SIGACTION
    struct sigaction prev_sa;
    memset(&prev_sa, 0, sizeof(prev_sa));
    if (sigaction(SIGUSR2, NULL, &prev_sa) == 0) {
        int prev_ignored = ((prev_sa.sa_flags & SA_SIGINFO) == 0 && prev_sa.sa_handler == SIG_IGN);
        if (!prev_ignored) {
            if ((prev_sa.sa_flags & SA_SIGINFO) != 0
                    ? (prev_sa.sa_sigaction != NULL)
                    : (prev_sa.sa_handler != SIG_DFL && prev_sa.sa_handler != NULL)) {
                g_prev_sigusr2_action = prev_sa;
                g_has_prev_sigusr2_action = 1;
            }
            struct sigaction sa;
            memset(&sa, 0, sizeof(sa));
            sa.sa_sigaction = xcloom_sigaction_handler;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags = SA_SIGINFO | SA_RESTART;
            (void)sigaction(SIGUSR2, &sa, NULL);
        }
    }
#else
    void (*prev_sig)(int) = signal(SIGUSR2, xcloom_signal_handler);
    if (prev_sig != SIG_DFL && prev_sig != SIG_ERR && prev_sig != xcloom_signal_handler) {
        signal(SIGUSR2, prev_sig);
    }
#endif

    atexit(xcloom_feel_shutdown);
}

__attribute__((destructor))
static void xcloom_feel_probe_fini(void) {
    xcloom_feel_shutdown();
}

#else
int xcloom_feel_probe_non_apple_stub(void) { return 0; }
#endif
