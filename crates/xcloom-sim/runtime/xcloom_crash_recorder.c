/*
 * XCLoom In-Process Async-Signal-Safe Crash Recorder, Seqlock Mmap Flight Ring,
 * and Foreground Termination Sentinel.
 *
 * Linked into `libXCLoomHotKernel.dylib` (`#if DEBUG` only). Zero UIKit windows,
 * zero CADisplayLink timers, zero ObjC/URLSession swizzling, zero heap allocations
 * after `xcloom_crash_install`, and zero locks or dyld calls inside signal handlers.
 */

#include <TargetConditionals.h>
#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/ucontext.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_feature)
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#define XCLOOM_HAS_PTRAUTH 1
#endif
#endif

#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
#include <os/proc.h>
#define XCLOOM_HAS_OS_PROC_AVAIL_MEM 1
#endif

#ifndef MH_DYLIB_IN_CACHE
#define MH_DYLIB_IN_CACHE 0x80000000u
#endif

#ifndef F_SETPROTECTIONCLASS
#define F_SETPROTECTIONCLASS 64
#endif

/* NSFileProtectionCompleteUntilFirstUserAuthentication (Class C) */
#define XCLOOM_PROTECTION_CLASS_C 3

/* -------------------------------------------------------------------------- */
/* Fixed-size on-disk mmap layouts                                            */
/* -------------------------------------------------------------------------- */

#define XCLOOM_RING_MAGIC 0x58434C52u /* "XCLR" */
#define XCLOOM_RING_VERSION 1u
#define XCLOOM_RING_SLOTS 508u
#define XCLOOM_RING_TEXT_MAX 96u

typedef struct {
    _Atomic uint64_t seq; /* 0=empty, odd=writing, 2*idx+2=committed */
    uint64_t ts_ms;
    uint32_t tid;
    uint16_t src; /* 0=kernel, 1=lifecycle, 2=patch, 3=breadcrumb, 4=stdout, 5=stderr */
    uint16_t text_len;
    char text[XCLOOM_RING_TEXT_MAX];
    uint8_t _pad[8];
} xcloom_ring_slot_t;

_Static_assert(sizeof(xcloom_ring_slot_t) == 128, "ring slot must be 128 bytes");

typedef struct {
    uint32_t magic;
    uint32_t version;
    _Atomic uint64_t write_idx;
    _Atomic uint64_t dropped_count;
    char process_epoch[40];
    char baseline_uuid[40];
    uint8_t _reserved[512 - 4 - 4 - 8 - 8 - 40 - 40];
    xcloom_ring_slot_t slots[XCLOOM_RING_SLOTS];
} xcloom_flight_ring_t;

_Static_assert(sizeof(xcloom_flight_ring_t) == 65536, "flight ring must be 64 KiB");

#define XCLOOM_SENTINEL_MAGIC 0x58434C53u /* "XCLS" */
#define XCLOOM_SENTINEL_VERSION 1u
#define XCLOOM_SENTINEL_FILE_SIZE 4096u

enum {
    XCLOOM_LIFECYCLE_LAUNCHING = 0u,
    XCLOOM_LIFECYCLE_ACTIVE = 1u,
    XCLOOM_LIFECYCLE_INACTIVE = 2u,
    XCLOOM_LIFECYCLE_BACKGROUND = 3u,
    XCLOOM_LIFECYCLE_TERMINATED = 4u,
};

typedef struct {
    uint32_t magic;
    uint32_t version;
    _Atomic uint32_t lifecycle;
    _Atomic uint32_t clean_exit;
    _Atomic uint32_t debugger_attached;
    _Atomic uint32_t replay_in_progress;
    _Atomic uint32_t became_active_once;
    _Atomic uint32_t launched_in_background;
    _Atomic uint32_t consecutive_crashes;
    _Atomic uint32_t memory_warning_count;
    _Atomic uint64_t applied_gen;
    _Atomic uint64_t launch_ts_ms;
    _Atomic uint64_t last_heartbeat_ms;
    _Atomic uint64_t last_alive_ms;
    _Atomic uint64_t last_lifecycle_ms;
    _Atomic uint64_t phys_footprint_bytes;
    _Atomic uint64_t available_memory_bytes;
    uint64_t boottime_sec;
    char process_epoch[64];
    char install_id[64];
    char baseline_uuid[40];
    char bundle_build_id[64];
    char bundle_container[256];
    char os_version[64];
    char device_model[64];
} xcloom_sentinel_t;

_Static_assert(sizeof(xcloom_sentinel_t) <= XCLOOM_SENTINEL_FILE_SIZE,
               "sentinel must fit in 4 KiB");

#define XCLOOM_CRASH_MAGIC 0x58434C43u /* "XCLC" */
#define XCLOOM_CRASH_VERSION 1u
#define XCLOOM_CRASH_FILE_SIZE 32768u
#define XCLOOM_CRASH_MAX_FRAMES 128u
#define XCLOOM_CRASH_MAX_IMAGES 256u
#define XCLOOM_CRASH_MAX_INFO_MSGS 16u
#define XCLOOM_CRASH_INFO_MSG_LEN 512u
#define XCLOOM_CRASH_STDIO_TAIL_MAX 2048u

enum {
    XCLOOM_CRASH_STATE_EMPTY = 0u,
    XCLOOM_CRASH_STATE_WRITING = 1u,
    XCLOOM_CRASH_STATE_READY = 2u,
};

enum {
    XCLOOM_TERM_NONE = 0u,
    XCLOOM_TERM_SIGNAL = 1u,
    XCLOOM_TERM_EXCEPTION = 2u,
};

typedef struct {
    uint8_t uuid[16];
    uint64_t load_addr;
    uint64_t vm_size;
} xcloom_crash_image_t;

_Static_assert(sizeof(xcloom_crash_image_t) == 32, "crash image entry must be 32 bytes");

typedef struct {
    uint32_t magic;
    uint32_t version;
    _Atomic uint32_t state;
    uint32_t term_type;
    int32_t signal_num;
    int32_t signal_code;
    uint64_t fault_addr;
    uint64_t crash_ts_ms;
    uint64_t applied_gen;
    uint32_t replay_in_progress;
    uint32_t crash_seq;
    uint64_t ring_head;
    uint64_t ring_dropped;
    uint64_t reg_pc;
    uint64_t reg_lr;
    uint64_t reg_fp;
    uint64_t reg_sp;
    uint32_t frame_count;
    uint32_t image_count;
    uint64_t frames[XCLOOM_CRASH_MAX_FRAMES];
    xcloom_crash_image_t images[XCLOOM_CRASH_MAX_IMAGES];
    uint32_t crash_info_count;
    uint32_t stdio_tail_len;
    char crash_info[XCLOOM_CRASH_MAX_INFO_MSGS][XCLOOM_CRASH_INFO_MSG_LEN];
    char exception_name[128];
    char exception_reason[512];
    char stdio_tail[XCLOOM_CRASH_STDIO_TAIL_MAX];
    char process_epoch[64];
    char install_id[64];
    char baseline_uuid[40];
    char bundle_build_id[64];
    char bundle_container[256];
    char os_version[64];
    char device_model[64];
} xcloom_crash_record_t;

_Static_assert(sizeof(xcloom_crash_record_t) <= XCLOOM_CRASH_FILE_SIZE,
               "crash record must fit in 32 KiB");

/* Apple `__DATA,__crash_info` / `__DATA_CONST,__crash_info` ABI struct (v4/v5) */
typedef struct {
    uint64_t version;
    uint64_t message;
    uint64_t signature_string;
    uint64_t backtrace;
    uint64_t message2;
    uint64_t thread;
    uint64_t dialog_mode;
    uint64_t abort_cause;
} xcloom_crashreporter_annotations_t;

/* -------------------------------------------------------------------------- */
/* Static pre-allocated runtime state (zero heap allocs after install)        */
/* -------------------------------------------------------------------------- */

#define XCLOOM_APP_IMAGES_MAX 256u
#define XCLOOM_SYS_IMAGES_MAX 1536u
#define XCLOOM_CRASH_INFO_SECS_MAX 256u
#define XCLOOM_ALT_STACK_BYTES 65536u

typedef struct {
    uint8_t uuid[16];
    uint64_t load_addr;
    uint64_t vm_size;
} xcloom_cached_image_t;

typedef struct {
    uint64_t addr;
    uint64_t size;
} xcloom_crash_info_sec_t;

static xcloom_flight_ring_t *g_ring = NULL;
static xcloom_sentinel_t *g_sentinel = NULL;
static xcloom_crash_record_t *g_crash = NULL;

static _Atomic uint32_t g_installed = 0;
static _Atomic uintptr_t g_crashing_thread = 0;
static _Atomic uint32_t g_crash_seq = 0;
static _Atomic uint32_t g_app_image_count = 0;
static _Atomic uint32_t g_sys_image_count = 0;
static _Atomic uint32_t g_crash_info_sec_count = 0;
static _Atomic uint32_t g_dyld_hook_registered = 0;
static _Atomic uint32_t g_fork_epoch = 1;

static xcloom_cached_image_t g_app_images[XCLOOM_APP_IMAGES_MAX];
static xcloom_cached_image_t g_sys_images[XCLOOM_SYS_IMAGES_MAX];
static xcloom_crash_info_sec_t g_crash_info_secs[XCLOOM_CRASH_INFO_SECS_MAX];

static uint8_t g_alt_stack_mem[XCLOOM_ALT_STACK_BYTES];
static char g_state_dir[512];
static bool g_test_exit_on_crash = false;
static bool g_signals_installed = false;

static const int g_handled_signals[] = {
    SIGSEGV,
    SIGBUS,
    SIGILL,
    SIGABRT,
    SIGFPE,
    SIGTRAP,
    SIGSYS,
};
#define XCLOOM_NUM_SIGNALS (sizeof(g_handled_signals) / sizeof(g_handled_signals[0]))
static struct sigaction g_prev_sigactions[XCLOOM_NUM_SIGNALS];

#define XCLOOM_HW_FAULT_SLOTS 16u
typedef struct {
    uintptr_t tid;
    int sig;
    uint32_t staged_seq;
    uint64_t pc;
    uint64_t addr;
    uint64_t reg_hash;
} xcloom_hw_fault_slot_t;

typedef struct {
    uintptr_t tid;
    uint64_t saved_fp;
    uint64_t saved_lr;
} xcloom_in_prev_slot_t;

/* Guarded by `g_crashing_thread` short critical section (released before calling `prev`). */
static xcloom_hw_fault_slot_t g_hw_fault_last[XCLOOM_HW_FAULT_SLOTS];
static uint32_t g_hw_fault_evict = 0;
static xcloom_in_prev_slot_t g_in_prev_slots[XCLOOM_HW_FAULT_SLOTS];
static uint32_t g_in_prev_evict = 0;

/* Optional opt-in stdio tee state (OFF by default). */
static int g_tee_pipe_read[2] = {-1, -1}; /* 0=stdout, 1=stderr */
static int g_tee_orig_fd[2] = {-1, -1};
static pthread_t g_tee_thread;
static _Atomic uint32_t g_tee_running = 0;

/* -------------------------------------------------------------------------- */
/* Async-signal-safe helpers                                                  */
/* -------------------------------------------------------------------------- */

static void xcloom_atfork_child(void) {
    atomic_fetch_add_explicit(&g_fork_epoch, 1u, memory_order_relaxed);
}

static uint64_t xcloom_now_unix_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    if (ts.tv_sec < 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
}

static uint32_t xcloom_current_tid(void) {
    static _Thread_local uint32_t tl_tid = 0;
    static _Thread_local uint32_t tl_epoch = 0;
    uint32_t cur_epoch = atomic_load_explicit(&g_fork_epoch, memory_order_relaxed);
    if (tl_tid != 0 && tl_epoch == cur_epoch) {
        return tl_tid;
    }
    uint64_t tid64 = 0;
    if (pthread_threadid_np(NULL, &tid64) == 0) {
        uint32_t v = (uint32_t)(tid64 & 0xFFFFFFFFULL);
        if (v != 0) {
            tl_tid = v;
            tl_epoch = cur_epoch;
        }
        return v;
    }
    return 0;
}

static void xcloom_copy_cstr(char *dst, size_t dst_cap, const char *src) {
    if (!dst || dst_cap == 0) {
        return;
    }
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = 0;
    while (n + 1 < dst_cap && src[n] != '\0') {
        dst[n] = src[n];
        n++;
    }
    dst[n] = '\0';
}

static uint64_t xcloom_strip_pac(uint64_t addr) {
    if (addr == 0) {
        return 0;
    }
#if defined(XCLOOM_HAS_PTRAUTH) && defined(__aarch64__)
    return (uint64_t)(uintptr_t)ptrauth_strip((void *)(uintptr_t)addr,
                                                ptrauth_key_return_address);
#elif defined(__aarch64__)
    /* arm64e user-space virtual addresses sit in bits [0..46]; upper bits hold PAC tag. */
    if ((addr & 0xFFFF800000000000ULL) != 0) {
        return addr & 0x00007FFFFFFFFFFFULL;
    }
    return addr;
#else
    return addr;
#endif
}

/* Pure kernel-trap safe read; never triggers a secondary SIGSEGV on bad pointers. */
static bool xcloom_safe_read(uint64_t src_addr, void *dst, size_t len) {
    if (src_addr == 0 || !dst || len == 0) {
        return false;
    }
    vm_size_t out_size = 0;
    kern_return_t kr = vm_read_overwrite(
        mach_task_self(),
        (vm_address_t)src_addr,
        (vm_size_t)len,
        (vm_address_t)dst,
        &out_size
    );
    return (kr == KERN_SUCCESS && out_size == (vm_size_t)len);
}

/* Page-clamped safe C-string read so strings near a page end still copy cleanly. */
static size_t xcloom_safe_read_cstr(uint64_t src_addr, char *dst, size_t dst_cap) {
    if (src_addr == 0 || !dst || dst_cap < 2) {
        return 0;
    }
    size_t written = 0;
    size_t max_bytes = dst_cap - 1;
    while (written < max_bytes) {
        uint64_t cur = src_addr + written;
        size_t page_rem = 4096u - (size_t)(cur & 4095u);
        size_t chunk = max_bytes - written;
        if (chunk > page_rem) {
            chunk = page_rem;
        }
        if (chunk > 512u) {
            chunk = 512u;
        }
        if (!xcloom_safe_read(cur, dst + written, chunk)) {
            break;
        }
        for (size_t i = 0; i < chunk; i++) {
            if (dst[written + i] == '\0') {
                return written + i;
            }
        }
        written += chunk;
    }
    dst[written] = '\0';
    return written;
}

int32_t xcloom_crash_is_debugger_attached(void) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()};
    struct kinfo_proc info;
    memset(&info, 0, sizeof(info));
    size_t size = sizeof(info);
    if (sysctl(mib, 4, &info, &size, NULL, 0) != 0) {
        return 0;
    }
    return ((info.kp_proc.p_flag & P_TRACED) != 0) ? 1 : 0;
}

uint64_t xcloom_crash_boottime_sec(void) {
    int mib[2] = {CTL_KERN, KERN_BOOTTIME};
    struct timeval boottime;
    memset(&boottime, 0, sizeof(boottime));
    size_t size = sizeof(boottime);
    if (sysctl(mib, 2, &boottime, &size, NULL, 0) != 0 || boottime.tv_sec < 0) {
        return 0;
    }
    return (uint64_t)boottime.tv_sec;
}

uint64_t xcloom_crash_sample_phys_footprint(void) {
    task_vm_info_data_t vm_info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    memset(&vm_info, 0, sizeof(vm_info));
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&vm_info, &count) == KERN_SUCCESS) {
        return (uint64_t)vm_info.phys_footprint;
    }
    return 0;
}

uint64_t xcloom_crash_sample_available_memory(void) {
#if defined(XCLOOM_HAS_OS_PROC_AVAIL_MEM)
    return (uint64_t)os_proc_available_memory();
#else
    return 0;
#endif
}

/* -------------------------------------------------------------------------- */
/* dyld add-image hook (runs under dyld lock: zero dyld API / dladdr calls!)  */
/* -------------------------------------------------------------------------- */

static void xcloom_dyld_add_image_cb(const struct mach_header *mh, intptr_t vmaddr_slide) {
    if (!mh || mh->magic != MH_MAGIC_64) {
        return;
    }
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
    const uint8_t *cursor = (const uint8_t *)(mh64 + 1);
    const uint8_t *end = cursor + mh64->sizeofcmds;

    uint8_t uuid[16];
    memset(uuid, 0, sizeof(uuid));
    bool has_uuid = false;
    uint64_t text_vmsize = 0;

    for (uint32_t i = 0; i < mh64->ncmds && cursor + sizeof(struct load_command) <= end; i++) {
        const struct load_command *lc = (const struct load_command *)cursor;
        if (lc->cmdsize < sizeof(struct load_command) || cursor + lc->cmdsize > end) {
            break;
        }
        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            const struct uuid_command *uc = (const struct uuid_command *)cursor;
            memcpy(uuid, uc->uuid, 16);
            has_uuid = true;
        } else if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)cursor;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                text_vmsize = seg->vmsize;
            }
            if (strncmp(seg->segname, "__DATA", 16) == 0 ||
                strncmp(seg->segname, "__DATA_CONST", 16) == 0) {
                const struct section_64 *secs = (const struct section_64 *)(seg + 1);
                uint32_t max_secs = (uint32_t)((lc->cmdsize - sizeof(struct segment_command_64)) /
                                               sizeof(struct section_64));
                uint32_t nsects = seg->nsects < max_secs ? seg->nsects : max_secs;
                for (uint32_t s = 0; s < nsects; s++) {
                    if (strncmp(secs[s].sectname, "__crash_info", 16) == 0 && secs[s].size >= 40) {
                        uint32_t ci_idx = atomic_load_explicit(&g_crash_info_sec_count,
                                                               memory_order_relaxed);
                        if (ci_idx < XCLOOM_CRASH_INFO_SECS_MAX) {
                            g_crash_info_secs[ci_idx].addr =
                                secs[s].addr + (uint64_t)vmaddr_slide;
                            g_crash_info_secs[ci_idx].size = secs[s].size;
                            atomic_store_explicit(&g_crash_info_sec_count,
                                                  ci_idx + 1,
                                                  memory_order_release);
                        }
                    }
                }
            }
        }
        cursor += lc->cmdsize;
    }

    if (!has_uuid || text_vmsize == 0) {
        return;
    }
    bool is_app = ((mh64->flags & MH_DYLIB_IN_CACHE) == 0);
    if (is_app) {
        uint32_t idx = atomic_load_explicit(&g_app_image_count, memory_order_relaxed);
        if (idx < XCLOOM_APP_IMAGES_MAX) {
            xcloom_cached_image_t *dst = &g_app_images[idx];
            memcpy(dst->uuid, uuid, 16);
            dst->load_addr = (uint64_t)(uintptr_t)mh;
            dst->vm_size = text_vmsize;
            atomic_store_explicit(&g_app_image_count, idx + 1, memory_order_release);
        }
    } else {
        uint32_t idx = atomic_load_explicit(&g_sys_image_count, memory_order_relaxed);
        if (idx < XCLOOM_SYS_IMAGES_MAX) {
            xcloom_cached_image_t *dst = &g_sys_images[idx];
            memcpy(dst->uuid, uuid, 16);
            dst->load_addr = (uint64_t)(uintptr_t)mh;
            dst->vm_size = text_vmsize;
            atomic_store_explicit(&g_sys_image_count, idx + 1, memory_order_release);
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Lock-free seqlock mmap flight ring append                                  */
/* -------------------------------------------------------------------------- */

void xcloom_flight_log_append(uint16_t src, const char *text, size_t len) {
    xcloom_flight_ring_t *ring = g_ring;
    if (!ring || !text || len == 0) {
        return;
    }
    uint64_t ts_ms = xcloom_now_unix_ms();
    uint32_t tid = xcloom_current_tid();
    size_t offset = 0;
    /* Cap single message to at most 4 slots (384 B) so one huge line cannot wipe the ring. */
    size_t clamped_len = len > (XCLOOM_RING_TEXT_MAX * 4u) ? (XCLOOM_RING_TEXT_MAX * 4u) : len;

    while (offset < clamped_len) {
        size_t chunk = clamped_len - offset;
        if (chunk > XCLOOM_RING_TEXT_MAX) {
            chunk = XCLOOM_RING_TEXT_MAX;
        }
        uint64_t idx = atomic_fetch_add_explicit(&ring->write_idx, 1, memory_order_relaxed);
        xcloom_ring_slot_t *slot = &ring->slots[idx % XCLOOM_RING_SLOTS];

        uint64_t odd_seq = (idx * 2ULL) + 1ULL;
        /* Full barrier between odd_seq publish and payload writes prevents ARM64 reordering
         * payload stores ahead of odd_seq on slot wraparound. */
        atomic_store_explicit(&slot->seq, odd_seq, memory_order_relaxed);
        atomic_thread_fence(memory_order_acq_rel);
        slot->ts_ms = ts_ms;
        slot->tid = tid;
        slot->src = src;
        slot->text_len = (uint16_t)chunk;
        memcpy(slot->text, text + offset, chunk);
        if (chunk < XCLOOM_RING_TEXT_MAX) {
            slot->text[chunk] = '\0';
        }
        atomic_store_explicit(&slot->seq, odd_seq + 1ULL, memory_order_release);
        offset += chunk;
    }
}

/* -------------------------------------------------------------------------- */
/* Async-signal-safe crash capture                                            */
/* -------------------------------------------------------------------------- */

static void xcloom_capture_frames_from_ucontext(
    const ucontext_t *uc,
    xcloom_crash_record_t *rec
) {
    uint64_t pc = 0;
    uint64_t lr = 0;
    uint64_t fp = 0;
    uint64_t sp = 0;

    if (uc && uc->uc_mcontext) {
#if defined(__aarch64__)
        pc = xcloom_strip_pac((uint64_t)uc->uc_mcontext->__ss.__pc);
        lr = xcloom_strip_pac((uint64_t)uc->uc_mcontext->__ss.__lr);
        fp = (uint64_t)uc->uc_mcontext->__ss.__fp;
        sp = (uint64_t)uc->uc_mcontext->__ss.__sp;
#elif defined(__x86_64__)
        pc = (uint64_t)uc->uc_mcontext->__ss.__rip;
        fp = (uint64_t)uc->uc_mcontext->__ss.__rbp;
        sp = (uint64_t)uc->uc_mcontext->__ss.__rsp;
#endif
    }

    rec->reg_pc = pc;
    rec->reg_lr = lr;
    rec->reg_fp = fp;
    rec->reg_sp = sp;

    uint32_t count = 0;
    if (pc != 0 && count < XCLOOM_CRASH_MAX_FRAMES) {
        rec->frames[count++] = pc;
    }
    if (lr != 0 && lr != pc && count < XCLOOM_CRASH_MAX_FRAMES) {
        rec->frames[count++] = lr;
    }

    /* Validate frame pointers against thread stack bounds, alignment, and monotonic growth. */
    pthread_t self = pthread_self();
    uint64_t stack_top = (uint64_t)(uintptr_t)pthread_get_stackaddr_np(self);
    size_t stack_size = pthread_get_stacksize_np(self);
    uint64_t stack_bot = (stack_top > stack_size) ? (stack_top - stack_size) : 0;

    uint64_t cur_fp = fp;
    while (cur_fp != 0 && count < XCLOOM_CRASH_MAX_FRAMES) {
#if defined(__aarch64__)
        if ((cur_fp & 0xFULL) != 0) {
            break;
        }
#else
        if ((cur_fp & 0x7ULL) != 0) {
            break;
        }
#endif
        if (stack_bot != 0 && stack_top != 0) {
            if (cur_fp < stack_bot || cur_fp + 16ULL > stack_top) {
                break;
            }
        } else if (sp != 0 && cur_fp < sp) {
            break;
        }

        uint64_t pair[2] = {0, 0};
        if (!xcloom_safe_read(cur_fp, pair, sizeof(pair))) {
            break;
        }
        uint64_t next_fp = pair[0];
        uint64_t saved_ret = xcloom_strip_pac(pair[1]);
        if (saved_ret != 0) {
            /* Avoid duplicating frame 1 if leaf LR equaled the first saved LR. */
            if (!(count == 2 && rec->frames[1] == saved_ret)) {
                rec->frames[count++] = saved_ret;
            }
        }
        if (next_fp == 0 || next_fp <= cur_fp || (next_fp - cur_fp) > (8ULL * 1024ULL * 1024ULL)) {
            break;
        }
        cur_fp = next_fp;
    }

    rec->frame_count = count;
}

static bool xcloom_image_contains_any_frame(
    const xcloom_cached_image_t *im,
    const uint64_t *frames,
    uint32_t frame_count
) {
    uint64_t start = im->load_addr;
    uint64_t end = start + im->vm_size;
    if (end <= start) {
        return false;
    }
    for (uint32_t i = 0; i < frame_count; i++) {
        uint64_t f = frames[i];
        if (f >= start && f < end) {
            return true;
        }
    }
    return false;
}

static void xcloom_snapshot_relevant_images(xcloom_crash_record_t *rec) {
    uint32_t app_total = atomic_load_explicit(&g_app_image_count, memory_order_acquire);
    if (app_total > XCLOOM_APP_IMAGES_MAX) {
        app_total = XCLOOM_APP_IMAGES_MAX;
    }
    uint32_t sys_total = atomic_load_explicit(&g_sys_image_count, memory_order_acquire);
    if (sys_total > XCLOOM_SYS_IMAGES_MAX) {
        sys_total = XCLOOM_SYS_IMAGES_MAX;
    }
    uint32_t out_n = 0;

    /* Pass 1: always include every non-shared-cache image (app executable, frameworks, patches). */
    for (uint32_t i = 0; i < app_total && out_n < XCLOOM_CRASH_MAX_IMAGES; i++) {
        memcpy(rec->images[out_n].uuid, g_app_images[i].uuid, 16);
        rec->images[out_n].load_addr = g_app_images[i].load_addr;
        rec->images[out_n].vm_size = g_app_images[i].vm_size;
        out_n++;
    }
    /* Pass 2: add shared-cache system images referenced by captured stack frames. */
    for (uint32_t i = 0; i < sys_total && out_n < XCLOOM_CRASH_MAX_IMAGES; i++) {
        if (xcloom_image_contains_any_frame(&g_sys_images[i], rec->frames, rec->frame_count)) {
            memcpy(rec->images[out_n].uuid, g_sys_images[i].uuid, 16);
            rec->images[out_n].load_addr = g_sys_images[i].load_addr;
            rec->images[out_n].vm_size = g_sys_images[i].vm_size;
            out_n++;
        }
    }
    rec->image_count = out_n;
}

static void xcloom_capture_crash_info_sections(xcloom_crash_record_t *rec) {
    uint32_t sec_count = atomic_load_explicit(&g_crash_info_sec_count, memory_order_acquire);
    if (sec_count > XCLOOM_CRASH_INFO_SECS_MAX) {
        sec_count = XCLOOM_CRASH_INFO_SECS_MAX;
    }
    uint32_t out_n = 0;

    for (uint32_t i = 0; i < sec_count && out_n < XCLOOM_CRASH_MAX_INFO_MSGS; i++) {
        xcloom_crashreporter_annotations_t ann;
        memset(&ann, 0, sizeof(ann));
        /* Clamp read to the section's exact byte size so 40-byte v4 sections at page ends succeed. */
        size_t read_len = g_crash_info_secs[i].size < (uint64_t)sizeof(ann)
                              ? (size_t)g_crash_info_secs[i].size
                              : sizeof(ann);
        if (read_len < 40u || !xcloom_safe_read(g_crash_info_secs[i].addr, &ann, read_len)) {
            continue;
        }
        if (ann.version != 4ULL && ann.version != 5ULL) {
            continue;
        }
        const uint64_t ptrs[2] = {ann.message, ann.message2};
        for (int p = 0; p < 2 && out_n < XCLOOM_CRASH_MAX_INFO_MSGS; p++) {
            if (ptrs[p] == 0) {
                continue;
            }
            char tmp[XCLOOM_CRASH_INFO_MSG_LEN];
            size_t len = xcloom_safe_read_cstr(ptrs[p], tmp, sizeof(tmp));
            if (len == 0) {
                continue;
            }
            /* Deduplicate identical messages across loaded images. */
            bool dup = false;
            for (uint32_t k = 0; k < out_n; k++) {
                if (strncmp(rec->crash_info[k], tmp, XCLOOM_CRASH_INFO_MSG_LEN) == 0) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                xcloom_copy_cstr(rec->crash_info[out_n], XCLOOM_CRASH_INFO_MSG_LEN, tmp);
                out_n++;
            }
        }
    }
    rec->crash_info_count = out_n;
}

static void xcloom_capture_stdout_libc_tail(xcloom_crash_record_t *rec) {
    rec->stdio_tail_len = 0;
    rec->stdio_tail[0] = '\0';
    FILE *out = stdout;
    if (!out) {
        return;
    }
    /* Darwin FILE exposes _bf._base and _p; read through vm_read_overwrite for safety. */
    unsigned char *base_ptr = NULL;
    unsigned char *cur_ptr = NULL;
    if (!xcloom_safe_read((uint64_t)(uintptr_t)&out->_bf._base, &base_ptr, sizeof(base_ptr)) ||
        !xcloom_safe_read((uint64_t)(uintptr_t)&out->_p, &cur_ptr, sizeof(cur_ptr))) {
        return;
    }
    if (!base_ptr || !cur_ptr || cur_ptr <= base_ptr) {
        return;
    }
    uintptr_t diff = (uintptr_t)(cur_ptr - base_ptr);
    if (diff > 65536u) {
        return;
    }
    size_t take = diff > (XCLOOM_CRASH_STDIO_TAIL_MAX - 1u)
                      ? (XCLOOM_CRASH_STDIO_TAIL_MAX - 1u)
                      : (size_t)diff;
    uint64_t start_addr = (uint64_t)(uintptr_t)cur_ptr - (uint64_t)take;
    if (xcloom_safe_read(start_addr, rec->stdio_tail, take)) {
        rec->stdio_tail[take] = '\0';
        rec->stdio_tail_len = (uint32_t)take;
    }
}

static int xcloom_signal_slot_index(int sig) {
    for (size_t i = 0; i < XCLOOM_NUM_SIGNALS; i++) {
        if (g_handled_signals[i] == sig) {
            return (int)i;
        }
    }
    return -1;
}

static bool xcloom_is_hardware_fault_signal(int sig) {
    return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP;
}

static bool xcloom_is_retrap_fault_signal(int sig) {
    return sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE;
}

static bool xcloom_is_sig_ign(const struct sigaction *sa) {
    return sa && (sa->sa_handler == SIG_IGN || (void *)sa->sa_sigaction == (void *)SIG_IGN);
}

static uint64_t xcloom_ucontext_pc(const ucontext_t *uc) {
    if (!uc || !uc->uc_mcontext) {
        return 0;
    }
#if defined(__aarch64__)
    return xcloom_strip_pac((uint64_t)uc->uc_mcontext->__ss.__pc);
#elif defined(__x86_64__)
    return (uint64_t)uc->uc_mcontext->__ss.__rip;
#else
    return 0;
#endif
}

static uint64_t xcloom_ucontext_reg_hash(const ucontext_t *uc) {
    if (!uc || !uc->uc_mcontext) {
        return 0;
    }
    const uint8_t *bytes = (const uint8_t *)&uc->uc_mcontext->__ss;
    size_t len = sizeof(uc->uc_mcontext->__ss);
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)bytes[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void xcloom_clear_crash_record(xcloom_crash_record_t *rec) {
    if (!rec || rec->magic != XCLOOM_CRASH_MAGIC) {
        return;
    }
    /* Store EMPTY first so a SIGKILL mid-clear never leaves WRITING behind. */
    atomic_store_explicit(&rec->state, XCLOOM_CRASH_STATE_EMPTY, memory_order_release);
    rec->term_type = XCLOOM_TERM_NONE;
    rec->signal_num = 0;
    rec->signal_code = 0;
    rec->fault_addr = 0;
    rec->crash_ts_ms = 0;
    rec->reg_pc = 0;
    rec->reg_lr = 0;
    rec->reg_fp = 0;
    rec->reg_sp = 0;
    rec->frame_count = 0;
    rec->image_count = 0;
    rec->crash_info_count = 0;
    rec->stdio_tail_len = 0;
    rec->stdio_tail[0] = '\0';
    rec->exception_name[0] = '\0';
    rec->exception_reason[0] = '\0';
    atomic_store_explicit(&rec->state, XCLOOM_CRASH_STATE_EMPTY, memory_order_release);
}

static uintptr_t xcloom_self_thread_token(void) {
    uintptr_t self_thr = (uintptr_t)pthread_self();
    return self_thr == 0 ? 1u : self_thr;
}

/* Bounded async-signal-safe lock acquisition on `g_crashing_thread`.
 * Returns: 1 = acquired, 0 = timed out (another thread holds lock for fatal teardown),
 * -1 = same-thread recursion inside XCLoom's own critical section. */
static int xcloom_acquire_crash_lock(uintptr_t self_thr) {
    for (int attempt = 0; attempt < 500; attempt++) {
        uintptr_t expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_crashing_thread,
                &expected,
                self_thr,
                memory_order_acq_rel,
                memory_order_acquire)) {
            return 1;
        }
        if (expected == self_thr) {
            return -1;
        }
        (void)poll(NULL, 0, 1);
    }
    return 0;
}

static uint64_t xcloom_ucontext_fp(const ucontext_t *uc) {
    if (!uc || !uc->uc_mcontext) {
        return 0;
    }
#if defined(__aarch64__)
    return (uint64_t)uc->uc_mcontext->__ss.__fp;
#elif defined(__x86_64__)
    return (uint64_t)uc->uc_mcontext->__ss.__rbp;
#else
    return 0;
#endif
}

static bool xcloom_fp_chain_contains(
    const ucontext_t *uc,
    uint64_t target_fp,
    uint64_t target_lr
) {
    if (!uc || target_fp == 0) {
        return false;
    }
    uint64_t cur_fp = xcloom_ucontext_fp(uc);
    for (int depth = 0; depth < 128 && cur_fp != 0; depth++) {
#if defined(__aarch64__)
        if ((cur_fp & 0xFULL) != 0) {
            break;
        }
#else
        if ((cur_fp & 0x7ULL) != 0) {
            break;
        }
#endif
        uint64_t pair[2] = {0, 0};
        if (!xcloom_safe_read(cur_fp, pair, sizeof(pair))) {
            break;
        }
        if (cur_fp == target_fp && xcloom_strip_pac(pair[1]) == target_lr) {
            return true;
        }
        uint64_t next_fp = pair[0];
        if (next_fp == 0 || next_fp <= cur_fp || (next_fp - cur_fp) > (8ULL * 1024ULL * 1024ULL)) {
            break;
        }
        cur_fp = next_fp;
    }
    return false;
}

static bool xcloom_hw_fault_matches_locked(
    uintptr_t self_thr,
    int sig,
    uint64_t pc,
    uint64_t addr,
    uint64_t reg_hash,
    uint32_t *out_staged_seq
) {
    for (uint32_t i = 0; i < XCLOOM_HW_FAULT_SLOTS; i++) {
        if (g_hw_fault_last[i].tid == self_thr) {
            if (g_hw_fault_last[i].sig == sig &&
                g_hw_fault_last[i].pc == pc &&
                g_hw_fault_last[i].addr == addr &&
                g_hw_fault_last[i].reg_hash == reg_hash) {
                if (out_staged_seq) {
                    *out_staged_seq = g_hw_fault_last[i].staged_seq;
                }
                g_hw_fault_last[i].tid = 0;
                return true;
            }
            /* Thread progressed to a different fault/state; drop its previous slot. */
            g_hw_fault_last[i].tid = 0;
        }
    }
    return false;
}

static void xcloom_hw_fault_record_locked(
    uintptr_t self_thr,
    int sig,
    uint32_t staged_seq,
    uint64_t pc,
    uint64_t addr,
    uint64_t reg_hash
) {
    int existing_idx = -1;
    int free_idx = -1;
    for (uint32_t i = 0; i < XCLOOM_HW_FAULT_SLOTS; i++) {
        if (g_hw_fault_last[i].tid == self_thr) {
            existing_idx = (int)i;
            break;
        }
        if (g_hw_fault_last[i].tid == 0 && free_idx < 0) {
            free_idx = (int)i;
        }
    }
    int dst = existing_idx >= 0
                  ? existing_idx
                  : (free_idx >= 0 ? free_idx : (int)(g_hw_fault_evict++ % XCLOOM_HW_FAULT_SLOTS));
    g_hw_fault_last[dst].tid = self_thr;
    g_hw_fault_last[dst].sig = sig;
    g_hw_fault_last[dst].staged_seq = staged_seq;
    g_hw_fault_last[dst].pc = pc;
    g_hw_fault_last[dst].addr = addr;
    g_hw_fault_last[dst].reg_hash = reg_hash;
}

static void xcloom_hw_fault_clear_locked(uintptr_t self_thr) {
    for (uint32_t i = 0; i < XCLOOM_HW_FAULT_SLOTS; i++) {
        if (g_hw_fault_last[i].tid == self_thr) {
            g_hw_fault_last[i].tid = 0;
        }
    }
}

/* Detect synchronous same-thread re-entry into `xcloom_signal_handler` across ANY signal while
 * `prev` is still active on the call stack (e.g. `prev(SIGSEGV)` calling `abort()`, or `prev`
 * unblocking `sig` and calling `raise(sig)`). Walks the faulting context's frame-pointer chain
 * with `xcloom_safe_read` so `siglongjmp` unwinding on worker threads without an altstack can
 * never trigger a false positive at deeper call depths. */
static bool xcloom_in_prev_is_nested_locked(uintptr_t self_thr, const ucontext_t *uc) {
    for (uint32_t i = 0; i < XCLOOM_HW_FAULT_SLOTS; i++) {
        if (g_in_prev_slots[i].tid == self_thr) {
            if (xcloom_fp_chain_contains(uc, g_in_prev_slots[i].saved_fp,
                                         g_in_prev_slots[i].saved_lr)) {
                g_in_prev_slots[i].tid = 0;
                return true;
            }
            /* `prev` unwound via siglongjmp: reclaim the stale slot. */
            g_in_prev_slots[i].tid = 0;
        }
    }
    return false;
}

static int xcloom_in_prev_enter_locked(uintptr_t self_thr, uint64_t saved_fp, uint64_t saved_lr) {
    int free_idx = -1;
    for (uint32_t i = 0; i < XCLOOM_HW_FAULT_SLOTS; i++) {
        if (g_in_prev_slots[i].tid == self_thr) {
            g_in_prev_slots[i].saved_fp = saved_fp;
            g_in_prev_slots[i].saved_lr = saved_lr;
            return (int)i;
        }
        if (g_in_prev_slots[i].tid == 0 && free_idx < 0) {
            free_idx = (int)i;
        }
    }
    int dst = free_idx >= 0 ? free_idx : (int)(g_in_prev_evict++ % XCLOOM_HW_FAULT_SLOTS);
    g_in_prev_slots[dst].tid = self_thr;
    g_in_prev_slots[dst].saved_fp = saved_fp;
    g_in_prev_slots[dst].saved_lr = saved_lr;
    return dst;
}

static void xcloom_unblock_and_raise_default(int sig) {
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    (void)sigaction(sig, &dfl, NULL);

    sigset_t unblock;
    sigemptyset(&unblock);
    sigaddset(&unblock, sig);
    (void)pthread_sigmask(SIG_UNBLOCK, &unblock, NULL);
    raise(sig);
    _exit(128 + (sig & 0x7F));
}

static uint32_t xcloom_write_crash_record_locked(
    int sig,
    siginfo_t *info,
    void *ucontext_raw,
    uint32_t reuse_seq
) {
    xcloom_crash_record_t *rec = g_crash;
    if (!rec || rec->magic != XCLOOM_CRASH_MAGIC) {
        return 0u;
    }
    /* If an uncaught NSException already populated phase 1, keep its crash_seq/exception info
     * and augment with SIGABRT frames/images/crash_info under the same crash_id. */
    bool has_exc_phase1 = (rec->term_type == XCLOOM_TERM_EXCEPTION &&
                           rec->exception_name[0] != '\0' &&
                           sig == SIGABRT);
    atomic_store_explicit(&rec->state, XCLOOM_CRASH_STATE_WRITING, memory_order_release);

    if (!has_exc_phase1) {
        rec->term_type = XCLOOM_TERM_SIGNAL;
        rec->crash_seq =
            reuse_seq != 0u
                ? reuse_seq
                : (atomic_fetch_add_explicit(&g_crash_seq, 1, memory_order_relaxed) + 1u);
        rec->exception_name[0] = '\0';
        rec->exception_reason[0] = '\0';
    }
    rec->signal_num = sig;
    rec->signal_code = info ? info->si_code : 0;
    rec->fault_addr = info ? (uint64_t)(uintptr_t)info->si_addr : 0;
    rec->crash_ts_ms = xcloom_now_unix_ms();

    if (g_sentinel) {
        atomic_store_explicit(&g_sentinel->clean_exit, 0u, memory_order_release);
        rec->applied_gen = atomic_load_explicit(&g_sentinel->applied_gen, memory_order_acquire);
        rec->replay_in_progress =
            atomic_load_explicit(&g_sentinel->replay_in_progress, memory_order_acquire);
    }
    if (g_ring) {
        rec->ring_head = atomic_load_explicit(&g_ring->write_idx, memory_order_acquire);
        rec->ring_dropped = atomic_load_explicit(&g_ring->dropped_count, memory_order_acquire);
    }

    /* Only overwrite frames if NSException phase 1 didn't already capture them. */
    if (!has_exc_phase1 || rec->frame_count == 0) {
        xcloom_capture_frames_from_ucontext((const ucontext_t *)ucontext_raw, rec);
    }
    xcloom_snapshot_relevant_images(rec);
    xcloom_capture_crash_info_sections(rec);
    xcloom_capture_stdout_libc_tail(rec);

    uint32_t seq = rec->crash_seq;
    atomic_store_explicit(&rec->state, XCLOOM_CRASH_STATE_READY, memory_order_release);
    return seq;
}

static void xcloom_signal_handler(int sig, siginfo_t *info, void *ucontext_raw) {
    const uint64_t handler_fp = (uint64_t)(uintptr_t)__builtin_frame_address(0);
    const uint64_t handler_lr = xcloom_strip_pac((uint64_t)(uintptr_t)__builtin_return_address(0));
    const uintptr_t self_thr = xcloom_self_thread_token();

    int lock_res = xcloom_acquire_crash_lock(self_thr);
    if (lock_res < 0) {
        /* Same-thread recursion inside XCLoom's own ~5 us capture critical section. */
        xcloom_unblock_and_raise_default(sig);
    }
    if (lock_res == 0) {
        /* Another thread has held the lock >500 ms for a fatal SIG_DFL teardown; park cleanly
         * while the kernel terminates the process so we do not clobber its crash record. */
        for (;;) {
            pause();
        }
    }

    const int slot = xcloom_signal_slot_index(sig);
    const struct sigaction *prev = (slot >= 0) ? &g_prev_sigactions[slot] : NULL;
    if (prev && xcloom_is_sig_ign(prev)) {
        atomic_store_explicit(&g_crashing_thread, 0u, memory_order_release);
        return;
    }

    /* Guard 1: synchronous same-thread nested signal while `prev` is still active on the call
     * stack across ANY signal (e.g. `prev(SIGSEGV)` calling `abort()` -> `SIGABRT`, or `prev`
     * unblocking `sig` and calling `raise(sig)`). Preserve the original crash record untouched
     * and terminate immediately via `SIG_DFL`. */
    if (xcloom_in_prev_is_nested_locked(self_thr, (const ucontext_t *)ucontext_raw)) {
        xcloom_hw_fault_clear_locked(self_thr);
        xcloom_unblock_and_raise_default(sig);
    }

    bool has_siginfo_prev = (prev != NULL &&
                             (prev->sa_flags & SA_SIGINFO) != 0 &&
                             prev->sa_sigaction != NULL &&
                             (void *)prev->sa_sigaction != (void *)SIG_DFL &&
                             (void *)prev->sa_sigaction != (void *)SIG_IGN &&
                             prev->sa_sigaction != xcloom_signal_handler);
    bool has_handler_prev = (prev != NULL &&
                             !has_siginfo_prev &&
                             (prev->sa_flags & SA_SIGINFO) == 0 &&
                             prev->sa_handler != SIG_DFL &&
                             prev->sa_handler != SIG_IGN &&
                             prev->sa_handler != NULL &&
                             (void *)prev->sa_handler != (void *)xcloom_signal_handler);
    const bool has_prev = has_siginfo_prev || has_handler_prev;

    const bool hw_fault = xcloom_is_hardware_fault_signal(sig);
    const uint64_t pc_before =
        hw_fault ? xcloom_ucontext_pc((const ucontext_t *)ucontext_raw) : 0;
    const uint64_t fault_addr = info ? (uint64_t)(uintptr_t)info->si_addr : 0;
    const uint64_t reg_hash =
        hw_fault ? xcloom_ucontext_reg_hash((const ucontext_t *)ucontext_raw) : 0;

    if (has_prev && hw_fault && pc_before != 0) {
        /* Guard 2: bit-identical hardware re-fault (exact same signal, PC, fault address, and
         * register state — only possible when `prev` returned without fixing memory or PC). */
        uint32_t prior_seq = 0;
        if (xcloom_hw_fault_matches_locked(
                self_thr, sig, pc_before, fault_addr, reg_hash, &prior_seq)) {
            (void)xcloom_write_crash_record_locked(sig, info, ucontext_raw, prior_seq);
            xcloom_unblock_and_raise_default(sig);
        }
    }

    const uint32_t staged_seq = xcloom_write_crash_record_locked(sig, info, ucontext_raw, 0u);

    /* Fork-child test harness mode: exit cleanly without triggering macOS ReportCrash UI. */
    if (g_test_exit_on_crash) {
        _exit(70);
    }

    if (has_prev) {
        if (hw_fault && pc_before != 0) {
            xcloom_hw_fault_record_locked(
                self_thr, sig, staged_seq, pc_before, fault_addr, reg_hash);
        }
        int in_prev_idx = xcloom_in_prev_enter_locked(self_thr, handler_fp, handler_lr);
        /* Release `g_crashing_thread` BEFORE calling `prev` so concurrent threads hitting
         * recoverable signals never deadlock and `siglongjmp` / `mprotect` handlers never leave
         * the guard permanently locked.
         * Note: direct invocation of `prev` runs under XCLoom's current signal mask and does not
         * apply `prev->sa_mask` or `SA_NODEFER`. */
        atomic_store_explicit(&g_crashing_thread, 0u, memory_order_release);

        if (has_siginfo_prev) {
            prev->sa_sigaction(sig, info, ucontext_raw);
        } else {
            prev->sa_handler(sig);
        }

        /* Because XCLoom installs without `SA_NODEFER`, `sig` is blocked while `prev` executes.
         * Inspect `sigpending` and the current `sigaction` once, then perform all post-`prev`
         * cleanup under a single short `g_crashing_thread` lock acquisition. */
        sigset_t pending;
        sigemptyset(&pending);
        bool is_pending = (sigpending(&pending) == 0 && sigismember(&pending, sig) == 1);
        struct sigaction cur;
        memset(&cur, 0, sizeof(cur));
        bool xcloom_still_installed = (sigaction(sig, NULL, &cur) == 0 &&
                                       (cur.sa_flags & SA_SIGINFO) != 0 &&
                                       cur.sa_sigaction == xcloom_signal_handler);
        bool pc_advanced =
            hw_fault && pc_before != 0 &&
            xcloom_ucontext_pc((const ucontext_t *)ucontext_raw) != pc_before;

        if (xcloom_acquire_crash_lock(self_thr) == 1) {
            if (in_prev_idx >= 0 && in_prev_idx < (int)XCLOOM_HW_FAULT_SLOTS &&
                g_in_prev_slots[in_prev_idx].tid == self_thr) {
                g_in_prev_slots[in_prev_idx].tid = 0;
            }
            if (is_pending) {
                xcloom_hw_fault_clear_locked(self_thr);
                if (xcloom_still_installed) {
                    /* `prev` raised `sig` without replacing XCLoom: hold lock and die cleanly. */
                    xcloom_unblock_and_raise_default(sig);
                }
                /* `prev` replaced XCLoom (e.g. KSCrash/Crashlytics restoring `prev_prev`):
                 * release lock and return so kernel delivers pending `sig` to `prev_prev`. */
                atomic_store_explicit(&g_crashing_thread, 0u, memory_order_release);
                return;
            }
            if (pc_advanced || sig == SIGSYS) {
                xcloom_hw_fault_clear_locked(self_thr);
                if (g_crash && g_crash->magic == XCLOOM_CRASH_MAGIC &&
                    staged_seq != 0u && g_crash->crash_seq == staged_seq) {
                    xcloom_clear_crash_record(g_crash);
                }
            } else if (xcloom_still_installed && xcloom_is_retrap_fault_signal(sig)) {
                /* Clear `g_crash` immediately while keeping `g_hw_fault_last` intact:
                 * - If `prev` recovered via `mprotect`, `pending_crash.bin` is already EMPTY even
                 *   if the app is later evicted by `SIGKILL` without running `atexit`.
                 * - If `prev` returned without fixing memory, the CPU immediately re-traps into
                 *   Guard 2, which re-writes `g_crash` with `staged_seq` and terminates via SIG_DFL. */
                if (g_crash && g_crash->magic == XCLOOM_CRASH_MAGIC &&
                    staged_seq != 0u && g_crash->crash_seq == staged_seq) {
                    xcloom_clear_crash_record(g_crash);
                }
            }
            atomic_store_explicit(&g_crashing_thread, 0u, memory_order_release);
        } else if (is_pending && xcloom_still_installed) {
            xcloom_unblock_and_raise_default(sig);
        }
        return;
    }

    /* No prior handler: hold `g_crashing_thread` while terminating with default disposition. */
    xcloom_unblock_and_raise_default(sig);
}

/* -------------------------------------------------------------------------- */
/* Two-phase NSException support (called from normal ObjC context pre-abort)  */
/* -------------------------------------------------------------------------- */

void xcloom_crash_record_nsexception(
    const char *name,
    const char *reason,
    const uint64_t *frames,
    uint32_t frame_count
) {
    xcloom_crash_record_t *rec = g_crash;
    if (!rec || rec->magic != XCLOOM_CRASH_MAGIC) {
        return;
    }
    atomic_store_explicit(&rec->state, XCLOOM_CRASH_STATE_WRITING, memory_order_release);
    rec->term_type = XCLOOM_TERM_EXCEPTION;
    rec->crash_seq = atomic_fetch_add_explicit(&g_crash_seq, 1, memory_order_relaxed) + 1u;
    rec->crash_ts_ms = xcloom_now_unix_ms();
    rec->signal_num = SIGABRT;
    rec->signal_code = 0;
    rec->fault_addr = 0;
    xcloom_copy_cstr(rec->exception_name, sizeof(rec->exception_name), name);
    xcloom_copy_cstr(rec->exception_reason, sizeof(rec->exception_reason), reason);

    uint32_t n = frame_count > XCLOOM_CRASH_MAX_FRAMES ? XCLOOM_CRASH_MAX_FRAMES : frame_count;
    for (uint32_t i = 0; i < n; i++) {
        rec->frames[i] = xcloom_strip_pac(frames[i]);
    }
    rec->frame_count = n;
    /* NSException frames come from callStackReturnAddresses (all return addresses), not a fault PC.
     * Keep registers zeroed/omitted so host symbolication treats frames[0..] uniformly as return addrs. */
    rec->reg_pc = 0;
    rec->reg_lr = 0;
    rec->reg_fp = 0;
    rec->reg_sp = 0;
    if (g_sentinel) {
        atomic_store_explicit(&g_sentinel->clean_exit, 0u, memory_order_release);
        rec->applied_gen = atomic_load_explicit(&g_sentinel->applied_gen, memory_order_acquire);
        rec->replay_in_progress =
            atomic_load_explicit(&g_sentinel->replay_in_progress, memory_order_acquire);
    }
    if (g_ring) {
        rec->ring_head = atomic_load_explicit(&g_ring->write_idx, memory_order_acquire);
        rec->ring_dropped = atomic_load_explicit(&g_ring->dropped_count, memory_order_acquire);
    }
    xcloom_snapshot_relevant_images(rec);
    xcloom_capture_crash_info_sections(rec);
    xcloom_capture_stdout_libc_tail(rec);
    atomic_store_explicit(&rec->state, XCLOOM_CRASH_STATE_READY, memory_order_release);
}

/* -------------------------------------------------------------------------- */
/* Optional opt-in non-blocking stdio tee (OFF by default)                    */
/* -------------------------------------------------------------------------- */

static bool xcloom_fd_points_to_dev_null(int fd) {
    struct stat fd_st;
    struct stat null_st;
    if (fstat(fd, &fd_st) != 0 || stat("/dev/null", &null_st) != 0) {
        return false;
    }
    return (fd_st.st_dev == null_st.st_dev && fd_st.st_ino == null_st.st_ino);
}

static void *xcloom_stdio_tee_worker(void *arg) {
    (void)arg;
    struct pollfd pfds[2];
    char buf[4096];

    while (atomic_load_explicit(&g_tee_running, memory_order_acquire) != 0) {
        nfds_t nfds = 0;
        int map_idx[2] = {-1, -1};
        for (int i = 0; i < 2; i++) {
            if (g_tee_pipe_read[i] >= 0) {
                pfds[nfds].fd = g_tee_pipe_read[i];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                map_idx[nfds] = i;
                nfds++;
            }
        }
        if (nfds == 0) {
            break;
        }
        int rc = poll(pfds, nfds, -1);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        for (nfds_t k = 0; k < nfds; k++) {
            int which = map_idx[k];
            if ((pfds[k].revents & POLLIN) != 0) {
                ssize_t n = read(pfds[k].fd, buf, sizeof(buf));
                if (n > 0) {
                    if (g_tee_orig_fd[which] >= 0) {
                        ssize_t ignored = write(g_tee_orig_fd[which], buf, (size_t)n);
                        (void)ignored;
                    }
                    uint16_t src_tag = (which == 0) ? 4u : 5u;
                    /* Split into lines so each slot holds clean log text. */
                    size_t start = 0;
                    for (size_t i = 0; i < (size_t)n; i++) {
                        if (buf[i] == '\n') {
                            if (i > start) {
                                xcloom_flight_log_append(src_tag, buf + start, i - start);
                            }
                            start = i + 1;
                        }
                    }
                    if (start < (size_t)n) {
                        xcloom_flight_log_append(src_tag, buf + start, (size_t)n - start);
                    }
                } else if (n == 0) {
                    close(g_tee_pipe_read[which]);
                    g_tee_pipe_read[which] = -1;
                }
            } else if ((pfds[k].revents & (POLLHUP | POLLERR | POLLNVAL)) != 0) {
                close(g_tee_pipe_read[which]);
                g_tee_pipe_read[which] = -1;
            }
        }
    }
    return NULL;
}

static void xcloom_maybe_enable_stdio_tee(int debugger_attached) {
    const char *env = getenv("XCLOOM_STDIO_TEE");
    if (!env || strcmp(env, "1") != 0) {
        return;
    }
    if (debugger_attached) {
        return;
    }
    const char *force_env = getenv("XCLOOM_STDIO_TEE_FORCE");
    bool force_any_fd = (force_env && strcmp(force_env, "1") == 0);

    bool any_attached = false;
    const int target_fds[2] = {STDOUT_FILENO, STDERR_FILENO};
    for (int i = 0; i < 2; i++) {
        if (!force_any_fd && !xcloom_fd_points_to_dev_null(target_fds[i])) {
            continue;
        }
        int pfd[2] = {-1, -1};
        if (pipe(pfd) != 0) {
            continue;
        }
        int orig = dup(target_fds[i]);
        if (orig < 0) {
            close(pfd[0]);
            close(pfd[1]);
            continue;
        }
        /* Write end MUST be O_NONBLOCK so app threads never stall on high-rate print(). */
        int wflags = fcntl(pfd[1], F_GETFL, 0);
        if (wflags >= 0) {
            (void)fcntl(pfd[1], F_SETFL, wflags | O_NONBLOCK);
        }
        (void)fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
        (void)fcntl(orig, F_SETFD, FD_CLOEXEC);
        if (dup2(pfd[1], target_fds[i]) < 0) {
            close(orig);
            close(pfd[0]);
            close(pfd[1]);
            continue;
        }
        close(pfd[1]);
        g_tee_pipe_read[i] = pfd[0];
        g_tee_orig_fd[i] = orig;
        any_attached = true;
    }

    if (any_attached) {
        atomic_store_explicit(&g_tee_running, 1, memory_order_release);
        if (pthread_create(&g_tee_thread, NULL, xcloom_stdio_tee_worker, NULL) == 0) {
            pthread_detach(g_tee_thread);
        } else {
            atomic_store_explicit(&g_tee_running, 0, memory_order_release);
            /* Restore original stdout/stderr fds so we never leave the process writing to an undrained pipe. */
            for (int i = 0; i < 2; i++) {
                if (g_tee_orig_fd[i] >= 0) {
                    (void)dup2(g_tee_orig_fd[i], target_fds[i]);
                    close(g_tee_orig_fd[i]);
                    g_tee_orig_fd[i] = -1;
                }
                if (g_tee_pipe_read[i] >= 0) {
                    close(g_tee_pipe_read[i]);
                    g_tee_pipe_read[i] = -1;
                }
            }
        }
    }
}

/* -------------------------------------------------------------------------- */
/* File mapping & startup rotation                                            */
/* -------------------------------------------------------------------------- */

static void *xcloom_mmap_fixed_file(const char *path, size_t exact_size) {
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {
        return NULL;
    }
#if TARGET_OS_IPHONE && !TARGET_OS_SIMULATOR
    (void)fcntl(fd, F_SETPROTECTIONCLASS, XCLOOM_PROTECTION_CLASS_C);
#endif
    if (ftruncate(fd, (off_t)exact_size) != 0) {
        close(fd);
        return NULL;
    }
    void *mem = mmap(NULL, exact_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (mem == MAP_FAILED) {
        return NULL;
    }
    return mem;
}

static bool xcloom_file_exists(const char *path) {
    struct stat st;
    return (stat(path, &st) == 0 && S_ISREG(st.st_mode));
}

static bool xcloom_pending_crash_has_payload(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    struct {
        uint32_t magic;
        uint32_t version;
        uint32_t state;
    } hdr;
    memset(&hdr, 0, sizeof(hdr));
    ssize_t n = read(fd, &hdr, sizeof(hdr));
    close(fd);
    if (n != (ssize_t)sizeof(hdr)) {
        return false;
    }
    return (hdr.magic == XCLOOM_CRASH_MAGIC && hdr.version == XCLOOM_CRASH_VERSION &&
            (hdr.state == XCLOOM_CRASH_STATE_READY || hdr.state == XCLOOM_CRASH_STATE_WRITING));
}

static bool xcloom_sentinel_needs_report(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    xcloom_sentinel_t sent;
    memset(&sent, 0, sizeof(sent));
    ssize_t n = read(fd, &sent, sizeof(sent));
    close(fd);
    if (n != (ssize_t)sizeof(sent)) {
        return false;
    }
    if (sent.magic != XCLOOM_SENTINEL_MAGIC || sent.version != XCLOOM_SENTINEL_VERSION) {
        return false;
    }
    uint32_t clean = atomic_load_explicit(&sent.clean_exit, memory_order_relaxed);
    uint32_t dbg = atomic_load_explicit(&sent.debugger_attached, memory_order_relaxed);
    uint32_t lc = atomic_load_explicit(&sent.lifecycle, memory_order_relaxed);
    uint32_t bg_launch = atomic_load_explicit(&sent.launched_in_background, memory_order_relaxed);
    if (clean != 0 || dbg != 0) {
        return false;
    }
    return (lc == XCLOOM_LIFECYCLE_ACTIVE) ||
           (lc == XCLOOM_LIFECYCLE_LAUNCHING && bg_launch == 0);
}

static void xcloom_clear_staged_crash_on_clean_exit(void) {
    uintptr_t self_thr = xcloom_self_thread_token();
    uintptr_t expected = 0;
    if (atomic_compare_exchange_strong_explicit(
            &g_crashing_thread, &expected, self_thr, memory_order_acq_rel, memory_order_acquire)) {
        xcloom_clear_crash_record(g_crash);
        atomic_store_explicit(&g_crashing_thread, 0u, memory_order_release);
    }
}

static void xcloom_mark_clean_exit_locked(void) {
    uintptr_t self_thr = xcloom_self_thread_token();
    /* Retry briefly so a microsecond contention window with a recovering signal handler
     * does not drop clean_exit = 1, while a fatal crashing thread holding the lock still
     * prevents clean-exit paths from masking its real crash. */
    for (int attempt = 0; attempt < 50; attempt++) {
        uintptr_t expected = 0;
        if (atomic_compare_exchange_strong_explicit(
                &g_crashing_thread, &expected, self_thr, memory_order_acq_rel, memory_order_acquire)) {
            xcloom_clear_crash_record(g_crash);
            if (g_sentinel && g_sentinel->magic == XCLOOM_SENTINEL_MAGIC) {
                atomic_store_explicit(&g_sentinel->clean_exit, 1u, memory_order_release);
            }
            atomic_store_explicit(&g_crashing_thread, 0u, memory_order_release);
            return;
        }
        if (expected == self_thr) {
            return;
        }
        (void)poll(NULL, 0, 1);
    }
}

static void xcloom_atexit_handler(void) {
    if (g_sentinel && g_sentinel->magic == XCLOOM_SENTINEL_MAGIC) {
        atomic_store_explicit(&g_sentinel->lifecycle,
                              XCLOOM_LIFECYCLE_TERMINATED,
                              memory_order_release);
        atomic_store_explicit(&g_sentinel->last_lifecycle_ms,
                              xcloom_now_unix_ms(),
                              memory_order_release);
    }
    xcloom_mark_clean_exit_locked();
}

/* -------------------------------------------------------------------------- */
/* Public C API exported to XCLoomHotKernel Swift glue                        */
/* -------------------------------------------------------------------------- */

int32_t xcloom_crash_install(
    const char *state_dir,
    const char *process_epoch,
    const char *install_id,
    const char *baseline_uuid,
    const char *bundle_build_id,
    const char *bundle_container,
    const char *os_version,
    const char *device_model
) {
    if (!state_dir || state_dir[0] == '\0' || strlen(state_dir) >= sizeof(g_state_dir)) {
        return -1;
    }
    if (atomic_exchange_explicit(&g_installed, 1u, memory_order_acq_rel) != 0) {
        return 0;
    }

    (void)pthread_atfork(NULL, NULL, xcloom_atfork_child);
    xcloom_copy_cstr(g_state_dir, sizeof(g_state_dir), state_dir);
    (void)mkdir(g_state_dir, 0700);

    const char *test_exit = getenv("XCLOOM_CRASH_TEST_EXIT");
    g_test_exit_on_crash = (test_exit && strcmp(test_exit, "1") == 0);

    /* Register dyld add-image observer once before mapping/installing signal handlers. */
    if (atomic_exchange_explicit(&g_dyld_hook_registered, 1u, memory_order_acq_rel) == 0) {
        _dyld_register_func_for_add_image(xcloom_dyld_add_image_cb);
    }

    char crash_cur[640], crash_prev[640];
    char ring_cur[640], ring_prev[640];
    char sent_cur[640], sent_prev[640];
    snprintf(crash_cur, sizeof(crash_cur), "%s/pending_crash.bin", g_state_dir);
    snprintf(crash_prev, sizeof(crash_prev), "%s/pending_crash.bin.prev", g_state_dir);
    snprintf(ring_cur, sizeof(ring_cur), "%s/flight_log.ring", g_state_dir);
    snprintf(ring_prev, sizeof(ring_prev), "%s/flight_log.ring.prev", g_state_dir);
    snprintf(sent_cur, sizeof(sent_cur), "%s/session_sentinel.bin", g_state_dir);
    snprintf(sent_prev, sizeof(sent_prev), "%s/session_sentinel.bin.prev", g_state_dir);

    /* Preserve any unconsumed `.prev` crash/foreground-termination across back-to-back startup crashes!
     * Only rotate `cur -> .prev` when `.prev` does not already hold an unharvested crash report. */
    bool prev_unconsumed = xcloom_pending_crash_has_payload(crash_prev) ||
                           xcloom_sentinel_needs_report(sent_prev);
    bool cur_has_crash = xcloom_pending_crash_has_payload(crash_cur);
    if (!prev_unconsumed) {
        if (cur_has_crash) {
            (void)rename(crash_cur, crash_prev);
        } else {
            (void)unlink(crash_prev);
            (void)unlink(crash_cur);
        }
        if (xcloom_file_exists(ring_cur)) {
            (void)rename(ring_cur, ring_prev);
        } else {
            (void)unlink(ring_prev);
        }
        if (xcloom_file_exists(sent_cur)) {
            (void)rename(sent_cur, sent_prev);
        } else {
            (void)unlink(sent_prev);
        }
    } else {
        /* Unconsumed `.prev` stays intact until Swift persists it to `outbox/` and calls clear_previous(). */
        (void)unlink(crash_cur);
    }

    /* Map fresh files for the current process. Failure degrades cleanly without crashing app. */
    xcloom_flight_ring_t *ring =
        (xcloom_flight_ring_t *)xcloom_mmap_fixed_file(ring_cur, sizeof(xcloom_flight_ring_t));
    if (ring) {
        memset(ring, 0, sizeof(*ring));
        ring->magic = XCLOOM_RING_MAGIC;
        ring->version = XCLOOM_RING_VERSION;
        xcloom_copy_cstr(ring->process_epoch, sizeof(ring->process_epoch), process_epoch);
        xcloom_copy_cstr(ring->baseline_uuid, sizeof(ring->baseline_uuid), baseline_uuid);
        g_ring = ring;
    }

    int32_t dbg = xcloom_crash_is_debugger_attached();
    uint64_t now_ms = xcloom_now_unix_ms();

    xcloom_sentinel_t *sent =
        (xcloom_sentinel_t *)xcloom_mmap_fixed_file(sent_cur, XCLOOM_SENTINEL_FILE_SIZE);
    if (sent) {
        memset(sent, 0, sizeof(*sent));
        sent->magic = XCLOOM_SENTINEL_MAGIC;
        sent->version = XCLOOM_SENTINEL_VERSION;
        atomic_store_explicit(&sent->lifecycle, XCLOOM_LIFECYCLE_LAUNCHING, memory_order_relaxed);
        atomic_store_explicit(&sent->clean_exit, 0u, memory_order_relaxed);
        atomic_store_explicit(&sent->debugger_attached, (uint32_t)dbg, memory_order_relaxed);
        atomic_store_explicit(&sent->replay_in_progress, 0u, memory_order_relaxed);
        atomic_store_explicit(&sent->became_active_once, 0u, memory_order_relaxed);
        atomic_store_explicit(&sent->launched_in_background, 0u, memory_order_relaxed);
        atomic_store_explicit(&sent->consecutive_crashes, 0u, memory_order_relaxed);
        atomic_store_explicit(&sent->memory_warning_count, 0u, memory_order_relaxed);
        atomic_store_explicit(&sent->applied_gen, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&sent->launch_ts_ms, now_ms, memory_order_relaxed);
        atomic_store_explicit(&sent->last_heartbeat_ms, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&sent->last_alive_ms, 0ULL, memory_order_relaxed);
        atomic_store_explicit(&sent->last_lifecycle_ms, now_ms, memory_order_relaxed);
        atomic_store_explicit(&sent->phys_footprint_bytes,
                              xcloom_crash_sample_phys_footprint(),
                              memory_order_relaxed);
        atomic_store_explicit(&sent->available_memory_bytes,
                              xcloom_crash_sample_available_memory(),
                              memory_order_relaxed);
        sent->boottime_sec = xcloom_crash_boottime_sec();
        xcloom_copy_cstr(sent->process_epoch, sizeof(sent->process_epoch), process_epoch);
        xcloom_copy_cstr(sent->install_id, sizeof(sent->install_id), install_id);
        xcloom_copy_cstr(sent->baseline_uuid, sizeof(sent->baseline_uuid), baseline_uuid);
        xcloom_copy_cstr(sent->bundle_build_id, sizeof(sent->bundle_build_id), bundle_build_id);
        xcloom_copy_cstr(sent->bundle_container, sizeof(sent->bundle_container), bundle_container);
        xcloom_copy_cstr(sent->os_version, sizeof(sent->os_version), os_version);
        xcloom_copy_cstr(sent->device_model, sizeof(sent->device_model), device_model);
        g_sentinel = sent;
        (void)atexit(xcloom_atexit_handler);
    }

    xcloom_crash_record_t *crash =
        (xcloom_crash_record_t *)xcloom_mmap_fixed_file(crash_cur, XCLOOM_CRASH_FILE_SIZE);
    if (crash) {
        memset(crash, 0, sizeof(*crash));
        crash->magic = XCLOOM_CRASH_MAGIC;
        crash->version = XCLOOM_CRASH_VERSION;
        atomic_store_explicit(&crash->state, XCLOOM_CRASH_STATE_EMPTY, memory_order_relaxed);
        xcloom_copy_cstr(crash->process_epoch, sizeof(crash->process_epoch), process_epoch);
        xcloom_copy_cstr(crash->install_id, sizeof(crash->install_id), install_id);
        xcloom_copy_cstr(crash->baseline_uuid, sizeof(crash->baseline_uuid), baseline_uuid);
        xcloom_copy_cstr(crash->bundle_build_id, sizeof(crash->bundle_build_id), bundle_build_id);
        xcloom_copy_cstr(crash->bundle_container, sizeof(crash->bundle_container), bundle_container);
        xcloom_copy_cstr(crash->os_version, sizeof(crash->os_version), os_version);
        xcloom_copy_cstr(crash->device_model, sizeof(crash->device_model), device_model);
        g_crash = crash;
    }

    /* Install signal handlers unless a debugger is attached (unless explicitly testing). */
    if (!dbg || g_test_exit_on_crash) {
        stack_t ss;
        memset(&ss, 0, sizeof(ss));
        ss.ss_sp = g_alt_stack_mem;
        ss.ss_size = sizeof(g_alt_stack_mem);
        ss.ss_flags = 0;
        (void)sigaltstack(&ss, NULL);

        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = xcloom_signal_handler;
        sigemptyset(&sa.sa_mask);
        /* Do NOT set SA_RESETHAND: we manage re-entry atomically and chain prior handlers. */
        sa.sa_flags = SA_SIGINFO | SA_ONSTACK;

        for (size_t i = 0; i < XCLOOM_NUM_SIGNALS; i++) {
            struct sigaction existing;
            memset(&existing, 0, sizeof(existing));
            if (sigaction(g_handled_signals[i], NULL, &existing) == 0) {
                /* Pre-seed before installing so a signal arriving during sigaction sees `existing`. */
                g_prev_sigactions[i] = existing;
                if (xcloom_is_sig_ign(&existing)) {
                    /* Preserve intentionally ignored signals (e.g. SIGSYS probes). */
                    continue;
                }
            }
            struct sigaction actual_prev;
            memset(&actual_prev, 0, sizeof(actual_prev));
            if (sigaction(g_handled_signals[i], &sa, &actual_prev) == 0) {
                g_prev_sigactions[i] = actual_prev;
                if (xcloom_is_sig_ign(&actual_prev)) {
                    (void)sigaction(g_handled_signals[i], &actual_prev, NULL);
                }
            }
        }
        g_signals_installed = true;
    }

    xcloom_maybe_enable_stdio_tee(dbg);
    return 0;
}

void xcloom_crash_set_lifecycle(uint32_t lifecycle) {
    if (!g_sentinel) {
        return;
    }
    uint64_t now_ms = xcloom_now_unix_ms();
    atomic_store_explicit(&g_sentinel->lifecycle, lifecycle, memory_order_release);
    atomic_store_explicit(&g_sentinel->last_lifecycle_ms, now_ms, memory_order_release);
    if (lifecycle == XCLOOM_LIFECYCLE_ACTIVE) {
        atomic_store_explicit(&g_sentinel->became_active_once, 1u, memory_order_release);
        atomic_store_explicit(&g_sentinel->last_heartbeat_ms, now_ms, memory_order_release);
        atomic_store_explicit(&g_sentinel->last_alive_ms, now_ms, memory_order_release);
    } else if (lifecycle == XCLOOM_LIFECYCLE_BACKGROUND) {
        xcloom_clear_staged_crash_on_clean_exit();
    } else if (lifecycle == XCLOOM_LIFECYCLE_TERMINATED) {
        xcloom_mark_clean_exit_locked();
    }
}

void xcloom_crash_set_launched_in_background(uint32_t value) {
    if (!g_sentinel) {
        return;
    }
    atomic_store_explicit(&g_sentinel->launched_in_background, value ? 1u : 0u, memory_order_release);
}

void xcloom_crash_heartbeat_tick(void) {
    if (!g_sentinel) {
        return;
    }
    atomic_store_explicit(&g_sentinel->last_heartbeat_ms, xcloom_now_unix_ms(), memory_order_release);
}

void xcloom_crash_alive_tick(void) {
    if (!g_sentinel) {
        return;
    }
    atomic_store_explicit(&g_sentinel->last_alive_ms, xcloom_now_unix_ms(), memory_order_release);
    atomic_store_explicit(&g_sentinel->phys_footprint_bytes,
                          xcloom_crash_sample_phys_footprint(),
                          memory_order_relaxed);
    atomic_store_explicit(&g_sentinel->available_memory_bytes,
                          xcloom_crash_sample_available_memory(),
                          memory_order_relaxed);
}

void xcloom_crash_record_memory_warning(void) {
    if (!g_sentinel) {
        return;
    }
    atomic_fetch_add_explicit(&g_sentinel->memory_warning_count, 1u, memory_order_relaxed);
    atomic_store_explicit(&g_sentinel->phys_footprint_bytes,
                          xcloom_crash_sample_phys_footprint(),
                          memory_order_relaxed);
    atomic_store_explicit(&g_sentinel->available_memory_bytes,
                          xcloom_crash_sample_available_memory(),
                          memory_order_relaxed);
}

void xcloom_crash_set_patch_state(
    uint64_t applied_gen,
    uint32_t replay_in_progress,
    uint32_t consecutive_crashes
) {
    if (!g_sentinel) {
        return;
    }
    atomic_store_explicit(&g_sentinel->applied_gen, applied_gen, memory_order_release);
    atomic_store_explicit(&g_sentinel->replay_in_progress, replay_in_progress, memory_order_release);
    atomic_store_explicit(&g_sentinel->consecutive_crashes,
                          consecutive_crashes,
                          memory_order_release);
}

void xcloom_crash_clear_previous(void) {
    if (g_state_dir[0] == '\0') {
        return;
    }
    char path[640];
    snprintf(path, sizeof(path), "%s/pending_crash.bin.prev", g_state_dir);
    (void)unlink(path);
    snprintf(path, sizeof(path), "%s/flight_log.ring.prev", g_state_dir);
    (void)unlink(path);
    snprintf(path, sizeof(path), "%s/session_sentinel.bin.prev", g_state_dir);
    (void)unlink(path);
}

/* -------------------------------------------------------------------------- */
/* Previous-launch readers (invoked on next launch in normal Swift context)   */
/* -------------------------------------------------------------------------- */

int32_t xcloom_crash_read_prev_crash(void *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < sizeof(xcloom_crash_record_t) || g_state_dir[0] == '\0') {
        return -1;
    }
    char path[640];
    snprintf(path, sizeof(path), "%s/pending_crash.bin.prev", g_state_dir);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, out_buf, sizeof(xcloom_crash_record_t));
    close(fd);
    if (n != (ssize_t)sizeof(xcloom_crash_record_t)) {
        return 0;
    }
    const xcloom_crash_record_t *rec = (const xcloom_crash_record_t *)out_buf;
    if (rec->magic != XCLOOM_CRASH_MAGIC || rec->version != XCLOOM_CRASH_VERSION) {
        return 0;
    }
    uint32_t st = atomic_load_explicit((_Atomic uint32_t *)&rec->state, memory_order_acquire);
    if (st != XCLOOM_CRASH_STATE_READY && st != XCLOOM_CRASH_STATE_WRITING) {
        return 0;
    }
    return 1;
}

int32_t xcloom_crash_read_prev_sentinel(void *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < sizeof(xcloom_sentinel_t) || g_state_dir[0] == '\0') {
        return -1;
    }
    char path[640];
    snprintf(path, sizeof(path), "%s/session_sentinel.bin.prev", g_state_dir);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, out_buf, sizeof(xcloom_sentinel_t));
    close(fd);
    if (n != (ssize_t)sizeof(xcloom_sentinel_t)) {
        return 0;
    }
    const xcloom_sentinel_t *sent = (const xcloom_sentinel_t *)out_buf;
    if (sent->magic != XCLOOM_SENTINEL_MAGIC || sent->version != XCLOOM_SENTINEL_VERSION) {
        return 0;
    }
    return 1;
}

int32_t xcloom_crash_read_prev_ring(void *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < sizeof(xcloom_flight_ring_t) || g_state_dir[0] == '\0') {
        return -1;
    }
    char path[640];
    snprintf(path, sizeof(path), "%s/flight_log.ring.prev", g_state_dir);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }
    ssize_t n = read(fd, out_buf, sizeof(xcloom_flight_ring_t));
    close(fd);
    if (n != (ssize_t)sizeof(xcloom_flight_ring_t)) {
        return 0;
    }
    const xcloom_flight_ring_t *ring = (const xcloom_flight_ring_t *)out_buf;
    if (ring->magic != XCLOOM_RING_MAGIC || ring->version != XCLOOM_RING_VERSION) {
        return 0;
    }
    return 1;
}

size_t xcloom_crash_sizeof_record(void) { return sizeof(xcloom_crash_record_t); }
size_t xcloom_crash_sizeof_sentinel(void) { return sizeof(xcloom_sentinel_t); }
size_t xcloom_crash_sizeof_ring(void) { return sizeof(xcloom_flight_ring_t); }
int32_t xcloom_crash_signals_installed(void) { return g_signals_installed ? 1 : 0; }
uint64_t xcloom_crash_ring_write_idx(void) {
    if (!g_ring) {
        return 0;
    }
    return atomic_load_explicit(&g_ring->write_idx, memory_order_acquire);
}

/* -------------------------------------------------------------------------- */
/* Normal-context JSON serializer for `.prev` crash / sentinel / ring files   */
/* (NEVER called inside signal handlers; Swift enriches with current_session) */
/* -------------------------------------------------------------------------- */

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    bool overflowed;
} xcloom_jbuf_t;

static void xcloom_jb_raw(xcloom_jbuf_t *jb, const char *s, size_t n) {
    if (jb->overflowed || n == 0) {
        return;
    }
    if (jb->len + n + 1u > jb->cap) {
        jb->overflowed = true;
        return;
    }
    memcpy(jb->buf + jb->len, s, n);
    jb->len += n;
    jb->buf[jb->len] = '\0';
}

static void xcloom_jb_lit(xcloom_jbuf_t *jb, const char *s) {
    xcloom_jb_raw(jb, s, strlen(s));
}

static void xcloom_jb_u64(xcloom_jbuf_t *jb, uint64_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)v);
    if (n > 0) {
        xcloom_jb_raw(jb, tmp, (size_t)n);
    }
}

static void xcloom_jb_i32(xcloom_jbuf_t *jb, int32_t v) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%d", (int)v);
    if (n > 0) {
        xcloom_jb_raw(jb, tmp, (size_t)n);
    }
}

/* UTF-8-safe JSON string writer: escapes control chars/quotes and replaces invalid UTF-8 bytes
 * (e.g. a multi-byte char split at a 96-byte ring slot boundary) with '?'. */
static void xcloom_jb_str_len(xcloom_jbuf_t *jb, const char *s, size_t len) {
    xcloom_jb_raw(jb, "\"", 1);
    size_t i = 0;
    while (i < len && !jb->overflowed) {
        uint8_t b = (uint8_t)s[i];
        if (b == '\0') {
            break;
        }
        if (b == '"') {
            xcloom_jb_raw(jb, "\\\"", 2);
            i++;
        } else if (b == '\\') {
            xcloom_jb_raw(jb, "\\\\", 2);
            i++;
        } else if (b == '\n') {
            xcloom_jb_raw(jb, "\\n", 2);
            i++;
        } else if (b == '\r') {
            xcloom_jb_raw(jb, "\\r", 2);
            i++;
        } else if (b == '\t') {
            xcloom_jb_raw(jb, "\\t", 2);
            i++;
        } else if (b < 0x20u) {
            char esc[8];
            int n = snprintf(esc, sizeof(esc), "\\u%04x", (unsigned)b);
            if (n > 0) {
                xcloom_jb_raw(jb, esc, (size_t)n);
            }
            i++;
        } else if (b < 0x80u) {
            xcloom_jb_raw(jb, (const char *)&b, 1);
            i++;
        } else if ((b & 0xE0u) == 0xC0u && i + 1 < len && ((uint8_t)s[i + 1] & 0xC0u) == 0x80u &&
                   b >= 0xC2u) {
            xcloom_jb_raw(jb, s + i, 2);
            i += 2;
        } else if ((b & 0xF0u) == 0xE0u && i + 2 < len && ((uint8_t)s[i + 1] & 0xC0u) == 0x80u &&
                   ((uint8_t)s[i + 2] & 0xC0u) == 0x80u) {
            xcloom_jb_raw(jb, s + i, 3);
            i += 3;
        } else if ((b & 0xF8u) == 0xF0u && i + 3 < len && ((uint8_t)s[i + 1] & 0xC0u) == 0x80u &&
                   ((uint8_t)s[i + 2] & 0xC0u) == 0x80u && ((uint8_t)s[i + 3] & 0xC0u) == 0x80u &&
                   b <= 0xF4u) {
            xcloom_jb_raw(jb, s + i, 4);
            i += 4;
        } else {
            xcloom_jb_raw(jb, "?", 1);
            i++;
        }
    }
    xcloom_jb_raw(jb, "\"", 1);
}

static void xcloom_jb_cstr(xcloom_jbuf_t *jb, const char *s, size_t max_len) {
    if (!s) {
        xcloom_jb_lit(jb, "\"\"");
        return;
    }
    size_t n = strnlen(s, max_len);
    xcloom_jb_str_len(jb, s, n);
}

static void xcloom_jb_uuid(xcloom_jbuf_t *jb, const uint8_t u[16]) {
    char tmp[40];
    snprintf(tmp,
             sizeof(tmp),
             "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
             u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
             u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
    xcloom_jb_str_len(jb, tmp, 36);
}

static const char *xcloom_lifecycle_name(uint32_t lc) {
    switch (lc) {
    case XCLOOM_LIFECYCLE_LAUNCHING:
        return "launching";
    case XCLOOM_LIFECYCLE_ACTIVE:
        return "active";
    case XCLOOM_LIFECYCLE_INACTIVE:
        return "inactive";
    case XCLOOM_LIFECYCLE_BACKGROUND:
        return "background";
    case XCLOOM_LIFECYCLE_TERMINATED:
        return "terminating";
    default:
        return "launching";
    }
}

static const char *xcloom_ring_src_name(uint16_t src) {
    switch (src) {
    case 3u:
        return "breadcrumb";
    case 4u:
    case 5u:
        return "stdio";
    default:
        return "kernel";
    }
}

typedef struct {
    uint64_t slot_idx;
    uint32_t phys_idx;
} xcloom_sorted_slot_t;

static int xcloom_cmp_sorted_slot(const void *a, const void *b) {
    const xcloom_sorted_slot_t *sa = (const xcloom_sorted_slot_t *)a;
    const xcloom_sorted_slot_t *sb = (const xcloom_sorted_slot_t *)b;
    if (sa->slot_idx < sb->slot_idx) {
        return -1;
    }
    if (sa->slot_idx > sb->slot_idx) {
        return 1;
    }
    return 0;
}

static void xcloom_emit_sentinel_json(xcloom_jbuf_t *jb, const xcloom_sentinel_t *s) {
    uint32_t lc = atomic_load_explicit((_Atomic uint32_t *)&s->lifecycle, memory_order_acquire);
    uint32_t clean = atomic_load_explicit((_Atomic uint32_t *)&s->clean_exit, memory_order_acquire);
    uint32_t dbg =
        atomic_load_explicit((_Atomic uint32_t *)&s->debugger_attached, memory_order_acquire);
    uint32_t replay =
        atomic_load_explicit((_Atomic uint32_t *)&s->replay_in_progress, memory_order_acquire);
    uint32_t bg_launch =
        atomic_load_explicit((_Atomic uint32_t *)&s->launched_in_background, memory_order_acquire);
    uint64_t applied =
        atomic_load_explicit((_Atomic uint64_t *)&s->applied_gen, memory_order_acquire);
    uint64_t launched =
        atomic_load_explicit((_Atomic uint64_t *)&s->launch_ts_ms, memory_order_acquire);
    uint64_t hb =
        atomic_load_explicit((_Atomic uint64_t *)&s->last_heartbeat_ms, memory_order_acquire);
    uint64_t alive =
        atomic_load_explicit((_Atomic uint64_t *)&s->last_alive_ms, memory_order_acquire);
    uint64_t fp =
        atomic_load_explicit((_Atomic uint64_t *)&s->phys_footprint_bytes, memory_order_acquire);
    uint64_t avail =
        atomic_load_explicit((_Atomic uint64_t *)&s->available_memory_bytes, memory_order_acquire);

    xcloom_jb_lit(jb, "{\"process_epoch\":");
    xcloom_jb_cstr(jb, s->process_epoch, sizeof(s->process_epoch));
    xcloom_jb_lit(jb, ",\"lifecycle\":");
    xcloom_jb_cstr(jb, xcloom_lifecycle_name(lc), 32);
    xcloom_jb_lit(jb, ",\"clean_exit\":");
    xcloom_jb_lit(jb, clean ? "true" : "false");
    xcloom_jb_lit(jb, ",\"debugger_attached\":");
    xcloom_jb_lit(jb, dbg ? "true" : "false");
    xcloom_jb_lit(jb, ",\"launched_in_background\":");
    xcloom_jb_lit(jb, bg_launch ? "true" : "false");
    xcloom_jb_lit(jb, ",\"baseline_uuid\":");
    xcloom_jb_cstr(jb, s->baseline_uuid, sizeof(s->baseline_uuid));
    if (s->bundle_build_id[0] != '\0') {
        xcloom_jb_lit(jb, ",\"bundle_build_id\":");
        xcloom_jb_cstr(jb, s->bundle_build_id, sizeof(s->bundle_build_id));
    }
    xcloom_jb_lit(jb, ",\"bundle_container\":");
    xcloom_jb_cstr(jb, s->bundle_container, sizeof(s->bundle_container));
    xcloom_jb_lit(jb, ",\"os_version\":");
    xcloom_jb_cstr(jb, s->os_version, sizeof(s->os_version));
    xcloom_jb_lit(jb, ",\"boottime_sec\":");
    xcloom_jb_u64(jb, s->boottime_sec);
    xcloom_jb_lit(jb, ",\"launched_at_ms\":");
    xcloom_jb_u64(jb, launched);
    if (hb > 0) {
        xcloom_jb_lit(jb, ",\"last_main_heartbeat_ms\":");
        xcloom_jb_u64(jb, hb);
    }
    if (alive > 0) {
        xcloom_jb_lit(jb, ",\"last_alive_ms\":");
        xcloom_jb_u64(jb, alive);
    }
    if (fp > 0) {
        xcloom_jb_lit(jb, ",\"phys_footprint_bytes\":");
        xcloom_jb_u64(jb, fp);
    }
    if (avail > 0) {
        xcloom_jb_lit(jb, ",\"available_memory_bytes\":");
        xcloom_jb_u64(jb, avail);
    }
    xcloom_jb_lit(jb, ",\"applied_gen\":");
    xcloom_jb_u64(jb, applied);
    xcloom_jb_lit(jb, "}");
    (void)replay;
}

int32_t xcloom_crash_serialize_current_sentinel_json(char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < 256u || !g_sentinel || g_sentinel->magic != XCLOOM_SENTINEL_MAGIC) {
        return -1;
    }
    xcloom_jbuf_t jb = {out_buf, out_cap, 0, false};
    jb.buf[0] = '\0';
    xcloom_emit_sentinel_json(&jb, g_sentinel);
    if (jb.overflowed) {
        return -2;
    }
    return (int32_t)jb.len;
}

/*
 * Read `.prev` crash record, sentinel, and seqlock-verified flight ring into a JSON document:
 * `{ "has_crash": bool, "has_sentinel": bool, "crash": {...}, "previous_session": {...}, "ring": {...} }`.
 * Returns bytes written (>0) if previous crash or sentinel exists, 0 if nothing found, -1 on error.
 */
int32_t xcloom_crash_serialize_prev_json(char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < 1024u || g_state_dir[0] == '\0') {
        return -1;
    }

    xcloom_crash_record_t *crash = (xcloom_crash_record_t *)calloc(1, sizeof(*crash));
    xcloom_sentinel_t *sent = (xcloom_sentinel_t *)calloc(1, sizeof(*sent));
    xcloom_flight_ring_t *ring = (xcloom_flight_ring_t *)calloc(1, sizeof(*ring));
    if (!crash || !sent || !ring) {
        free(crash);
        free(sent);
        free(ring);
        return -1;
    }

    bool has_sent = (xcloom_crash_read_prev_sentinel(sent, sizeof(*sent)) == 1);
    uint32_t sent_clean =
        has_sent
            ? atomic_load_explicit((_Atomic uint32_t *)&sent->clean_exit, memory_order_acquire)
            : 0u;
    bool has_crash =
        (sent_clean == 0u) && (xcloom_crash_read_prev_crash(crash, sizeof(*crash)) == 1);
    bool has_ring = (xcloom_crash_read_prev_ring(ring, sizeof(*ring)) == 1);

    if (!has_crash && !has_sent) {
        free(crash);
        free(sent);
        free(ring);
        return 0;
    }

    xcloom_jbuf_t jb = {out_buf, out_cap, 0, false};
    jb.buf[0] = '\0';

    xcloom_jb_lit(&jb, "{\"has_crash\":");
    xcloom_jb_lit(&jb, has_crash ? "true" : "false");
    xcloom_jb_lit(&jb, ",\"has_sentinel\":");
    xcloom_jb_lit(&jb, has_sent ? "true" : "false");

    if (has_sent) {
        uint32_t sent_replay =
            atomic_load_explicit((_Atomic uint32_t *)&sent->replay_in_progress, memory_order_acquire);
        xcloom_jb_lit(&jb, ",\"prev_install_id\":");
        xcloom_jb_cstr(&jb, sent->install_id, sizeof(sent->install_id));
        xcloom_jb_lit(&jb, ",\"prev_replay_in_progress\":");
        xcloom_jb_lit(&jb, sent_replay ? "true" : "false");
        xcloom_jb_lit(&jb, ",\"previous_session\":");
        xcloom_emit_sentinel_json(&jb, sent);
    }

    if (has_crash) {
        uint32_t st =
            atomic_load_explicit((_Atomic uint32_t *)&crash->state, memory_order_acquire);
        bool truncated = (st == XCLOOM_CRASH_STATE_WRITING);
        xcloom_jb_lit(&jb, ",\"crash\":{\"crash_seq\":");
        xcloom_jb_u64(&jb, crash->crash_seq > 0 ? crash->crash_seq : 1u);
        xcloom_jb_lit(&jb, ",\"process_epoch\":");
        xcloom_jb_cstr(&jb, crash->process_epoch, sizeof(crash->process_epoch));
        xcloom_jb_lit(&jb, ",\"install_id\":");
        xcloom_jb_cstr(&jb, crash->install_id, sizeof(crash->install_id));
        xcloom_jb_lit(&jb, ",\"baseline_uuid\":");
        xcloom_jb_cstr(&jb, crash->baseline_uuid, sizeof(crash->baseline_uuid));
        if (crash->bundle_build_id[0] != '\0') {
            xcloom_jb_lit(&jb, ",\"bundle_build_id\":");
            xcloom_jb_cstr(&jb, crash->bundle_build_id, sizeof(crash->bundle_build_id));
        }
        xcloom_jb_lit(&jb, ",\"bundle_container\":");
        xcloom_jb_cstr(&jb, crash->bundle_container, sizeof(crash->bundle_container));
        xcloom_jb_lit(&jb, ",\"os_version\":");
        xcloom_jb_cstr(&jb, crash->os_version, sizeof(crash->os_version));
        xcloom_jb_lit(&jb, ",\"applied_gen\":");
        xcloom_jb_u64(&jb, crash->applied_gen);
        xcloom_jb_lit(&jb, ",\"replay_in_progress\":");
        xcloom_jb_lit(&jb, crash->replay_in_progress ? "true" : "false");
        xcloom_jb_lit(&jb, ",\"crash_ts_ms\":");
        xcloom_jb_u64(&jb, crash->crash_ts_ms);
        xcloom_jb_lit(&jb, ",\"truncated\":");
        xcloom_jb_lit(&jb, truncated ? "true" : "false");

        if (crash->term_type == XCLOOM_TERM_EXCEPTION) {
            xcloom_jb_lit(&jb, ",\"termination\":{\"type\":\"exception\",\"name\":");
            xcloom_jb_cstr(&jb, crash->exception_name, sizeof(crash->exception_name));
            xcloom_jb_lit(&jb, ",\"reason\":");
            xcloom_jb_cstr(&jb, crash->exception_reason, sizeof(crash->exception_reason));
            if (crash->signal_num != 0) {
                xcloom_jb_lit(&jb, ",\"signal\":");
                xcloom_jb_i32(&jb, crash->signal_num);
            }
            xcloom_jb_lit(&jb, "}");
        } else if (crash->term_type == XCLOOM_TERM_SIGNAL) {
            xcloom_jb_lit(&jb, ",\"termination\":{\"type\":\"signal\",\"signal\":");
            xcloom_jb_i32(&jb, crash->signal_num);
            xcloom_jb_lit(&jb, ",\"code\":");
            xcloom_jb_i32(&jb, crash->signal_code);
            xcloom_jb_lit(&jb, ",\"addr\":");
            xcloom_jb_u64(&jb, crash->fault_addr);
            xcloom_jb_lit(&jb, "}");
        }

        if (crash->reg_pc != 0 || crash->reg_lr != 0 || crash->reg_fp != 0 || crash->reg_sp != 0) {
            xcloom_jb_lit(&jb, ",\"registers\":{\"pc\":");
            xcloom_jb_u64(&jb, crash->reg_pc);
            xcloom_jb_lit(&jb, ",\"lr\":");
            xcloom_jb_u64(&jb, crash->reg_lr);
            xcloom_jb_lit(&jb, ",\"fp\":");
            xcloom_jb_u64(&jb, crash->reg_fp);
            xcloom_jb_lit(&jb, ",\"sp\":");
            xcloom_jb_u64(&jb, crash->reg_sp);
            xcloom_jb_lit(&jb, "}");
        }

        uint32_t fc =
            crash->frame_count > XCLOOM_CRASH_MAX_FRAMES ? XCLOOM_CRASH_MAX_FRAMES : crash->frame_count;
        xcloom_jb_lit(&jb, ",\"frames\":[");
        for (uint32_t i = 0; i < fc; i++) {
            if (i > 0) {
                xcloom_jb_raw(&jb, ",", 1);
            }
            xcloom_jb_u64(&jb, crash->frames[i]);
        }
        xcloom_jb_lit(&jb, "]");

        uint32_t ic =
            crash->image_count > XCLOOM_CRASH_MAX_IMAGES ? XCLOOM_CRASH_MAX_IMAGES : crash->image_count;
        xcloom_jb_lit(&jb, ",\"images\":[");
        uint32_t emitted_img = 0;
        for (uint32_t i = 0; i < ic; i++) {
            if (crash->images[i].vm_size == 0 ||
                crash->images[i].load_addr > UINT64_MAX - crash->images[i].vm_size) {
                continue;
            }
            if (emitted_img > 0) {
                xcloom_jb_raw(&jb, ",", 1);
            }
            xcloom_jb_lit(&jb, "{\"uuid\":");
            xcloom_jb_uuid(&jb, crash->images[i].uuid);
            xcloom_jb_lit(&jb, ",\"load_addr\":");
            xcloom_jb_u64(&jb, crash->images[i].load_addr);
            xcloom_jb_lit(&jb, ",\"vm_size\":");
            xcloom_jb_u64(&jb, crash->images[i].vm_size);
            xcloom_jb_lit(&jb, "}");
            emitted_img++;
        }
        xcloom_jb_lit(&jb, "]");

        uint32_t cic = crash->crash_info_count > XCLOOM_CRASH_MAX_INFO_MSGS
                           ? XCLOOM_CRASH_MAX_INFO_MSGS
                           : crash->crash_info_count;
        xcloom_jb_lit(&jb, ",\"crash_info_messages\":[");
        for (uint32_t i = 0; i < cic; i++) {
            if (i > 0) {
                xcloom_jb_raw(&jb, ",", 1);
            }
            xcloom_jb_cstr(&jb, crash->crash_info[i], XCLOOM_CRASH_INFO_MSG_LEN);
        }
        xcloom_jb_lit(&jb, "]");

        if (crash->stdio_tail_len > 0) {
            size_t tlen = crash->stdio_tail_len >= XCLOOM_CRASH_STDIO_TAIL_MAX
                              ? (XCLOOM_CRASH_STDIO_TAIL_MAX - 1u)
                              : (size_t)crash->stdio_tail_len;
            xcloom_jb_lit(&jb, ",\"stdio_tail\":");
            xcloom_jb_str_len(&jb, crash->stdio_tail, tlen);
        }

        xcloom_jb_lit(&jb, "}");
    }

    if (has_ring) {
        uint64_t head = has_crash
                            ? crash->ring_head
                            : atomic_load_explicit(&ring->write_idx, memory_order_acquire);
        uint64_t ring_dropped =
            atomic_load_explicit(&ring->dropped_count, memory_order_acquire);
        uint64_t min_idx = head > XCLOOM_RING_SLOTS ? (head - XCLOOM_RING_SLOTS) : 0ULL;
        uint64_t overwritten = min_idx;
        xcloom_sorted_slot_t valid[XCLOOM_RING_SLOTS];
        uint32_t valid_n = 0;
        uint64_t torn = 0;

        for (uint32_t i = 0; i < XCLOOM_RING_SLOTS; i++) {
            uint64_t seq =
                atomic_load_explicit(&ring->slots[i].seq, memory_order_acquire);
            if (seq == 0) {
                continue;
            }
            if ((seq & 1ULL) != 0) {
                torn++;
                continue;
            }
            uint64_t sidx = (seq - 2ULL) / 2ULL;
            if ((sidx % XCLOOM_RING_SLOTS) != (uint64_t)i) {
                torn++;
                continue;
            }
            if (sidx >= head || sidx < min_idx) {
                continue;
            }
            valid[valid_n].slot_idx = sidx;
            valid[valid_n].phys_idx = i;
            valid_n++;
        }
        qsort(valid, valid_n, sizeof(valid[0]), xcloom_cmp_sorted_slot);

        xcloom_jb_lit(&jb, ",\"ring\":{\"head\":");
        xcloom_jb_u64(&jb, head);
        xcloom_jb_lit(&jb, ",\"dropped\":");
        xcloom_jb_u64(&jb, overwritten + torn + ring_dropped);
        xcloom_jb_lit(&jb, ",\"records\":[");
        for (uint32_t i = 0; i < valid_n; i++) {
            const xcloom_ring_slot_t *sl = &ring->slots[valid[i].phys_idx];
            uint16_t tlen = sl->text_len > XCLOOM_RING_TEXT_MAX ? XCLOOM_RING_TEXT_MAX : sl->text_len;
            if (i > 0) {
                xcloom_jb_raw(&jb, ",", 1);
            }
            xcloom_jb_lit(&jb, "{\"t_ms\":");
            xcloom_jb_u64(&jb, sl->ts_ms);
            xcloom_jb_lit(&jb, ",\"tid\":");
            xcloom_jb_u64(&jb, sl->tid);
            xcloom_jb_lit(&jb, ",\"src\":");
            xcloom_jb_cstr(&jb, xcloom_ring_src_name(sl->src), 16);
            xcloom_jb_lit(&jb, ",\"text\":");
            xcloom_jb_str_len(&jb, sl->text, tlen);
            xcloom_jb_lit(&jb, "}");
        }
        xcloom_jb_lit(&jb, "]}");
    }

    xcloom_jb_lit(&jb, "}");

    free(crash);
    free(sent);
    free(ring);

    if (jb.overflowed) {
        return -2;
    }
    return (int32_t)jb.len;
}
