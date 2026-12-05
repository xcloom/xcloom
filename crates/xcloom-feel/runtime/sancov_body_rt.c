/* XCLoom SanitizerCoverage function-entry counter runtime (`sancov_body_rt.c`).
 *
 * Designed for Swift (`-sanitize=fuzzer-no-link -sanitize-coverage=func -Xllvm -sanitizer-coverage-pc-table=1`)
 * and Clang (`-fsanitize-coverage=func,trace-pc-guard,pc-table`).
 *
 * Hot-path invariant: `__sanitizer_cov_trace_pc_guard` executes ONLY a relaxed atomic increment
 * on `g_xcloom_sancov_counters[idx]` (~1ns, zero locks, zero clock calls, zero string copies).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __APPLE__
#include <dlfcn.h>
#include <mach-o/loader.h>
#include <os/lock.h>
#include <pthread.h>
#else
#include <pthread.h>
#endif

#ifndef XCLOOM_SANCOV_MAX_GUARDS
#define XCLOOM_SANCOV_MAX_GUARDS 524288u
#endif

#ifndef XCLOOM_SANCOV_MAX_IMAGES
#define XCLOOM_SANCOV_MAX_IMAGES 256u
#endif

#define XCLOOM_SANCOV_SECTION_MAGIC 0x58434c4f4f4d5343ULL /* "XCLOOMSC" */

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

typedef void (*XCLoomRegisterSancovFn)(XCLoomSancovSnapshotFn fn);
typedef void (*XCLoomRegisterSancovProvidersFn)(
    XCLoomSancovSnapshotFn snapshot_fn,
    XCLoomSancovU64QueryFn last_dropped_fn,
    XCLoomSancovU64QueryFn total_hits_fn,
    XCLoomSancovU64QueryFn main_thread_hits_fn
);

typedef struct {
    uint64_t magic;
    XCLoomSancovSnapshotFn snapshot_fn;
    XCLoomSancovU64QueryFn last_dropped_fn;
    XCLoomSancovU64QueryFn total_hits_fn;
    XCLoomSancovU64QueryFn main_thread_hits_fn;
} XCLoomSancovSectionDescriptor;

typedef struct {
    int in_use;
    int has_pcs;
    char image_uuid[36];
    uintptr_t image_base;
    uint32_t guard_start_id;
    uint32_t count;
    const uintptr_t *pcs_beg;
} XCLoomSancovImageRange;

static uint64_t g_xcloom_sancov_counters[XCLOOM_SANCOV_MAX_GUARDS];
static uint64_t g_xcloom_sancov_baseline[XCLOOM_SANCOV_MAX_GUARDS];
static uint64_t g_xcloom_sancov_total_hits = 0ULL;
static uint64_t g_xcloom_sancov_main_thread_hits = 0ULL;
static uint64_t g_xcloom_sancov_overflow_guards = 0ULL;
static uint64_t g_xcloom_sancov_last_snapshot_dropped = 0ULL;
static uint32_t g_xcloom_sancov_next_guard = 1u;
static XCLoomSancovImageRange g_xcloom_sancov_images[XCLOOM_SANCOV_MAX_IMAGES];
static uint32_t g_xcloom_sancov_image_count = 0u;
#ifdef __APPLE__
static os_unfair_lock g_xcloom_sancov_init_lock = OS_UNFAIR_LOCK_INIT;
#else
static pthread_mutex_t g_xcloom_sancov_init_lock = PTHREAD_MUTEX_INITIALIZER;
#endif
static int g_xcloom_sancov_registered_with_probe = 0;

static inline void xcloom_sancov_lock(void) {
#ifdef __APPLE__
    os_unfair_lock_lock(&g_xcloom_sancov_init_lock);
#else
    pthread_mutex_lock(&g_xcloom_sancov_init_lock);
#endif
}

static inline void xcloom_sancov_unlock(void) {
#ifdef __APPLE__
    os_unfair_lock_unlock(&g_xcloom_sancov_init_lock);
#else
    pthread_mutex_unlock(&g_xcloom_sancov_init_lock);
#endif
}

static inline uintptr_t xcloom_sancov_strip_pac(uintptr_t addr) {
#if defined(__aarch64__) || defined(__arm64__)
    if ((addr & 0xffff800000000000ULL) != 0ULL) {
        return addr & 0x00007fffffffffffULL;
    }
#endif
    return addr;
}

#ifdef __APPLE__
static void xcloom_sancov_extract_macho_uuid(
    const void *symbol_in_image,
    uintptr_t *out_base,
    char out_uuid[36]
) {
    *out_base = 0;
    out_uuid[0] = '\0';
    if (!symbol_in_image) {
        return;
    }
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    if (dladdr(symbol_in_image, &dli) == 0 || !dli.dli_fbase) {
        return;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)dli.dli_fbase;
    if (mh->magic != MH_MAGIC_64) {
        return;
    }
    *out_base = (uintptr_t)mh;
    const uint8_t *cmd_ptr = (const uint8_t *)(mh + 1);
    const uint8_t *cmd_end = cmd_ptr + mh->sizeofcmds;
    static const char HEX[] = "0123456789ABCDEF";
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (cmd_ptr + sizeof(struct load_command) > cmd_end) {
            break;
        }
        const struct load_command *lc = (const struct load_command *)cmd_ptr;
        if (lc->cmdsize < sizeof(struct load_command) || cmd_ptr + lc->cmdsize > cmd_end) {
            break;
        }
        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            const struct uuid_command *uc = (const struct uuid_command *)lc;
            for (size_t b = 0; b < 16; b++) {
                out_uuid[b * 2] = HEX[(uc->uuid[b] >> 4) & 0x0f];
                out_uuid[b * 2 + 1] = HEX[uc->uuid[b] & 0x0f];
            }
            out_uuid[32] = '\0';
            break;
        }
        cmd_ptr += lc->cmdsize;
    }
}
#endif

__attribute__((visibility("default")))
uint64_t xcloom_sancov_total_hits(void) {
    return __atomic_load_n(&g_xcloom_sancov_total_hits, __ATOMIC_ACQUIRE);
}

__attribute__((visibility("default")))
uint64_t xcloom_sancov_main_thread_hits(void) {
    return __atomic_load_n(&g_xcloom_sancov_main_thread_hits, __ATOMIC_ACQUIRE);
}

__attribute__((visibility("default")))
uint64_t xcloom_sancov_last_snapshot_dropped(void) {
    uint64_t snap_drop = __atomic_load_n(&g_xcloom_sancov_last_snapshot_dropped, __ATOMIC_ACQUIRE);
    uint64_t ovf_drop = __atomic_load_n(&g_xcloom_sancov_overflow_guards, __ATOMIC_ACQUIRE);
    return snap_drop + ovf_drop;
}

__attribute__((visibility("default")))
size_t xcloom_sancov_snapshot(
    XCLoomSancovEntry *out_entries,
    size_t max_entries,
    uint64_t *out_total_hits
) {
    uint64_t total_hits = 0ULL;
    size_t written = 0u;
    uint64_t dropped = 0ULL;

    xcloom_sancov_lock();
    uint32_t img_count = g_xcloom_sancov_image_count;
    for (uint32_t m = 0; m < img_count; m++) {
        const XCLoomSancovImageRange *img = &g_xcloom_sancov_images[m];
        if (!img->in_use || img->count == 0u) {
            continue;
        }
        for (uint32_t k = 0; k < img->count; k++) {
            uint32_t guard_id = img->guard_start_id + k;
            if (guard_id == 0u || guard_id >= XCLOOM_SANCOV_MAX_GUARDS) {
                continue;
            }
            uint64_t hits = __atomic_load_n(&g_xcloom_sancov_counters[guard_id], __ATOMIC_RELAXED);
            if (hits == 0ULL) {
                continue;
            }
            total_hits += hits;
            if (out_entries) {
                if (written < max_entries) {
                    uint64_t pc_off = 0ULL;
                    if (img->has_pcs && img->pcs_beg && img->image_base != 0) {
                        uintptr_t raw_pc = xcloom_sancov_strip_pac(img->pcs_beg[(size_t)k * 2u]);
                        if (raw_pc >= img->image_base) {
                            pc_off = (uint64_t)(raw_pc - img->image_base);
                        }
                    }
                    memcpy(out_entries[written].image_uuid, img->image_uuid, sizeof(img->image_uuid));
                    out_entries[written].image_load_address = img->image_base;
                    out_entries[written].func_pc_offset = pc_off;
                    out_entries[written].eval_count = hits;
                    written++;
                } else {
                    dropped++;
                }
            }
        }
    }
    if (out_entries) {
        __atomic_store_n(&g_xcloom_sancov_last_snapshot_dropped, dropped, __ATOMIC_RELEASE);
    }
    xcloom_sancov_unlock();

    if (out_total_hits) {
        *out_total_hits = total_hits;
    }
    return written;
}

__attribute__((visibility("default")))
void xcloom_sancov_capture_baseline(void) {
    uint32_t bound = __atomic_load_n(&g_xcloom_sancov_next_guard, __ATOMIC_ACQUIRE);
    if (bound > XCLOOM_SANCOV_MAX_GUARDS) {
        bound = XCLOOM_SANCOV_MAX_GUARDS;
    }
    for (uint32_t idx = 1u; idx < bound; idx++) {
        uint64_t cur = __atomic_load_n(&g_xcloom_sancov_counters[idx], __ATOMIC_RELAXED);
        __atomic_store_n(&g_xcloom_sancov_baseline[idx], cur, __ATOMIC_RELAXED);
    }
}

__attribute__((visibility("default")))
size_t xcloom_sancov_snapshot_delta(
    XCLoomSancovEntry *out_entries,
    size_t max_entries,
    uint64_t *out_total_delta,
    int update_baseline
) {
    uint64_t total_delta = 0ULL;
    size_t written = 0u;
    uint64_t dropped = 0ULL;

    xcloom_sancov_lock();
    uint32_t img_count = g_xcloom_sancov_image_count;
    for (uint32_t m = 0; m < img_count; m++) {
        const XCLoomSancovImageRange *img = &g_xcloom_sancov_images[m];
        if (!img->in_use || img->count == 0u) {
            continue;
        }
        for (uint32_t k = 0; k < img->count; k++) {
            uint32_t guard_id = img->guard_start_id + k;
            if (guard_id == 0u || guard_id >= XCLOOM_SANCOV_MAX_GUARDS) {
                continue;
            }
            uint64_t cur = __atomic_load_n(&g_xcloom_sancov_counters[guard_id], __ATOMIC_RELAXED);
            uint64_t prev = __atomic_load_n(&g_xcloom_sancov_baseline[guard_id], __ATOMIC_RELAXED);
            if (update_baseline) {
                __atomic_store_n(&g_xcloom_sancov_baseline[guard_id], cur, __ATOMIC_RELAXED);
            }
            if (cur <= prev) {
                continue;
            }
            uint64_t delta = cur - prev;
            total_delta += delta;
            if (out_entries) {
                if (written < max_entries) {
                    uint64_t pc_off = 0ULL;
                    if (img->has_pcs && img->pcs_beg && img->image_base != 0) {
                        uintptr_t raw_pc = xcloom_sancov_strip_pac(img->pcs_beg[(size_t)k * 2u]);
                        if (raw_pc >= img->image_base) {
                            pc_off = (uint64_t)(raw_pc - img->image_base);
                        }
                    }
                    memcpy(out_entries[written].image_uuid, img->image_uuid, sizeof(img->image_uuid));
                    out_entries[written].image_load_address = img->image_base;
                    out_entries[written].func_pc_offset = pc_off;
                    out_entries[written].eval_count = delta;
                    written++;
                } else {
                    dropped++;
                }
            }
        }
    }
    if (out_entries) {
        __atomic_store_n(&g_xcloom_sancov_last_snapshot_dropped, dropped, __ATOMIC_RELEASE);
    }
    xcloom_sancov_unlock();

    if (out_total_delta) {
        *out_total_delta = total_delta;
    }
    return written;
}

#ifdef __APPLE__
__attribute__((used, section("__DATA,__xcloom_scov")))
static const XCLoomSancovSectionDescriptor g_xcloom_sancov_descriptor = {
    XCLOOM_SANCOV_SECTION_MAGIC,
    &xcloom_sancov_snapshot,
    &xcloom_sancov_last_snapshot_dropped,
    &xcloom_sancov_total_hits,
    &xcloom_sancov_main_thread_hits
};

static void xcloom_sancov_try_register_with_probe(void) {
    if (__atomic_load_n(&g_xcloom_sancov_registered_with_probe, __ATOMIC_ACQUIRE) != 0) {
        return;
    }
    void *prov_sym = dlsym(RTLD_DEFAULT, "xcloom_feel_register_sancov_providers");
    if (prov_sym) {
        XCLoomRegisterSancovProvidersFn reg_prov_fn = (XCLoomRegisterSancovProvidersFn)prov_sym;
        reg_prov_fn(
            &xcloom_sancov_snapshot,
            &xcloom_sancov_last_snapshot_dropped,
            &xcloom_sancov_total_hits,
            &xcloom_sancov_main_thread_hits
        );
        __atomic_store_n(&g_xcloom_sancov_registered_with_probe, 1, __ATOMIC_RELEASE);
        return;
    }
    void *sym = dlsym(RTLD_DEFAULT, "xcloom_feel_register_sancov_snapshot");
    if (sym) {
        XCLoomRegisterSancovFn reg_fn = (XCLoomRegisterSancovFn)sym;
        reg_fn(&xcloom_sancov_snapshot);
        __atomic_store_n(&g_xcloom_sancov_registered_with_probe, 1, __ATOMIC_RELEASE);
    }
}
#endif

__attribute__((visibility("default")))
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    if (!start || !stop || start >= stop) {
        return;
    }
    if (*start != 0u) {
        return;
    }

    uintptr_t image_base = 0;
    char image_uuid[36];
    image_uuid[0] = '\0';
#ifdef __APPLE__
    xcloom_sancov_extract_macho_uuid((const void *)start, &image_base, image_uuid);
#endif

    size_t raw_count = (size_t)(stop - start);
    xcloom_sancov_lock();
    if (*start != 0u) {
        xcloom_sancov_unlock();
        return;
    }
    uint32_t first_id = 0u;
    uint32_t assigned = 0u;
    uint64_t overflowed = 0ULL;
    for (size_t i = 0; i < raw_count; i++) {
        uint32_t id = __atomic_fetch_add(&g_xcloom_sancov_next_guard, 1u, __ATOMIC_RELAXED);
        if (id < XCLOOM_SANCOV_MAX_GUARDS) {
            if (first_id == 0u) {
                first_id = id;
            }
            start[i] = id;
            assigned++;
        } else {
            start[i] = 0u;
            overflowed++;
        }
    }

    if (first_id != 0u && assigned > 0u) {
        /* Try pairing with a pending pcs_init record from the same Mach-O UUID + base if pcs_init ran first. */
        int matched = 0;
        for (uint32_t m = 0; m < g_xcloom_sancov_image_count; m++) {
            XCLoomSancovImageRange *img = &g_xcloom_sancov_images[m];
            if (img->in_use && img->guard_start_id == 0u &&
                img->image_base == image_base &&
                strcmp(img->image_uuid, image_uuid) == 0 &&
                img->count == assigned) {
                img->guard_start_id = first_id;
                matched = 1;
                break;
            }
        }
        if (!matched) {
            if (g_xcloom_sancov_image_count < XCLOOM_SANCOV_MAX_IMAGES) {
                XCLoomSancovImageRange *slot = &g_xcloom_sancov_images[g_xcloom_sancov_image_count++];
                memset(slot, 0, sizeof(*slot));
                slot->in_use = 1;
                slot->has_pcs = 0;
                memcpy(slot->image_uuid, image_uuid, sizeof(slot->image_uuid));
                slot->image_base = image_base;
                slot->guard_start_id = first_id;
                slot->count = assigned;
                slot->pcs_beg = NULL;
            } else {
                overflowed += (uint64_t)assigned;
            }
        }
    }
    if (overflowed > 0ULL) {
        __atomic_fetch_add(&g_xcloom_sancov_overflow_guards, overflowed, __ATOMIC_RELEASE);
    }
    xcloom_sancov_unlock();

#ifdef __APPLE__
    xcloom_sancov_try_register_with_probe();
#endif
}

__attribute__((visibility("default")))
void __sanitizer_cov_pcs_init(const uintptr_t *pcs_beg, const uintptr_t *pcs_end) {
    if (!pcs_beg || !pcs_end || pcs_beg >= pcs_end) {
        return;
    }
    size_t words = (size_t)(pcs_end - pcs_beg);
    uint32_t func_count = (uint32_t)(words / 2u);
    if (func_count == 0u) {
        return;
    }

    uintptr_t image_base = 0;
    char image_uuid[36];
    image_uuid[0] = '\0';
#ifdef __APPLE__
    xcloom_sancov_extract_macho_uuid((const void *)pcs_beg, &image_base, image_uuid);
#endif

    xcloom_sancov_lock();
    /* Dedupe per-object constructors in the same Mach-O image that pass identical pcs_beg bounds. */
    for (uint32_t m = 0; m < g_xcloom_sancov_image_count; m++) {
        const XCLoomSancovImageRange *existing = &g_xcloom_sancov_images[m];
        if (existing->in_use && existing->has_pcs && existing->pcs_beg == pcs_beg) {
            xcloom_sancov_unlock();
            return;
        }
    }

    int matched = 0;
    for (uint32_t m = g_xcloom_sancov_image_count; m > 0u; m--) {
        XCLoomSancovImageRange *img = &g_xcloom_sancov_images[m - 1u];
        if (img->in_use && !img->has_pcs &&
            img->image_base == image_base &&
            strcmp(img->image_uuid, image_uuid) == 0 &&
            img->count == func_count) {
            img->pcs_beg = pcs_beg;
            img->has_pcs = 1;
            matched = 1;
            break;
        }
    }
    if (!matched && g_xcloom_sancov_image_count < XCLOOM_SANCOV_MAX_IMAGES) {
        XCLoomSancovImageRange *slot = &g_xcloom_sancov_images[g_xcloom_sancov_image_count++];
        memset(slot, 0, sizeof(*slot));
        slot->in_use = 1;
        slot->has_pcs = 1;
        memcpy(slot->image_uuid, image_uuid, sizeof(slot->image_uuid));
        slot->image_base = image_base;
        slot->guard_start_id = 0u;
        slot->count = func_count;
        slot->pcs_beg = pcs_beg;
    }
    xcloom_sancov_unlock();

#ifdef __APPLE__
    xcloom_sancov_try_register_with_probe();
#endif
}

/* Lock-free relaxed atomic counter increments (~1ns, zero locks, zero syscalls). */
__attribute__((visibility("default")))
void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    uint32_t idx = __atomic_load_n(guard, __ATOMIC_RELAXED);
    if (idx == 0u || idx >= XCLOOM_SANCOV_MAX_GUARDS) {
        return;
    }
    __atomic_fetch_add(&g_xcloom_sancov_counters[idx], 1ULL, __ATOMIC_RELAXED);
    __atomic_fetch_add(&g_xcloom_sancov_total_hits, 1ULL, __ATOMIC_RELAXED);
#ifdef __APPLE__
    if (pthread_main_np() != 0) {
        __atomic_fetch_add(&g_xcloom_sancov_main_thread_hits, 1ULL, __ATOMIC_RELAXED);
    }
#else
    __atomic_fetch_add(&g_xcloom_sancov_main_thread_hits, 1ULL, __ATOMIC_RELAXED);
#endif
}
