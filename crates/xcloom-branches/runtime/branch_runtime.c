#ifdef __APPLE__
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <TargetConditionals.h>
#include <ctype.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach-o/getsect.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef MH_DYLIB_IN_CACHE
#define MH_DYLIB_IN_CACHE 0x80000000u
#endif

#ifndef LC_LAZY_LOAD_DYLIB
#define LC_LAZY_LOAD_DYLIB 0x20u
#endif

#ifndef XCLOOM_MAX_LOADED_BRANCHES
#define XCLOOM_MAX_LOADED_BRANCHES 24u
#endif

/* Cold launches that load a persisted branch dylib and never reach the first idle main run loop
 * pass count as failed; after this many in a row the runtime falls back to the baseline. */
#ifndef XCLOOM_MAX_FAILED_BRANCH_LAUNCHES
#define XCLOOM_MAX_FAILED_BRANCH_LAUNCHES 3
#endif

#define XCLOOM_BRANCH_STATE_DIR "Library/XCLoomBranches"
#define XCLOOM_ACTIVE_STATE_REL XCLOOM_BRANCH_STATE_DIR "/active_state.json"
#define XCLOOM_LAUNCH_ATTEMPTS_REL XCLOOM_BRANCH_STATE_DIR "/launch_attempts"

#if defined(__arm64__) || defined(__aarch64__)
#define XCLOOM_HAVE_SUPER_FORWARD_STUB 1
#endif

__attribute__((visibility("default"), used))
const char xcloom_branch_runtime_marker[] =
    "XCLoomBranchRuntime:BranchRuntime:XCLOOM_BRANCH_REVERSIBLE";

typedef void (*xcloom_teardown_fn)(void *context);

typedef struct {
    void *impl;
    void *next;
} XCLoomSwiftTXEntry;

/* Every switch first plans the wanted value of each slot (`desired_*`), then writes only the
 * slots whose live value differs, so a switch never passes through the baseline. */
typedef struct {
    XCLoomSwiftTXEntry *slot;
    void *baseline_impl;
    void *baseline_next;
    char *symbol_name;
    void *desired_impl;
    void *desired_next;
} XCLoomBaselineTXRecord;

/* A `TX` slot defined inside a loaded hot-patch or branch image. A patch compiled with
 * `-enable-implicit-dynamic` as the app module defines its own slot for every function it
 * contains, and its code calls those functions through its own slots: patch A's `Parent.body`
 * reaches `Child.body` through patch A's `Child.body` slot, never the main executable's. So when a
 * later image replaces `Child.body`, these slots must follow too. `owner` is the image that
 * defines the slot; `original_*` is the slot as dyld loaded it. Images are never unloaded, so
 * records live as long as the process. */
typedef struct {
    XCLoomSwiftTXEntry *slot;
    const struct mach_header_64 *owner;
    void *original_impl;
    void *original_next;
    char *symbol_name;
    void *desired_impl;
    void *desired_next;
} XCLoomPatchTXRecord;

typedef struct {
    Class target_cls;
    SEL selector;
    IMP original_imp;
    char *type_encoding;
    int had_direct_method;
    /* Planned IMP; when `desired_inherit` is set the class should inherit `selector` again. */
    IMP desired_imp;
    int desired_inherit;
} XCLoomBaselineObjCRecord;

typedef struct {
    xcloom_teardown_fn fn;
    void *context;
} XCLoomTeardownHook;

typedef struct {
    XCLoomTeardownHook *hooks;
    size_t count;
} XCLoomTeardownBatch;

typedef struct {
    char *requested_path;
    char *resolved_path;
    unsigned char sha256[CC_SHA256_DIGEST_LENGTH];
    void *dl_handle;
    const struct mach_header_64 *header;
} XCLoomLoadedBranch;

static pthread_mutex_t g_runtime_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_once_t g_url_protocol_once = PTHREAD_ONCE_INIT;

static int g_baseline_captured = 0;
static XCLoomBaselineTXRecord *g_baseline_tx = NULL;
static size_t g_baseline_tx_len = 0;
static size_t g_baseline_tx_cap = 0;

static XCLoomPatchTXRecord *g_patch_tx = NULL;
static size_t g_patch_tx_len = 0;
static size_t g_patch_tx_cap = 0;
/* Patch and branch images whose own TX slots are already in g_patch_tx. */
static const struct mach_header_64 **g_patch_tx_images = NULL;
static size_t g_patch_tx_images_len = 0;
static size_t g_patch_tx_images_cap = 0;

static XCLoomBaselineObjCRecord *g_baseline_objc = NULL;
static size_t g_baseline_objc_len = 0;
static size_t g_baseline_objc_cap = 0;

static XCLoomTeardownHook *g_teardown_hooks = NULL;
static size_t g_teardown_hooks_len = 0;
static size_t g_teardown_hooks_cap = 0;

static XCLoomLoadedBranch *g_loaded_branches = NULL;
static size_t g_loaded_branches_len = 0;
static size_t g_loaded_branches_cap = 0;

static char g_active_branch_id[256] = {0};
static char g_active_api_base_url[2048] = {0};
static char g_active_api_rewrite_hosts[2048] = {0};
static char g_cached_tunnel_url[2048] = {0};
static char g_last_error[1024] = {0};
static void *g_active_branch_dl_handle = NULL;
static const struct mach_header_64 *g_active_branch_mh = NULL;

static const char *xcloom_getenv_branch(const char *plain_key, const char *simctl_key);

static size_t g_last_applied_swift = 0;
static size_t g_last_applied_objc = 0;
static size_t g_teardown_invocations = 0;
static size_t g_switch_count = 0;
static size_t g_last_commit_writes = 0;
static size_t g_last_patch_slot_writes = 0;

typedef id (*xcloom_msg_id_fn)(id, SEL);
typedef id (*xcloom_msg_str_fn)(id, SEL, const char *);
typedef id (*xcloom_msg_id_arg_fn)(id, SEL, id);
typedef void (*xcloom_msg_void_id_fn)(id, SEL, id);
typedef void (*xcloom_msg_void_fn)(id, SEL);
typedef void (*xcloom_msg_set_prop_fn)(id, SEL, id, id, id);
typedef id (*xcloom_msg_get_prop_fn)(id, SEL, id, id);
typedef void (*xcloom_msg_did_recv_resp_fn)(id, SEL, id, id, uintptr_t);
typedef void (*xcloom_msg_did_load_data_fn)(id, SEL, id, id);
typedef void (*xcloom_msg_did_finish_fn)(id, SEL, id);
typedef void (*xcloom_msg_did_fail_fn)(id, SEL, id, id);
typedef id (*xcloom_msg_session_cfg_del_q_fn)(id, SEL, id, id, id);
typedef const char *(*xcloom_msg_cstr_fn)(id, SEL);
typedef BOOL (*xcloom_msg_bool_id_fn)(id, SEL, id);
typedef void (*xcloom_msg_set_hdr_fn)(id, SEL, id, id);
typedef id (*xcloom_msg_error_fn)(id, SEL, id, long, id);

static void xcloom_set_last_error_locked(const char *msg) {
    if (!msg) {
        g_last_error[0] = '\0';
        return;
    }
    snprintf(g_last_error, sizeof(g_last_error), "%s", msg);
}

static const struct mach_header_64 *xcloom_self_header(void) {
    Dl_info info;
    if (!dladdr((const void *)&xcloom_self_header, &info) || !info.dli_fbase) {
        return NULL;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)info.dli_fbase;
    if (mh->magic != MH_MAGIC_64) return NULL;
    return mh;
}

static int xcloom_is_loaded_branch_header_locked(const struct mach_header_64 *mh) {
    for (size_t i = 0; i < g_loaded_branches_len; i++) {
        if (g_loaded_branches[i].header == mh) return 1;
    }
    return 0;
}

static int xcloom_is_user_baseline_image_locked(
    uint32_t img_idx,
    const struct mach_header_64 *mh,
    const struct mach_header_64 *self_mh
) {
    if (!mh || mh == self_mh || mh->magic != MH_MAGIC_64) return 0;
    if (xcloom_is_loaded_branch_header_locked(mh)) return 0;
    if (mh->filetype == MH_EXECUTE) return 1;
    if ((mh->flags & MH_DYLIB_IN_CACHE) != 0) return 0;

    const char *img_name = _dyld_get_image_name(img_idx);
    if (img_name) {
        if (strncmp(img_name, "/System/", 8) == 0 ||
            strncmp(img_name, "/usr/lib/", 9) == 0 ||
            strncmp(img_name, "/Library/Apple/", 15) == 0 ||
            strncmp(img_name, "/Library/Developer/", 19) == 0 ||
            strncmp(img_name, "/Applications/", 14) == 0 ||
            strncmp(img_name, "/Developer/", 11) == 0) {
            return 0;
        }
        if (strstr(img_name, "libXCLoomBranchRuntime") != NULL ||
            strstr(img_name, "libXCLoomHotKernel") != NULL ||
            strstr(img_name, "libXCLoomDevOverlay") != NULL ||
            strstr(img_name, "libXCLoomHotAgent") != NULL) {
            return 0;
        }
    }
    return 1;
}

static XCLoomBaselineTXRecord *xcloom_find_baseline_tx_by_slot_locked(
    const XCLoomSwiftTXEntry *slot
) {
    for (size_t i = 0; i < g_baseline_tx_len; i++) {
        if (g_baseline_tx[i].slot == slot) {
            return &g_baseline_tx[i];
        }
    }
    return NULL;
}

static XCLoomBaselineTXRecord *xcloom_find_baseline_tx_by_name_locked(const char *sym_name) {
    if (!sym_name) return NULL;
    for (size_t i = 0; i < g_baseline_tx_len; i++) {
        if (g_baseline_tx[i].symbol_name && strcmp(g_baseline_tx[i].symbol_name, sym_name) == 0) {
            return &g_baseline_tx[i];
        }
    }
    return NULL;
}

static XCLoomBaselineTXRecord *xcloom_record_baseline_tx_locked(
    XCLoomSwiftTXEntry *slot,
    void *baseline_impl,
    void *baseline_next,
    const char *sym_name
) {
    if (!slot) return NULL;
    XCLoomBaselineTXRecord *existing = xcloom_find_baseline_tx_by_slot_locked(slot);
    if (existing) {
        if (!existing->symbol_name && sym_name) {
            existing->symbol_name = strdup(sym_name);
        }
        return existing;
    }

    if (g_baseline_tx_len == g_baseline_tx_cap) {
        size_t new_cap = g_baseline_tx_cap == 0 ? 64 : g_baseline_tx_cap * 2;
        XCLoomBaselineTXRecord *grown = (XCLoomBaselineTXRecord *)realloc(
            g_baseline_tx,
            new_cap * sizeof(XCLoomBaselineTXRecord)
        );
        if (!grown) return NULL;
        g_baseline_tx = grown;
        g_baseline_tx_cap = new_cap;
    }

    XCLoomBaselineTXRecord *rec = &g_baseline_tx[g_baseline_tx_len++];
    rec->slot = slot;
    rec->baseline_impl = baseline_impl;
    rec->baseline_next = baseline_next;
    rec->symbol_name = sym_name ? strdup(sym_name) : NULL;
    rec->desired_impl = slot->impl;
    rec->desired_next = slot->next;
    return rec;
}

typedef void (*xcloom_tx_slot_visit_fn)(XCLoomSwiftTXEntry *slot, const char *sym_name, void *ctx);

/* Visit every `_$s...TX` dynamic-replacement slot an image defines in its writable data. */
static void xcloom_scan_image_tx_slots(
    const struct mach_header_64 *mh,
    xcloom_tx_slot_visit_fn visit,
    void *ctx
) {
    if (!mh || mh->magic != MH_MAGIC_64) return;

    const uint8_t *cmd_ptr = (const uint8_t *)(mh + 1);
    const struct segment_command_64 *text_seg = NULL;
    const struct segment_command_64 *linkedit_seg = NULL;
    const struct symtab_command *sym_cmd = NULL;

    uint8_t writable_data_sect[256];
    memset(writable_data_sect, 0, sizeof(writable_data_sect));
    uint32_t sect_idx = 0;

    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cmd_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) {
                text_seg = seg;
            } else if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) {
                linkedit_seg = seg;
            }
            int is_writable_data =
                (strncmp(seg->segname, "__DATA", 16) == 0 ||
                 strncmp(seg->segname, "__DATA_DIRTY", 16) == 0);
            for (uint32_t s = 0; s < seg->nsects; s++) {
                sect_idx++;
                if (sect_idx < 256 && is_writable_data) {
                    writable_data_sect[sect_idx] = 1;
                }
            }
        } else if (lc->cmd == LC_SYMTAB) {
            sym_cmd = (const struct symtab_command *)lc;
        }
        cmd_ptr += lc->cmdsize;
    }

    if (!text_seg || !linkedit_seg || !sym_cmd || sym_cmd->nsyms == 0 || sym_cmd->strsize == 0) {
        return;
    }

    intptr_t slide = (intptr_t)mh - (intptr_t)text_seg->vmaddr;
    uintptr_t linkedit_base = (uintptr_t)(
        (intptr_t)linkedit_seg->vmaddr + slide - (intptr_t)linkedit_seg->fileoff
    );
    const struct nlist_64 *syms = (const struct nlist_64 *)(linkedit_base + sym_cmd->symoff);
    const char *strs = (const char *)(linkedit_base + sym_cmd->stroff);

    for (uint32_t i = 0; i < sym_cmd->nsyms; i++) {
        if ((syms[i].n_type & N_STAB) != 0) continue;
        if ((syms[i].n_type & N_TYPE) != N_SECT) continue;
        uint8_t nsect = syms[i].n_sect;
        if (nsect == 0 || !writable_data_sect[nsect]) continue;
        if (syms[i].n_un.n_strx >= sym_cmd->strsize) continue;

        const char *sname = strs + syms[i].n_un.n_strx;
        if (strncmp(sname, "_$s", 3) != 0) continue;
        size_t slen = strlen(sname);
        if (slen < 5) continue;
        if (sname[slen - 2] != 'T' || sname[slen - 1] != 'X') continue;

        XCLoomSwiftTXEntry *slot = (XCLoomSwiftTXEntry *)((intptr_t)syms[i].n_value + slide);
        visit(slot, sname, ctx);
    }
}

static void xcloom_record_baseline_tx_visit(
    XCLoomSwiftTXEntry *slot,
    const char *sym_name,
    void *ctx
) {
    (void)ctx;
    xcloom_record_baseline_tx_locked(slot, slot->impl, slot->next, sym_name);
}

static void xcloom_scan_image_for_baseline_tx_locked(const struct mach_header_64 *mh) {
    xcloom_scan_image_tx_slots(mh, xcloom_record_baseline_tx_visit, NULL);
}

static int xcloom_ensure_baseline_snapshot_locked(void) {
    if (g_baseline_captured) {
        return (int)g_baseline_tx_len;
    }
    const struct mach_header_64 *self_mh = xcloom_self_header();
    uint32_t img_count = _dyld_image_count();
    for (uint32_t i = 0; i < img_count; i++) {
        const struct mach_header_64 *mh =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (xcloom_is_user_baseline_image_locked(i, mh, self_mh)) {
            xcloom_scan_image_for_baseline_tx_locked(mh);
        }
    }
    g_baseline_captured = 1;
    return (int)g_baseline_tx_len;
}

/* IMP of `sel` defined directly on `cls` (including categories), or NULL when inherited. */
static IMP xcloom_direct_imp(Class cls, SEL sel) {
    if (!cls) return NULL;
    Method m = class_getInstanceMethod(cls, sel);
    if (!m) return NULL;
    Class sup = class_getSuperclass(cls);
    if (sup && class_getInstanceMethod(sup, sel) == m) return NULL;
    return method_getImplementation(m);
}

#ifdef XCLOOM_HAVE_SUPER_FORWARD_STUB
void xcloom_objc_super_forward_stub(void);
IMP xcloom_objc_super_forward_resolve(id self, SEL cmd);

/* Called by the stub with the caller's receiver and selector. Finds the class whose direct
 * method is the stub and returns the implementation its superclasses provide right now, so a
 * restored method follows later changes to the superclass instead of pinning an old IMP. */
__attribute__((used, noinline, visibility("hidden")))
IMP xcloom_objc_super_forward_resolve(id self, SEL cmd) {
    IMP stub = (IMP)xcloom_objc_super_forward_stub;
    Class cls = self ? object_getClass(self) : (Class)NULL;
    while (cls && xcloom_direct_imp(cls, cmd) != stub) {
        cls = class_getSuperclass(cls);
    }
    if (!cls) return (IMP)_objc_msgForward;
    for (Class c = class_getSuperclass(cls); c; c = class_getSuperclass(c)) {
        IMP d = xcloom_direct_imp(c, cmd);
        if (d && d != stub) return d;
    }
    return (IMP)_objc_msgForward;
}

/* Signature-agnostic forwarding stub installed when a rollback removes a method the class did
 * not have at baseline (Objective-C has no API to delete a method). It saves the argument
 * registers (x0-x8, q0-q7), resolves the superclass implementation and tail-jumps to it. */
__attribute__((naked, visibility("hidden")))
void xcloom_objc_super_forward_stub(void) {
    __asm__ volatile(
        "stp x29, x30, [sp, #-16]!\n"
        "mov x29, sp\n"
        "sub sp, sp, #208\n"
        "stp x0, x1, [sp, #0]\n"
        "stp x2, x3, [sp, #16]\n"
        "stp x4, x5, [sp, #32]\n"
        "stp x6, x7, [sp, #48]\n"
        "str x8, [sp, #64]\n"
        "stp q0, q1, [sp, #80]\n"
        "stp q2, q3, [sp, #112]\n"
        "stp q4, q5, [sp, #144]\n"
        "stp q6, q7, [sp, #176]\n"
        "bl _xcloom_objc_super_forward_resolve\n"
        "mov x16, x0\n"
        "ldp q6, q7, [sp, #176]\n"
        "ldp q4, q5, [sp, #144]\n"
        "ldp q2, q3, [sp, #112]\n"
        "ldp q0, q1, [sp, #80]\n"
        "ldr x8, [sp, #64]\n"
        "ldp x6, x7, [sp, #48]\n"
        "ldp x4, x5, [sp, #32]\n"
        "ldp x2, x3, [sp, #16]\n"
        "ldp x0, x1, [sp, #0]\n"
        "add sp, sp, #208\n"
        "ldp x29, x30, [sp], #16\n"
        "br x16\n");
}
#endif

/* IMP a class should run for a selector it only inherits at baseline. On arm64 that is the
 * forwarding stub; elsewhere it is the superclass implementation at commit time. */
static IMP xcloom_inherit_imp_locked(Class cls, SEL sel) {
#ifdef XCLOOM_HAVE_SUPER_FORWARD_STUB
    (void)cls;
    (void)sel;
    return (IMP)xcloom_objc_super_forward_stub;
#else
    Class sup = class_getSuperclass(cls);
    return sup ? class_getMethodImplementation(sup, sel) : (IMP)_objc_msgForward;
#endif
}

static XCLoomBaselineObjCRecord *xcloom_record_baseline_objc_method_locked(
    Class target_cls,
    SEL sel,
    const char *fallback_types
) {
    for (size_t i = 0; i < g_baseline_objc_len; i++) {
        if (g_baseline_objc[i].target_cls == target_cls &&
            g_baseline_objc[i].selector == sel) {
            return &g_baseline_objc[i];
        }
    }

    if (g_baseline_objc_len == g_baseline_objc_cap) {
        size_t new_cap = g_baseline_objc_cap == 0 ? 32 : g_baseline_objc_cap * 2;
        XCLoomBaselineObjCRecord *grown = (XCLoomBaselineObjCRecord *)realloc(
            g_baseline_objc,
            new_cap * sizeof(XCLoomBaselineObjCRecord)
        );
        if (!grown) return NULL;
        g_baseline_objc = grown;
        g_baseline_objc_cap = new_cap;
    }

    IMP direct = xcloom_direct_imp(target_cls, sel);
    Method any = class_getInstanceMethod(target_cls, sel);
    const char *types = any ? method_getTypeEncoding(any) : fallback_types;

    XCLoomBaselineObjCRecord *rec = &g_baseline_objc[g_baseline_objc_len++];
    rec->target_cls = target_cls;
    rec->selector = sel;
    rec->original_imp = direct;
    rec->type_encoding = types ? strdup(types) : NULL;
    rec->had_direct_method = direct != NULL;
    rec->desired_imp = direct;
    rec->desired_inherit = direct == NULL;
    return rec;
}

/* Plan: every recorded slot back to its baseline value, and every slot inside a loaded patch
 * image back to the value dyld loaded it with, so no image keeps pointing at another's code. */
static void xcloom_plan_baseline_locked(void) {
    for (size_t i = 0; i < g_baseline_tx_len; i++) {
        g_baseline_tx[i].desired_impl = g_baseline_tx[i].baseline_impl;
        g_baseline_tx[i].desired_next = g_baseline_tx[i].baseline_next;
    }
    for (size_t i = 0; i < g_patch_tx_len; i++) {
        g_patch_tx[i].desired_impl = g_patch_tx[i].original_impl;
        g_patch_tx[i].desired_next = g_patch_tx[i].original_next;
    }
    for (size_t i = 0; i < g_baseline_objc_len; i++) {
        XCLoomBaselineObjCRecord *rec = &g_baseline_objc[i];
        rec->desired_imp = rec->had_direct_method ? rec->original_imp : NULL;
        rec->desired_inherit = !rec->had_direct_method;
    }
    g_last_applied_swift = 0;
    g_last_applied_objc = 0;
}

/* Plan: keep every recorded slot as it is now (additive hot patches build on this). */
static void xcloom_plan_current_locked(void) {
    for (size_t i = 0; i < g_baseline_tx_len; i++) {
        g_baseline_tx[i].desired_impl = g_baseline_tx[i].slot->impl;
        g_baseline_tx[i].desired_next = g_baseline_tx[i].slot->next;
    }
    for (size_t i = 0; i < g_patch_tx_len; i++) {
        g_patch_tx[i].desired_impl = g_patch_tx[i].slot->impl;
        g_patch_tx[i].desired_next = g_patch_tx[i].slot->next;
    }
    for (size_t i = 0; i < g_baseline_objc_len; i++) {
        XCLoomBaselineObjCRecord *rec = &g_baseline_objc[i];
        IMP cur = xcloom_direct_imp(rec->target_cls, rec->selector);
        rec->desired_imp = cur;
        rec->desired_inherit = cur == NULL;
    }
    g_last_applied_swift = 0;
    g_last_applied_objc = 0;
}

/* Write the plan: only slots whose live value differs from the planned value are touched. Swift
 * slots are pointer-sized stores; Objective-C methods go through class_replaceMethod. Methods
 * the class owns are written before inherited ones so a superclass is settled first. */
static size_t xcloom_commit_plan_locked(void) {
    size_t writes = 0;
    for (size_t i = 0; i < g_baseline_tx_len; i++) {
        XCLoomBaselineTXRecord *rec = &g_baseline_tx[i];
        if (rec->slot->impl != rec->desired_impl || rec->slot->next != rec->desired_next) {
            rec->slot->next = rec->desired_next;
            rec->slot->impl = rec->desired_impl;
            writes++;
        }
    }
    size_t patch_writes = 0;
    for (size_t i = 0; i < g_patch_tx_len; i++) {
        XCLoomPatchTXRecord *rec = &g_patch_tx[i];
        if (rec->slot->impl != rec->desired_impl || rec->slot->next != rec->desired_next) {
            rec->slot->next = rec->desired_next;
            rec->slot->impl = rec->desired_impl;
            patch_writes++;
        }
    }
    g_last_patch_slot_writes = patch_writes;
    writes += patch_writes;
    for (int pass = 0; pass < 2; pass++) {
        for (size_t i = 0; i < g_baseline_objc_len; i++) {
            XCLoomBaselineObjCRecord *rec = &g_baseline_objc[i];
            if (rec->desired_inherit != pass) continue;
            IMP cur = xcloom_direct_imp(rec->target_cls, rec->selector);
            if (rec->desired_inherit && cur == NULL) continue;
            IMP want = rec->desired_inherit
                ? xcloom_inherit_imp_locked(rec->target_cls, rec->selector)
                : rec->desired_imp;
            if (!want || cur == want) continue;
            class_replaceMethod(rec->target_cls, rec->selector, want, rec->type_encoding);
            writes++;
        }
    }
    g_last_commit_writes = writes;
    return writes;
}

static const struct mach_header_64 *xcloom_find_image_header_by_path(
    const char *requested_path,
    const char *resolved_path
) {
    uint32_t img_count = _dyld_image_count();
    for (int64_t idx = (int64_t)img_count - 1; idx >= 0; idx--) {
        const char *name = _dyld_get_image_name((uint32_t)idx);
        if (!name) continue;
        if (strcmp(name, requested_path) == 0 ||
            (resolved_path && strcmp(name, resolved_path) == 0)) {
            const struct mach_header_64 *mh =
                (const struct mach_header_64 *)_dyld_get_image_header((uint32_t)idx);
            if (mh && mh->magic == MH_MAGIC_64) return mh;
        }
        if (resolved_path) {
            char img_resolved[PATH_MAX];
            if (realpath(name, img_resolved) && strcmp(img_resolved, resolved_path) == 0) {
                const struct mach_header_64 *mh =
                    (const struct mach_header_64 *)_dyld_get_image_header((uint32_t)idx);
                if (mh && mh->magic == MH_MAGIC_64) return mh;
            }
        }
    }
    return NULL;
}

static XCLoomLoadedBranch *xcloom_find_loaded_branch_by_digest_locked(
    const unsigned char digest[CC_SHA256_DIGEST_LENGTH]
) {
    for (size_t i = 0; i < g_loaded_branches_len; i++) {
        if (memcmp(g_loaded_branches[i].sha256, digest, CC_SHA256_DIGEST_LENGTH) == 0) {
            return &g_loaded_branches[i];
        }
    }
    return NULL;
}

/* SHA-256 of a file's contents, read with read(2); returns 1 on success. */
static int xcloom_sha256_file(const char *path, unsigned char out[CC_SHA256_DIGEST_LENGTH]) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    unsigned char buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), fp)) > 0) {
        CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
    }
    int ok = !ferror(fp);
    fclose(fp);
    if (!ok) return 0;
    CC_SHA256_Final(out, &ctx);
    return 1;
}

static void xcloom_hex_digest(const unsigned char digest[CC_SHA256_DIGEST_LENGTH], char out[65]) {
    static const char hexchars[] = "0123456789abcdef";
    for (size_t i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        out[2 * i] = hexchars[digest[i] >> 4];
        out[2 * i + 1] = hexchars[digest[i] & 0x0f];
    }
    out[64] = '\0';
}

static XCLoomLoadedBranch *xcloom_find_loaded_branch_locked(
    const char *requested_path,
    const char *resolved_path
) {
    for (size_t i = 0; i < g_loaded_branches_len; i++) {
        if (strcmp(g_loaded_branches[i].requested_path, requested_path) == 0) {
            return &g_loaded_branches[i];
        }
        if (resolved_path && g_loaded_branches[i].resolved_path &&
            strcmp(g_loaded_branches[i].resolved_path, resolved_path) == 0) {
            return &g_loaded_branches[i];
        }
    }
    return NULL;
}

typedef void (*xcloom_swift5_replacement_visit_fn)(
    XCLoomSwiftTXEntry *root_tx,
    void *repl_fn,
    XCLoomSwiftTXEntry *chain,
    void *ctx
);

/* Visit the image's `__swift5_replace` entries (`@_dynamicReplacement`): the root TX slot each
 * one replaces, the replacement function, and the replacement's own chain entry. */
static void xcloom_each_swift5_replacement(
    const struct mach_header_64 *mh,
    xcloom_swift5_replacement_visit_fn visit,
    void *ctx
) {
    unsigned long sect_size = 0;
    const uint8_t *sect = getsectiondata(mh, "__TEXT", "__swift5_replace", &sect_size);
    if (!sect || sect_size < 8) return;

    size_t offset = 0;
    while (offset + 8 <= sect_size) {
        const uint8_t *block = sect + offset;
        uint32_t num_scopes = 0;
        memcpy(&num_scopes, block + 4, sizeof(uint32_t));
        size_t block_size = 8UL + (size_t)num_scopes * 8UL;
        if (block_size < 8 || offset + block_size > sect_size) break;

        for (uint32_t s = 0; s < num_scopes; s++) {
            const uint8_t *scope_entry_ptr = block + 8 + (size_t)s * 8;
            int32_t scope_rel = 0;
            memcpy(&scope_rel, scope_entry_ptr, sizeof(int32_t));
            const uint8_t *scope_ptr = scope_entry_ptr + (ptrdiff_t)scope_rel;

            uint32_t num_repls = 0;
            memcpy(&num_repls, scope_ptr + 4, sizeof(uint32_t));

            for (uint32_t r = 0; r < num_repls; r++) {
                const uint8_t *repl_entry = scope_ptr + 8 + (size_t)r * 16;

                int32_t key_rel = 0;
                int32_t fn_rel = 0;
                int32_t chain_rel = 0;
                memcpy(&key_rel, repl_entry + 0, sizeof(int32_t));
                memcpy(&fn_rel, repl_entry + 4, sizeof(int32_t));
                memcpy(&chain_rel, repl_entry + 8, sizeof(int32_t));

                const uint8_t *key_addr = NULL;
                if ((key_rel & 1) != 0) {
                    int32_t aligned_rel = key_rel & ~1;
                    const void *const *indirect_slot =
                        (const void *const *)(repl_entry + (ptrdiff_t)aligned_rel);
                    key_addr = (const uint8_t *)(*indirect_slot);
                } else {
                    key_addr = repl_entry + (ptrdiff_t)key_rel;
                }
                if (!key_addr) continue;

                int32_t root_tx_rel = 0;
                memcpy(&root_tx_rel, key_addr, sizeof(int32_t));
                XCLoomSwiftTXEntry *root_tx =
                    (XCLoomSwiftTXEntry *)(key_addr + (ptrdiff_t)root_tx_rel);
                void *repl_fn = (void *)(repl_entry + 4 + (ptrdiff_t)fn_rel);
                XCLoomSwiftTXEntry *branch_chain =
                    (XCLoomSwiftTXEntry *)(repl_entry + 8 + (ptrdiff_t)chain_rel);
                visit(root_tx, repl_fn, branch_chain, ctx);
            }
        }
        offset += block_size;
    }
}

/* Point every same-named TX slot inside the loaded patch and branch images at `impl`, the code a
 * new image (`owner`) provides for symbol `tx_sym`; the slots `owner` defines itself go back to
 * their load-time values. Returns how many slots in other images were planned onto `impl`.
 *
 * Why this is safe for the Swift runtime: the prologue of a dynamic function `f` calls
 * swift_getFunctionReplacement(&fTX.impl, f). That reads only `impl`: when it equals `f` itself
 * the function runs its own body; when the thread-local "calling the original" flag is set (by
 * swift_getOrigOfReplaceable, just before a replacement calls its original) it clears the flag
 * and runs its own body; otherwise it jumps to `impl`. So patch A's `Child.body` with its slot set to patch B's `Child.body` jumps to
 * B's, whose own slot still holds B's own function and runs B's body: one hop, no recursion. An
 * owner's slot must never point into another image that points back at the owner (that loops),
 * so it keeps its load-time value: the owner's own function, meaning "not replaced". `next` is
 * read only when the Swift runtime links a `__swift5_replace` entry into a chain, never by a call,
 * so it stays at its load-time value (normally NULL) and the chain stays as the runtime built it.
 * The thread-local flag is untouched: no slot written here ever reaches
 * swift_getOrigOfReplaceable, and a replacement calling its original still goes through its own
 * chain entry to the baseline function, whose prologue consumes the flag. */
static size_t xcloom_plan_patch_tx_override_locked(
    const char *tx_sym,
    void *impl,
    const struct mach_header_64 *owner
) {
    size_t retargeted = 0;
    for (size_t i = 0; i < g_patch_tx_len; i++) {
        XCLoomPatchTXRecord *rec = &g_patch_tx[i];
        if (strcmp(rec->symbol_name, tx_sym) != 0) continue;
        if (rec->owner == owner) {
            rec->desired_impl = rec->original_impl;
            rec->desired_next = rec->original_next;
            continue;
        }
        rec->desired_impl = impl;
        rec->desired_next = rec->original_next;
        retargeted++;
    }
    return retargeted;
}

/* Plan one `__swift5_replace` entry: the root TX slot should point at the branch replacement,
 * whose own chain entry is set to call the baseline implementation. */
static void xcloom_plan_swift5_replacement_visit(
    XCLoomSwiftTXEntry *root_tx,
    void *repl_fn,
    XCLoomSwiftTXEntry *branch_chain,
    void *ctx
) {
    const struct mach_header_64 *branch_mh = (const struct mach_header_64 *)ctx;
    XCLoomBaselineTXRecord *rec = xcloom_find_baseline_tx_by_slot_locked(root_tx);
    if (!rec) {
        void *orig_impl = root_tx->impl;
        void *orig_next = root_tx->next;
        if (root_tx->next == (void *)branch_chain) {
            orig_impl = branch_chain->impl;
            orig_next = branch_chain->next;
        }
        rec = xcloom_record_baseline_tx_locked(root_tx, orig_impl, orig_next, NULL);
    }
    if (!rec) return;

    if (branch_chain->impl != rec->baseline_impl ||
        branch_chain->next != rec->baseline_next) {
        branch_chain->impl = rec->baseline_impl;
        branch_chain->next = rec->baseline_next;
    }
    rec->desired_impl = repl_fn;
    rec->desired_next = (void *)branch_chain;
    if (rec->symbol_name) {
        (void)xcloom_plan_patch_tx_override_locked(rec->symbol_name, repl_fn, branch_mh);
    }
    g_last_applied_swift++;
}

static void xcloom_plan_swift5_replace_section_locked(const struct mach_header_64 *branch_mh) {
    xcloom_each_swift5_replacement(
        branch_mh,
        xcloom_plan_swift5_replacement_visit,
        (void *)branch_mh
    );
}

/* Chain entries of an image's own `__swift5_replace` entries. They are `...TX` symbols too, but
 * xcloom_plan_swift5_replacement_visit owns their contents, so they are not patch slots. */
typedef struct {
    XCLoomSwiftTXEntry **items;
    size_t len;
    size_t cap;
    int incomplete;
} XCLoomTXSlotList;

static void xcloom_collect_chain_entry_visit(
    XCLoomSwiftTXEntry *root_tx,
    void *repl_fn,
    XCLoomSwiftTXEntry *chain,
    void *ctx
) {
    (void)root_tx;
    (void)repl_fn;
    XCLoomTXSlotList *list = (XCLoomTXSlotList *)ctx;
    if (list->len == list->cap) {
        size_t new_cap = list->cap == 0 ? 16 : list->cap * 2;
        XCLoomSwiftTXEntry **grown = (XCLoomSwiftTXEntry **)realloc(
            list->items,
            new_cap * sizeof(XCLoomSwiftTXEntry *)
        );
        if (!grown) {
            list->incomplete = 1;
            return;
        }
        list->items = grown;
        list->cap = new_cap;
    }
    list->items[list->len++] = chain;
}

typedef struct {
    const struct mach_header_64 *owner;
    const XCLoomTXSlotList *chain_entries;
} XCLoomPatchTXScan;

static void xcloom_record_patch_tx_visit(
    XCLoomSwiftTXEntry *slot,
    const char *sym_name,
    void *ctx
) {
    const XCLoomPatchTXScan *scan = (const XCLoomPatchTXScan *)ctx;
    for (size_t i = 0; i < scan->chain_entries->len; i++) {
        if (scan->chain_entries->items[i] == slot) return;
    }
    if (xcloom_find_baseline_tx_by_slot_locked(slot)) return;
    for (size_t i = 0; i < g_patch_tx_len; i++) {
        if (g_patch_tx[i].slot == slot) return;
    }
    if (g_patch_tx_len == g_patch_tx_cap) {
        size_t new_cap = g_patch_tx_cap == 0 ? 64 : g_patch_tx_cap * 2;
        XCLoomPatchTXRecord *grown = (XCLoomPatchTXRecord *)realloc(
            g_patch_tx,
            new_cap * sizeof(XCLoomPatchTXRecord)
        );
        if (!grown) return;
        g_patch_tx = grown;
        g_patch_tx_cap = new_cap;
    }
    char *name = strdup(sym_name);
    if (!name) return;
    XCLoomPatchTXRecord *rec = &g_patch_tx[g_patch_tx_len++];
    rec->slot = slot;
    rec->owner = scan->owner;
    rec->original_impl = slot->impl;
    rec->original_next = slot->next;
    rec->symbol_name = name;
    rec->desired_impl = slot->impl;
    rec->desired_next = slot->next;
}

/* Record the TX slots a just-loaded patch or branch image defines, once per image and before
 * anything writes them, so their load-time values can be restored. */
static void xcloom_register_patch_image_tx_locked(const struct mach_header_64 *mh) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    for (size_t i = 0; i < g_patch_tx_images_len; i++) {
        if (g_patch_tx_images[i] == mh) return;
    }
    if (g_patch_tx_images_len == g_patch_tx_images_cap) {
        size_t new_cap = g_patch_tx_images_cap == 0 ? 16 : g_patch_tx_images_cap * 2;
        const struct mach_header_64 **grown = (const struct mach_header_64 **)realloc(
            (void *)g_patch_tx_images,
            new_cap * sizeof(*g_patch_tx_images)
        );
        if (!grown) return;
        g_patch_tx_images = grown;
        g_patch_tx_images_cap = new_cap;
    }
    g_patch_tx_images[g_patch_tx_images_len++] = mh;

    XCLoomTXSlotList chain_entries = { NULL, 0, 0, 0 };
    xcloom_each_swift5_replacement(mh, xcloom_collect_chain_entry_visit, &chain_entries);
    /* Without the full list a chain entry could be taken for a patch slot and later reset over
     * its planned value, so on allocation failure the image's slots are left untracked. */
    if (!chain_entries.incomplete) {
        XCLoomPatchTXScan scan = { mh, &chain_entries };
        xcloom_scan_image_tx_slots(mh, xcloom_record_patch_tx_visit, &scan);
    }
    free(chain_entries.items);
}

static void xcloom_plan_objc_methods_locked(Class src, Class dst) {
    unsigned int mcount = 0;
    Method *methods = class_copyMethodList(src, &mcount);
    if (!methods) return;
    for (unsigned int m = 0; m < mcount; m++) {
        SEL sel = method_getName(methods[m]);
        XCLoomBaselineObjCRecord *rec = xcloom_record_baseline_objc_method_locked(
            dst,
            sel,
            method_getTypeEncoding(methods[m])
        );
        if (!rec) continue;
        rec->desired_imp = method_getImplementation(methods[m]);
        rec->desired_inherit = 0;
        g_last_applied_objc++;
    }
    free(methods);
}

/* Plan the instance and class methods of a patch class onto its target class. */
static void xcloom_plan_objc_class_pair_locked(Class patch_cls, Class target_cls) {
    if (!patch_cls || !target_cls) return;
    xcloom_plan_objc_methods_locked(patch_cls, target_cls);
    Class src_meta = object_getClass((id)patch_cls);
    Class dst_meta = object_getClass((id)target_cls);
    if (src_meta && dst_meta) {
        xcloom_plan_objc_methods_locked(src_meta, dst_meta);
    }
}

/* The patch class is the object at the symbol's address in this image. Looking it up by name
 * would return whichever same-named class registered first, i.e. an older branch's class. */
static Class xcloom_patch_class_at_symbol(const struct nlist_64 *sym, intptr_t slide) {
    if ((sym->n_type & N_TYPE) != N_SECT || sym->n_value == 0) return (Class)NULL;
    Class cls = (Class)(void *)((intptr_t)sym->n_value + slide);
    /* Messaging the class realizes it (Objective-C or Swift) before its method list is read. */
    return (Class)((xcloom_msg_id_fn)objc_msgSend)((id)cls, sel_registerName("class"));
}

/* Plan the image's implicit-dynamic Swift overrides (symbol `S` replacing baseline `STX` and every
 * same-named `STX` inside other loaded patch images) and its
 * `XCLoomHotPatch_<Target>` / `XCLoomBranchPatch_<Target>` Objective-C patch classes. */
static void xcloom_plan_symtab_overrides_locked(const struct mach_header_64 *branch_mh) {
    if (!branch_mh || branch_mh->magic != MH_MAGIC_64) return;

    const uint8_t *cmd_ptr = (const uint8_t *)(branch_mh + 1);
    const struct segment_command_64 *text_seg = NULL;
    const struct segment_command_64 *linkedit_seg = NULL;
    const struct symtab_command *sym_cmd = NULL;
    uint32_t sect_idx = 0;
    uint8_t text_sect_idx = 0;

    for (uint32_t i = 0; i < branch_mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cmd_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) text_seg = seg;
            if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) linkedit_seg = seg;
            const struct section_64 *sects = (const struct section_64 *)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; s++) {
                sect_idx++;
                if (strncmp(seg->segname, "__TEXT", 16) == 0 &&
                    strncmp(sects[s].sectname, "__text", 16) == 0 &&
                    sect_idx < 256) {
                    text_sect_idx = (uint8_t)sect_idx;
                }
            }
        } else if (lc->cmd == LC_SYMTAB) {
            sym_cmd = (const struct symtab_command *)lc;
        }
        cmd_ptr += lc->cmdsize;
    }

    if (!text_seg || !linkedit_seg || !sym_cmd || sym_cmd->nsyms == 0 || sym_cmd->strsize == 0) {
        return;
    }

    intptr_t slide = (intptr_t)branch_mh - (intptr_t)text_seg->vmaddr;
    uintptr_t linkedit_base = (uintptr_t)(
        (intptr_t)linkedit_seg->vmaddr + slide - (intptr_t)linkedit_seg->fileoff
    );
    const struct nlist_64 *syms = (const struct nlist_64 *)(linkedit_base + sym_cmd->symoff);
    const char *strs = (const char *)(linkedit_base + sym_cmd->stroff);

    for (uint32_t i = 0; i < sym_cmd->nsyms; i++) {
        if ((syms[i].n_type & N_STAB) != 0) continue;
        if ((syms[i].n_type & N_TYPE) != N_SECT) continue;
        if (syms[i].n_un.n_strx >= sym_cmd->strsize) continue;
        const char *sname = strs + syms[i].n_un.n_strx;

        size_t patch_prefix = 0;
        if (strncmp(sname, "_OBJC_CLASS_$_XCLoomHotPatch_", 29) == 0) {
            patch_prefix = 29;
        } else if (strncmp(sname, "_OBJC_CLASS_$_XCLoomBranchPatch_", 32) == 0) {
            patch_prefix = 32;
        }
        if (patch_prefix != 0) {
            Class target_cls = objc_getClass(sname + patch_prefix);
            Class patch_cls = xcloom_patch_class_at_symbol(&syms[i], slide);
            if (patch_cls && target_cls) {
                xcloom_plan_objc_class_pair_locked(patch_cls, target_cls);
            }
            continue;
        }

        if (text_sect_idx == 0 || syms[i].n_sect != text_sect_idx) continue;
        if (strncmp(sname, "_$s", 3) != 0) continue;
        size_t slen = strlen(sname);
        if (slen < 5 || slen > 1900) continue;
        if (strcmp(sname + slen - 2, "TX") == 0 ||
            strcmp(sname + slen - 2, "Tx") == 0 ||
            strcmp(sname + slen - 2, "TI") == 0 ||
            strcmp(sname + slen - 2, "Ma") == 0) {
            continue;
        }

        char tx_sym[2048];
        memcpy(tx_sym, sname, slen);
        tx_sym[slen] = 'T';
        tx_sym[slen + 1] = 'X';
        tx_sym[slen + 2] = '\0';

        void *impl = (void *)((intptr_t)syms[i].n_value + slide);
        XCLoomBaselineTXRecord *rec = xcloom_find_baseline_tx_by_name_locked(tx_sym);
        if (rec) {
            rec->desired_impl = impl;
            rec->desired_next = NULL;
        }
        size_t retargeted = xcloom_plan_patch_tx_override_locked(tx_sym, impl, branch_mh);
        if (rec || retargeted > 0) {
            g_last_applied_swift++;
        }
    }
}

/* Update the locked in-memory active branch id and API base URL without mutating POSIX
 * `environ` (`setenv`/`unsetenv` are not thread-safe once app/CFNetwork threads exist).
 * There is deliberately no per-branch data directory: an in-process switch shares the app's
 * Documents/ and Library/, and an environment variable naming a directory would not isolate
 * anything. */
static void xcloom_update_routing_state_locked(const char *branch_id, const char *api_base_url) {
    if (branch_id && branch_id[0] != '\0') {
        snprintf(g_active_branch_id, sizeof(g_active_branch_id), "%s", branch_id);
    } else {
        g_active_branch_id[0] = '\0';
    }

    if (api_base_url && api_base_url[0] != '\0') {
        snprintf(g_active_api_base_url, sizeof(g_active_api_base_url), "%s", api_base_url);
    } else {
        g_active_api_base_url[0] = '\0';
    }
}

/* Single-threaded constructor-only mirror of cold-launch branch routing into POSIX `environ`.
 * NEVER call this after `xcloom_branch_runtime_sim_bootstrap` returns. */
static void xcloom_publish_routing_env_ctor_only(const char *branch_id, const char *api_base_url) {
    if (branch_id && branch_id[0] != '\0') {
        setenv("XCLOOM_ACTIVE_BRANCH_ID", branch_id, 1);
    } else {
        unsetenv("XCLOOM_ACTIVE_BRANCH_ID");
    }

    if (api_base_url && api_base_url[0] != '\0') {
        setenv("XCLOOM_API_BASE_URL", api_base_url, 1);
    } else {
        unsetenv("XCLOOM_API_BASE_URL");
    }
}

/* =========================================================================
 * Objective-C URLProtocol + URLSessionConfiguration protocol injection:
 * XCLoomBranchApiRewriteProtocol rewrites outgoing URLSession HTTP(S)
 * requests onto XCLOOM_API_BASE_URL per branch without breaking SSE streams.
 * ========================================================================= */

static const void *k_xcloom_assoc_task_key = &k_xcloom_assoc_task_key;
static const void *k_xcloom_assoc_proto_key = &k_xcloom_assoc_proto_key;
static const void *k_xcloom_assoc_sent_resp_key = &k_xcloom_assoc_sent_resp_key;
static IMP g_orig_default_session_cfg_imp = NULL;
static IMP g_orig_ephemeral_session_cfg_imp = NULL;

static id xcloom_nsstring_utf8(const char *s) {
    if (!s) return (id)NULL;
    Class cls = objc_getClass("NSString");
    if (!cls) return (id)NULL;
    return ((xcloom_msg_str_fn)objc_msgSend)((id)cls, sel_registerName("stringWithUTF8String:"), s);
}

static const char *xcloom_nsstring_cstr(id str_obj) {
    if (!str_obj) return NULL;
    return ((xcloom_msg_cstr_fn)objc_msgSend)(str_obj, sel_registerName("UTF8String"));
}

__attribute__((visibility("default"), used))
void xcloom_branch_set_api_rewrite_hosts(const char *hosts) {
    pthread_mutex_lock(&g_runtime_lock);
    if (hosts && hosts[0] != '\0') {
        snprintf(g_active_api_rewrite_hosts, sizeof(g_active_api_rewrite_hosts), "%s", hosts);
    } else {
        g_active_api_rewrite_hosts[0] = '\0';
    }
    pthread_mutex_unlock(&g_runtime_lock);
}

__attribute__((visibility("default"), used))
void xcloom_branch_set_tunnel_url(const char *tunnel_url) {
    pthread_mutex_lock(&g_runtime_lock);
    if (tunnel_url && tunnel_url[0] != '\0') {
        snprintf(g_cached_tunnel_url, sizeof(g_cached_tunnel_url), "%s", tunnel_url);
    } else {
        g_cached_tunnel_url[0] = '\0';
    }
    pthread_mutex_unlock(&g_runtime_lock);
}

static void xcloom_copy_active_api_base_url(char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return;
    out_buf[0] = '\0';
    pthread_mutex_lock(&g_runtime_lock);
    if (g_active_api_base_url[0] != '\0') {
        snprintf(out_buf, out_cap, "%s", g_active_api_base_url);
    }
    pthread_mutex_unlock(&g_runtime_lock);
    size_t n = strlen(out_buf);
    while (n > 0 && out_buf[n - 1] == '/') {
        out_buf[--n] = '\0';
    }
}

static void xcloom_copy_active_api_rewrite_hosts(char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return;
    out_buf[0] = '\0';
    pthread_mutex_lock(&g_runtime_lock);
    if (g_active_api_rewrite_hosts[0] != '\0') {
        snprintf(out_buf, out_cap, "%s", g_active_api_rewrite_hosts);
    }
    pthread_mutex_unlock(&g_runtime_lock);
}

static void xcloom_copy_cached_tunnel_url(char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return;
    out_buf[0] = '\0';
    pthread_mutex_lock(&g_runtime_lock);
    if (g_cached_tunnel_url[0] != '\0') {
        snprintf(out_buf, out_cap, "%s", g_cached_tunnel_url);
    }
    pthread_mutex_unlock(&g_runtime_lock);
}

static int xcloom_extract_origin_and_path(
    const char *url_str,
    char *origin_out,
    size_t origin_cap,
    const char **path_and_query_out
) {
    if (!url_str || !origin_out || origin_cap == 0) return 0;
    const char *scheme_end = NULL;
    if (strncmp(url_str, "https://", 8) == 0) {
        scheme_end = url_str + 8;
    } else if (strncmp(url_str, "http://", 7) == 0) {
        scheme_end = url_str + 7;
    } else {
        return 0;
    }
    const char *slash = strchr(scheme_end, '/');
    size_t origin_len = slash ? (size_t)(slash - url_str) : strlen(url_str);
    if (origin_len == 0 || origin_len >= origin_cap) return 0;
    memcpy(origin_out, url_str, origin_len);
    origin_out[origin_len] = '\0';
    if (path_and_query_out) {
        *path_and_query_out = slash ? slash : "/";
    }
    return 1;
}

static int xcloom_extract_host_and_hostport(
    const char *url_str,
    char *host_out,
    size_t host_cap,
    char *hostport_out,
    size_t hostport_cap
) {
    if (!url_str || !host_out || host_cap == 0 || !hostport_out || hostport_cap == 0) return 0;
    host_out[0] = '\0';
    hostport_out[0] = '\0';

    const char *auth = NULL;
    if (strncmp(url_str, "https://", 8) == 0) {
        auth = url_str + 8;
    } else if (strncmp(url_str, "http://", 7) == 0) {
        auth = url_str + 7;
    } else {
        return 0;
    }

    const char *auth_end = auth;
    while (*auth_end != '\0' && *auth_end != '/' && *auth_end != '?' && *auth_end != '#') {
        auth_end++;
    }
    if (auth_end == auth) return 0;

    /* Skip optional userinfo (`user:pass@host`) using the last `@` inside authority. */
    const char *last_at = NULL;
    for (const char *p = auth; p < auth_end; p++) {
        if (*p == '@') last_at = p;
    }
    if (last_at) {
        auth = last_at + 1;
    }
    if (auth >= auth_end) return 0;

    const char *host_start = auth;
    const char *host_end = auth_end;
    if (*auth == '[') {
        const char *rb = memchr(auth, ']', (size_t)(auth_end - auth));
        if (!rb || rb == auth + 1) return 0;
        host_end = rb + 1;
        if (host_end < auth_end && *host_end != ':') return 0;
    } else {
        const char *colon = memchr(auth, ':', (size_t)(auth_end - auth));
        if (colon) {
            host_end = colon;
        }
    }

    size_t host_len = (size_t)(host_end - host_start);
    size_t hostport_len = (size_t)(auth_end - auth);
    if (host_len == 0 || host_len >= host_cap || hostport_len == 0 || hostport_len >= hostport_cap) {
        return 0;
    }

    for (size_t i = 0; i < host_len; i++) {
        unsigned char c = (unsigned char)host_start[i];
        if (c <= 0x20 || c >= 0x7f) return 0;
        host_out[i] = (char)tolower(c);
    }
    host_out[host_len] = '\0';

    for (size_t i = 0; i < hostport_len; i++) {
        unsigned char c = (unsigned char)auth[i];
        if (c <= 0x20 || c >= 0x7f) return 0;
        hostport_out[i] = (char)tolower(c);
    }
    hostport_out[hostport_len] = '\0';
    return 1;
}

static int xcloom_host_matches_allowlist_entry(
    const char *req_host,
    const char *req_hostport,
    const char *entry,
    size_t entry_len
) {
    while (entry_len > 0 && isspace((unsigned char)entry[0])) {
        entry++;
        entry_len--;
    }
    while (entry_len > 0 && isspace((unsigned char)entry[entry_len - 1])) {
        entry_len--;
    }
    if (entry_len == 0) return 0;

    char pat[512];
    if (entry_len >= sizeof(pat)) return 0;
    for (size_t i = 0; i < entry_len; i++) {
        pat[i] = (char)tolower((unsigned char)entry[i]);
    }
    pat[entry_len] = '\0';

    /* Wildcard / domain suffix match: `*.domain` or `.domain` (optionally with `:port`). */
    if ((pat[0] == '*' && pat[1] == '.' && entry_len > 2) ||
        (pat[0] == '.' && entry_len > 1)) {
        const char *suffix = (pat[0] == '*') ? (pat + 1) : pat;
        const char *colon = strchr(suffix, ':');
        size_t req_host_len = strlen(req_host);
        if (colon) {
            size_t host_suffix_len = (size_t)(colon - suffix);
            if (host_suffix_len <= 1 || req_host_len <= host_suffix_len) return 0;
            if (memcmp(req_host + (req_host_len - host_suffix_len), suffix, host_suffix_len) != 0) {
                return 0;
            }
            size_t port_len = strlen(colon);
            size_t req_hp_len = strlen(req_hostport);
            if (req_hp_len <= port_len) return 0;
            return strcmp(req_hostport + (req_hp_len - port_len), colon) == 0;
        }
        size_t suffix_len = strlen(suffix);
        if (req_host_len <= suffix_len) return 0;
        return strcmp(req_host + (req_host_len - suffix_len), suffix) == 0;
    }

    /* Check whether pattern includes an explicit `:port` outside IPv6 `[...]`. */
    int has_port = 0;
    if (pat[0] == '[') {
        const char *rb = strchr(pat, ']');
        if (rb && rb[1] == ':') has_port = 1;
    } else if (strchr(pat, ':') != NULL) {
        has_port = 1;
    }

    if (has_port) {
        return strcmp(req_hostport, pat) == 0;
    }
    return strcmp(req_host, pat) == 0;
}

static int xcloom_is_host_allowed_for_rewrite(const char *req_url, const char *api_base) {
    char req_host[256];
    char req_hostport[280];
    if (!xcloom_extract_host_and_hostport(
            req_url,
            req_host,
            sizeof(req_host),
            req_hostport,
            sizeof(req_hostport)
        )) {
        return 0;
    }

    char allowlist[2048];
    xcloom_copy_active_api_rewrite_hosts(allowlist, sizeof(allowlist));
    if (allowlist[0] != '\0') {
        int has_entries = 0;
        const char *p = allowlist;
        while (*p != '\0') {
            const char *comma = strchr(p, ',');
            size_t tok_len = comma ? (size_t)(comma - p) : strlen(p);
            const char *t_start = p;
            size_t t_len = tok_len;
            while (t_len > 0 && isspace((unsigned char)t_start[0])) {
                t_start++;
                t_len--;
            }
            while (t_len > 0 && isspace((unsigned char)t_start[t_len - 1])) {
                t_len--;
            }
            if (t_len > 0) {
                has_entries = 1;
                if (xcloom_host_matches_allowlist_entry(req_host, req_hostport, t_start, t_len)) {
                    return 1;
                }
            }
            if (!comma) break;
            p = comma + 1;
        }
        if (has_entries) {
            return 0;
        }
    }

    /* Default (no XCLOOM_API_REWRITE_HOSTS): only rewrite requests whose host matches
     * the origin host of XCLOOM_API_BASE_URL itself so third-party credentials never leak. */
    char base_host[256];
    char base_hostport[280];
    if (!xcloom_extract_host_and_hostport(
            api_base,
            base_host,
            sizeof(base_host),
            base_hostport,
            sizeof(base_hostport)
        )) {
        return 0;
    }
    return strcmp(req_host, base_host) == 0;
}

static BOOL xcloom_proto_can_init_with_request(id self, SEL _cmd, id request) {
    (void)self;
    (void)_cmd;
    if (!request) return (BOOL)0;

    char api_base[2048];
    xcloom_copy_active_api_base_url(api_base, sizeof(api_base));
    if (api_base[0] == '\0') return (BOOL)0;

    Class proto_cls = objc_getClass("NSURLProtocol");
    id marker_key = xcloom_nsstring_utf8("XCLoomBranchApiRewritten");
    if (!proto_cls || !marker_key) return (BOOL)0;
    id existing = ((xcloom_msg_get_prop_fn)objc_msgSend)(
        (id)proto_cls,
        sel_registerName("propertyForKey:inRequest:"),
        marker_key,
        request
    );
    if (existing) return (BOOL)0;

    id url = ((xcloom_msg_id_fn)objc_msgSend)(request, sel_registerName("URL"));
    if (!url) return (BOOL)0;
    id abs_str_obj = ((xcloom_msg_id_fn)objc_msgSend)(url, sel_registerName("absoluteString"));
    const char *abs_str = xcloom_nsstring_cstr(abs_str_obj);
    if (!abs_str) return (BOOL)0;

    char req_origin[512];
    const char *req_pq = NULL;
    if (!xcloom_extract_origin_and_path(abs_str, req_origin, sizeof(req_origin), &req_pq)) {
        return (BOOL)0;
    }

    /* Never rewrite XCLoom's own E2EE edge tunnel traffic or already-rewritten target origin */
    if (req_pq && strncmp(req_pq, "/v1/edge/rooms/", 15) == 0) {
        return (BOOL)0;
    }
    char tunnel_url[2048];
    xcloom_copy_cached_tunnel_url(tunnel_url, sizeof(tunnel_url));
    if (tunnel_url[0] != '\0') {
        size_t tlen = strlen(tunnel_url);
        if (strncmp(abs_str, tunnel_url, tlen) == 0) {
            return (BOOL)0;
        }
    }
    size_t base_len = strlen(api_base);
    if (strncmp(abs_str, api_base, base_len) == 0 &&
        (abs_str[base_len] == '\0' || abs_str[base_len] == '/' || abs_str[base_len] == '?')) {
        return (BOOL)0;
    }
    if (!xcloom_is_host_allowed_for_rewrite(abs_str, api_base)) {
        return (BOOL)0;
    }
    return (BOOL)1;
}

static id xcloom_proto_canonical_request(id self, SEL _cmd, id request) {
    (void)self;
    (void)_cmd;
    return request;
}

static void xcloom_forward_emit_response_if_needed(id delegate_self, id proto, id task) {
    if (!delegate_self || !proto || !task) return;
    id already = objc_getAssociatedObject(delegate_self, k_xcloom_assoc_sent_resp_key);
    if (already) return;
    id resp = ((xcloom_msg_id_fn)objc_msgSend)(task, sel_registerName("response"));
    if (!resp) return;
    id yes_obj = xcloom_nsstring_utf8("1");
    objc_setAssociatedObject(
        delegate_self,
        k_xcloom_assoc_sent_resp_key,
        yes_obj,
        OBJC_ASSOCIATION_RETAIN_NONATOMIC
    );
    id client = ((xcloom_msg_id_fn)objc_msgSend)(proto, sel_registerName("client"));
    if (client) {
        /* NSURLCacheStorageNotAllowed == 2 */
        ((xcloom_msg_did_recv_resp_fn)objc_msgSend)(
            client,
            sel_registerName("URLProtocol:didReceiveResponse:cacheStoragePolicy:"),
            proto,
            resp,
            (uintptr_t)2
        );
    }
}

static void xcloom_forward_did_receive_data(id self, SEL _cmd, id session, id data_task, id data) {
    (void)_cmd;
    (void)session;
    id proto = objc_getAssociatedObject(self, k_xcloom_assoc_proto_key);
    if (!proto) return;
    xcloom_forward_emit_response_if_needed(self, proto, data_task);
    id client = ((xcloom_msg_id_fn)objc_msgSend)(proto, sel_registerName("client"));
    if (client && data) {
        ((xcloom_msg_did_load_data_fn)objc_msgSend)(
            client,
            sel_registerName("URLProtocol:didLoadData:"),
            proto,
            data
        );
    }
}

static void xcloom_forward_did_complete(id self, SEL _cmd, id session, id task, id error) {
    (void)_cmd;
    (void)session;
    id proto = objc_getAssociatedObject(self, k_xcloom_assoc_proto_key);
    if (proto) {
        id client = ((xcloom_msg_id_fn)objc_msgSend)(proto, sel_registerName("client"));
        if (client) {
            if (error) {
                ((xcloom_msg_did_fail_fn)objc_msgSend)(
                    client,
                    sel_registerName("URLProtocol:didFailWithError:"),
                    proto,
                    error
                );
            } else {
                xcloom_forward_emit_response_if_needed(self, proto, task);
                ((xcloom_msg_did_finish_fn)objc_msgSend)(
                    client,
                    sel_registerName("URLProtocolDidFinishLoading:"),
                    proto
                );
            }
        }
    }
    ((xcloom_msg_void_fn)objc_msgSend)(session, sel_registerName("finishTasksAndInvalidate"));
}

/* Report a load failure to the URL loading system (NSURLErrorBadURL is -1000). */
static void xcloom_proto_fail_bad_url(id proto) {
    id client = ((xcloom_msg_id_fn)objc_msgSend)(proto, sel_registerName("client"));
    Class err_cls = objc_getClass("NSError");
    id domain = xcloom_nsstring_utf8("NSURLErrorDomain");
    if (!client || !err_cls || !domain) return;
    id err = ((xcloom_msg_error_fn)objc_msgSend)(
        (id)err_cls,
        sel_registerName("errorWithDomain:code:userInfo:"),
        domain,
        -1000L,
        (id)NULL
    );
    ((xcloom_msg_did_fail_fn)objc_msgSend)(
        client,
        sel_registerName("URLProtocol:didFailWithError:"),
        proto,
        err
    );
}

static void xcloom_objc_release(id obj) {
    if (obj) ((xcloom_msg_void_fn)objc_msgSend)(obj, sel_registerName("release"));
}

static void xcloom_proto_start_loading(id self, SEL _cmd) {
    (void)_cmd;
    id req = ((xcloom_msg_id_fn)objc_msgSend)(self, sel_registerName("request"));
    if (!req) return;
    /* mutableCopy and alloc/init return owned (+1) references; this file is not compiled with
     * ARC, so each is released once the session or task has retained what it needs. */
    id mutable_req = ((xcloom_msg_id_fn)objc_msgSend)(req, sel_registerName("mutableCopy"));
    if (!mutable_req) return;

    Class proto_cls = objc_getClass("NSURLProtocol");
    id marker_key = xcloom_nsstring_utf8("XCLoomBranchApiRewritten");
    id marker_val = xcloom_nsstring_utf8("1");
    if (proto_cls && marker_key && marker_val) {
        ((xcloom_msg_set_prop_fn)objc_msgSend)(
            (id)proto_cls,
            sel_registerName("setProperty:forKey:inRequest:"),
            marker_val,
            marker_key,
            mutable_req
        );
    }

    char api_base[2048];
    xcloom_copy_active_api_base_url(api_base, sizeof(api_base));
    id orig_url = ((xcloom_msg_id_fn)objc_msgSend)(req, sel_registerName("URL"));
    const char *orig_abs = orig_url
        ? xcloom_nsstring_cstr(((xcloom_msg_id_fn)objc_msgSend)(orig_url, sel_registerName("absoluteString")))
        : NULL;

    char orig_origin[512];
    const char *pq = "/";
    if (api_base[0] != '\0' && orig_abs &&
        xcloom_extract_origin_and_path(orig_abs, orig_origin, sizeof(orig_origin), &pq)) {
        char rewritten_url[4096];
        int needed = snprintf(rewritten_url, sizeof(rewritten_url), "%s%s", api_base, pq);
        if (needed < 0 || (size_t)needed >= sizeof(rewritten_url)) {
            /* Never send a truncated URL to the branch backend. */
            xcloom_proto_fail_bad_url(self);
            xcloom_objc_release(mutable_req);
            return;
        }
        Class nsurl_cls = objc_getClass("NSURL");
        id new_url_str = xcloom_nsstring_utf8(rewritten_url);
        if (nsurl_cls && new_url_str) {
            id new_url = ((xcloom_msg_id_arg_fn)objc_msgSend)(
                (id)nsurl_cls,
                sel_registerName("URLWithString:"),
                new_url_str
            );
            if (new_url) {
                ((xcloom_msg_void_id_fn)objc_msgSend)(mutable_req, sel_registerName("setURL:"), new_url);
                id hdr_name = xcloom_nsstring_utf8("X-XCLoom-Original-Origin");
                id hdr_val = xcloom_nsstring_utf8(orig_origin);
                if (hdr_name && hdr_val) {
                    ((xcloom_msg_set_hdr_fn)objc_msgSend)(
                        mutable_req,
                        sel_registerName("setValue:forHTTPHeaderField:"),
                        hdr_val,
                        hdr_name
                    );
                }
            }
        }
    }

    Class cfg_cls = objc_getClass("NSURLSessionConfiguration");
    Class sess_cls = objc_getClass("NSURLSession");
    Class del_cls = objc_getClass("XCLoomBranchApiForwardDelegate");
    if (!cfg_cls || !sess_cls || !del_cls) {
        xcloom_objc_release(mutable_req);
        return;
    }

    id cfg = g_orig_ephemeral_session_cfg_imp
        ? ((xcloom_msg_id_fn)g_orig_ephemeral_session_cfg_imp)(
              (id)cfg_cls,
              sel_registerName("ephemeralSessionConfiguration")
          )
        : ((xcloom_msg_id_fn)objc_msgSend)(
              (id)cfg_cls,
              sel_registerName("ephemeralSessionConfiguration")
          );
    if (!cfg) {
        xcloom_objc_release(mutable_req);
        return;
    }

    id del_alloc = ((xcloom_msg_id_fn)objc_msgSend)((id)del_cls, sel_registerName("alloc"));
    id del_obj = ((xcloom_msg_id_fn)objc_msgSend)(del_alloc, sel_registerName("init"));
    objc_setAssociatedObject(del_obj, k_xcloom_assoc_proto_key, self, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    id session = ((xcloom_msg_session_cfg_del_q_fn)objc_msgSend)(
        (id)sess_cls,
        sel_registerName("sessionWithConfiguration:delegate:delegateQueue:"),
        cfg,
        del_obj,
        (id)NULL
    );
    /* The session retains its delegate until it is invalidated in didCompleteWithError:. */
    xcloom_objc_release(del_obj);
    if (!session) {
        xcloom_objc_release(mutable_req);
        return;
    }

    id task = ((xcloom_msg_id_arg_fn)objc_msgSend)(
        session,
        sel_registerName("dataTaskWithRequest:"),
        mutable_req
    );
    xcloom_objc_release(mutable_req);
    if (task) {
        objc_setAssociatedObject(self, k_xcloom_assoc_task_key, task, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        ((xcloom_msg_void_fn)objc_msgSend)(task, sel_registerName("resume"));
    } else {
        ((xcloom_msg_void_fn)objc_msgSend)(session, sel_registerName("invalidateAndCancel"));
    }
}

static void xcloom_proto_stop_loading(id self, SEL _cmd) {
    (void)_cmd;
    id task = objc_getAssociatedObject(self, k_xcloom_assoc_task_key);
    if (task) {
        ((xcloom_msg_void_fn)objc_msgSend)(task, sel_registerName("cancel"));
        objc_setAssociatedObject(self, k_xcloom_assoc_task_key, (id)NULL, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
}

static void xcloom_prepend_protocol_to_session_cfg(id cfg) {
    if (!cfg) return;
    Class proto_cls = objc_getClass("XCLoomBranchApiRewriteProtocol");
    Class arr_cls = objc_getClass("NSMutableArray");
    if (!proto_cls || !arr_cls) return;
    id existing = ((xcloom_msg_id_fn)objc_msgSend)(cfg, sel_registerName("protocolClasses"));
    id mutable_arr = ((xcloom_msg_id_fn)objc_msgSend)((id)arr_cls, sel_registerName("array"));
    if (!mutable_arr) return;
    ((xcloom_msg_void_id_fn)objc_msgSend)(mutable_arr, sel_registerName("addObject:"), (id)proto_cls);
    if (existing) {
        ((xcloom_msg_void_id_fn)objc_msgSend)(mutable_arr, sel_registerName("addObjectsFromArray:"), existing);
    }
    ((xcloom_msg_void_id_fn)objc_msgSend)(cfg, sel_registerName("setProtocolClasses:"), mutable_arr);
}

static id xcloom_swizzled_default_session_cfg(id self, SEL _cmd) {
    id cfg = g_orig_default_session_cfg_imp
        ? ((xcloom_msg_id_fn)g_orig_default_session_cfg_imp)(self, _cmd)
        : (id)NULL;
    xcloom_prepend_protocol_to_session_cfg(cfg);
    return cfg;
}

static id xcloom_swizzled_ephemeral_session_cfg(id self, SEL _cmd) {
    id cfg = g_orig_ephemeral_session_cfg_imp
        ? ((xcloom_msg_id_fn)g_orig_ephemeral_session_cfg_imp)(self, _cmd)
        : (id)NULL;
    xcloom_prepend_protocol_to_session_cfg(cfg);
    return cfg;
}

static void xcloom_register_api_rewrite_url_protocol_once(void) {
    Class ns_obj_cls = objc_getClass("NSObject");
    Class ns_url_proto_cls = objc_getClass("NSURLProtocol");
    if (!ns_obj_cls || !ns_url_proto_cls) return;

    if (!objc_getClass("XCLoomBranchApiForwardDelegate")) {
        Class del_cls = objc_allocateClassPair(ns_obj_cls, "XCLoomBranchApiForwardDelegate", 0);
        if (del_cls) {
            class_addMethod(
                del_cls,
                sel_registerName("URLSession:dataTask:didReceiveData:"),
                (IMP)(void (*)(void))xcloom_forward_did_receive_data,
                "v@:@@@"
            );
            class_addMethod(
                del_cls,
                sel_registerName("URLSession:task:didCompleteWithError:"),
                (IMP)(void (*)(void))xcloom_forward_did_complete,
                "v@:@@@"
            );
            objc_registerClassPair(del_cls);
        }
    }

    Class rewrite_cls = objc_getClass("XCLoomBranchApiRewriteProtocol");
    if (!rewrite_cls) {
        rewrite_cls = objc_allocateClassPair(ns_url_proto_cls, "XCLoomBranchApiRewriteProtocol", 0);
        if (rewrite_cls) {
            Class rewrite_meta = object_getClass((id)rewrite_cls);
            class_addMethod(
                rewrite_meta,
                sel_registerName("canInitWithRequest:"),
                (IMP)(void (*)(void))xcloom_proto_can_init_with_request,
                "c@:@"
            );
            class_addMethod(
                rewrite_meta,
                sel_registerName("canonicalRequestForRequest:"),
                (IMP)(void (*)(void))xcloom_proto_canonical_request,
                "@@:@"
            );
            class_addMethod(
                rewrite_cls,
                sel_registerName("startLoading"),
                (IMP)(void (*)(void))xcloom_proto_start_loading,
                "v@:"
            );
            class_addMethod(
                rewrite_cls,
                sel_registerName("stopLoading"),
                (IMP)(void (*)(void))xcloom_proto_stop_loading,
                "v@:"
            );
            objc_registerClassPair(rewrite_cls);
        }
    }

    if (rewrite_cls) {
        ((xcloom_msg_bool_id_fn)objc_msgSend)(
            (id)ns_url_proto_cls,
            sel_registerName("registerClass:"),
            (id)rewrite_cls
        );

        Class cfg_cls = objc_getClass("NSURLSessionConfiguration");
        Class cfg_meta = cfg_cls ? object_getClass((id)cfg_cls) : (Class)NULL;
        if (cfg_meta) {
            Method m_def = class_getClassMethod(cfg_cls, sel_registerName("defaultSessionConfiguration"));
            if (m_def && !g_orig_default_session_cfg_imp) {
                g_orig_default_session_cfg_imp = method_setImplementation(
                    m_def,
                    (IMP)(void (*)(void))xcloom_swizzled_default_session_cfg
                );
            }
            Method m_eph = class_getClassMethod(cfg_cls, sel_registerName("ephemeralSessionConfiguration"));
            if (m_eph && !g_orig_ephemeral_session_cfg_imp) {
                g_orig_ephemeral_session_cfg_imp = method_setImplementation(
                    m_eph,
                    (IMP)(void (*)(void))xcloom_swizzled_ephemeral_session_cfg
                );
            }
        }
    }
}

static void xcloom_ensure_url_protocol_registered(void) {
    pthread_once(&g_url_protocol_once, xcloom_register_api_rewrite_url_protocol_once);
}

/* =========================================================================
 * Main-thread teardown execution & transactional branch switch
 * ========================================================================= */

static void xcloom_invoke_teardown_batch_on_main(void *raw_ctx) {
    XCLoomTeardownBatch *batch = (XCLoomTeardownBatch *)raw_ctx;
    if (!batch || !batch->hooks) return;
    for (size_t i = 0; i < batch->count; i++) {
        batch->hooks[i].fn(batch->hooks[i].context);
    }
}

__attribute__((visibility("default"), used))
int xcloom_branch_snapshot_baseline(void) {
    pthread_mutex_lock(&g_runtime_lock);
    int count = xcloom_ensure_baseline_snapshot_locked();
    pthread_mutex_unlock(&g_runtime_lock);
    return count;
}

__attribute__((visibility("default"), used))
int xcloom_register_teardown_hook(xcloom_teardown_fn fn, void *context) {
    if (!fn) return -1;
    pthread_mutex_lock(&g_runtime_lock);
    for (size_t i = 0; i < g_teardown_hooks_len; i++) {
        if (g_teardown_hooks[i].fn == fn && g_teardown_hooks[i].context == context) {
            pthread_mutex_unlock(&g_runtime_lock);
            return 0;
        }
    }
    if (g_teardown_hooks_len == g_teardown_hooks_cap) {
        size_t new_cap = g_teardown_hooks_cap == 0 ? 8 : g_teardown_hooks_cap * 2;
        XCLoomTeardownHook *grown = (XCLoomTeardownHook *)realloc(
            g_teardown_hooks,
            new_cap * sizeof(XCLoomTeardownHook)
        );
        if (!grown) {
            pthread_mutex_unlock(&g_runtime_lock);
            return -1;
        }
        g_teardown_hooks = grown;
        g_teardown_hooks_cap = new_cap;
    }
    g_teardown_hooks[g_teardown_hooks_len].fn = fn;
    g_teardown_hooks[g_teardown_hooks_len].context = context;
    g_teardown_hooks_len++;
    pthread_mutex_unlock(&g_runtime_lock);
    return 0;
}

__attribute__((visibility("default"), used))
int xcloom_unregister_teardown_hook(xcloom_teardown_fn fn, void *context) {
    if (!fn) return -1;
    pthread_mutex_lock(&g_runtime_lock);
    for (size_t i = 0; i < g_teardown_hooks_len; i++) {
        if (g_teardown_hooks[i].fn == fn && g_teardown_hooks[i].context == context) {
            for (size_t j = i + 1; j < g_teardown_hooks_len; j++) {
                g_teardown_hooks[j - 1] = g_teardown_hooks[j];
            }
            g_teardown_hooks_len--;
            pthread_mutex_unlock(&g_runtime_lock);
            return 0;
        }
    }
    pthread_mutex_unlock(&g_runtime_lock);
    return -1;
}

/* Re-plan the previously active branch (or the baseline) and commit it. dlopen of a Swift image
 * can chain `__swift5_replace` entries on its own, so this also undoes that. */
static void xcloom_rollback_to_previous_branch_locked(
    const struct mach_header_64 *prev_mh,
    void *prev_handle,
    const char *err_msg
) {
    xcloom_plan_baseline_locked();
    if (prev_mh) {
        xcloom_plan_swift5_replace_section_locked(prev_mh);
        xcloom_plan_symtab_overrides_locked(prev_mh);
    }
    xcloom_commit_plan_locked();
    g_last_applied_swift = 0;
    g_last_applied_objc = 0;
    g_active_branch_dl_handle = prev_handle;
    g_active_branch_mh = prev_mh;
    xcloom_set_last_error_locked(err_msg);
}

static int xcloom_branch_switch_impl(
    const char *branch_id,
    const char *dylib_path,
    const char *api_base_url
) {
    if (api_base_url && api_base_url[0] != '\0') {
        xcloom_ensure_url_protocol_registered();
    }

    pthread_mutex_lock(&g_runtime_lock);
    xcloom_set_last_error_locked(NULL);

    /* Step 0: Capture untouched baseline TX pointers before any branch dylib is ever loaded */
    xcloom_ensure_baseline_snapshot_locked();

    /* Step 1: Validate the target before tearing anything down. Loaded images are keyed by the
     * SHA-256 of the dylib file, so the same bytes staged under a new path reuse their slot, and
     * a dlopen preflight rejects images dyld would refuse. g_runtime_lock is never held across
     * dlopen or the main-thread teardown dispatch_sync. */
    const struct mach_header_64 *branch_mh = NULL;
    void *branch_handle = NULL;
    const struct mach_header_64 *prev_branch_mh = g_active_branch_mh;
    void *prev_branch_handle = g_active_branch_dl_handle;
    int switching_to_baseline = (!dylib_path || dylib_path[0] == '\0');
    int already_loaded = 0;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH] = {0};

    if (!switching_to_baseline) {
        struct stat dylib_st;
        if (stat(dylib_path, &dylib_st) != 0 ||
            !S_ISREG(dylib_st.st_mode) ||
            access(dylib_path, R_OK) != 0 ||
            !xcloom_sha256_file(dylib_path, digest)) {
            xcloom_set_last_error_locked(
                "dlopen failed: branch dylib does not exist or is not readable"
            );
            pthread_mutex_unlock(&g_runtime_lock);
            return -1;
        }
        XCLoomLoadedBranch *loaded = xcloom_find_loaded_branch_by_digest_locked(digest);
        if (loaded) {
            branch_mh = loaded->header;
            branch_handle = loaded->dl_handle;
            already_loaded = 1;
        } else {
            char resolved_buf[PATH_MAX];
            const char *resolved = realpath(dylib_path, resolved_buf);
            if (xcloom_find_loaded_branch_locked(dylib_path, resolved)) {
                /* dyld would hand back the image already loaded from this path. */
                xcloom_set_last_error_locked(
                    "a different dylib was already loaded from this path; stage each branch dylib at a content-addressed path (Library/XCLoomBranches/dylibs/<sha256>.dylib)"
                );
                pthread_mutex_unlock(&g_runtime_lock);
                return -1;
            }
            if (g_loaded_branches_len >= XCLOOM_MAX_LOADED_BRANCHES) {
                xcloom_set_last_error_locked(
                    "needs_cold_relaunch: XCLOOM_MAX_LOADED_BRANCHES (24) distinct branch dylibs loaded; relaunch .dev shell cleanly"
                );
                pthread_mutex_unlock(&g_runtime_lock);
                return -1;
            }
            pthread_mutex_unlock(&g_runtime_lock);
            dlerror();
            int loadable = dlopen_preflight(dylib_path);
            const char *pre_err = loadable ? NULL : dlerror();
            pthread_mutex_lock(&g_runtime_lock);
            if (!loadable) {
                char msg[1024];
                snprintf(
                    msg,
                    sizeof(msg),
                    "dlopen preflight failed (nothing was torn down): %s",
                    pre_err ? pre_err : "unknown error"
                );
                xcloom_set_last_error_locked(msg);
                pthread_mutex_unlock(&g_runtime_lock);
                return -1;
            }
        }
    }

    /* Step 2: Copy and invoke active branch A's teardown callbacks on the main thread BEFORE
     * dlopen(branch_b) and outside g_runtime_lock, so teardown executes A's code against A's
     * state and constructors/teardown hooks never deadlock on g_runtime_lock. */
    size_t hook_count = g_teardown_hooks_len;
    XCLoomTeardownHook *hooks_copy = NULL;
    if (hook_count > 0) {
        hooks_copy = (XCLoomTeardownHook *)malloc(hook_count * sizeof(XCLoomTeardownHook));
        if (hooks_copy) {
            memcpy(hooks_copy, g_teardown_hooks, hook_count * sizeof(XCLoomTeardownHook));
        }
    }
    pthread_mutex_unlock(&g_runtime_lock);

    if (hooks_copy) {
        XCLoomTeardownBatch batch = { hooks_copy, hook_count };
        if (pthread_main_np() != 0) {
            xcloom_invoke_teardown_batch_on_main(&batch);
        } else {
            dispatch_sync_f(
                dispatch_get_main_queue(),
                &batch,
                xcloom_invoke_teardown_batch_on_main
            );
        }
        free(hooks_copy);
    }

    /* Step 3: Load target branch dylib outside g_runtime_lock so branch initializers (+load,
     * constructors) may safely call runtime entry points without self-deadlocking. */
    void *newly_opened_handle = NULL;
    const struct mach_header_64 *newly_found_mh = NULL;
    char post_resolved_buf[PATH_MAX];
    const char *post_resolved = NULL;
    char dlopen_err_buf[512] = {0};
    int dlopen_failed = 0;

    if (!switching_to_baseline && !already_loaded) {
        dlerror();
        newly_opened_handle = dlopen(dylib_path, RTLD_NOW | RTLD_LOCAL);
        if (!newly_opened_handle) {
            const char *err = dlerror();
            snprintf(
                dlopen_err_buf,
                sizeof(dlopen_err_buf),
                "%s",
                err ? err : "dlopen failed with unknown error"
            );
            dlopen_failed = 1;
        } else {
            post_resolved = realpath(dylib_path, post_resolved_buf);
            newly_found_mh = xcloom_find_image_header_by_path(dylib_path, post_resolved);
        }
    }

    pthread_mutex_lock(&g_runtime_lock);
    if (hook_count > 0) {
        g_teardown_invocations += hook_count;
    }

    if (!switching_to_baseline && !already_loaded) {
        if (dlopen_failed || !newly_found_mh) {
            xcloom_rollback_to_previous_branch_locked(
                prev_branch_mh,
                prev_branch_handle,
                dlopen_failed ? dlopen_err_buf : "loaded branch dylib Mach-O header not found in dyld"
            );
            pthread_mutex_unlock(&g_runtime_lock);
            return -1;
        }

        XCLoomLoadedBranch *raced = xcloom_find_loaded_branch_by_digest_locked(digest);
        if (raced) {
            branch_mh = raced->header;
            branch_handle = raced->dl_handle;
        } else {
            if (g_loaded_branches_len >= XCLOOM_MAX_LOADED_BRANCHES) {
                xcloom_rollback_to_previous_branch_locked(
                    prev_branch_mh,
                    prev_branch_handle,
                    "needs_cold_relaunch: XCLOOM_MAX_LOADED_BRANCHES (24) distinct branch dylibs loaded; relaunch .dev shell cleanly"
                );
                pthread_mutex_unlock(&g_runtime_lock);
                return -1;
            }
            if (g_loaded_branches_len == g_loaded_branches_cap) {
                size_t new_cap = g_loaded_branches_cap == 0 ? 8 : g_loaded_branches_cap * 2;
                XCLoomLoadedBranch *grown = (XCLoomLoadedBranch *)realloc(
                    g_loaded_branches,
                    new_cap * sizeof(XCLoomLoadedBranch)
                );
                if (!grown) {
                    xcloom_rollback_to_previous_branch_locked(
                        prev_branch_mh,
                        prev_branch_handle,
                        "out of memory tracking loaded branch"
                    );
                    pthread_mutex_unlock(&g_runtime_lock);
                    return -1;
                }
                g_loaded_branches = grown;
                g_loaded_branches_cap = new_cap;
            }

            XCLoomLoadedBranch *slot = &g_loaded_branches[g_loaded_branches_len++];
            slot->requested_path = strdup(dylib_path);
            slot->resolved_path = post_resolved ? strdup(post_resolved) : NULL;
            memcpy(slot->sha256, digest, CC_SHA256_DIGEST_LENGTH);
            slot->dl_handle = newly_opened_handle;
            slot->header = newly_found_mh;
            branch_handle = newly_opened_handle;
            branch_mh = newly_found_mh;
        }
    }

    /* Step 4: Plan the target state (baseline plus the target branch's overrides) and refuse a
     * branch image that would rebind nothing: its code would never run. */
    if (!switching_to_baseline) {
        xcloom_register_patch_image_tx_locked(branch_mh);
    }
    xcloom_plan_baseline_locked();
    if (!switching_to_baseline) {
        xcloom_plan_swift5_replace_section_locked(branch_mh);
        xcloom_plan_symtab_overrides_locked(branch_mh);
        if (g_last_applied_swift + g_last_applied_objc == 0) {
            xcloom_rollback_to_previous_branch_locked(
                prev_branch_mh,
                prev_branch_handle,
                "branch dylib rebinds 0 Swift dynamic replacements and 0 XCLoomBranchPatch_ Objective-C methods; none of its code would run"
            );
            pthread_mutex_unlock(&g_runtime_lock);
            return -1;
        }
    }

    /* Step 5: Write only the slots whose live value differs from the plan. */
    xcloom_commit_plan_locked();
    g_active_branch_dl_handle = switching_to_baseline ? NULL : branch_handle;
    g_active_branch_mh = switching_to_baseline ? NULL : branch_mh;

    /* Step 6: Publish the active branch id and API routing base URL in locked memory only
     * (never call setenv/unsetenv on live multi-threaded switches). */
    xcloom_update_routing_state_locked(branch_id, api_base_url);
    g_switch_count++;

    pthread_mutex_unlock(&g_runtime_lock);
    return 0;
}

/* Switch the running process to `branch_id` (`"baseline"` with a NULL or empty `dylib_path`
 * returns to the installed binary's code). `xcloom_active_branch_id()` reports `branch_id`
 * afterwards. Returns 0 on success; on failure the previous branch stays active and
 * `xcloom_branch_last_error()` explains why. */
__attribute__((visibility("default"), used))
int xcloom_branch_switch_to(
    const char *branch_id,
    const char *dylib_path,
    const char *api_base_url
) {
    if (!branch_id || branch_id[0] == '\0' || strlen(branch_id) >= sizeof(g_active_branch_id)) {
        pthread_mutex_lock(&g_runtime_lock);
        xcloom_set_last_error_locked("branch id must be non-empty and shorter than 256 bytes");
        pthread_mutex_unlock(&g_runtime_lock);
        return -1;
    }
    return xcloom_branch_switch_impl(branch_id, dylib_path, api_base_url);
}

/* Earlier entry point without a branch id, still called by the device agent; afterwards
 * `xcloom_active_branch_id()` is empty because the runtime does not know which branch was
 * loaded. `sandbox_dir` is accepted for that caller and ignored: an in-process switch shares the
 * app's Documents/ and Library/, so the runtime publishes no per-branch data directory. */
__attribute__((visibility("default"), used))
int xcloom_branch_switch(
    const char *dylib_path,
    const char *sandbox_dir,
    const char *api_base_url
) {
    (void)sandbox_dir;
    return xcloom_branch_switch_impl(NULL, dylib_path, api_base_url);
}

/* Additive live hot-patch applier: loads `dylib_path` and rebinds its Swift/ObjC symbols ON TOP
 * of already-loaded patches WITHOUT resetting prior edits to baseline and WITHOUT consuming one
 * of the 24 `XCLOOM_MAX_LOADED_BRANCHES` branch-switch slots. */
__attribute__((visibility("default"), used))
int xcloom_branch_apply_hot_patch(const char *dylib_path) {
    if (!dylib_path || dylib_path[0] == '\0') {
        pthread_mutex_lock(&g_runtime_lock);
        xcloom_set_last_error_locked("hot-patch dylib path must not be empty");
        pthread_mutex_unlock(&g_runtime_lock);
        return -1;
    }

    pthread_mutex_lock(&g_runtime_lock);
    xcloom_set_last_error_locked(NULL);
    xcloom_ensure_baseline_snapshot_locked();
    pthread_mutex_unlock(&g_runtime_lock);

    struct stat dylib_st;
    if (stat(dylib_path, &dylib_st) != 0 ||
        !S_ISREG(dylib_st.st_mode) ||
        access(dylib_path, R_OK) != 0) {
        pthread_mutex_lock(&g_runtime_lock);
        xcloom_set_last_error_locked(
            "dlopen failed: hot-patch dylib does not exist or is not readable"
        );
        pthread_mutex_unlock(&g_runtime_lock);
        return -1;
    }

    dlerror();
    void *handle = dlopen(dylib_path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        const char *err = dlerror();
        pthread_mutex_lock(&g_runtime_lock);
        xcloom_set_last_error_locked(err ? err : "dlopen failed with unknown error");
        pthread_mutex_unlock(&g_runtime_lock);
        return -1;
    }

    char resolved_buf[PATH_MAX];
    const char *resolved = realpath(dylib_path, resolved_buf);
    const struct mach_header_64 *patch_mh = xcloom_find_image_header_by_path(dylib_path, resolved);
    if (!patch_mh) {
        pthread_mutex_lock(&g_runtime_lock);
        xcloom_set_last_error_locked("loaded hot-patch dylib Mach-O header not found in dyld");
        pthread_mutex_unlock(&g_runtime_lock);
        return -1;
    }

    pthread_mutex_lock(&g_runtime_lock);
    xcloom_register_patch_image_tx_locked(patch_mh);
    xcloom_plan_current_locked();
    xcloom_plan_swift5_replace_section_locked(patch_mh);
    xcloom_plan_symtab_overrides_locked(patch_mh);
    xcloom_commit_plan_locked();
    pthread_mutex_unlock(&g_runtime_lock);
    return 0;
}

static int xcloom_extract_header_uuid(
    const struct mach_header_64 *mh,
    char *out_buf,
    size_t out_cap
) {
    if (!mh ||
        ((uintptr_t)mh % _Alignof(struct mach_header_64)) != 0 ||
        mh->magic != MH_MAGIC_64 ||
        !out_buf ||
        out_cap < 37) {
        return 0;
    }
    out_buf[0] = '\0';
    const uint8_t *cmd_ptr = (const uint8_t *)(mh + 1);
    const uint8_t *cmd_end = cmd_ptr + mh->sizeofcmds;
    for (uint32_t c = 0; c < mh->ncmds; c++) {
        if ((size_t)(cmd_end - cmd_ptr) < sizeof(struct load_command)) break;
        const struct load_command *lc = (const struct load_command *)cmd_ptr;
        if (lc->cmdsize < sizeof(struct load_command) ||
            lc->cmdsize > (size_t)(cmd_end - cmd_ptr)) {
            break;
        }
        if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            const struct uuid_command *uc = (const struct uuid_command *)lc;
            const uint8_t *u = uc->uuid;
            snprintf(
                out_buf,
                out_cap,
                "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                u[0], u[1], u[2], u[3],
                u[4], u[5],
                u[6], u[7],
                u[8], u[9],
                u[10], u[11], u[12], u[13], u[14], u[15]
            );
            return 1;
        }
        cmd_ptr += lc->cmdsize;
    }
    return 0;
}

static const char *xcloom_strip_private_prefix(const char *path) {
    if (!path) return NULL;
    if (strncmp(path, "/private/var/", 13) == 0 ||
        strncmp(path, "/private/tmp/", 13) == 0 ||
        strncmp(path, "/private/etc/", 13) == 0) {
        return path + 8; /* "/var/...", "/tmp/...", "/etc/..." */
    }
    return path;
}

static int xcloom_path_matches_normalized(const char *a, const char *b) {
    if (!a || !b) return 0;
    if (strcmp(a, b) == 0) return 1;
    return strcmp(xcloom_strip_private_prefix(a), xcloom_strip_private_prefix(b)) == 0;
}

static int xcloom_macho_links_debug_dylib(
    const struct mach_header_64 *mh,
    const char *expected_name
) {
    if (!mh ||
        ((uintptr_t)mh % _Alignof(struct mach_header_64)) != 0 ||
        mh->magic != MH_MAGIC_64 ||
        !expected_name ||
        expected_name[0] == '\0') {
        return 0;
    }
    char rpath_ref[PATH_MAX];
    char exec_ref[PATH_MAX];
    char loader_ref[PATH_MAX];
    int n1 = snprintf(rpath_ref, sizeof(rpath_ref), "@rpath/%s", expected_name);
    int n2 = snprintf(exec_ref, sizeof(exec_ref), "@executable_path/%s", expected_name);
    int n3 = snprintf(loader_ref, sizeof(loader_ref), "@loader_path/%s", expected_name);
    if (n1 <= 0 || (size_t)n1 >= sizeof(rpath_ref) ||
        n2 <= 0 || (size_t)n2 >= sizeof(exec_ref) ||
        n3 <= 0 || (size_t)n3 >= sizeof(loader_ref)) {
        return 0;
    }

    const uint8_t *cmd_ptr = (const uint8_t *)(mh + 1);
    const uint8_t *cmd_end = cmd_ptr + mh->sizeofcmds;
    for (uint32_t c = 0; c < mh->ncmds; c++) {
        if ((size_t)(cmd_end - cmd_ptr) < sizeof(struct load_command)) break;
        const struct load_command *lc = (const struct load_command *)cmd_ptr;
        if (lc->cmdsize < sizeof(struct load_command) ||
            lc->cmdsize > (size_t)(cmd_end - cmd_ptr)) {
            break;
        }
        if ((lc->cmd == LC_LOAD_DYLIB ||
             lc->cmd == LC_LAZY_LOAD_DYLIB ||
             lc->cmd == LC_LOAD_WEAK_DYLIB ||
             lc->cmd == LC_REEXPORT_DYLIB ||
             lc->cmd == LC_LOAD_UPWARD_DYLIB) &&
            lc->cmdsize >= sizeof(struct dylib_command)) {
            const struct dylib_command *dc = (const struct dylib_command *)lc;
            uint32_t name_off = dc->dylib.name.offset;
            if (name_off >= sizeof(struct dylib_command) && name_off < lc->cmdsize) {
                const char *name_ptr = (const char *)(cmd_ptr + name_off);
                size_t max_len = lc->cmdsize - name_off;
                size_t actual_len = strnlen(name_ptr, max_len);
                if (actual_len < PATH_MAX) {
                    char load_path[PATH_MAX];
                    memcpy(load_path, name_ptr, actual_len);
                    load_path[actual_len] = '\0';
                    if (strcmp(load_path, expected_name) == 0 ||
                        strcmp(load_path, rpath_ref) == 0 ||
                        strcmp(load_path, exec_ref) == 0 ||
                        strcmp(load_path, loader_ref) == 0) {
                        return 1;
                    }
                }
            }
        }
        cmd_ptr += lc->cmdsize;
    }
    return 0;
}

static const struct mach_header_64 *xcloom_find_loaded_debug_dylib_header(
    const char *exec_path,
    uint32_t img_count
) {
    if (!exec_path || exec_path[0] == '\0') return NULL;
    char expected_full[PATH_MAX];
    int n = snprintf(expected_full, sizeof(expected_full), "%s.debug.dylib", exec_path);
    if (n <= 0 || (size_t)n >= sizeof(expected_full)) return NULL;
    for (uint32_t idx = 0; idx < img_count; idx++) {
        const struct mach_header_64 *mh =
            (const struct mach_header_64 *)_dyld_get_image_header(idx);
        if (!mh || mh->magic != MH_MAGIC_64 || mh->filetype != MH_DYLIB) continue;
        const char *img_name = _dyld_get_image_name(idx);
        if (img_name && xcloom_path_matches_normalized(img_name, expected_full)) {
            return mh;
        }
    }
    return NULL;
}

static int xcloom_get_active_code_image_uuid(char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < 37) return 0;
    out_buf[0] = '\0';

    uint32_t img_count = _dyld_image_count();
    for (uint32_t idx = 0; idx < img_count; idx++) {
        const struct mach_header_64 *mh =
            (const struct mach_header_64 *)_dyld_get_image_header(idx);
        if (!mh || mh->magic != MH_MAGIC_64 || mh->filetype != MH_EXECUTE) {
            continue;
        }
        const char *exec_path = _dyld_get_image_name(idx);
        if (exec_path && exec_path[0] != '\0') {
            const char *slash = strrchr(exec_path, '/');
            const char *exec_base = slash ? (slash + 1) : exec_path;
            size_t base_len = strlen(exec_base);
            if (base_len > 0 &&
                !(base_len >= 12 && strcmp(exec_base + base_len - 12, ".debug.dylib") == 0)) {
                char expected_name[PATH_MAX];
                int n = snprintf(
                    expected_name,
                    sizeof(expected_name),
                    "%s.debug.dylib",
                    exec_base
                );
                if (n > 0 && (size_t)n < sizeof(expected_name) &&
                    xcloom_macho_links_debug_dylib(mh, expected_name)) {
                    const struct mach_header_64 *dbg_mh =
                        xcloom_find_loaded_debug_dylib_header(exec_path, img_count);
                    if (dbg_mh && xcloom_extract_header_uuid(dbg_mh, out_buf, out_cap)) {
                        return 1;
                    }
                }
            }
        }
        return xcloom_extract_header_uuid(mh, out_buf, out_cap);
    }
    return 0;
}

static pthread_once_t g_host_uuid_once = PTHREAD_ONCE_INIT;
static char g_host_uuid_cache[64] = {0};

/* First call occurs at boot before any dlclose; Mach-O images are never unloaded in this runtime. */
static void xcloom_init_host_uuid_once(void) {
    (void)xcloom_get_active_code_image_uuid(g_host_uuid_cache, sizeof(g_host_uuid_cache));
}

__attribute__((visibility("default"), used))
const char *xcloom_branch_host_uuid(void) {
    (void)pthread_once(&g_host_uuid_once, xcloom_init_host_uuid_once);
    return g_host_uuid_cache;
}

__attribute__((visibility("default"), used))
const char *xcloom_active_branch_id(void) {
    return g_active_branch_id;
}

__attribute__((visibility("default"), used))
const char *xcloom_active_api_base_url(void) {
    return g_active_api_base_url;
}

__attribute__((visibility("default"), used))
const char *xcloom_branch_last_error(void) {
    return g_last_error;
}

__attribute__((visibility("default"), used))
size_t xcloom_branch_baseline_tx_count(void) {
    return g_baseline_tx_len;
}

__attribute__((visibility("default"), used))
size_t xcloom_branch_last_applied_swift_count(void) {
    return g_last_applied_swift;
}

__attribute__((visibility("default"), used))
size_t xcloom_branch_last_applied_objc_count(void) {
    return g_last_applied_objc;
}

__attribute__((visibility("default"), used))
size_t xcloom_branch_teardown_count(void) {
    return g_teardown_invocations;
}

__attribute__((visibility("default"), used))
size_t xcloom_branch_switch_count(void) {
    return g_switch_count;
}

__attribute__((visibility("default"), used))
size_t xcloom_branch_loaded_count(void) {
    return g_loaded_branches_len;
}

/* Number of Swift slots and Objective-C methods the last switch or hot patch actually wrote. */
__attribute__((visibility("default"), used))
size_t xcloom_branch_last_commit_writes(void) {
    return g_last_commit_writes;
}

/* How many of those writes were TX slots inside loaded patch or branch images (not the main
 * executable): slots retargeted at newer code, or restored to their load-time values. */
__attribute__((visibility("default"), used))
size_t xcloom_branch_last_patch_slot_writes(void) {
    return g_last_patch_slot_writes;
}

static const char *xcloom_getenv_branch(const char *plain_key, const char *simctl_key) {
    const char *v = getenv(plain_key);
    if (v && v[0] != '\0') return v;
    if (simctl_key) {
        v = getenv(simctl_key);
        if (v && v[0] != '\0') return v;
    }
    return NULL;
}

static void xcloom_read_info_plist_string(const char *key_utf8, char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return;
    out_buf[0] = '\0';
    if (!key_utf8 || key_utf8[0] == '\0') return;
    Class bundle_cls = objc_getClass("NSBundle");
    if (!bundle_cls) return;
    id main_bundle = ((xcloom_msg_id_fn)objc_msgSend)((id)bundle_cls, sel_registerName("mainBundle"));
    if (!main_bundle) return;
    id key_obj = xcloom_nsstring_utf8(key_utf8);
    if (!key_obj) return;
    id val_obj = ((xcloom_msg_id_arg_fn)objc_msgSend)(
        main_bundle,
        sel_registerName("objectForInfoDictionaryKey:"),
        key_obj
    );
    if (!val_obj) return;
    Class ns_str_cls = objc_getClass("NSString");
    if (ns_str_cls && ((xcloom_msg_bool_id_fn)objc_msgSend)(val_obj, sel_registerName("isKindOfClass:"), (id)ns_str_cls)) {
        const char *cstr = xcloom_nsstring_cstr(val_obj);
        if (cstr && cstr[0] != '\0') {
            snprintf(out_buf, out_cap, "%s", cstr);
        }
    }
}

/* Extract a top-level JSON string field (`"key": "value"`) without external dependencies. */
static void xcloom_extract_json_string_field(
    const char *json,
    const char *field_name,
    char *out_buf,
    size_t out_cap
) {
    if (!out_buf || out_cap == 0) return;
    out_buf[0] = '\0';
    if (!json || !field_name) return;

    char pat[128];
    int pn = snprintf(pat, sizeof(pat), "\"%s\"", field_name);
    if (pn <= 0 || (size_t)pn >= sizeof(pat)) return;

    const char *hit = strstr(json, pat);
    if (!hit) return;
    const char *p = hit + pn;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != ':') return;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '"') return;
    p++;

    size_t w = 0;
    while (*p && *p != '"' && w + 1 < out_cap) {
        if (*p == '\\' && p[1] != '\0') {
            p++;
            switch (*p) {
                case 'n': out_buf[w++] = '\n'; break;
                case 'r': out_buf[w++] = '\r'; break;
                case 't': out_buf[w++] = '\t'; break;
                default: out_buf[w++] = *p; break;
            }
            p++;
            continue;
        }
        out_buf[w++] = *p++;
    }
    out_buf[w] = '\0';
}

static void xcloom_resolve_home_relative_if_needed(
    const char *raw_path,
    char *out_buf,
    size_t out_cap
) {
    if (!out_buf || out_cap == 0) return;
    out_buf[0] = '\0';
    if (!raw_path || raw_path[0] == '\0') return;
    if (raw_path[0] == '/') {
        snprintf(out_buf, out_cap, "%s", raw_path);
        return;
    }
    const char *home = getenv("HOME");
    if (home && home[0] != '\0') {
        snprintf(out_buf, out_cap, "%s/%s", home, raw_path);
    } else {
        snprintf(out_buf, out_cap, "%s", raw_path);
    }
}

static void xcloom_fprint_json_string(FILE *fp, const char *s) {
    if (!s) {
        fputs("null", fp);
        return;
    }
    fputc('"', fp);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"') {
            fputs("\\\"", fp);
        } else if (c == '\\') {
            fputs("\\\\", fp);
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
    fputc('"', fp);
}

static void xcloom_read_home_rel_file(const char *rel_path, char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return;
    out_buf[0] = '\0';
    const char *home = getenv("HOME");
    if (!home || home[0] == '\0' || !rel_path) return;
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s", home, rel_path);
    if (n <= 0 || (size_t)n >= sizeof(path)) return;
    FILE *fp = fopen(path, "r");
    if (!fp) return;
    size_t nread = fread(out_buf, 1, out_cap - 1, fp);
    fclose(fp);
    out_buf[nread] = '\0';
    while (nread > 0 && (out_buf[nread - 1] == '\n' || out_buf[nread - 1] == '\r')) {
        out_buf[--nread] = '\0';
    }
}

static long long xcloom_now_epoch_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000LL + (long long)(tv.tv_usec / 1000);
}

typedef const char *(*xcloom_branch_marker_fn)(void);
typedef const char *(*xcloom_branch_id_fn)(void);

#if defined(TARGET_OS_SIMULATOR) && TARGET_OS_SIMULATOR
static char g_sim_ready_log_path[PATH_MAX] = {0};
static char g_sim_ready_branch_id[256] = {0};
static char g_sim_ready_source[64] = {0};
static long long g_sim_init_ts_ms = 0;
static int g_sim_ready_emitted = 0;
static id g_sim_ready_observer_obj = NULL;

typedef void (*xcloom_msg_add_obs_fn)(id, SEL, id, SEL, id, id);

static void xcloom_read_user_defaults_note(char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return;
    out_buf[0] = '\0';
    Class ud_cls = objc_getClass("NSUserDefaults");
    if (!ud_cls) return;
    id ud = ((xcloom_msg_id_fn)objc_msgSend)((id)ud_cls, sel_registerName("standardUserDefaults"));
    if (!ud) return;
    id key = xcloom_nsstring_utf8("XCLoomBranchNote");
    if (!key) return;
    id val = ((xcloom_msg_id_arg_fn)objc_msgSend)(ud, sel_registerName("stringForKey:"), key);
    if (!val) return;
    const char *utf8 = xcloom_nsstring_cstr(val);
    if (utf8 && utf8[0] != '\0') {
        snprintf(out_buf, out_cap, "%s", utf8);
    }
}

static void xcloom_branch_on_runloop_ready(
    CFRunLoopObserverRef observer,
    CFRunLoopActivity activity,
    void *info
) {
    (void)observer;
    (void)activity;
    (void)info;
    if (g_sim_ready_emitted) return;
    g_sim_ready_emitted = 1;
    if (g_sim_ready_log_path[0] == '\0') return;

    long long ready_ts = xcloom_now_epoch_ms();
    long long init_to_ready = ready_ts >= g_sim_init_ts_ms ? (ready_ts - g_sim_init_ts_ms) : 0;

    char doc_state[256];
    char app_support_state[256];
    char ud_note[256];
    xcloom_read_home_rel_file("Documents/branch-state.txt", doc_state, sizeof(doc_state));
    xcloom_read_home_rel_file("Library/Application Support/branch-data.db", app_support_state, sizeof(app_support_state));
    xcloom_read_user_defaults_note(ud_note, sizeof(ud_note));

    FILE *fp = fopen(g_sim_ready_log_path, "a");
    if (fp) {
        fputs("{\"event\":\"branch_ready\",\"branch_id\":", fp);
        xcloom_fprint_json_string(fp, g_sim_ready_branch_id[0] ? g_sim_ready_branch_id : NULL);
        fprintf(fp, ",\"pid\":%lld,\"timestamp_ms\":%lld,\"init_to_ready_ms\":%lld,\"ready_source\":",
                (long long)getpid(), ready_ts, init_to_ready);
        xcloom_fprint_json_string(fp, g_sim_ready_source[0] ? g_sim_ready_source : "main_runloop_before_waiting");
        fputs(",\"documents_state\":", fp);
        xcloom_fprint_json_string(fp, doc_state[0] ? doc_state : NULL);
        fputs(",\"app_support_state\":", fp);
        xcloom_fprint_json_string(fp, app_support_state[0] ? app_support_state : NULL);
        fputs(",\"user_defaults_note\":", fp);
        xcloom_fprint_json_string(fp, ud_note[0] ? ud_note : NULL);
        fputs("}\n", fp);
        fflush(fp);
        fclose(fp);
    }
}

static void xcloom_branch_schedule_runloop_ready(const char *source_label) {
    if (g_sim_ready_emitted) return;
    snprintf(g_sim_ready_source, sizeof(g_sim_ready_source), "%s", source_label);
    CFRunLoopRef main_rl = CFRunLoopGetMain();
    if (!main_rl) return;
    CFRunLoopObserverRef obs = CFRunLoopObserverCreate(
        kCFAllocatorDefault,
        kCFRunLoopBeforeWaiting,
        false,
        0,
        xcloom_branch_on_runloop_ready,
        NULL
    );
    if (obs) {
        CFRunLoopAddObserver(main_rl, obs, kCFRunLoopCommonModes);
        CFRelease(obs);
        CFRunLoopWakeUp(main_rl);
    }
}

static void xcloom_branch_on_app_active(id self, SEL _cmd, id notif) {
    (void)self;
    (void)_cmd;
    (void)notif;
    xcloom_branch_schedule_runloop_ready("ui_application_did_become_active_runloop");
}

static void xcloom_branch_register_sim_readiness(const char *log_path, const char *branch_id, long long init_ts) {
    if (!log_path || log_path[0] == '\0') return;
    snprintf(g_sim_ready_log_path, sizeof(g_sim_ready_log_path), "%s", log_path);
    if (branch_id) {
        snprintf(g_sim_ready_branch_id, sizeof(g_sim_ready_branch_id), "%s", branch_id);
    }
    g_sim_init_ts_ms = init_ts;

    Class ui_app_cls = objc_getClass("UIApplication");
    Class nc_cls = objc_getClass("NSNotificationCenter");
    Class ns_obj_cls = objc_getClass("NSObject");

    if (ui_app_cls && nc_cls && ns_obj_cls) {
        Class obs_cls = objc_getClass("XCLoomBranchReadyObserver");
        if (!obs_cls) {
            obs_cls = objc_allocateClassPair(ns_obj_cls, "XCLoomBranchReadyObserver", 0);
            if (obs_cls) {
                class_addMethod(
                    obs_cls,
                    sel_registerName("onAppActive:"),
                    (IMP)(void (*)(void))xcloom_branch_on_app_active,
                    "v@:@"
                );
                objc_registerClassPair(obs_cls);
            }
        }
        if (obs_cls) {
            id raw_obj = ((xcloom_msg_id_fn)objc_msgSend)((id)obs_cls, sel_registerName("alloc"));
            g_sim_ready_observer_obj = ((xcloom_msg_id_fn)objc_msgSend)(raw_obj, sel_registerName("init"));
            id center = ((xcloom_msg_id_fn)objc_msgSend)((id)nc_cls, sel_registerName("defaultCenter"));
            id notif_name = xcloom_nsstring_utf8("UIApplicationDidBecomeActiveNotification");
            if (g_sim_ready_observer_obj && center && notif_name) {
                ((xcloom_msg_add_obs_fn)objc_msgSend)(
                    center,
                    sel_registerName("addObserver:selector:name:object:"),
                    g_sim_ready_observer_obj,
                    sel_registerName("onAppActive:"),
                    notif_name,
                    (id)NULL
                );
                return;
            }
        }
    }

    xcloom_branch_schedule_runloop_ready("main_runloop_before_waiting");
}
#endif

static int xcloom_home_path(const char *rel_path, char *out, size_t out_cap) {
    const char *home = getenv("HOME");
    if (!home || home[0] == '\0' || !rel_path) return 0;
    int n = snprintf(out, out_cap, "%s/%s", home, rel_path);
    return n > 0 && (size_t)n < out_cap;
}

static void xcloom_unlink_home_rel(const char *rel_path) {
    char path[PATH_MAX];
    if (xcloom_home_path(rel_path, path, sizeof(path))) {
        (void)unlink(path);
    }
}

static int xcloom_read_launch_attempts(void) {
    char buf[32];
    xcloom_read_home_rel_file(XCLOOM_LAUNCH_ATTEMPTS_REL, buf, sizeof(buf));
    return buf[0] ? atoi(buf) : 0;
}

static void xcloom_write_launch_attempts(int attempts) {
    char path[PATH_MAX];
    if (!xcloom_home_path(XCLOOM_LAUNCH_ATTEMPTS_REL, path, sizeof(path))) return;
    FILE *fp = fopen(path, "w");
    if (!fp) return;
    fprintf(fp, "%d\n", attempts);
    fflush(fp);
    (void)fsync(fileno(fp));
    fclose(fp);
}

/* First idle pass of the main run loop: the launch with the persisted branch got this far, so
 * the consecutive-failure counter resets. */
static void xcloom_branch_launch_healthy(
    CFRunLoopObserverRef observer,
    CFRunLoopActivity activity,
    void *info
) {
    (void)activity;
    (void)info;
    xcloom_unlink_home_rel(XCLOOM_LAUNCH_ATTEMPTS_REL);
    CFRunLoopObserverInvalidate(observer);
}

static void xcloom_watch_launch_health(void) {
    CFRunLoopRef main_rl = CFRunLoopGetMain();
    if (!main_rl) return;
    CFRunLoopObserverRef obs = CFRunLoopObserverCreate(
        kCFAllocatorDefault,
        kCFRunLoopBeforeWaiting,
        false,
        0,
        xcloom_branch_launch_healthy,
        NULL
    );
    if (obs) {
        CFRunLoopAddObserver(main_rl, obs, kCFRunLoopCommonModes);
        CFRelease(obs);
    }
}

/* A persisted dylib is accepted only from inside `$HOME/Library/XCLoomBranches/`, where it
 * survives relaunch, and only when its SHA-256 matches `dylib_sha256` when the state records
 * one. Returns 1 when `path` may be loaded. */
static int xcloom_persisted_dylib_ok(const char *path, const char *expected_sha_hex) {
    char state_dir[PATH_MAX];
    char state_dir_real[PATH_MAX];
    char dylib_real[PATH_MAX];
    if (!xcloom_home_path(XCLOOM_BRANCH_STATE_DIR, state_dir, sizeof(state_dir))) return 0;
    if (!realpath(state_dir, state_dir_real) || !realpath(path, dylib_real)) return 0;
    size_t dir_len = strlen(state_dir_real);
    if (strncmp(dylib_real, state_dir_real, dir_len) != 0 || dylib_real[dir_len] != '/') return 0;
    if (access(dylib_real, R_OK) != 0) return 0;
    if (expected_sha_hex && expected_sha_hex[0] != '\0') {
        unsigned char digest[CC_SHA256_DIGEST_LENGTH];
        char hex[65];
        if (!xcloom_sha256_file(dylib_real, digest)) return 0;
        xcloom_hex_digest(digest, hex);
        if (strcasecmp(hex, expected_sha_hex) != 0) return 0;
    }
    return 1;
}

/* The agent's branch ids: letters, digits, '.', '-', '_', '/' (no "..", leading/trailing '/',
 * "//", or segments starting/ending with '.'). Returns 1 when `id` can name a branch store entry. */
static int xcloom_is_store_branch_id(const char *id) {
    size_t n = id ? strlen(id) : 0;
    if (n == 0 || n > 128 || id[0] == '/' || id[n - 1] == '/' || strstr(id, "..") || strstr(id, "//")) {
        return 0;
    }
    size_t seg_start = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!isalnum(c) && c != '.' && c != '-' && c != '_' && c != '/') return 0;
        if (c == '/') {
            if (i == seg_start || id[seg_start] == '.' || id[i - 1] == '.') return 0;
            seg_start = i + 1;
        }
    }
    if (seg_start >= n || id[seg_start] == '.' || id[n - 1] == '.') return 0;
    return 1;
}

/* Map a validated branch id to its single-component directory name (`/` -> `~`). */
static int xcloom_branch_storage_slug(const char *id, char *out, size_t out_cap) {
    if (!id || !out || out_cap == 0) return 0;
    size_t n = strlen(id);
    if (n + 1 > out_cap) return 0;
    for (size_t i = 0; i < n; i++) {
        out[i] = (id[i] == '/') ? '~' : id[i];
    }
    out[n] = '\0';
    return 1;
}

/* `dylib_sha256` of branch `id` from the agent's branch store
 * (`Library/XCLoomBranches/<slug>/meta.json`, whose `branch_id` must be `id`). */
static void xcloom_read_store_meta_sha(const char *id, char *out, size_t out_cap) {
    out[0] = '\0';
    if (!xcloom_is_store_branch_id(id)) return;
    char slug[256];
    if (!xcloom_branch_storage_slug(id, slug, sizeof(slug))) return;
    char rel[PATH_MAX];
    int n = snprintf(rel, sizeof(rel), "%s/%s/meta.json", XCLOOM_BRANCH_STATE_DIR, slug);
    if (n <= 0 || (size_t)n >= sizeof(rel)) return;
    char meta[8192];
    char meta_id[256];
    xcloom_read_home_rel_file(rel, meta, sizeof(meta));
    xcloom_extract_json_string_field(meta, "branch_id", meta_id, sizeof(meta_id));
    if (strcmp(meta_id, id) != 0) return;
    xcloom_extract_json_string_field(meta, "dylib_sha256", out, out_cap);
}

/* Undo everything a branch launch would have published: branch id, API base URL, rewrite
 * allowlist, and backend URL (constructor-only, single-threaded before main()). */
static void xcloom_reset_branch_labels_to_baseline_ctor_only(void) {
    pthread_mutex_lock(&g_runtime_lock);
    xcloom_update_routing_state_locked(NULL, NULL);
    g_active_api_rewrite_hosts[0] = '\0';
    pthread_mutex_unlock(&g_runtime_lock);
    xcloom_publish_routing_env_ctor_only(NULL, NULL);
    unsetenv("XCLOOM_BRANCH_BACKEND_URL");
    unsetenv("XCLOOM_API_REWRITE_HOSTS");
}

/* Cold-launch restore order: XCLOOM_* / SIMCTL_CHILD_XCLOOM_* environment, then
 * Library/XCLoomBranches/active_state.json, then the .dev Info.plist. A persisted state is
 * discarded when its `host_uuid` is missing or differs from the running binary. Its `code` says
 * where the branch code lives: `binary` (the installed binary is the branch) or `none` (only
 * the backend differs) need no dylib; anything else (`dylib` or missing) must load the stored
 * dylib, verified against `dylib_sha256` from the state or from `<branch_id>/meta.json`. When a
 * branch dylib cannot be loaded, neither the branch id nor its API base URL is applied: the app
 * runs as the baseline and says so. */
__attribute__((constructor))
static void xcloom_branch_runtime_sim_bootstrap(void) {
    /* Cache launch-time rewrite allowlist and tunnel URL while single-threaded so CFNetwork
     * URLProtocol threads never call getenv() concurrently with environment mutations. */
    const char *env_rewrite_hosts = xcloom_getenv_branch(
        "XCLOOM_API_REWRITE_HOSTS",
        "SIMCTL_CHILD_XCLOOM_API_REWRITE_HOSTS"
    );
    const char *env_tunnel_url = xcloom_getenv_branch(
        "XCLOOM_TUNNEL_URL",
        "SIMCTL_CHILD_XCLOOM_TUNNEL_URL"
    );
    pthread_mutex_lock(&g_runtime_lock);
    if (env_rewrite_hosts && env_rewrite_hosts[0] != '\0') {
        snprintf(g_active_api_rewrite_hosts, sizeof(g_active_api_rewrite_hosts), "%s", env_rewrite_hosts);
    }
    if (env_tunnel_url && env_tunnel_url[0] != '\0') {
        snprintf(g_cached_tunnel_url, sizeof(g_cached_tunnel_url), "%s", env_tunnel_url);
    }
    pthread_mutex_unlock(&g_runtime_lock);

    const char *env_branch_id = xcloom_getenv_branch(
        "XCLOOM_BRANCH_ID",
        "SIMCTL_CHILD_XCLOOM_BRANCH_ID"
    );
    const char *env_bundle_dylib = xcloom_getenv_branch(
        "XCLOOM_BRANCH_BUNDLE_DYLIB",
        "SIMCTL_CHILD_XCLOOM_BRANCH_BUNDLE_DYLIB"
    );
    const char *env_backend_url = xcloom_getenv_branch(
        "XCLOOM_BRANCH_BACKEND_URL",
        "SIMCTL_CHILD_XCLOOM_BRANCH_BACKEND_URL"
    );
    if (!env_backend_url) {
        env_backend_url = xcloom_getenv_branch(
            "XCLOOM_API_BASE_URL",
            "SIMCTL_CHILD_XCLOOM_API_BASE_URL"
        );
    }
    const char *log_path = xcloom_getenv_branch(
        "XCLOOM_BRANCH_LOG",
        "SIMCTL_CHILD_XCLOOM_BRANCH_LOG"
    );

    char state_json[8192];
    xcloom_read_home_rel_file(XCLOOM_ACTIVE_STATE_REL, state_json, sizeof(state_json));

    char state_branch[256] = {0};
    char state_dylib_raw[PATH_MAX] = {0};
    char state_dylib[PATH_MAX] = {0};
    char state_dylib_sha[80] = {0};
    char state_api[2048] = {0};
    char state_agent_session[256] = {0};
    const char *state_discard_reason = NULL;

    if (state_json[0] != '\0') {
        char state_host_uuid[64] = {0};
        char cur_host_uuid[64] = {0};
        xcloom_extract_json_string_field(
            state_json,
            "host_uuid",
            state_host_uuid,
            sizeof(state_host_uuid)
        );
        /* A state without host_uuid cannot prove it was written for this binary. */
        if (state_host_uuid[0] == '\0' ||
            !xcloom_get_active_code_image_uuid(cur_host_uuid, sizeof(cur_host_uuid)) ||
            strcasecmp(state_host_uuid, cur_host_uuid) != 0) {
            state_discard_reason = state_host_uuid[0] == '\0'
                ? "active_state.json has no host_uuid"
                : "active_state.json was written for another host binary";
        } else {
            xcloom_extract_json_string_field(state_json, "branch_id", state_branch, sizeof(state_branch));
            if (state_branch[0] == '\0') {
                xcloom_extract_json_string_field(state_json, "active_branch", state_branch, sizeof(state_branch));
            }
            xcloom_extract_json_string_field(state_json, "api_base_url", state_api, sizeof(state_api));
            if (state_api[0] == '\0') {
                xcloom_extract_json_string_field(state_json, "backend_url", state_api, sizeof(state_api));
            }
            xcloom_extract_json_string_field(
                state_json,
                "agent_session_id",
                state_agent_session,
                sizeof(state_agent_session)
            );
            char state_code[32] = {0};
            xcloom_extract_json_string_field(state_json, "code", state_code, sizeof(state_code));
            int code_needs_no_dylib =
                strcmp(state_code, "binary") == 0 || strcmp(state_code, "none") == 0;
            int is_baseline = state_branch[0] == '\0' || strcmp(state_branch, "baseline") == 0;
            if (!is_baseline && !code_needs_no_dylib) {
                xcloom_extract_json_string_field(state_json, "dylib_path", state_dylib_raw, sizeof(state_dylib_raw));
                xcloom_extract_json_string_field(state_json, "dylib_sha256", state_dylib_sha, sizeof(state_dylib_sha));
                if (state_dylib_sha[0] == '\0') {
                    xcloom_read_store_meta_sha(state_branch, state_dylib_sha, sizeof(state_dylib_sha));
                }
                if (state_dylib_raw[0] == '\0') {
                    state_discard_reason = "active_state.json records no stored dylib for the branch";
                } else {
                    xcloom_resolve_home_relative_if_needed(state_dylib_raw, state_dylib, sizeof(state_dylib));
                    if (state_dylib_sha[0] == '\0') {
                        state_discard_reason = "no dylib_sha256 for the branch in active_state.json or its meta.json";
                    } else if (!xcloom_persisted_dylib_ok(state_dylib, state_dylib_sha)) {
                        state_discard_reason = "persisted branch dylib is missing, outside Library/XCLoomBranches, or fails its SHA-256 check";
                    } else if (xcloom_read_launch_attempts() >= XCLOOM_MAX_FAILED_BRANCH_LAUNCHES) {
                        state_discard_reason = "consecutive_launch_failures: the branch did not reach the main run loop on its last launches";
                    }
                }
            }
        }
        if (state_discard_reason) {
            /* Fall back to the baseline for this and later launches. */
            xcloom_unlink_home_rel(XCLOOM_ACTIVE_STATE_REL);
            xcloom_unlink_home_rel(XCLOOM_LAUNCH_ATTEMPTS_REL);
            state_branch[0] = '\0';
            state_dylib[0] = '\0';
            state_api[0] = '\0';
        }
    }

    char plist_branch[256] = {0};
    char plist_api[2048] = {0};
    xcloom_read_info_plist_string("XCLoomActiveBranch", plist_branch, sizeof(plist_branch));
    xcloom_read_info_plist_string("XCLoomApiBaseUrl", plist_api, sizeof(plist_api));
    if (plist_api[0] == '\0') {
        xcloom_read_info_plist_string("XCLoomApiBaseURL", plist_api, sizeof(plist_api));
    }

    const char *branch_id = env_branch_id
        ? env_branch_id
        : (state_branch[0] ? state_branch : (plist_branch[0] ? plist_branch : NULL));
    const char *bundle_dylib = env_bundle_dylib
        ? env_bundle_dylib
        : (state_dylib[0] ? state_dylib : NULL);
    const char *backend_url = env_backend_url
        ? env_backend_url
        : (state_api[0] ? state_api : (plist_api[0] ? plist_api : NULL));
    int dylib_from_state = !env_bundle_dylib && state_dylib[0] != '\0';

    if (state_agent_session[0] != '\0' && !getenv("XCLOOM_AGENT_SESSION_ID")) {
        setenv("XCLOOM_AGENT_SESSION_ID", state_agent_session, 1);
    }

    if (!branch_id && !bundle_dylib && !backend_url && !log_path && !state_discard_reason) {
        return;
    }

    const char *dlopen_status = "skipped";
    const char *dlopen_error = state_discard_reason;
    char mismatch_err_buf[512] = {0};
    const char *patch_branch_id = NULL;
    const char *symbol_name = NULL;
    const char *symbol_result = NULL;

    if (bundle_dylib) {
        if (dylib_from_state) {
            xcloom_write_launch_attempts(xcloom_read_launch_attempts() + 1);
            xcloom_watch_launch_health();
        }
        int rc = xcloom_branch_switch_to(
            branch_id ? branch_id : "unnamed",
            bundle_dylib,
            backend_url
        );
        if (rc == 0) {
            pthread_mutex_lock(&g_runtime_lock);
            void *handle = g_active_branch_dl_handle;
            pthread_mutex_unlock(&g_runtime_lock);
            int branch_ok = 1;
            if (handle) {
                void *id_fn_ptr = dlsym(handle, "xcloom_branch_id");
                if (id_fn_ptr) {
                    xcloom_branch_id_fn id_fn = (xcloom_branch_id_fn)id_fn_ptr;
                    patch_branch_id = id_fn();
                    if (branch_id && (!patch_branch_id || strcmp(patch_branch_id, branch_id) != 0)) {
                        branch_ok = 0;
                        snprintf(
                            mismatch_err_buf,
                            sizeof(mismatch_err_buf),
                            "patch dylib xcloom_branch_id '%s' does not match target branch '%s'",
                            patch_branch_id ? patch_branch_id : "<null>",
                            branch_id
                        );
                        (void)xcloom_branch_switch_impl(NULL, NULL, NULL);
                    }
                }
                if (branch_ok) {
                    void *fn_ptr = dlsym(handle, "xcloom_branch_marker");
                    if (fn_ptr) {
                        xcloom_branch_marker_fn marker_fn = (xcloom_branch_marker_fn)fn_ptr;
                        symbol_name = "xcloom_branch_marker";
                        symbol_result = marker_fn();
                    } else {
                        void *str_ptr = dlsym(handle, "xcloom_branch_marker_str");
                        if (str_ptr) {
                            symbol_name = "xcloom_branch_marker_str";
                            symbol_result = *(const char *const *)str_ptr;
                        }
                    }
                }
            }
            if (branch_ok) {
                dlopen_status = "ok";
                xcloom_publish_routing_env_ctor_only(
                    branch_id ? branch_id : "unnamed",
                    backend_url
                );
                if (backend_url) {
                    setenv("XCLOOM_BRANCH_BACKEND_URL", backend_url, 1);
                }
            } else {
                dlopen_status = "branch_mismatch";
                dlopen_error = mismatch_err_buf;
            }
        } else {
            dlopen_status = "error";
            dlopen_error = xcloom_branch_last_error();
        }
        if (strcmp(dlopen_status, "ok") != 0) {
            /* The branch code is not running: keep neither its label nor its backend URL. */
            xcloom_reset_branch_labels_to_baseline_ctor_only();
            if (dylib_from_state) {
                xcloom_unlink_home_rel(XCLOOM_ACTIVE_STATE_REL);
                xcloom_unlink_home_rel(XCLOOM_LAUNCH_ATTEMPTS_REL);
            }
        }
    } else if (branch_id || backend_url) {
        /* No branch dylib: the installed binary is the branch (an OTA install confirmed by
         * host_uuid) or only the backend differs. */
        pthread_mutex_lock(&g_runtime_lock);
        xcloom_update_routing_state_locked(branch_id, backend_url);
        g_switch_count++;
        pthread_mutex_unlock(&g_runtime_lock);
        xcloom_publish_routing_env_ctor_only(branch_id, backend_url);
        if (backend_url) {
            setenv("XCLOOM_BRANCH_BACKEND_URL", backend_url, 1);
        }
    }

    if (g_active_api_base_url[0] != '\0') {
        xcloom_ensure_url_protocol_registered();
    }

    char doc_state[256];
    xcloom_read_home_rel_file("Documents/branch-state.txt", doc_state, sizeof(doc_state));

    long long ts_ms = xcloom_now_epoch_ms();
    if (log_path) {
        FILE *fp = fopen(log_path, "a");
        if (fp) {
            const char *active_id = g_active_branch_id[0] ? g_active_branch_id : NULL;
            fputs("{\"event\":\"branch_runtime_init\",\"branch_id\":", fp);
            xcloom_fprint_json_string(fp, active_id);
            fputs(",\"requested_branch_id\":", fp);
            xcloom_fprint_json_string(fp, branch_id);
            fprintf(fp, ",\"pid\":%lld,\"timestamp_ms\":%lld,\"patch_dylib\":",
                    (long long)getpid(), ts_ms);
            xcloom_fprint_json_string(fp, bundle_dylib);
            fputs(",\"patch_branch_id\":", fp);
            xcloom_fprint_json_string(fp, patch_branch_id);
            fputs(",\"dlopen_status\":", fp);
            xcloom_fprint_json_string(fp, dlopen_status);
            fputs(",\"dlopen_error\":", fp);
            xcloom_fprint_json_string(fp, (dlopen_error && dlopen_error[0]) ? dlopen_error : NULL);
            fputs(",\"symbol_name\":", fp);
            xcloom_fprint_json_string(fp, symbol_name);
            fputs(",\"symbol_result\":", fp);
            xcloom_fprint_json_string(fp, symbol_result);
            fputs(",\"backend_url\":", fp);
            xcloom_fprint_json_string(fp, getenv("XCLOOM_BRANCH_BACKEND_URL"));
            fputs(",\"active_api_base_url\":", fp);
            xcloom_fprint_json_string(fp, g_active_api_base_url[0] ? g_active_api_base_url : NULL);
            fputs(",\"documents_state\":", fp);
            xcloom_fprint_json_string(fp, doc_state[0] ? doc_state : NULL);
            fprintf(fp, ",\"applied_swift\":%zu,\"applied_objc\":%zu,\"marker\":",
                    g_last_applied_swift, g_last_applied_objc);
            xcloom_fprint_json_string(fp, xcloom_branch_runtime_marker);
            fputs("}\n", fp);
            fflush(fp);
            fclose(fp);
        }
    }

#if defined(TARGET_OS_SIMULATOR) && TARGET_OS_SIMULATOR
    if (log_path && (strcmp(dlopen_status, "ok") == 0 || strcmp(dlopen_status, "skipped") == 0)) {
        xcloom_branch_register_sim_readiness(log_path, branch_id, ts_ms);
    }
#endif
}
#else
#include <stddef.h>
typedef void (*xcloom_teardown_fn)(void *context);
const char xcloom_branch_runtime_marker[] =
    "XCLoomBranchRuntime:BranchRuntime:XCLOOM_BRANCH_REVERSIBLE";
int xcloom_branch_snapshot_baseline(void) { return -1; }
int xcloom_register_teardown_hook(xcloom_teardown_fn fn, void *context) { (void)fn; (void)context; return -1; }
int xcloom_unregister_teardown_hook(xcloom_teardown_fn fn, void *context) { (void)fn; (void)context; return -1; }
int xcloom_branch_switch(const char *dylib_path, const char *sandbox_dir, const char *api_base_url) {
    (void)dylib_path; (void)sandbox_dir; (void)api_base_url; return -1;
}
int xcloom_branch_switch_to(const char *branch_id, const char *dylib_path, const char *api_base_url) {
    (void)branch_id; (void)dylib_path; (void)api_base_url; return -1;
}
int xcloom_branch_apply_hot_patch(const char *dylib_path) { (void)dylib_path; return -1; }
void xcloom_branch_set_api_rewrite_hosts(const char *hosts) { (void)hosts; }
void xcloom_branch_set_tunnel_url(const char *tunnel_url) { (void)tunnel_url; }
const char *xcloom_branch_host_uuid(void) { return ""; }
const char *xcloom_active_branch_id(void) { return ""; }
const char *xcloom_active_api_base_url(void) { return ""; }
const char *xcloom_branch_last_error(void) { return "unsupported platform"; }
size_t xcloom_branch_baseline_tx_count(void) { return 0; }
size_t xcloom_branch_last_applied_swift_count(void) { return 0; }
size_t xcloom_branch_last_applied_objc_count(void) { return 0; }
size_t xcloom_branch_teardown_count(void) { return 0; }
size_t xcloom_branch_switch_count(void) { return 0; }
size_t xcloom_branch_loaded_count(void) { return 0; }
size_t xcloom_branch_last_commit_writes(void) { return 0; }
size_t xcloom_branch_last_patch_slot_writes(void) { return 0; }
#endif
