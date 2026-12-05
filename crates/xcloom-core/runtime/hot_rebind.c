#ifdef __APPLE__
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <objc/runtime.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static size_t g_xcloom_last_rebound_swift = 0;
static size_t g_xcloom_last_rebound_objc = 0;

__attribute__((visibility("default"), used))
size_t xcloom_last_rebound_swift_count(void) {
    return g_xcloom_last_rebound_swift;
}

__attribute__((visibility("default"), used))
size_t xcloom_last_rebound_objc_count(void) {
    return g_xcloom_last_rebound_objc;
}

/* Locate an image's LC_SYMTAB nlist array and string table in memory. */
static int xcloom_image_symtab(
    const struct mach_header_64 *mh,
    intptr_t slide,
    const struct nlist_64 **out_syms,
    const char **out_strs,
    uint32_t *out_nsyms
) {
    if (!mh || mh->magic != MH_MAGIC_64) return 0;
    const uint8_t *cmd_ptr = (const uint8_t *)(mh + 1);
    const struct segment_command_64 *linkedit = NULL;
    const struct symtab_command *sym_cmd = NULL;
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cmd_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) linkedit = seg;
        } else if (lc->cmd == LC_SYMTAB) {
            sym_cmd = (const struct symtab_command *)lc;
        }
        cmd_ptr += lc->cmdsize;
    }
    if (!linkedit || !sym_cmd) return 0;
    uintptr_t linkedit_base =
        (uintptr_t)((intptr_t)linkedit->vmaddr + slide - (intptr_t)linkedit->fileoff);
    *out_syms = (const struct nlist_64 *)(linkedit_base + sym_cmd->symoff);
    *out_strs = (const char *)(linkedit_base + sym_cmd->stroff);
    *out_nsyms = sym_cmd->nsyms;
    return 1;
}

/* One patched Swift function: its mangled name (without the `TX` suffix) and new code address. */
typedef struct {
    const char *name;
    size_t len;
    void *impl;
    int rebound;
} xcloom_patch_entry;

static uint64_t xcloom_fnv1a(const char *s, size_t n) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* Rebind every `<patched>TX` slot defined in one user image with a single pass over its symbol
 * table (hash lookup per `...TX` symbol), instead of rescanning the table once per patched symbol. */
static void xcloom_rebind_image_tx_slots(
    const struct mach_header_64 *mh,
    intptr_t slide,
    xcloom_patch_entry *entries,
    const uint32_t *table,
    uint32_t mask
) {
    const struct nlist_64 *syms = NULL;
    const char *strs = NULL;
    uint32_t nsyms = 0;
    if (!xcloom_image_symtab(mh, slide, &syms, &strs, &nsyms)) return;
    for (uint32_t i = 0; i < nsyms; i++) {
        if ((syms[i].n_type & N_STAB) != 0) continue;
        if ((syms[i].n_type & N_TYPE) != N_SECT) continue;
        const char *sname = strs + syms[i].n_un.n_strx;
        if (sname[0] != '_' || sname[1] != '$' || sname[2] != 's') continue;
        size_t slen = strlen(sname);
        if (slen < 7 || sname[slen - 2] != 'T' || sname[slen - 1] != 'X') continue;
        size_t base_len = slen - 2;
        uint32_t pos = (uint32_t)xcloom_fnv1a(sname, base_len) & mask;
        while (table[pos] != 0) {
            xcloom_patch_entry *e = &entries[table[pos] - 1];
            if (e->len == base_len && memcmp(e->name, sname, base_len) == 0) {
                void **slot = (void **)((intptr_t)syms[i].n_value + slide);
                if (slot[0] != e->impl) {
                    slot[0] = e->impl;
                    e->rebound = 1;
                }
                break;
            }
            pos = (pos + 1) & mask;
        }
    }
}

#ifndef MH_DYLIB_IN_CACHE
#define MH_DYLIB_IN_CACHE 0x80000000u
#endif

/* Images whose `TX` slots this patch rebinds: the app and its own dylibs, including earlier
 * hot patches. An earlier patch compiled as the app module calls its own functions through its
 * own `TX` slots (patch A's `Parent.body` reaches patch A's `Child.body` through patch A's slot),
 * so those slots must follow a newer patch too. The patch's own slots are left alone: each holds
 * the patch's own function, which the Swift runtime reads as "not replaced"; pointing one
 * anywhere that leads back here would loop. */
static int xcloom_is_user_rebind_target_image(
    uint32_t img_idx,
    const struct mach_header_64 *mh,
    const struct mach_header_64 *self_mh
) {
    if (!mh || mh == self_mh || mh->magic != MH_MAGIC_64) return 0;
    if (mh->filetype == MH_EXECUTE) return 1;
    if ((mh->flags & MH_DYLIB_IN_CACHE) != 0) return 0;
    const char *img_name = _dyld_get_image_name(img_idx);
    if (img_name) {
        if (strncmp(img_name, "/System/", 8) == 0 ||
            strncmp(img_name, "/usr/lib/", 9) == 0 ||
            strncmp(img_name, "/Library/Apple/", 15) == 0 ||
            strncmp(img_name, "/Developer/", 11) == 0) {
            return 0;
        }
        if (strstr(img_name, "libXCLoomHotAgent") != NULL) {
            return 0;
        }
    }
    return 1;
}

static void xcloom_rebind_single_objc_pair(Class src_cls, Class target_cls) {
    if (!src_cls || !target_cls) return;
    unsigned int mcount = 0;
    Method *methods = class_copyMethodList(src_cls, &mcount);
    if (methods) {
        for (unsigned int m = 0; m < mcount; m++) {
            class_replaceMethod(
                target_cls,
                method_getName(methods[m]),
                method_getImplementation(methods[m]),
                method_getTypeEncoding(methods[m])
            );
            g_xcloom_last_rebound_objc++;
        }
        free(methods);
    }

    Class src_meta = object_getClass((id)src_cls);
    Class dst_meta = object_getClass((id)target_cls);
    if (src_meta && dst_meta) {
        unsigned int cmcount = 0;
        Method *cmethods = class_copyMethodList(src_meta, &cmcount);
        if (cmethods) {
            for (unsigned int m = 0; m < cmcount; m++) {
                class_replaceMethod(
                    dst_meta,
                    method_getName(cmethods[m]),
                    method_getImplementation(cmethods[m]),
                    method_getTypeEncoding(cmethods[m])
                );
                g_xcloom_last_rebound_objc++;
            }
            free(cmethods);
        }
    }
}

static void xcloom_rebind_objc_patch_classes_slow_fallback(const struct mach_header_64 *self_mh) {
    const char *prefix = "XCLoomHotPatch_";
    size_t prefix_len = strlen(prefix);
    unsigned int cls_count = 0;
    Class *cls_list = objc_copyClassList(&cls_count);
    if (!cls_list) return;

    for (unsigned int i = 0; i < cls_count; i++) {
        const char *cname = class_getName(cls_list[i]);
        if (!cname || strncmp(cname, prefix, prefix_len) != 0) continue;
        Dl_info cinfo;
        if (!dladdr((const void *)cls_list[i], &cinfo) || cinfo.dli_fbase != (const void *)self_mh) {
            continue;
        }
        const char *target_name = cname + prefix_len;
        Class target_cls = objc_getClass(target_name);
        if (!target_cls) continue;
        xcloom_rebind_single_objc_pair(cls_list[i], target_cls);
    }
    free(cls_list);
}

__attribute__((constructor))
static void xcloom_hot_rebind_init(void) {
    g_xcloom_last_rebound_swift = 0;
    g_xcloom_last_rebound_objc = 0;

    const char *skip_rebind = getenv("XCLOOM_HOT_REBIND_SKIP");
    if (skip_rebind && skip_rebind[0] == '1') return;
    if (dlsym(RTLD_DEFAULT, "xcloom_branch_runtime_marker") != NULL) return;

    Dl_info info;
    if (!dladdr((const void *)&xcloom_hot_rebind_init, &info) || !info.dli_fbase) return;
    const struct mach_header_64 *self_mh = (const struct mach_header_64 *)info.dli_fbase;
    if (self_mh->magic != MH_MAGIC_64) return;

    const uint8_t *cmd_ptr = (const uint8_t *)(self_mh + 1);
    const struct segment_command_64 *text_seg = NULL;
    const struct segment_command_64 *linkedit_seg = NULL;
    const struct symtab_command *sym_cmd = NULL;
    uint8_t sect_index = 0;
    uint8_t text_sect_index = 0;

    for (uint32_t i = 0; i < self_mh->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cmd_ptr;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strncmp(seg->segname, "__TEXT", 16) == 0) text_seg = seg;
            if (strncmp(seg->segname, "__LINKEDIT", 16) == 0) linkedit_seg = seg;
            const struct section_64 *sects = (const struct section_64 *)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; s++) {
                sect_index++;
                if (strncmp(seg->segname, "__TEXT", 16) == 0 &&
                    strncmp(sects[s].sectname, "__text", 16) == 0) {
                    text_sect_index = sect_index;
                }
            }
        } else if (lc->cmd == LC_SYMTAB) {
            sym_cmd = (const struct symtab_command *)lc;
        }
        cmd_ptr += lc->cmdsize;
    }
    if (!text_seg || !linkedit_seg || !sym_cmd || text_sect_index == 0) {
        xcloom_rebind_objc_patch_classes_slow_fallback(self_mh);
        return;
    }

    intptr_t self_slide = (intptr_t)self_mh - (intptr_t)text_seg->vmaddr;
    uintptr_t linkedit_base = (uintptr_t)(
        (intptr_t)linkedit_seg->vmaddr + self_slide - (intptr_t)linkedit_seg->fileoff
    );
    const struct nlist_64 *syms = (const struct nlist_64 *)(linkedit_base + sym_cmd->symoff);
    const char *strs = (const char *)(linkedit_base + sym_cmd->stroff);

    uint32_t img_count = _dyld_image_count();
    uint32_t user_imgs_stack[512];
    uint32_t *user_imgs = user_imgs_stack;
    uint32_t user_img_cap = 512;
    uint32_t user_img_count = 0;
    if (img_count > 512) {
        uint32_t *heap_imgs = (uint32_t *)malloc((size_t)img_count * sizeof(uint32_t));
        if (heap_imgs) {
            user_imgs = heap_imgs;
            user_img_cap = img_count;
        }
    }
    for (uint32_t img = 0; img < img_count && user_img_count < user_img_cap; img++) {
        const struct mach_header_64 *mh =
            (const struct mach_header_64 *)_dyld_get_image_header(img);
        if (xcloom_is_user_rebind_target_image(img, mh, self_mh)) {
            user_imgs[user_img_count++] = img;
        }
    }

    int direct_objc_rebound = 0;
    int saw_mangled_hotpatch_sym = 0;

    /* Index of patched Swift functions (open addressing, power-of-two table of entry index + 1). */
    uint32_t entry_cap = sym_cmd->nsyms > 0 ? sym_cmd->nsyms : 1;
    uint32_t table_size = 16;
    while (table_size < entry_cap * 2u && table_size < (1u << 30)) table_size <<= 1;
    xcloom_patch_entry *entries = (xcloom_patch_entry *)calloc(entry_cap, sizeof(xcloom_patch_entry));
    uint32_t *table = (uint32_t *)calloc(table_size, sizeof(uint32_t));
    uint32_t entry_count = 0;
    uint32_t mask = table_size - 1;

    for (uint32_t i = 0; i < sym_cmd->nsyms; i++) {
        if ((syms[i].n_type & N_STAB) != 0) continue;
        if ((syms[i].n_type & N_TYPE) != N_SECT) continue;

        const char *sname = strs + syms[i].n_un.n_strx;

        // O(1) ObjC `XCLoomHotPatch_<Target>` lookup directly from `self_mh`'s own `LC_SYMTAB`
        if (strncmp(sname, "_OBJC_CLASS_$_XCLoomHotPatch_", 29) == 0) {
            const char *patch_cls_name = sname + 14;
            const char *target_cls_name = sname + 29;
            Class patch_cls = objc_getClass(patch_cls_name);
            Class target_cls = objc_getClass(target_cls_name);
            if (patch_cls && target_cls) {
                Dl_info cinfo;
                if (dladdr((const void *)patch_cls, &cinfo) &&
                    cinfo.dli_fbase == (const void *)self_mh) {
                    xcloom_rebind_single_objc_pair(patch_cls, target_cls);
                    direct_objc_rebound = 1;
                }
            }
            continue;
        }
        if (!direct_objc_rebound && strstr(sname, "XCLoomHotPatch_") != NULL) {
            saw_mangled_hotpatch_sym = 1;
        }

        if (syms[i].n_sect != text_sect_index) continue;
        if (strncmp(sname, "_$s", 3) != 0) continue;
        size_t slen = strlen(sname);
        if (slen < 5 || slen > 1900) continue;
        if (strcmp(sname + slen - 2, "TX") == 0 ||
            strcmp(sname + slen - 2, "Tx") == 0 ||
            strcmp(sname + slen - 2, "Ma") == 0) {
            continue;
        }

        void *new_impl = (void *)((intptr_t)syms[i].n_value + self_slide);
        char tx_sym[2048];
        memcpy(tx_sym, sname, slen);
        tx_sym[slen] = 'T';
        tx_sym[slen + 1] = 'X';
        tx_sym[slen + 2] = '\0';

        int rebound_this_sym = 0;
        void **tx_slot = (void **)dlsym(RTLD_MAIN_ONLY, tx_sym + 1);
        if (tx_slot && tx_slot[0] != new_impl) {
            tx_slot[0] = new_impl;
            rebound_this_sym = 1;
        }

        if (entries && table && entry_count < entry_cap) {
            xcloom_patch_entry *e = &entries[entry_count];
            e->name = sname;
            e->len = slen;
            e->impl = new_impl;
            e->rebound = rebound_this_sym;
            uint32_t pos = (uint32_t)xcloom_fnv1a(sname, slen) & mask;
            while (table[pos] != 0) pos = (pos + 1) & mask;
            table[pos] = ++entry_count;
        } else if (rebound_this_sym) {
            g_xcloom_last_rebound_swift++;
        }
    }

    /* One pass per user image over its symbol table (O(patch + sum of image symbols)). */
    if (entries && table && entry_count > 0) {
        for (uint32_t u = 0; u < user_img_count; u++) {
            uint32_t img = user_imgs[u];
            const struct mach_header_64 *mh =
                (const struct mach_header_64 *)_dyld_get_image_header(img);
            if (!mh) continue;
            xcloom_rebind_image_tx_slots(mh, _dyld_get_image_vmaddr_slide(img), entries, table, mask);
        }
        for (uint32_t k = 0; k < entry_count; k++) {
            if (entries[k].rebound) g_xcloom_last_rebound_swift++;
        }
    }
    free(entries);
    free(table);

    if (user_imgs != user_imgs_stack) {
        free(user_imgs);
    }

    if (!direct_objc_rebound && saw_mangled_hotpatch_sym) {
        xcloom_rebind_objc_patch_classes_slow_fallback(self_mh);
    }
}
#else
#include <stddef.h>
size_t xcloom_last_rebound_swift_count(void) { return 0; }
size_t xcloom_last_rebound_objc_count(void) { return 0; }
int xcloom_hot_rebind_non_apple_stub(void) { return 0; }
#endif
