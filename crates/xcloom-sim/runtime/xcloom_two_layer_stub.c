/*
 * XCLoom Two-Layer .dev Thin Launcher Stub
 *
 * Links ONLY system libobjc + CoreFoundation + libSystem (ZERO LC_LOAD_DYLIB to
 * the app's Gen-0 code dylib). On launch it:
 *   1. Resolves and confines Gen-0's code dylib path from Info.plist
 *      (`XCLoomCodeDylibRelPath`) strictly inside the main `.app` bundle.
 *   2. Queries the unified Application Support generation store (when
 *      `libXCLoomHotKernel.dylib` is linked) for an active staged Gen-N code
 *      dylib and enforces A2's 3-crash rollback state machine.
 *   3. Publishes immutable path buffers behind C11 atomic pointers and installs
 *      `objc_setHook_getImageName` hooks (both before and immediately after
 *      `dlopen`, so the hook sits above `libswiftCore.dylib`) mapping the
 *      loaded code dylib back to the host executable path so
 *      `Bundle(for: AppClass.self) == Bundle.main` holds across Gen-0 and Gen-N
 *      while leaving system and third-party frameworks untouched.
 *   4. Calls `dlopen(..., RTLD_NOW | RTLD_GLOBAL)` + `dlsym(..., "xcloom_app_main")`:
 *      - If `dlopen(staged)` fails (zero ObjC/Swift metadata registered), marks
 *        rollback to Gen-0 and falls back in-process to Gen-0.
 *      - If `dlopen(staged)` succeeded but `dlsym("xcloom_app_main")` fails,
 *        marks rollback to Gen-0 and exits cleanly via `_exit(EXIT_FAILURE)` so
 *        the next launch starts in a fresh process on Gen-0 without unloading
 *        registered ObjC/Swift classes.
 *   5. Transfers control to `xcloom_app_main(argc, argv)`.
 */

#ifdef __APPLE__

#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

typedef int (*xcloom_app_main_fn)(int argc, char *argv[]);
typedef int (*xcloom_two_layer_select_fn)(
    const char *gen0_code_path,
    const char *bundle_build_id,
    char *out_path_buf,
    size_t out_path_cap,
    uint64_t *out_gen_id
);
typedef void (*xcloom_two_layer_report_load_failure_fn)(
    uint64_t failed_gen_id,
    const char *gen0_code_path,
    const char *bundle_build_id
);

/* Written once before installing any ObjC hook; read-only thereafter. */
static char g_host_exec_path[PATH_MAX] = {0};
static char g_gen0_raw_path[PATH_MAX] = {0};
static char g_gen0_real_path[PATH_MAX] = {0};
static char g_staged_raw_path[PATH_MAX] = {0};
static char g_staged_real_path[PATH_MAX] = {0};

/* Atomic selectors pointing exclusively into the immutable buffers above. */
static _Atomic(const char *) g_active_raw_ptr = NULL;
static _Atomic(const char *) g_active_real_ptr = NULL;
static _Atomic(uint64_t) g_active_gen_id = 0;

static objc_hook_getImageName g_prev_pre_hook = NULL;
static objc_hook_getImageName g_prev_post_hook = NULL;

static void xcloom_publish_active_path(
    const char *raw_ptr,
    const char *real_ptr,
    uint64_t gen_id
) {
    atomic_store_explicit(&g_active_raw_ptr, raw_ptr, memory_order_release);
    atomic_store_explicit(&g_active_real_ptr, real_ptr, memory_order_release);
    atomic_store_explicit(&g_active_gen_id, gen_id, memory_order_release);
}

__attribute__((visibility("default"), used))
const char *xcloom_two_layer_active_code_path(void) {
    const char *real_p = atomic_load_explicit(&g_active_real_ptr, memory_order_acquire);
    if (real_p && real_p[0] != '\0') {
        return real_p;
    }
    const char *raw_p = atomic_load_explicit(&g_active_raw_ptr, memory_order_acquire);
    return raw_p ? raw_p : "";
}

__attribute__((visibility("default"), used))
const char *xcloom_two_layer_gen0_code_path(void) {
    if (g_gen0_real_path[0] != '\0') {
        return g_gen0_real_path;
    }
    return g_gen0_raw_path;
}

__attribute__((visibility("default"), used))
uint64_t xcloom_two_layer_active_gen_id(void) {
    return atomic_load_explicit(&g_active_gen_id, memory_order_acquire);
}

static const char *xcloom_strip_private_prefix(const char *path) {
    if (!path) {
        return "";
    }
    if (strncmp(path, "/private/var/", 13) == 0 ||
        strncmp(path, "/private/tmp/", 13) == 0 ||
        strncmp(path, "/private/etc/", 13) == 0) {
        return path + 8;
    }
    return path;
}

static int xcloom_paths_equal(const char *a, const char *b) {
    if (!a || !b || a[0] == '\0' || b[0] == '\0') {
        return 0;
    }
    return strcmp(xcloom_strip_private_prefix(a), xcloom_strip_private_prefix(b)) == 0;
}

static int xcloom_is_app_code_image_path(const char *path) {
    if (!path || path[0] == '\0') {
        return 0;
    }
    const char *active_real = atomic_load_explicit(&g_active_real_ptr, memory_order_acquire);
    const char *active_raw = atomic_load_explicit(&g_active_raw_ptr, memory_order_acquire);
    return xcloom_paths_equal(path, active_real) ||
           xcloom_paths_equal(path, active_raw) ||
           xcloom_paths_equal(path, g_gen0_real_path) ||
           xcloom_paths_equal(path, g_gen0_raw_path);
}

static BOOL xcloom_rewrite_image_name(
    Class _Nonnull cls,
    const char * _Nullable * _Nonnull outName,
    objc_hook_getImageName prev_hook
) {
    if (!outName || !prev_hook) {
        return NO;
    }
    const char *resolved = NULL;
    BOOL handled = prev_hook(cls, &resolved);
    if (!handled) {
        return NO;
    }
    if (resolved && g_host_exec_path[0] != '\0' && xcloom_is_app_code_image_path(resolved)) {
        *outName = g_host_exec_path;
        return YES;
    }
    *outName = resolved;
    return YES;
}

static BOOL xcloom_pre_get_image_name_hook(
    Class _Nonnull cls,
    const char * _Nullable * _Nonnull outName
) {
    return xcloom_rewrite_image_name(cls, outName, g_prev_pre_hook);
}

static BOOL xcloom_post_get_image_name_hook(
    Class _Nonnull cls,
    const char * _Nullable * _Nonnull outName
) {
    if (g_prev_post_hook == xcloom_pre_get_image_name_hook) {
        return xcloom_pre_get_image_name_hook(cls, outName);
    }
    return xcloom_rewrite_image_name(cls, outName, g_prev_post_hook);
}

static int xcloom_is_ascii_space(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static void xcloom_trim_ascii_whitespace_in_place(char *buf) {
    if (!buf || buf[0] == '\0') {
        return;
    }
    char *start = buf;
    while (*start != '\0' && xcloom_is_ascii_space((unsigned char)*start)) {
        start++;
    }
    size_t len = strlen(start);
    while (len > 0 && xcloom_is_ascii_space((unsigned char)start[len - 1])) {
        len--;
    }
    if (start != buf) {
        memmove(buf, start, len);
    }
    buf[len] = '\0';
}

static int xcloom_is_valid_bundle_build_id(const char *raw) {
    if (!raw || raw[0] == '\0') {
        return 0;
    }
    size_t len = strlen(raw);
    if (len == 0 || len > 128) {
        return 0;
    }
    if (strstr(raw, "..") != NULL) {
        return 0;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char b = (unsigned char)raw[i];
        if (b < 0x21 || b > 0x7E || b == '/' || b == '\\') {
            return 0;
        }
    }
    return 1;
}

static int xcloom_copy_info_plist_string(
    CFBundleRef bundle,
    CFStringRef key,
    char *out_buf,
    size_t out_cap
) {
    if (!bundle || !key || !out_buf || out_cap == 0) {
        return 0;
    }
    out_buf[0] = '\0';
    CFTypeRef val = CFBundleGetValueForInfoDictionaryKey(bundle, key);
    if (!val || CFGetTypeID(val) != CFStringGetTypeID()) {
        return 0;
    }
    if (!CFStringGetCString((CFStringRef)val, out_buf, (CFIndex)out_cap, kCFStringEncodingUTF8)) {
        out_buf[0] = '\0';
        return 0;
    }
    xcloom_trim_ascii_whitespace_in_place(out_buf);
    return out_buf[0] != '\0';
}

static int xcloom_copy_trimmed_env_string(
    const char *env_name,
    char *out_buf,
    size_t out_cap
) {
    if (!env_name || !out_buf || out_cap == 0) {
        return 0;
    }
    out_buf[0] = '\0';
    const char *raw = getenv(env_name);
    if (!raw || raw[0] == '\0') {
        return 0;
    }
    int n = snprintf(out_buf, out_cap, "%s", raw);
    if (n <= 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return 0;
    }
    xcloom_trim_ascii_whitespace_in_place(out_buf);
    return out_buf[0] != '\0';
}

static int xcloom_is_clean_bundle_rel_path(const char *rel) {
    if (!rel || rel[0] == '\0' || rel[0] == '/') {
        return 0;
    }
    size_t len = strlen(rel);
    if (len >= PATH_MAX || rel[len - 1] == '/') {
        return 0;
    }
    const char *p = rel;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t seg_len = slash ? (size_t)(slash - p) : strlen(p);
        if (seg_len == 0) {
            return 0;
        }
        if ((seg_len == 1 && p[0] == '.') ||
            (seg_len == 2 && p[0] == '.' && p[1] == '.')) {
            return 0;
        }
        for (size_t i = 0; i < seg_len; i++) {
            if (p[i] == '\\') {
                return 0;
            }
        }
        if (!slash) {
            break;
        }
        p = slash + 1;
    }
    return 1;
}

static int xcloom_resolve_confined_gen0_path(
    const char *canon_bundle_dir,
    const char *rel_path,
    char *out_raw,
    size_t out_raw_cap,
    char *out_real,
    size_t out_real_cap
) {
    if (!canon_bundle_dir || canon_bundle_dir[0] == '\0' || !xcloom_is_clean_bundle_rel_path(rel_path)) {
        return 0;
    }
    char cur[PATH_MAX];
    int n = snprintf(cur, sizeof(cur), "%s", canon_bundle_dir);
    if (n <= 0 || (size_t)n >= sizeof(cur)) {
        return 0;
    }

    const char *p = rel_path;
    while (*p != '\0') {
        const char *slash = strchr(p, '/');
        size_t seg_len = slash ? (size_t)(slash - p) : strlen(p);
        int is_leaf = (slash == NULL);
        size_t cur_len = strlen(cur);
        if (cur_len + 1 + seg_len >= sizeof(cur)) {
            return 0;
        }
        cur[cur_len] = '/';
        memcpy(cur + cur_len + 1, p, seg_len);
        cur[cur_len + 1 + seg_len] = '\0';

        struct stat st;
        if (lstat(cur, &st) != 0) {
            return 0;
        }
        if (S_ISLNK(st.st_mode)) {
            return 0;
        }
        if (is_leaf) {
            if (!S_ISREG(st.st_mode)) {
                return 0;
            }
        } else {
            if (!S_ISDIR(st.st_mode)) {
                return 0;
            }
        }
        if (!slash) {
            break;
        }
        p = slash + 1;
    }

    char resolved[PATH_MAX];
    if (!realpath(cur, resolved)) {
        return 0;
    }
    size_t root_len = strlen(canon_bundle_dir);
    if (strncmp(resolved, canon_bundle_dir, root_len) != 0 || resolved[root_len] != '/') {
        return 0;
    }
    int r1 = snprintf(out_raw, out_raw_cap, "%s", cur);
    int r2 = snprintf(out_real, out_real_cap, "%s", resolved);
    return (r1 > 0 && (size_t)r1 < out_raw_cap && r2 > 0 && (size_t)r2 < out_real_cap);
}

static void xcloom_prepare_staged_path_buffers(const char *raw_path) {
    g_staged_raw_path[0] = '\0';
    g_staged_real_path[0] = '\0';
    if (!raw_path || raw_path[0] == '\0') {
        return;
    }
    (void)snprintf(g_staged_raw_path, sizeof(g_staged_raw_path), "%s", raw_path);
    char resolved[PATH_MAX];
    if (realpath(raw_path, resolved)) {
        (void)snprintf(g_staged_real_path, sizeof(g_staged_real_path), "%s", resolved);
    } else {
        (void)snprintf(g_staged_real_path, sizeof(g_staged_real_path), "%s", raw_path);
    }
}

static int xcloom_is_regular_non_symlink_file(const char *path) {
    if (!path || path[0] == '\0') {
        return 0;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return 0;
    }
    return !S_ISLNK(st.st_mode) && S_ISREG(st.st_mode);
}

static void xcloom_report_staged_load_failure(
    uint64_t failed_gen_id,
    const char *bundle_build_id
) {
    xcloom_two_layer_report_load_failure_fn report_fn =
        (xcloom_two_layer_report_load_failure_fn)dlsym(
            RTLD_DEFAULT,
            "xcloom_two_layer_report_code_load_failure"
        );
    if (report_fn) {
        report_fn(failed_gen_id, g_gen0_real_path, bundle_build_id);
    }
}

int main(int argc, char *argv[]) {
    /* 1. Resolve canonical host executable path for Bundle(for:) rewriting. */
    char raw_exec[PATH_MAX];
    uint32_t exec_size = (uint32_t)sizeof(raw_exec);
    if (_NSGetExecutablePath(raw_exec, &exec_size) == 0) {
        char resolved_exec[PATH_MAX];
        if (realpath(raw_exec, resolved_exec)) {
            (void)snprintf(g_host_exec_path, sizeof(g_host_exec_path), "%s", resolved_exec);
        } else {
            (void)snprintf(g_host_exec_path, sizeof(g_host_exec_path), "%s", raw_exec);
        }
    }

    /* 2. Resolve main bundle directory and Gen-0 code dylib path from Info.plist. */
    CFBundleRef main_bundle = CFBundleGetMainBundle();
    if (!main_bundle) {
        fprintf(stderr, "[XCLoomTwoLayer] fatal: CFBundleGetMainBundle() returned NULL\n");
        return EXIT_FAILURE;
    }

    char raw_bundle_dir[PATH_MAX] = {0};
    char canon_bundle_dir[PATH_MAX] = {0};
    CFURLRef bundle_url = CFBundleCopyBundleURL(main_bundle);
    if (!bundle_url ||
        !CFURLGetFileSystemRepresentation(bundle_url, true, (UInt8 *)raw_bundle_dir, sizeof(raw_bundle_dir))) {
        if (bundle_url) {
            CFRelease(bundle_url);
        }
        fprintf(stderr, "[XCLoomTwoLayer] fatal: failed to resolve main bundle path\n");
        return EXIT_FAILURE;
    }
    CFRelease(bundle_url);
    if (!realpath(raw_bundle_dir, canon_bundle_dir)) {
        fprintf(stderr, "[XCLoomTwoLayer] fatal: failed to canonicalize main bundle path '%s'\n", raw_bundle_dir);
        return EXIT_FAILURE;
    }

    char code_rel_path[PATH_MAX] = {0};
    if (!xcloom_copy_info_plist_string(
            main_bundle,
            CFSTR("XCLoomCodeDylibRelPath"),
            code_rel_path,
            sizeof(code_rel_path))) {
        fprintf(stderr, "[XCLoomTwoLayer] fatal: Info.plist missing XCLoomCodeDylibRelPath\n");
        return EXIT_FAILURE;
    }
    if (!xcloom_resolve_confined_gen0_path(
            canon_bundle_dir,
            code_rel_path,
            g_gen0_raw_path,
            sizeof(g_gen0_raw_path),
            g_gen0_real_path,
            sizeof(g_gen0_real_path))) {
        fprintf(
            stderr,
            "[XCLoomTwoLayer] fatal: XCLoomCodeDylibRelPath '%s' is missing, invalid, or escapes bundle '%s'\n",
            code_rel_path,
            canon_bundle_dir
        );
        return EXIT_FAILURE;
    }

    /* 3. Resolve optional validated bundle_build_id (Info.plist or env) for A2 store. */
    char bundle_build_id_buf[256] = {0};
    const char *bundle_build_id = NULL;
    if ((xcloom_copy_info_plist_string(
             main_bundle,
             CFSTR("XCLoomBundleBuildId"),
             bundle_build_id_buf,
             sizeof(bundle_build_id_buf)) &&
         xcloom_is_valid_bundle_build_id(bundle_build_id_buf)) ||
        (xcloom_copy_trimmed_env_string(
             "XCLOOM_BUNDLE_BUILD_ID",
             bundle_build_id_buf,
             sizeof(bundle_build_id_buf)) &&
         xcloom_is_valid_bundle_build_id(bundle_build_id_buf)) ||
        (xcloom_copy_trimmed_env_string(
             "SIMCTL_CHILD_XCLOOM_BUNDLE_BUILD_ID",
             bundle_build_id_buf,
             sizeof(bundle_build_id_buf)) &&
         xcloom_is_valid_bundle_build_id(bundle_build_id_buf))) {
        bundle_build_id = bundle_build_id_buf;
    } else {
        bundle_build_id_buf[0] = '\0';
    }

    /* 4. Query A2 generation store for active staged Gen-N code dylib (or Gen-0). */
    char selected_path[PATH_MAX] = {0};
    uint64_t selected_gen_id = 0;
    int using_staged_gen = 0;

    xcloom_two_layer_select_fn select_fn =
        (xcloom_two_layer_select_fn)dlsym(RTLD_DEFAULT, "xcloom_two_layer_select_code_dylib");
    if (select_fn) {
        int has_staged = select_fn(
            g_gen0_real_path,
            bundle_build_id,
            selected_path,
            sizeof(selected_path),
            &selected_gen_id
        );
        if (has_staged == 1 && selected_path[0] != '\0') {
            if (xcloom_is_regular_non_symlink_file(selected_path)) {
                using_staged_gen = 1;
            } else {
                fprintf(
                    stderr,
                    "[XCLoomTwoLayer] staged gen %llu code dylib '%s' missing or non-regular; rolling back to Gen-0\n",
                    (unsigned long long)selected_gen_id,
                    selected_path
                );
                xcloom_report_staged_load_failure(selected_gen_id, bundle_build_id);
                selected_gen_id = 0;
            }
        }
    }

    /* Populate immutable staged buffers BEFORE installing any ObjC hook. */
    if (using_staged_gen) {
        xcloom_prepare_staged_path_buffers(selected_path);
        xcloom_publish_active_path(g_staged_raw_path, g_staged_real_path, selected_gen_id);
    } else {
        xcloom_publish_active_path(g_gen0_raw_path, g_gen0_real_path, 0);
    }

    /* 5. Install pre-dlopen Bundle(for:) image-name hook (covers ObjC +load / C ctors). */
    objc_setHook_getImageName(xcloom_pre_get_image_name_hook, &g_prev_pre_hook);

    /* 6. dlopen chosen code dylib and resolve aliased entry symbol `xcloom_app_main`. */
    const char *active_load_path = atomic_load_explicit(&g_active_real_ptr, memory_order_acquire);
    void *handle = active_load_path ? dlopen(active_load_path, RTLD_NOW | RTLD_GLOBAL) : NULL;

    if (using_staged_gen && !handle) {
        /* Safe in-process fallback: dlopen failed before registering any ObjC/Swift classes. */
        const char *err = dlerror();
        fprintf(
            stderr,
            "[XCLoomTwoLayer] staged gen %llu dlopen failed ('%s': %s); falling back to Gen-0\n",
            (unsigned long long)selected_gen_id,
            active_load_path ? active_load_path : "",
            err ? err : "dlopen returned NULL"
        );
        xcloom_report_staged_load_failure(selected_gen_id, bundle_build_id);
        using_staged_gen = 0;
        selected_gen_id = 0;
        xcloom_publish_active_path(g_gen0_raw_path, g_gen0_real_path, 0);
        handle = dlopen(g_gen0_real_path, RTLD_NOW | RTLD_GLOBAL);
    }

    xcloom_app_main_fn entry = handle ? (xcloom_app_main_fn)dlsym(handle, "xcloom_app_main") : NULL;
    if (using_staged_gen && handle && !entry) {
        /*
         * Once dlopen(staged) succeeds, ObjC/Swift metadata is already registered in-process and
         * cannot be safely unloaded via dlclose. Persist rollback to Gen-0 in A2 and terminate
         * immediately so the next launch starts cleanly on Gen-0.
         */
        const char *err = dlerror();
        fprintf(
            stderr,
            "[XCLoomTwoLayer] staged gen %llu loaded without xcloom_app_main ('%s': %s); rolled back to Gen-0, exiting for clean relaunch\n",
            (unsigned long long)selected_gen_id,
            active_load_path ? active_load_path : "",
            err ? err : "symbol not found"
        );
        xcloom_report_staged_load_failure(selected_gen_id, bundle_build_id);
        fflush(stderr);
        _exit(EXIT_FAILURE);
    }

    if (!handle || !entry) {
        const char *err = dlerror();
        fprintf(
            stderr,
            "[XCLoomTwoLayer] fatal: Gen-0 code dylib '%s' failed to load: %s\n",
            g_gen0_real_path,
            err ? err : "missing xcloom_app_main"
        );
        if (handle) {
            fflush(stderr);
            _exit(EXIT_FAILURE);
        }
        return EXIT_FAILURE;
    }

    /* 7. Install post-dlopen image-name hook so it sits above libswiftCore.dylib's hook. */
    objc_setHook_getImageName(xcloom_post_get_image_name_hook, &g_prev_post_hook);

    /* 8. Transfer control to the app's original main (aliased as _xcloom_app_main). */
    return entry(argc, argv);
}

#else

int main(void) {
    return 1;
}

#endif
