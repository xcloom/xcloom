#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <objc/message.h>
#include <objc/runtime.h>
#endif

static const char k_xcloom_repro_shim_marker[] __attribute__((used)) =
    "XCLoomReproShim:ReproShim:dev-only";

static pthread_once_t g_xcloom_clock_once = PTHREAD_ONCE_INIT;
static int g_xcloom_clock_enabled = 0;
static int g_xcloom_clock_frozen = 0;
static int64_t g_xcloom_epoch_ms = 0;
static struct timespec g_xcloom_start_mono = {0, 0};

static const char *xcloom_getenv_nonempty(const char *name) {
    const char *val = getenv(name);
    if (val != NULL && val[0] != '\0') {
        return val;
    }
    char sim_key[256];
    int n = snprintf(sim_key, sizeof(sim_key), "SIMCTL_CHILD_%s", name);
    if (n > 0 && (size_t)n < sizeof(sim_key)) {
        val = getenv(sim_key);
        if (val != NULL && val[0] != '\0') {
            return val;
        }
    }
    return NULL;
}

static void xcloom_init_virtual_clock(void) {
    const char *raw_epoch = xcloom_getenv_nonempty("XCLOOM_REPRO_EPOCH_MS");
    if (raw_epoch == NULL) {
        raw_epoch = xcloom_getenv_nonempty("XCLOOM_VIRTUAL_EPOCH_MS");
    }
    if (raw_epoch == NULL) {
        return;
    }
    errno = 0;
    char *endptr = NULL;
    long long parsed = strtoll(raw_epoch, &endptr, 10);
    if (errno != 0 || endptr == raw_epoch || *endptr != '\0') {
        return;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &g_xcloom_start_mono) != 0) {
        return;
    }
    const char *frozen_env = xcloom_getenv_nonempty("XCLOOM_REPRO_CLOCK_FROZEN");
    if (frozen_env == NULL) {
        frozen_env = xcloom_getenv_nonempty("XCLOOM_VIRTUAL_CLOCK_FROZEN");
    }
    if (frozen_env != NULL && strcmp(frozen_env, "1") == 0) {
        g_xcloom_clock_frozen = 1;
    }
    g_xcloom_epoch_ms = (int64_t)parsed;
    g_xcloom_clock_enabled = 1;
}

static void xcloom_compute_virtual_realtime(struct timespec *out) {
    int64_t sec_part = g_xcloom_epoch_ms / 1000LL;
    int64_t ms_rem = g_xcloom_epoch_ms % 1000LL;
    if (ms_rem < 0) {
        ms_rem += 1000LL;
        sec_part -= 1LL;
    }

    int64_t delta_sec = 0;
    int64_t delta_nsec = 0;
    if (!g_xcloom_clock_frozen) {
        struct timespec now_mono;
        if (clock_gettime(CLOCK_MONOTONIC, &now_mono) == 0) {
            delta_sec = (int64_t)now_mono.tv_sec - (int64_t)g_xcloom_start_mono.tv_sec;
            delta_nsec = (int64_t)now_mono.tv_nsec - (int64_t)g_xcloom_start_mono.tv_nsec;
            if (delta_nsec < 0) {
                delta_nsec += 1000000000LL;
                delta_sec -= 1LL;
            }
            if (delta_sec < 0) {
                delta_sec = 0;
                delta_nsec = 0;
            }
        }
    }

    int64_t total_nsec = (ms_rem * 1000000LL) + delta_nsec;
    int64_t carry_sec = total_nsec / 1000000000LL;
    int64_t final_nsec = total_nsec % 1000000000LL;

    out->tv_sec = (time_t)(sec_part + delta_sec + carry_sec);
    out->tv_nsec = (long)final_nsec;
}

static int xcloom_interposed_gettimeofday(struct timeval *tv, void *tz) {
    pthread_once(&g_xcloom_clock_once, xcloom_init_virtual_clock);
    int rc = gettimeofday(tv, tz);
    if (rc != 0) {
        return rc;
    }
    if (g_xcloom_clock_enabled && tv != NULL) {
        struct timespec vts;
        xcloom_compute_virtual_realtime(&vts);
        tv->tv_sec = vts.tv_sec;
        tv->tv_usec = (suseconds_t)(vts.tv_nsec / 1000L);
    }
    return 0;
}

static int xcloom_interposed_clock_gettime(clockid_t clk_id, struct timespec *tp) {
    pthread_once(&g_xcloom_clock_once, xcloom_init_virtual_clock);
    int rc = clock_gettime(clk_id, tp);
    if (rc != 0) {
        return rc;
    }
    if (g_xcloom_clock_enabled && tp != NULL &&
        (clk_id == CLOCK_REALTIME
#ifdef CLOCK_REALTIME_COARSE
         || clk_id == CLOCK_REALTIME_COARSE
#endif
        )) {
        xcloom_compute_virtual_realtime(tp);
    }
    return 0;
}

static int xcloom_copy_shadow_value(const char *src, char *out_buf, size_t out_cap) {
    size_t len = strlen(src);
    if (len + 1 > out_cap) {
        return -3;
    }
    memcpy(out_buf, src, len + 1);
    return 0;
}

/*
 * Look up a Virtual Keychain Shadow token from the TSV manifest referenced
 * by XCLOOM_KEYCHAIN_SHADOW_PATH (`service\taccount\taccess_group\tshadow_value\n`).
 */
__attribute__((visibility("default")))
int xcloom_repro_lookup_keychain_shadow(
    const char *service,
    const char *account,
    const char *access_group,
    char *out_buf,
    size_t out_cap
) {
    if (service == NULL || account == NULL || out_buf == NULL || out_cap == 0) {
        return -1;
    }
    const char *manifest_path = xcloom_getenv_nonempty("XCLOOM_KEYCHAIN_SHADOW_PATH");
    if (manifest_path == NULL) {
        return -2;
    }
    FILE *fp = fopen(manifest_path, "r");
    if (fp == NULL) {
        return -2;
    }

    char line[4096];
    char fallback_shadow[256];
    int has_fallback = 0;
    const char *wanted_group = (access_group != NULL) ? access_group : "";

    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {
            }
            continue;
        }
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) {
            continue;
        }

        char *t1 = strchr(line, '\t');
        if (t1 == NULL) continue;
        *t1 = '\0';
        char *f_account = t1 + 1;

        char *t2 = strchr(f_account, '\t');
        if (t2 == NULL) continue;
        *t2 = '\0';
        char *f_group = t2 + 1;

        char *t3 = strchr(f_group, '\t');
        if (t3 == NULL) continue;
        *t3 = '\0';
        char *f_shadow = t3 + 1;

        if (strcmp(line, service) != 0 || strcmp(f_account, account) != 0) {
            continue;
        }

        if (strcmp(f_group, wanted_group) == 0) {
            fclose(fp);
            return xcloom_copy_shadow_value(f_shadow, out_buf, out_cap);
        }

        if (access_group == NULL && !has_fallback &&
            strlen(f_shadow) < sizeof(fallback_shadow)) {
            snprintf(fallback_shadow, sizeof(fallback_shadow), "%s", f_shadow);
            has_fallback = 1;
        }
    }

    fclose(fp);
    if (has_fallback) {
        return xcloom_copy_shadow_value(fallback_shadow, out_buf, out_cap);
    }
    return -4;
}

#if defined(__APPLE__)
typedef struct {
    int in_use;
    char sec_class[64];
    char service[512];
    char account[512];
    char access_group[512];
    uint8_t *data;
    size_t data_len;
} XCLoomShadowKeychainItem;

static pthread_mutex_t g_kc_lock = PTHREAD_MUTEX_INITIALIZER;
static XCLoomShadowKeychainItem *g_kc_items = NULL;
static size_t g_kc_len = 0;
static size_t g_kc_cap = 0;
static int g_kc_seeded = 0;
static char g_kc_seeded_path[1024] = {0};

static int xcloom_cfstr_to_utf8(CFStringRef str, char *out_buf, size_t out_cap) {
    if (!str || !out_buf || out_cap == 0) return 0;
    out_buf[0] = '\0';
    return CFStringGetCString(str, out_buf, (CFIndex)out_cap, kCFStringEncodingUTF8) ? 1 : 0;
}

static int xcloom_cfdict_read_utf8(
    CFDictionaryRef dict,
    CFTypeRef key,
    char *out_buf,
    size_t out_cap
) {
    if (!dict || !key || !out_buf || out_cap == 0) return 0;
    out_buf[0] = '\0';
    const void *val = CFDictionaryGetValue(dict, key);
    if (!val || CFGetTypeID(val) != CFStringGetTypeID()) {
        return 0;
    }
    return xcloom_cfstr_to_utf8((CFStringRef)val, out_buf, out_cap);
}

static int xcloom_cfdict_read_bool(CFDictionaryRef dict, CFTypeRef key) {
    if (!dict || !key) return 0;
    const void *val = CFDictionaryGetValue(dict, key);
    return (val == kCFBooleanTrue) ? 1 : 0;
}

static int xcloom_cfdict_read_data(
    CFDictionaryRef dict,
    CFTypeRef key,
    uint8_t **out_bytes,
    size_t *out_len
) {
    if (!dict || !key || !out_bytes || !out_len) return 0;
    *out_bytes = NULL;
    *out_len = 0;
    const void *val = CFDictionaryGetValue(dict, key);
    if (!val || CFGetTypeID(val) != CFDataGetTypeID()) {
        return 0;
    }
    CFIndex len = CFDataGetLength((CFDataRef)val);
    if (len < 0) return 0;
    if (len == 0) {
        return 1;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)len);
    if (!buf) return -1;
    CFDataGetBytes((CFDataRef)val, CFRangeMake(0, len), buf);
    *out_bytes = buf;
    *out_len = (size_t)len;
    return 1;
}

static void xcloom_kc_default_class(char out_cls[64]) {
    if (!xcloom_cfstr_to_utf8(kSecClassGenericPassword, out_cls, 64)) {
        snprintf(out_cls, 64, "%s", "genp");
    }
}

static int xcloom_kc_read_service(CFDictionaryRef dict, char *out_buf, size_t out_cap) {
    if (xcloom_cfdict_read_utf8(dict, kSecAttrService, out_buf, out_cap)) {
        return 1;
    }
    return xcloom_cfdict_read_utf8(dict, kSecAttrServer, out_buf, out_cap);
}

static void xcloom_kc_clear_locked(void) {
    for (size_t i = 0; i < g_kc_len; i++) {
        free(g_kc_items[i].data);
        g_kc_items[i].data = NULL;
    }
    free(g_kc_items);
    g_kc_items = NULL;
    g_kc_len = 0;
    g_kc_cap = 0;
    g_kc_seeded = 0;
    g_kc_seeded_path[0] = '\0';
}

static int xcloom_kc_append_locked(
    const char *sec_class,
    const char *service,
    const char *account,
    const char *access_group,
    const uint8_t *data,
    size_t data_len
) {
    if (g_kc_len == g_kc_cap) {
        size_t new_cap = (g_kc_cap == 0) ? 16 : (g_kc_cap * 2);
        XCLoomShadowKeychainItem *grown = (XCLoomShadowKeychainItem *)realloc(
            g_kc_items,
            new_cap * sizeof(XCLoomShadowKeychainItem)
        );
        if (!grown) return 0;
        g_kc_items = grown;
        g_kc_cap = new_cap;
    }
    uint8_t *copy = NULL;
    if (data_len > 0) {
        copy = (uint8_t *)malloc(data_len);
        if (!copy) return 0;
        memcpy(copy, data, data_len);
    }
    XCLoomShadowKeychainItem *item = &g_kc_items[g_kc_len++];
    memset(item, 0, sizeof(*item));
    item->in_use = 1;
    snprintf(item->sec_class, sizeof(item->sec_class), "%s", sec_class ? sec_class : "");
    snprintf(item->service, sizeof(item->service), "%s", service ? service : "");
    snprintf(item->account, sizeof(item->account), "%s", account ? account : "");
    snprintf(item->access_group, sizeof(item->access_group), "%s", access_group ? access_group : "");
    item->data = copy;
    item->data_len = data_len;
    return 1;
}

static void xcloom_kc_ensure_seeded_locked(const char *manifest_path) {
    if (!manifest_path) return;
    if (g_kc_seeded && strcmp(g_kc_seeded_path, manifest_path) == 0) {
        return;
    }
    xcloom_kc_clear_locked();
    snprintf(g_kc_seeded_path, sizeof(g_kc_seeded_path), "%s", manifest_path);
    g_kc_seeded = 1;

    FILE *fp = fopen(manifest_path, "r");
    if (!fp) return;

    char default_cls[64];
    xcloom_kc_default_class(default_cls);

    char line[4096];
    while (fgets(line, (int)sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        if (len == sizeof(line) - 1 && line[len - 1] != '\n') {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {
            }
            continue;
        }
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0) continue;

        char *t1 = strchr(line, '\t');
        if (!t1) continue;
        *t1 = '\0';
        char *f_account = t1 + 1;

        char *t2 = strchr(f_account, '\t');
        if (!t2) continue;
        *t2 = '\0';
        char *f_group = t2 + 1;

        char *t3 = strchr(f_group, '\t');
        if (!t3) continue;
        *t3 = '\0';
        char *f_shadow = t3 + 1;

        (void)xcloom_kc_append_locked(
            default_cls,
            line,
            f_account,
            f_group,
            (const uint8_t *)f_shadow,
            strlen(f_shadow)
        );
    }
    fclose(fp);
}

static int xcloom_kc_item_matches(
    const XCLoomShadowKeychainItem *item,
    int has_class,
    const char *sec_class,
    int has_service,
    const char *service,
    int has_account,
    const char *account,
    int has_group,
    const char *access_group
) {
    if (!item || !item->in_use) return 0;
    if (has_class && strcmp(item->sec_class, sec_class) != 0) return 0;
    if (has_service && strcmp(item->service, service) != 0) return 0;
    if (has_account && strcmp(item->account, account) != 0) return 0;
    if (has_group && strcmp(item->access_group, access_group) != 0) return 0;
    return 1;
}

static CFTypeRef xcloom_kc_build_result_item(
    const XCLoomShadowKeychainItem *item,
    int want_attrs,
    int want_data
) {
    if (!want_attrs && !want_data) {
        return NULL;
    }
    CFDataRef data_ref = NULL;
    if (want_data) {
        data_ref = CFDataCreate(
            kCFAllocatorDefault,
            item->data ? (const UInt8 *)item->data : (const UInt8 *)"",
            (CFIndex)item->data_len
        );
        if (!data_ref) return NULL;
    }
    if (!want_attrs) {
        return data_ref;
    }

    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
        kCFAllocatorDefault,
        5,
        &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks
    );
    if (!dict) {
        if (data_ref) CFRelease(data_ref);
        return NULL;
    }
    if (item->sec_class[0] != '\0') {
        CFStringRef cls_cf = CFStringCreateWithCString(
            kCFAllocatorDefault,
            item->sec_class,
            kCFStringEncodingUTF8
        );
        if (cls_cf) {
            CFDictionarySetValue(dict, kSecClass, cls_cf);
            CFRelease(cls_cf);
        }
    }
    CFStringRef svc_cf = CFStringCreateWithCString(
        kCFAllocatorDefault,
        item->service,
        kCFStringEncodingUTF8
    );
    if (svc_cf) {
        CFDictionarySetValue(dict, kSecAttrService, svc_cf);
        CFRelease(svc_cf);
    }
    CFStringRef acct_cf = CFStringCreateWithCString(
        kCFAllocatorDefault,
        item->account,
        kCFStringEncodingUTF8
    );
    if (acct_cf) {
        CFDictionarySetValue(dict, kSecAttrAccount, acct_cf);
        CFRelease(acct_cf);
    }
    if (item->access_group[0] != '\0') {
        CFStringRef grp_cf = CFStringCreateWithCString(
            kCFAllocatorDefault,
            item->access_group,
            kCFStringEncodingUTF8
        );
        if (grp_cf) {
            CFDictionarySetValue(dict, kSecAttrAccessGroup, grp_cf);
            CFRelease(grp_cf);
        }
    }
    if (data_ref) {
        CFDictionarySetValue(dict, kSecValueData, data_ref);
        CFRelease(data_ref);
    }
    return dict;
}

static int xcloom_kc_parse_match_limit(
    CFDictionaryRef query,
    size_t *out_max_matches,
    int *out_return_array
) {
    *out_max_matches = 1;
    *out_return_array = 0;
    const void *limit_val = CFDictionaryGetValue(query, kSecMatchLimit);
    if (!limit_val) {
        return 1;
    }
    if (CFEqual(limit_val, kSecMatchLimitOne)) {
        *out_max_matches = 1;
        *out_return_array = 0;
        return 1;
    }
    if (CFEqual(limit_val, kSecMatchLimitAll)) {
        *out_max_matches = SIZE_MAX;
        *out_return_array = 1;
        return 1;
    }
    if (CFGetTypeID(limit_val) == CFNumberGetTypeID()) {
        SInt64 n = 0;
        if (!CFNumberGetValue((CFNumberRef)limit_val, kCFNumberSInt64Type, &n) || n <= 0) {
            return 0;
        }
        *out_max_matches = (size_t)n;
        *out_return_array = (n > 1) ? 1 : 0;
        return 1;
    }
    return 0;
}

static OSStatus xcloom_interposed_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    const char *shadow_path = xcloom_getenv_nonempty("XCLOOM_KEYCHAIN_SHADOW_PATH");
    if (shadow_path == NULL) {
        return SecItemCopyMatching(query, result);
    }
    if (query == NULL) {
        return errSecParam;
    }
    /* Return errSecParam for unsupported ref queries instead of wrong CF types. */
    if (xcloom_cfdict_read_bool(query, kSecReturnRef) ||
        xcloom_cfdict_read_bool(query, kSecReturnPersistentRef)) {
        return errSecParam;
    }

    size_t max_matches = 1;
    int return_array = 0;
    if (!xcloom_kc_parse_match_limit(query, &max_matches, &return_array)) {
        return errSecParam;
    }

    char class_buf[64];
    char service_buf[512];
    char account_buf[512];
    char group_buf[512];
    int has_class = xcloom_cfdict_read_utf8(query, kSecClass, class_buf, sizeof(class_buf));
    int has_service = xcloom_kc_read_service(query, service_buf, sizeof(service_buf));
    int has_account = xcloom_cfdict_read_utf8(query, kSecAttrAccount, account_buf, sizeof(account_buf));
    int has_group = xcloom_cfdict_read_utf8(query, kSecAttrAccessGroup, group_buf, sizeof(group_buf));

    int want_attrs = xcloom_cfdict_read_bool(query, kSecReturnAttributes);
    int want_data = xcloom_cfdict_read_bool(query, kSecReturnData);

    pthread_mutex_lock(&g_kc_lock);
    xcloom_kc_ensure_seeded_locked(shadow_path);

    /* Never fall back to host Keychain when XCLOOM_KEYCHAIN_SHADOW_PATH is active! */
    if (!return_array) {
        const XCLoomShadowKeychainItem *matched = NULL;
        for (size_t i = 0; i < g_kc_len; i++) {
            if (!xcloom_kc_item_matches(
                    &g_kc_items[i],
                    has_class,
                    class_buf,
                    has_service,
                    service_buf,
                    has_account,
                    account_buf,
                    has_group,
                    group_buf
                )) {
                continue;
            }
            if (!matched) {
                matched = &g_kc_items[i];
            }
            if (has_group || g_kc_items[i].access_group[0] == '\0') {
                matched = &g_kc_items[i];
                break;
            }
        }
        if (!matched) {
            pthread_mutex_unlock(&g_kc_lock);
            return errSecItemNotFound;
        }
        if (result != NULL) {
            *result = xcloom_kc_build_result_item(matched, want_attrs, want_data);
        }
        pthread_mutex_unlock(&g_kc_lock);
        return errSecSuccess;
    }

    CFMutableArrayRef arr = NULL;
    if (result != NULL && (want_attrs || want_data)) {
        arr = CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);
        if (!arr) {
            pthread_mutex_unlock(&g_kc_lock);
            return errSecAllocate;
        }
    }

    size_t matched_count = 0;
    for (size_t i = 0; i < g_kc_len && matched_count < max_matches; i++) {
        if (!xcloom_kc_item_matches(
                &g_kc_items[i],
                has_class,
                class_buf,
                has_service,
                service_buf,
                has_account,
                account_buf,
                has_group,
                group_buf
            )) {
            continue;
        }
        matched_count++;
        if (arr != NULL) {
            CFTypeRef item_ref = xcloom_kc_build_result_item(&g_kc_items[i], want_attrs, want_data);
            if (item_ref != NULL) {
                CFArrayAppendValue(arr, item_ref);
                CFRelease(item_ref);
            }
        }
    }
    pthread_mutex_unlock(&g_kc_lock);

    if (matched_count == 0) {
        if (arr) CFRelease(arr);
        return errSecItemNotFound;
    }
    if (result != NULL) {
        *result = arr;
    } else if (arr) {
        CFRelease(arr);
    }
    return errSecSuccess;
}

static OSStatus xcloom_interposed_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
    const char *shadow_path = xcloom_getenv_nonempty("XCLOOM_KEYCHAIN_SHADOW_PATH");
    if (shadow_path == NULL) {
        return SecItemAdd(attributes, result);
    }
    if (attributes == NULL) {
        return errSecParam;
    }
    if (result != NULL &&
        (xcloom_cfdict_read_bool(attributes, kSecReturnRef) ||
         xcloom_cfdict_read_bool(attributes, kSecReturnPersistentRef))) {
        return errSecParam;
    }

    char class_buf[64];
    char service_buf[512] = {0};
    char account_buf[512] = {0};
    char group_buf[512] = {0};
    if (!xcloom_cfdict_read_utf8(attributes, kSecClass, class_buf, sizeof(class_buf))) {
        xcloom_kc_default_class(class_buf);
    }
    (void)xcloom_kc_read_service(attributes, service_buf, sizeof(service_buf));
    (void)xcloom_cfdict_read_utf8(attributes, kSecAttrAccount, account_buf, sizeof(account_buf));
    (void)xcloom_cfdict_read_utf8(attributes, kSecAttrAccessGroup, group_buf, sizeof(group_buf));

    uint8_t *val_bytes = NULL;
    size_t val_len = 0;
    int data_rc = xcloom_cfdict_read_data(attributes, kSecValueData, &val_bytes, &val_len);
    if (data_rc < 0) {
        return errSecAllocate;
    }

    int want_attrs = xcloom_cfdict_read_bool(attributes, kSecReturnAttributes);
    int want_data = xcloom_cfdict_read_bool(attributes, kSecReturnData);

    pthread_mutex_lock(&g_kc_lock);
    xcloom_kc_ensure_seeded_locked(shadow_path);

    for (size_t i = 0; i < g_kc_len; i++) {
        if (xcloom_kc_item_matches(
                &g_kc_items[i],
                1,
                class_buf,
                1,
                service_buf,
                1,
                account_buf,
                1,
                group_buf
            )) {
            pthread_mutex_unlock(&g_kc_lock);
            free(val_bytes);
            return errSecDuplicateItem;
        }
    }

    if (!xcloom_kc_append_locked(class_buf, service_buf, account_buf, group_buf, val_bytes, val_len)) {
        pthread_mutex_unlock(&g_kc_lock);
        free(val_bytes);
        return errSecAllocate;
    }
    free(val_bytes);

    if (result != NULL) {
        *result = xcloom_kc_build_result_item(&g_kc_items[g_kc_len - 1], want_attrs, want_data);
    }
    pthread_mutex_unlock(&g_kc_lock);
    return errSecSuccess;
}

static OSStatus xcloom_interposed_SecItemUpdate(
    CFDictionaryRef query,
    CFDictionaryRef attributesToUpdate
) {
    const char *shadow_path = xcloom_getenv_nonempty("XCLOOM_KEYCHAIN_SHADOW_PATH");
    if (shadow_path == NULL) {
        return SecItemUpdate(query, attributesToUpdate);
    }
    if (query == NULL || attributesToUpdate == NULL) {
        return errSecParam;
    }

    char q_class[64];
    char q_service[512];
    char q_account[512];
    char q_group[512];
    int has_class = xcloom_cfdict_read_utf8(query, kSecClass, q_class, sizeof(q_class));
    int has_service = xcloom_kc_read_service(query, q_service, sizeof(q_service));
    int has_account = xcloom_cfdict_read_utf8(query, kSecAttrAccount, q_account, sizeof(q_account));
    int has_group = xcloom_cfdict_read_utf8(query, kSecAttrAccessGroup, q_group, sizeof(q_group));

    char upd_service[512];
    char upd_account[512];
    char upd_group[512];
    int has_upd_service = xcloom_kc_read_service(attributesToUpdate, upd_service, sizeof(upd_service));
    int has_upd_account = xcloom_cfdict_read_utf8(attributesToUpdate, kSecAttrAccount, upd_account, sizeof(upd_account));
    int has_upd_group = xcloom_cfdict_read_utf8(attributesToUpdate, kSecAttrAccessGroup, upd_group, sizeof(upd_group));

    uint8_t *upd_bytes = NULL;
    size_t upd_len = 0;
    int has_upd_data = xcloom_cfdict_read_data(attributesToUpdate, kSecValueData, &upd_bytes, &upd_len);
    if (has_upd_data < 0) {
        return errSecAllocate;
    }

    pthread_mutex_lock(&g_kc_lock);
    xcloom_kc_ensure_seeded_locked(shadow_path);

    size_t updated = 0;
    for (size_t i = 0; i < g_kc_len; i++) {
        if (!xcloom_kc_item_matches(
                &g_kc_items[i],
                has_class,
                q_class,
                has_service,
                q_service,
                has_account,
                q_account,
                has_group,
                q_group
            )) {
            continue;
        }
        const char *next_svc = has_upd_service ? upd_service : g_kc_items[i].service;
        const char *next_acct = has_upd_account ? upd_account : g_kc_items[i].account;
        const char *next_grp = has_upd_group ? upd_group : g_kc_items[i].access_group;
        if (has_upd_service || has_upd_account || has_upd_group) {
            for (size_t j = 0; j < g_kc_len; j++) {
                if (j == i) continue;
                if (xcloom_kc_item_matches(
                        &g_kc_items[j],
                        1,
                        g_kc_items[i].sec_class,
                        1,
                        next_svc,
                        1,
                        next_acct,
                        1,
                        next_grp
                    )) {
                    pthread_mutex_unlock(&g_kc_lock);
                    free(upd_bytes);
                    return errSecDuplicateItem;
                }
            }
        }
        if (has_upd_data > 0) {
            uint8_t *dup = NULL;
            if (upd_len > 0) {
                dup = (uint8_t *)malloc(upd_len);
                if (!dup) {
                    pthread_mutex_unlock(&g_kc_lock);
                    free(upd_bytes);
                    return errSecAllocate;
                }
                memcpy(dup, upd_bytes, upd_len);
            }
            free(g_kc_items[i].data);
            g_kc_items[i].data = dup;
            g_kc_items[i].data_len = upd_len;
        }
        if (has_upd_service) {
            snprintf(g_kc_items[i].service, sizeof(g_kc_items[i].service), "%s", upd_service);
        }
        if (has_upd_account) {
            snprintf(g_kc_items[i].account, sizeof(g_kc_items[i].account), "%s", upd_account);
        }
        if (has_upd_group) {
            snprintf(g_kc_items[i].access_group, sizeof(g_kc_items[i].access_group), "%s", upd_group);
        }
        updated++;
    }
    pthread_mutex_unlock(&g_kc_lock);
    free(upd_bytes);

    return (updated > 0) ? errSecSuccess : errSecItemNotFound;
}

static OSStatus xcloom_interposed_SecItemDelete(CFDictionaryRef query) {
    const char *shadow_path = xcloom_getenv_nonempty("XCLOOM_KEYCHAIN_SHADOW_PATH");
    if (shadow_path == NULL) {
        return SecItemDelete(query);
    }
    if (query == NULL) {
        return errSecParam;
    }

    char q_class[64];
    char q_service[512];
    char q_account[512];
    char q_group[512];
    int has_class = xcloom_cfdict_read_utf8(query, kSecClass, q_class, sizeof(q_class));
    int has_service = xcloom_kc_read_service(query, q_service, sizeof(q_service));
    int has_account = xcloom_cfdict_read_utf8(query, kSecAttrAccount, q_account, sizeof(q_account));
    int has_group = xcloom_cfdict_read_utf8(query, kSecAttrAccessGroup, q_group, sizeof(q_group));

    pthread_mutex_lock(&g_kc_lock);
    xcloom_kc_ensure_seeded_locked(shadow_path);

    size_t deleted = 0;
    for (size_t i = 0; i < g_kc_len; i++) {
        if (!xcloom_kc_item_matches(
                &g_kc_items[i],
                has_class,
                q_class,
                has_service,
                q_service,
                has_account,
                q_account,
                has_group,
                q_group
            )) {
            continue;
        }
        free(g_kc_items[i].data);
        g_kc_items[i].data = NULL;
        g_kc_items[i].data_len = 0;
        g_kc_items[i].in_use = 0;
        deleted++;
    }
    pthread_mutex_unlock(&g_kc_lock);
    return (deleted > 0) ? errSecSuccess : errSecItemNotFound;
}

#define XCLOOM_DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static const struct { \
        const void *replacement; \
        const void *replacee; \
    } _xcloom_interpose_##_replacee \
    __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(uintptr_t)&_replacement, \
        (const void *)(uintptr_t)&_replacee \
    };

XCLOOM_DYLD_INTERPOSE(xcloom_interposed_gettimeofday, gettimeofday)
XCLOOM_DYLD_INTERPOSE(xcloom_interposed_clock_gettime, clock_gettime)
XCLOOM_DYLD_INTERPOSE(xcloom_interposed_SecItemCopyMatching, SecItemCopyMatching)
XCLOOM_DYLD_INTERPOSE(xcloom_interposed_SecItemAdd, SecItemAdd)
XCLOOM_DYLD_INTERPOSE(xcloom_interposed_SecItemUpdate, SecItemUpdate)
XCLOOM_DYLD_INTERPOSE(xcloom_interposed_SecItemDelete, SecItemDelete)

/* =========================================================================
 * NSURLProtocol Loopback Redirect: redirects outgoing URLSession HTTP(S)
 * traffic onto local XCLOOM_REPRO_BASE_URL / XCLOOM_REPRO_MOCK_URL.
 * ========================================================================= */

typedef id (*xcloom_repro_msg_id_fn)(id, SEL);
typedef id (*xcloom_repro_msg_str_fn)(id, SEL, const char *);
typedef id (*xcloom_repro_msg_id_arg_fn)(id, SEL, id);
typedef void (*xcloom_repro_msg_void_id_fn)(id, SEL, id);
typedef void (*xcloom_repro_msg_void_fn)(id, SEL);
typedef void (*xcloom_repro_msg_set_prop_fn)(id, SEL, id, id, id);
typedef id (*xcloom_repro_msg_get_prop_fn)(id, SEL, id, id);
typedef void (*xcloom_repro_msg_did_recv_resp_fn)(id, SEL, id, id, uintptr_t);
typedef void (*xcloom_repro_msg_did_load_data_fn)(id, SEL, id, id);
typedef void (*xcloom_repro_msg_did_finish_fn)(id, SEL, id);
typedef void (*xcloom_repro_msg_did_fail_fn)(id, SEL, id, id);
typedef id (*xcloom_repro_msg_session_cfg_del_q_fn)(id, SEL, id, id, id);
typedef const char *(*xcloom_repro_msg_cstr_fn)(id, SEL);
typedef BOOL (*xcloom_repro_msg_bool_id_fn)(id, SEL, id);
typedef void (*xcloom_repro_msg_set_hdr_fn)(id, SEL, id, id);

static pthread_once_t g_repro_proto_once = PTHREAD_ONCE_INIT;
static const void *k_repro_assoc_task_key = &k_repro_assoc_task_key;
static const void *k_repro_assoc_proto_key = &k_repro_assoc_proto_key;
static const void *k_repro_assoc_sent_resp_key = &k_repro_assoc_sent_resp_key;
static IMP g_repro_orig_default_cfg_imp = NULL;
static IMP g_repro_orig_ephemeral_cfg_imp = NULL;

static id xcloom_repro_nsstr(const char *s) {
    if (!s) return (id)NULL;
    Class cls = objc_getClass("NSString");
    if (!cls) return (id)NULL;
    return ((xcloom_repro_msg_str_fn)objc_msgSend)((id)cls, sel_registerName("stringWithUTF8String:"), s);
}

static const char *xcloom_repro_cstr(id str_obj) {
    if (!str_obj) return NULL;
    return ((xcloom_repro_msg_cstr_fn)objc_msgSend)(str_obj, sel_registerName("UTF8String"));
}

static void xcloom_repro_active_base_url(char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap == 0) return;
    out_buf[0] = '\0';
    const char *raw = xcloom_getenv_nonempty("XCLOOM_REPRO_BASE_URL");
    if (!raw) {
        raw = xcloom_getenv_nonempty("XCLOOM_REPRO_MOCK_URL");
    }
    if (!raw) {
        raw = xcloom_getenv_nonempty("XCLOOM_REPLAY_URL");
    }
    if (!raw) return;
    snprintf(out_buf, out_cap, "%s", raw);
    size_t len = strlen(out_buf);
    while (len > 0 && out_buf[len - 1] == '/') {
        out_buf[--len] = '\0';
    }
}

static int xcloom_repro_extract_host_and_hostport(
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

static int xcloom_repro_host_matches_entry(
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

static int xcloom_repro_is_host_allowed_for_rewrite(const char *req_url, const char *base_url) {
    char req_host[256];
    char req_hostport[280];
    if (!xcloom_repro_extract_host_and_hostport(
            req_url,
            req_host,
            sizeof(req_host),
            req_hostport,
            sizeof(req_hostport)
        )) {
        return 0;
    }

    const char *allowlist = xcloom_getenv_nonempty("XCLOOM_API_REWRITE_HOSTS");
    if (allowlist && allowlist[0] != '\0') {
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
                if (xcloom_repro_host_matches_entry(req_host, req_hostport, t_start, t_len)) {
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

    char base_host[256];
    char base_hostport[280];
    if (!xcloom_repro_extract_host_and_hostport(
            base_url,
            base_host,
            sizeof(base_host),
            base_hostport,
            sizeof(base_hostport)
        )) {
        return 0;
    }
    return strcmp(req_host, base_host) == 0;
}

static int xcloom_repro_split_url(
    const char *abs_url,
    char *origin_out,
    size_t origin_cap,
    const char **path_query_out
) {
    if (!abs_url || !origin_out || origin_cap == 0) return 0;
    const char *after_scheme = NULL;
    if (strncmp(abs_url, "https://", 8) == 0) {
        after_scheme = abs_url + 8;
    } else if (strncmp(abs_url, "http://", 7) == 0) {
        after_scheme = abs_url + 7;
    } else {
        return 0;
    }
    const char *slash = strchr(after_scheme, '/');
    size_t origin_len = slash ? (size_t)(slash - abs_url) : strlen(abs_url);
    if (origin_len == 0 || origin_len >= origin_cap) return 0;
    memcpy(origin_out, abs_url, origin_len);
    origin_out[origin_len] = '\0';
    if (path_query_out) {
        *path_query_out = slash ? slash : "/";
    }
    return 1;
}

static BOOL xcloom_repro_proto_can_init(id self, SEL _cmd, id request) {
    (void)self;
    (void)_cmd;
    if (!request) return (BOOL)0;

    char base_url[1024];
    xcloom_repro_active_base_url(base_url, sizeof(base_url));
    if (base_url[0] == '\0') return (BOOL)0;

    Class proto_cls = objc_getClass("NSURLProtocol");
    id marker_key = xcloom_repro_nsstr("XCLoomReproRedirected");
    if (!proto_cls || !marker_key) return (BOOL)0;
    id existing = ((xcloom_repro_msg_get_prop_fn)objc_msgSend)(
        (id)proto_cls,
        sel_registerName("propertyForKey:inRequest:"),
        marker_key,
        request
    );
    if (existing) return (BOOL)0;

    id url = ((xcloom_repro_msg_id_fn)objc_msgSend)(request, sel_registerName("URL"));
    if (!url) return (BOOL)0;
    const char *abs_str = xcloom_repro_cstr(
        ((xcloom_repro_msg_id_fn)objc_msgSend)(url, sel_registerName("absoluteString"))
    );
    if (!abs_str) return (BOOL)0;

    char origin[512];
    const char *pq = NULL;
    if (!xcloom_repro_split_url(abs_str, origin, sizeof(origin), &pq)) {
        return (BOOL)0;
    }

    size_t blen = strlen(base_url);
    if (strncmp(abs_str, base_url, blen) == 0 &&
        (abs_str[blen] == '\0' || abs_str[blen] == '/' || abs_str[blen] == '?')) {
        return (BOOL)0;
    }
    if (!xcloom_repro_is_host_allowed_for_rewrite(abs_str, base_url)) {
        return (BOOL)0;
    }
    return (BOOL)1;
}

static id xcloom_repro_proto_canonical(id self, SEL _cmd, id request) {
    (void)self;
    (void)_cmd;
    return request;
}

static void xcloom_repro_emit_response_once(id del_self, id proto, id task) {
    if (!del_self || !proto || !task) return;
    if (objc_getAssociatedObject(del_self, k_repro_assoc_sent_resp_key)) return;
    id resp = ((xcloom_repro_msg_id_fn)objc_msgSend)(task, sel_registerName("response"));
    if (!resp) return;
    id yes_str = xcloom_repro_nsstr("1");
    objc_setAssociatedObject(
        del_self,
        k_repro_assoc_sent_resp_key,
        yes_str,
        OBJC_ASSOCIATION_RETAIN_NONATOMIC
    );
    id client = ((xcloom_repro_msg_id_fn)objc_msgSend)(proto, sel_registerName("client"));
    if (client) {
        ((xcloom_repro_msg_did_recv_resp_fn)objc_msgSend)(
            client,
            sel_registerName("URLProtocol:didReceiveResponse:cacheStoragePolicy:"),
            proto,
            resp,
            (uintptr_t)2
        );
    }
}

static void xcloom_repro_del_did_receive_data(id self, SEL _cmd, id session, id data_task, id data) {
    (void)_cmd;
    (void)session;
    id proto = objc_getAssociatedObject(self, k_repro_assoc_proto_key);
    if (!proto) return;
    xcloom_repro_emit_response_once(self, proto, data_task);
    id client = ((xcloom_repro_msg_id_fn)objc_msgSend)(proto, sel_registerName("client"));
    if (client && data) {
        ((xcloom_repro_msg_did_load_data_fn)objc_msgSend)(
            client,
            sel_registerName("URLProtocol:didLoadData:"),
            proto,
            data
        );
    }
}

static void xcloom_repro_del_did_complete(id self, SEL _cmd, id session, id task, id error) {
    (void)_cmd;
    (void)session;
    id proto = objc_getAssociatedObject(self, k_repro_assoc_proto_key);
    if (proto) {
        id client = ((xcloom_repro_msg_id_fn)objc_msgSend)(proto, sel_registerName("client"));
        if (client) {
            if (error) {
                ((xcloom_repro_msg_did_fail_fn)objc_msgSend)(
                    client,
                    sel_registerName("URLProtocol:didFailWithError:"),
                    proto,
                    error
                );
            } else {
                xcloom_repro_emit_response_once(self, proto, task);
                ((xcloom_repro_msg_did_finish_fn)objc_msgSend)(
                    client,
                    sel_registerName("URLProtocolDidFinishLoading:"),
                    proto
                );
            }
        }
    }
    ((xcloom_repro_msg_void_fn)objc_msgSend)(session, sel_registerName("finishTasksAndInvalidate"));
}

static void xcloom_repro_proto_start_loading(id self, SEL _cmd) {
    (void)_cmd;
    id req = ((xcloom_repro_msg_id_fn)objc_msgSend)(self, sel_registerName("request"));
    if (!req) return;
    id mutable_req = ((xcloom_repro_msg_id_fn)objc_msgSend)(req, sel_registerName("mutableCopy"));
    if (!mutable_req) return;

    Class proto_cls = objc_getClass("NSURLProtocol");
    id marker_key = xcloom_repro_nsstr("XCLoomReproRedirected");
    id marker_val = xcloom_repro_nsstr("1");
    if (proto_cls && marker_key && marker_val) {
        ((xcloom_repro_msg_set_prop_fn)objc_msgSend)(
            (id)proto_cls,
            sel_registerName("setProperty:forKey:inRequest:"),
            marker_val,
            marker_key,
            mutable_req
        );
    }

    char base_url[1024];
    xcloom_repro_active_base_url(base_url, sizeof(base_url));
    id orig_url = ((xcloom_repro_msg_id_fn)objc_msgSend)(req, sel_registerName("URL"));
    const char *orig_abs = orig_url
        ? xcloom_repro_cstr(((xcloom_repro_msg_id_fn)objc_msgSend)(orig_url, sel_registerName("absoluteString")))
        : NULL;

    char orig_origin[512];
    const char *pq = "/";
    if (base_url[0] != '\0' && orig_abs &&
        xcloom_repro_split_url(orig_abs, orig_origin, sizeof(orig_origin), &pq)) {
        char redirected_url[4096];
        snprintf(redirected_url, sizeof(redirected_url), "%s%s", base_url, pq);
        Class nsurl_cls = objc_getClass("NSURL");
        id new_url_str = xcloom_repro_nsstr(redirected_url);
        if (nsurl_cls && new_url_str) {
            id new_url = ((xcloom_repro_msg_id_arg_fn)objc_msgSend)(
                (id)nsurl_cls,
                sel_registerName("URLWithString:"),
                new_url_str
            );
            if (new_url) {
                ((xcloom_repro_msg_void_id_fn)objc_msgSend)(mutable_req, sel_registerName("setURL:"), new_url);
                id hdr_k = xcloom_repro_nsstr("X-XCLoom-Repro-Original-Origin");
                id hdr_v = xcloom_repro_nsstr(orig_origin);
                if (hdr_k && hdr_v) {
                    ((xcloom_repro_msg_set_hdr_fn)objc_msgSend)(
                        mutable_req,
                        sel_registerName("setValue:forHTTPHeaderField:"),
                        hdr_v,
                        hdr_k
                    );
                }
            }
        }
    }

    Class cfg_cls = objc_getClass("NSURLSessionConfiguration");
    Class sess_cls = objc_getClass("NSURLSession");
    Class del_cls = objc_getClass("XCLoomReproForwardDelegate");
    if (!cfg_cls || !sess_cls || !del_cls) return;

    id cfg = g_repro_orig_ephemeral_cfg_imp
        ? ((xcloom_repro_msg_id_fn)g_repro_orig_ephemeral_cfg_imp)(
              (id)cfg_cls,
              sel_registerName("ephemeralSessionConfiguration")
          )
        : ((xcloom_repro_msg_id_fn)objc_msgSend)(
              (id)cfg_cls,
              sel_registerName("ephemeralSessionConfiguration")
          );
    if (!cfg) return;

    id del_alloc = ((xcloom_repro_msg_id_fn)objc_msgSend)((id)del_cls, sel_registerName("alloc"));
    id del_obj = ((xcloom_repro_msg_id_fn)objc_msgSend)(del_alloc, sel_registerName("init"));
    objc_setAssociatedObject(del_obj, k_repro_assoc_proto_key, self, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

    id session = ((xcloom_repro_msg_session_cfg_del_q_fn)objc_msgSend)(
        (id)sess_cls,
        sel_registerName("sessionWithConfiguration:delegate:delegateQueue:"),
        cfg,
        del_obj,
        (id)NULL
    );
    if (!session) return;

    id task = ((xcloom_repro_msg_id_arg_fn)objc_msgSend)(
        session,
        sel_registerName("dataTaskWithRequest:"),
        mutable_req
    );
    if (task) {
        objc_setAssociatedObject(self, k_repro_assoc_task_key, task, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        ((xcloom_repro_msg_void_fn)objc_msgSend)(task, sel_registerName("resume"));
    }
}

static void xcloom_repro_proto_stop_loading(id self, SEL _cmd) {
    (void)_cmd;
    id task = objc_getAssociatedObject(self, k_repro_assoc_task_key);
    if (task) {
        ((xcloom_repro_msg_void_fn)objc_msgSend)(task, sel_registerName("cancel"));
        objc_setAssociatedObject(self, k_repro_assoc_task_key, (id)NULL, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    }
}

static void xcloom_repro_prepend_proto_to_cfg(id cfg) {
    if (!cfg) return;
    Class proto_cls = objc_getClass("XCLoomReproLoopbackProtocol");
    Class arr_cls = objc_getClass("NSMutableArray");
    if (!proto_cls || !arr_cls) return;
    id existing = ((xcloom_repro_msg_id_fn)objc_msgSend)(cfg, sel_registerName("protocolClasses"));
    id mutable_arr = ((xcloom_repro_msg_id_fn)objc_msgSend)((id)arr_cls, sel_registerName("array"));
    if (!mutable_arr) return;
    ((xcloom_repro_msg_void_id_fn)objc_msgSend)(mutable_arr, sel_registerName("addObject:"), (id)proto_cls);
    if (existing) {
        ((xcloom_repro_msg_void_id_fn)objc_msgSend)(mutable_arr, sel_registerName("addObjectsFromArray:"), existing);
    }
    ((xcloom_repro_msg_void_id_fn)objc_msgSend)(cfg, sel_registerName("setProtocolClasses:"), mutable_arr);
}

static id xcloom_repro_swizzled_default_cfg(id self, SEL _cmd) {
    id cfg = g_repro_orig_default_cfg_imp
        ? ((xcloom_repro_msg_id_fn)g_repro_orig_default_cfg_imp)(self, _cmd)
        : (id)NULL;
    xcloom_repro_prepend_proto_to_cfg(cfg);
    return cfg;
}

static id xcloom_repro_swizzled_ephemeral_cfg(id self, SEL _cmd) {
    id cfg = g_repro_orig_ephemeral_cfg_imp
        ? ((xcloom_repro_msg_id_fn)g_repro_orig_ephemeral_cfg_imp)(self, _cmd)
        : (id)NULL;
    xcloom_repro_prepend_proto_to_cfg(cfg);
    return cfg;
}

static void xcloom_repro_register_loopback_protocol_once(void) {
    Class ns_obj_cls = objc_getClass("NSObject");
    Class ns_proto_cls = objc_getClass("NSURLProtocol");
    if (!ns_obj_cls || !ns_proto_cls) return;

    if (!objc_getClass("XCLoomReproForwardDelegate")) {
        Class del_cls = objc_allocateClassPair(ns_obj_cls, "XCLoomReproForwardDelegate", 0);
        if (del_cls) {
            class_addMethod(
                del_cls,
                sel_registerName("URLSession:dataTask:didReceiveData:"),
                (IMP)(void (*)(void))xcloom_repro_del_did_receive_data,
                "v@:@@@"
            );
            class_addMethod(
                del_cls,
                sel_registerName("URLSession:task:didCompleteWithError:"),
                (IMP)(void (*)(void))xcloom_repro_del_did_complete,
                "v@:@@@"
            );
            objc_registerClassPair(del_cls);
        }
    }

    Class loop_cls = objc_getClass("XCLoomReproLoopbackProtocol");
    if (!loop_cls) {
        loop_cls = objc_allocateClassPair(ns_proto_cls, "XCLoomReproLoopbackProtocol", 0);
        if (loop_cls) {
            Class loop_meta = object_getClass((id)loop_cls);
            class_addMethod(
                loop_meta,
                sel_registerName("canInitWithRequest:"),
                (IMP)(void (*)(void))xcloom_repro_proto_can_init,
                "c@:@"
            );
            class_addMethod(
                loop_meta,
                sel_registerName("canonicalRequestForRequest:"),
                (IMP)(void (*)(void))xcloom_repro_proto_canonical,
                "@@:@"
            );
            class_addMethod(
                loop_cls,
                sel_registerName("startLoading"),
                (IMP)(void (*)(void))xcloom_repro_proto_start_loading,
                "v@:"
            );
            class_addMethod(
                loop_cls,
                sel_registerName("stopLoading"),
                (IMP)(void (*)(void))xcloom_repro_proto_stop_loading,
                "v@:"
            );
            objc_registerClassPair(loop_cls);
        }
    }

    if (loop_cls) {
        ((xcloom_repro_msg_bool_id_fn)objc_msgSend)(
            (id)ns_proto_cls,
            sel_registerName("registerClass:"),
            (id)loop_cls
        );

        Class cfg_cls = objc_getClass("NSURLSessionConfiguration");
        if (cfg_cls) {
            Method m_def = class_getClassMethod(cfg_cls, sel_registerName("defaultSessionConfiguration"));
            if (m_def && !g_repro_orig_default_cfg_imp) {
                g_repro_orig_default_cfg_imp = method_setImplementation(
                    m_def,
                    (IMP)(void (*)(void))xcloom_repro_swizzled_default_cfg
                );
            }
            Method m_eph = class_getClassMethod(cfg_cls, sel_registerName("ephemeralSessionConfiguration"));
            if (m_eph && !g_repro_orig_ephemeral_cfg_imp) {
                g_repro_orig_ephemeral_cfg_imp = method_setImplementation(
                    m_eph,
                    (IMP)(void (*)(void))xcloom_repro_swizzled_ephemeral_cfg
                );
            }
        }
    }
}
#endif

static void xcloom_write_json_escaped(FILE *fp, const char *s) {
    fputc('"', fp);
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
            unsigned char ch = *p;
            if (ch == '"') {
                fputs("\\\"", fp);
            } else if (ch == '\\') {
                fputs("\\\\", fp);
            } else if (ch == '\n') {
                fputs("\\n", fp);
            } else if (ch == '\r') {
                fputs("\\r", fp);
            } else if (ch == '\t') {
                fputs("\\t", fp);
            } else if (ch < 0x20) {
                fprintf(fp, "\\u%04x", (unsigned int)ch);
            } else {
                fputc((int)ch, fp);
            }
        }
    }
    fputc('"', fp);
}

typedef struct {
    int configured;
    int exists;
    int readable;
    int header_valid;
    int64_t bytes;
} xcloom_file_probe_t;

static void xcloom_probe_file(const char *path, int check_sqlite_header, xcloom_file_probe_t *out) {
    memset(out, 0, sizeof(*out));
    if (path == NULL || path[0] == '\0') {
        return;
    }
    out->configured = 1;
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        out->exists = 1;
        out->bytes = (int64_t)st.st_size;
        unsigned char hdr[16];
        memset(hdr, 0, sizeof(hdr));
        ssize_t n = read(fd, hdr, sizeof(hdr));
        if (n >= 0) {
            out->readable = 1;
            if (check_sqlite_header) {
                static const unsigned char k_sqlite_magic[16] = "SQLite format 3";
                if (n == 16 && memcmp(hdr, k_sqlite_magic, 16) == 0) {
                    out->header_valid = 1;
                }
            } else {
                if ((n >= 5 && memcmp(hdr, "<?xml", 5) == 0) ||
                    (n >= 8 && memcmp(hdr, "bplist00", 8) == 0) ||
                    (n >= 1 && hdr[0] == '{')) {
                    out->header_valid = 1;
                }
            }
        }
    }
    close(fd);
}

typedef struct {
    int configured;
    int port;
    int status;
    int64_t body_bytes;
    int ok;
} xcloom_http_probe_t;

static void xcloom_probe_loopback_http(
    const char *base_url,
    const char *probe_path,
    xcloom_http_probe_t *out
) {
    memset(out, 0, sizeof(*out));
    if (base_url == NULL || base_url[0] == '\0' ||
        probe_path == NULL || probe_path[0] != '/') {
        return;
    }
    static const char k_prefix[] = "http://127.0.0.1:";
    size_t prefix_len = sizeof(k_prefix) - 1;
    if (strncmp(base_url, k_prefix, prefix_len) != 0) {
        return;
    }
    for (const char *p = probe_path; *p != '\0'; ++p) {
        if (*p == '\r' || *p == '\n' || *p == ' ') {
            return;
        }
    }
    errno = 0;
    char *endptr = NULL;
    long port_val = strtol(base_url + prefix_len, &endptr, 10);
    if (errno != 0 || endptr == base_url + prefix_len ||
        (*endptr != '\0' && *endptr != '/') ||
        port_val <= 0 || port_val > 65535) {
        return;
    }
    out->configured = 1;
    out->port = (int)port_val;

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        return;
    }
    struct timeval tv_to;
    tv_to.tv_sec = 2;
    tv_to.tv_usec = 0;
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv_to, sizeof(tv_to));
    (void)setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv_to, sizeof(tv_to));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port_val);
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        close(sock);
        return;
    }
    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(sock);
        return;
    }

    char req_buf[1024];
    int req_len = snprintf(
        req_buf,
        sizeof(req_buf),
        "GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\nUser-Agent: XCLoomReproShim/1\r\nX-XCLoom-Shim-Probe: 1\r\n\r\n",
        probe_path,
        (int)port_val
    );
    if (req_len <= 0 || (size_t)req_len >= sizeof(req_buf)) {
        close(sock);
        return;
    }
    size_t sent = 0;
    while (sent < (size_t)req_len) {
        ssize_t n = send(sock, req_buf + sent, (size_t)req_len - sent, 0);
        if (n <= 0) {
            close(sock);
            return;
        }
        sent += (size_t)n;
    }

    char resp_buf[16384];
    size_t total = 0;
    while (total + 1 < sizeof(resp_buf)) {
        ssize_t n = recv(sock, resp_buf + total, sizeof(resp_buf) - 1 - total, 0);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
    }
    close(sock);
    resp_buf[total] = '\0';

    int http_status = 0;
    if (sscanf(resp_buf, "HTTP/%*d.%*d %d", &http_status) == 1) {
        out->status = http_status;
    }
    const char *body_sep = strstr(resp_buf, "\r\n\r\n");
    if (body_sep != NULL) {
        size_t header_bytes = (size_t)((body_sep + 4) - resp_buf);
        if (total >= header_bytes) {
            out->body_bytes = (int64_t)(total - header_bytes);
        }
    }
    if (out->status >= 200 && out->status < 400) {
        out->ok = 1;
    }
}

__attribute__((constructor))
static void xcloom_repro_shim_constructor(void) {
    pthread_once(&g_xcloom_clock_once, xcloom_init_virtual_clock);

    const char *replay_url = xcloom_getenv_nonempty("XCLOOM_REPRO_MOCK_URL");
    if (replay_url == NULL) {
        replay_url = xcloom_getenv_nonempty("XCLOOM_REPRO_BASE_URL");
    }
    if (replay_url == NULL) {
        replay_url = xcloom_getenv_nonempty("XCLOOM_REPLAY_URL");
    }
#if defined(__APPLE__)
    if (replay_url != NULL) {
        pthread_once(&g_repro_proto_once, xcloom_repro_register_loopback_protocol_once);
    }
#endif

    const char *log_path = xcloom_getenv_nonempty("XCLOOM_REPRO_LOG");
    if (log_path == NULL) {
        return;
    }

    struct timeval tv;
    memset(&tv, 0, sizeof(tv));
    int gtod_rc = xcloom_interposed_gettimeofday(&tv, NULL);
    int64_t gtod_epoch_ms = (gtod_rc == 0)
        ? ((int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000L))
        : 0LL;

    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    int clk_rc = xcloom_interposed_clock_gettime(CLOCK_REALTIME, &ts);
    int64_t clk_epoch_ms = (clk_rc == 0)
        ? ((int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L))
        : 0LL;

    const char *defaults_path = xcloom_getenv_nonempty("XCLOOM_REPRO_CHECK_DEFAULTS");
    xcloom_file_probe_t defaults_probe;
    xcloom_probe_file(defaults_path, 0, &defaults_probe);

    const char *sqlite_path = xcloom_getenv_nonempty("XCLOOM_REPRO_CHECK_SQLITE");
    xcloom_file_probe_t sqlite_probe;
    xcloom_probe_file(sqlite_path, 1, &sqlite_probe);

    const char *probe_path = xcloom_getenv_nonempty("XCLOOM_REPRO_PROBE_PATH");
    const char *rewrite_hosts = xcloom_getenv_nonempty("XCLOOM_API_REWRITE_HOSTS");
    xcloom_http_probe_t http_probe;
    xcloom_probe_loopback_http(replay_url, probe_path, &http_probe);

    int fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return;
    }
    FILE *fp = fdopen(fd, "a");
    if (fp == NULL) {
        close(fd);
        return;
    }

    fprintf(fp, "{\"event\":\"repro_shim_init\",\"marker\":");
    xcloom_write_json_escaped(fp, k_xcloom_repro_shim_marker);
    fprintf(fp, ",\"api_rewrite_hosts\":");
    xcloom_write_json_escaped(fp, rewrite_hosts != NULL ? rewrite_hosts : "");
    fprintf(
        fp,
        ",\"pid\":%ld,\"clock_enabled\":%s,\"clock_frozen\":%s,"
        "\"configured_epoch_ms\":%lld,\"epoch_ms\":%lld,\"clock_gettime_epoch_ms\":%lld,"
        "\"user_defaults\":{\"configured\":%s,\"exists\":%s,\"readable\":%s,\"header_valid\":%s,\"bytes\":%lld},"
        "\"sqlite\":{\"configured\":%s,\"exists\":%s,\"readable\":%s,\"header_valid\":%s,\"bytes\":%lld},"
        "\"http_replay_probe\":{\"configured\":%s,\"port\":%d,\"path\":",
        (long)getpid(),
        g_xcloom_clock_enabled ? "true" : "false",
        g_xcloom_clock_frozen ? "true" : "false",
        (long long)g_xcloom_epoch_ms,
        (long long)gtod_epoch_ms,
        (long long)clk_epoch_ms,
        defaults_probe.configured ? "true" : "false",
        defaults_probe.exists ? "true" : "false",
        defaults_probe.readable ? "true" : "false",
        defaults_probe.header_valid ? "true" : "false",
        (long long)defaults_probe.bytes,
        sqlite_probe.configured ? "true" : "false",
        sqlite_probe.exists ? "true" : "false",
        sqlite_probe.readable ? "true" : "false",
        sqlite_probe.header_valid ? "true" : "false",
        (long long)sqlite_probe.bytes,
        http_probe.configured ? "true" : "false",
        http_probe.port
    );
    xcloom_write_json_escaped(fp, probe_path != NULL ? probe_path : "");
    fprintf(
        fp,
        ",\"status\":%d,\"body_bytes\":%lld,\"ok\":%s}}\n",
        http_probe.status,
        (long long)http_probe.body_bytes,
        http_probe.ok ? "true" : "false"
    );
    fflush(fp);
    fclose(fp);
}
