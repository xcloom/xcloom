#include <fcntl.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define XCLOOM_SQLITE_MAX_ROW_EVENTS 2048
#define XCLOOM_SQLITE_MAX_QUERY_EVENTS 256
#define XCLOOM_SQLITE_TABLE_NAME_CAP 128
#define XCLOOM_SQLITE_VFS_NAME "xcloom_trace_vfs"
#define XCLOOM_SQLITE_MAX_PAGE_EVENTS 8192

typedef struct xcloom_sqlite_row_event {
    int64_t timestamp_ms;
    sqlite3_int64 rowid;
    char table_name[XCLOOM_SQLITE_TABLE_NAME_CAP];
} xcloom_sqlite_row_event;

typedef struct xcloom_sqlite_query_event {
    int64_t timestamp_ms;
    char *expanded_sql;
} xcloom_sqlite_query_event;

typedef struct xcloom_sqlite_trace_ctx {
    pthread_mutex_t lock;
    int64_t window_ms;
    xcloom_sqlite_row_event rows[XCLOOM_SQLITE_MAX_ROW_EVENTS];
    size_t row_head;
    size_t row_count;
    xcloom_sqlite_query_event queries[XCLOOM_SQLITE_MAX_QUERY_EVENTS];
    size_t query_head;
    size_t query_count;
    char touched_tables[64][XCLOOM_SQLITE_TABLE_NAME_CAP];
    size_t touched_table_count;
} xcloom_sqlite_trace_ctx;

static int64_t xcloom_sqlite_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return ((int64_t)ts.tv_sec * 1000LL) + ((int64_t)ts.tv_nsec / 1000000LL);
}

static void xcloom_sqlite_record_table_locked(
    xcloom_sqlite_trace_ctx *ctx,
    const char *table_name
) {
    if (ctx == NULL || table_name == NULL || table_name[0] == '\0') {
        return;
    }
    if (strncmp(table_name, "sqlite_", 7) == 0) {
        return;
    }
    for (size_t i = 0; i < ctx->touched_table_count; ++i) {
        if (strcmp(ctx->touched_tables[i], table_name) == 0) {
            return;
        }
    }
    if (ctx->touched_table_count < 64) {
        snprintf(
            ctx->touched_tables[ctx->touched_table_count],
            XCLOOM_SQLITE_TABLE_NAME_CAP,
            "%s",
            table_name
        );
        ctx->touched_table_count += 1;
    }
}

int xcloom_sqlite_trace_init(xcloom_sqlite_trace_ctx *ctx, int64_t window_ms) {
    if (ctx == NULL) {
        return -1;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->window_ms = window_ms > 0 ? window_ms : 15000;
    return pthread_mutex_init(&ctx->lock, NULL);
}

void xcloom_sqlite_trace_record_rowid(
    xcloom_sqlite_trace_ctx *ctx,
    const char *table_name,
    sqlite3_int64 rowid
) {
    if (ctx == NULL || table_name == NULL || table_name[0] == '\0') {
        return;
    }
    if (strncmp(table_name, "sqlite_", 7) == 0) {
        return;
    }
    if (pthread_mutex_lock(&ctx->lock) != 0) {
        return;
    }
    xcloom_sqlite_record_table_locked(ctx, table_name);
    size_t slot = (ctx->row_head + ctx->row_count) % XCLOOM_SQLITE_MAX_ROW_EVENTS;
    if (ctx->row_count == XCLOOM_SQLITE_MAX_ROW_EVENTS) {
        ctx->row_head = (ctx->row_head + 1) % XCLOOM_SQLITE_MAX_ROW_EVENTS;
    } else {
        ctx->row_count += 1;
    }
    ctx->rows[slot].timestamp_ms = xcloom_sqlite_now_ms();
    ctx->rows[slot].rowid = rowid;
    snprintf(
        ctx->rows[slot].table_name,
        XCLOOM_SQLITE_TABLE_NAME_CAP,
        "%s",
        table_name
    );
    pthread_mutex_unlock(&ctx->lock);
}

static int xcloom_sqlite_authorizer_cb(
    void *user_data,
    int action_code,
    const char *arg1,
    const char *arg2,
    const char *db_name,
    const char *trigger_name
) {
    (void)arg2;
    (void)db_name;
    (void)trigger_name;
    xcloom_sqlite_trace_ctx *ctx = (xcloom_sqlite_trace_ctx *)user_data;
    if (ctx != NULL && action_code == SQLITE_READ && arg1 != NULL) {
        if (pthread_mutex_lock(&ctx->lock) == 0) {
            xcloom_sqlite_record_table_locked(ctx, arg1);
            pthread_mutex_unlock(&ctx->lock);
        }
    }
    return SQLITE_OK;
}

static int xcloom_sqlite_trace_v2_cb(
    unsigned int mask,
    void *user_data,
    void *p,
    void *x
) {
    (void)x;
    xcloom_sqlite_trace_ctx *ctx = (xcloom_sqlite_trace_ctx *)user_data;
    if (ctx == NULL || (mask & SQLITE_TRACE_STMT) == 0 || p == NULL) {
        return 0;
    }
    sqlite3_stmt *stmt = (sqlite3_stmt *)p;
    char *expanded = sqlite3_expanded_sql(stmt);
    if (expanded == NULL) {
        return 0;
    }
    char *copy = strdup(expanded);
    sqlite3_free(expanded);
    if (copy == NULL) {
        return 0;
    }
    if (pthread_mutex_lock(&ctx->lock) != 0) {
        free(copy);
        return 0;
    }
    size_t slot = (ctx->query_head + ctx->query_count) % XCLOOM_SQLITE_MAX_QUERY_EVENTS;
    if (ctx->query_count == XCLOOM_SQLITE_MAX_QUERY_EVENTS) {
        free(ctx->queries[slot].expanded_sql);
        ctx->queries[slot].expanded_sql = NULL;
        ctx->query_head = (ctx->query_head + 1) % XCLOOM_SQLITE_MAX_QUERY_EVENTS;
    } else {
        ctx->query_count += 1;
    }
    ctx->queries[slot].timestamp_ms = xcloom_sqlite_now_ms();
    ctx->queries[slot].expanded_sql = copy;
    pthread_mutex_unlock(&ctx->lock);
    return 0;
}

static void xcloom_sqlite_update_hook_cb(
    void *user_data,
    int op,
    const char *db_name,
    const char *table_name,
    sqlite3_int64 rowid
) {
    (void)op;
    (void)db_name;
    xcloom_sqlite_trace_record_rowid((xcloom_sqlite_trace_ctx *)user_data, table_name, rowid);
}

int xcloom_sqlite_trace_attach(sqlite3 *db, xcloom_sqlite_trace_ctx *ctx) {
    if (db == NULL || ctx == NULL) {
        return SQLITE_MISUSE;
    }
    int rc = sqlite3_set_authorizer(db, xcloom_sqlite_authorizer_cb, ctx);
    if (rc != SQLITE_OK) {
        return rc;
    }
    rc = sqlite3_trace_v2(db, SQLITE_TRACE_STMT, xcloom_sqlite_trace_v2_cb, ctx);
    if (rc != SQLITE_OK) {
        sqlite3_set_authorizer(db, NULL, NULL);
        return rc;
    }
    sqlite3_update_hook(db, xcloom_sqlite_update_hook_cb, ctx);
    return SQLITE_OK;
}

void xcloom_sqlite_trace_detach(sqlite3 *db) {
    if (db == NULL) {
        return;
    }
    sqlite3_set_authorizer(db, NULL, NULL);
    sqlite3_trace_v2(db, 0, NULL, NULL);
    sqlite3_update_hook(db, NULL, NULL);
}

void xcloom_sqlite_trace_destroy(xcloom_sqlite_trace_ctx *ctx) {
    if (ctx == NULL) {
        return;
    }
    if (pthread_mutex_lock(&ctx->lock) == 0) {
        for (size_t i = 0; i < XCLOOM_SQLITE_MAX_QUERY_EVENTS; ++i) {
            free(ctx->queries[i].expanded_sql);
            ctx->queries[i].expanded_sql = NULL;
        }
        ctx->query_head = 0;
        ctx->query_count = 0;
        ctx->row_head = 0;
        ctx->row_count = 0;
        ctx->touched_table_count = 0;
        pthread_mutex_unlock(&ctx->lock);
    }
    pthread_mutex_destroy(&ctx->lock);
}

/* =========================================================================
 * Passive SQLite Default VFS Wrapper (xOpen / xRead / xFetch page tracer):
 * Records 1-based read page numbers (`offset / page_size + 1`) passively
 * across ALL SQLite connections without touching `sqlite3_trace_v2` or
 * `sqlite3_set_authorizer` single-slot hooks used by GRDB / CoreData.
 * ========================================================================= */

typedef struct xcloom_vfs_page_event {
    int64_t timestamp_ms;
    uint32_t page_number;
    char db_path[512];
} xcloom_vfs_page_event;

typedef struct xcloom_vfs_file {
    sqlite3_file base;
    sqlite3_io_methods methods;
    sqlite3_file *inner;
    uint32_t page_size;
    int is_main_db;
    char db_path[512];
    uint64_t align_guard;
    unsigned char inner_buf[1];
} xcloom_vfs_file;

static pthread_mutex_t g_vfs_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_vfs_initialized = 0;
static int g_vfs_registered = 0;
static int g_vfs_was_default = 0;
static sqlite3_vfs *g_vfs_parent = NULL;
static sqlite3_vfs g_xcloom_vfs;
static xcloom_vfs_page_event g_vfs_events[XCLOOM_SQLITE_MAX_PAGE_EVENTS];
static size_t g_vfs_event_head = 0;
static size_t g_vfs_event_count = 0;

static void xcloom_vfs_record_page_range(
    const xcloom_vfs_file *wf,
    sqlite3_int64 offset,
    int amt
) {
    if (!wf || !wf->is_main_db || amt <= 0 || offset < 0) {
        return;
    }
    uint32_t ps = wf->page_size >= 512 ? wf->page_size : 4096u;
    uint32_t first_pg = (uint32_t)((uint64_t)offset / (uint64_t)ps) + 1u;
    uint32_t last_pg = (uint32_t)((uint64_t)(offset + (sqlite3_int64)amt - 1) / (uint64_t)ps) + 1u;
    int64_t now_ms = xcloom_sqlite_now_ms();

    if (pthread_mutex_lock(&g_vfs_lock) != 0) {
        return;
    }
    for (uint32_t pg = first_pg; pg <= last_pg; ++pg) {
        size_t slot = (g_vfs_event_head + g_vfs_event_count) % XCLOOM_SQLITE_MAX_PAGE_EVENTS;
        if (g_vfs_event_count == XCLOOM_SQLITE_MAX_PAGE_EVENTS) {
            g_vfs_event_head = (g_vfs_event_head + 1) % XCLOOM_SQLITE_MAX_PAGE_EVENTS;
        } else {
            g_vfs_event_count += 1;
        }
        g_vfs_events[slot].timestamp_ms = now_ms;
        g_vfs_events[slot].page_number = pg;
        snprintf(g_vfs_events[slot].db_path, sizeof(g_vfs_events[slot].db_path), "%s", wf->db_path);
    }
    pthread_mutex_unlock(&g_vfs_lock);
}

static int xcloom_io_close(sqlite3_file *pFile) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    if (!wf->inner || !wf->inner->pMethods) return SQLITE_OK;
    return wf->inner->pMethods->xClose(wf->inner);
}

static int xcloom_io_read(sqlite3_file *pFile, void *zBuf, int iAmt, sqlite3_int64 iOfst) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    int rc = wf->inner->pMethods->xRead(wf->inner, zBuf, iAmt, iOfst);
    if ((rc == SQLITE_OK || rc == SQLITE_IOERR_SHORT_READ) && wf->is_main_db && iAmt > 0 && iOfst >= 0) {
        if (iOfst == 0 && iAmt >= 18 && zBuf != NULL) {
            const unsigned char *hdr = (const unsigned char *)zBuf;
            if (memcmp(hdr, "SQLite format 3\0", 16) == 0) {
                uint16_t raw_ps = (uint16_t)(((uint16_t)hdr[16] << 8) | (uint16_t)hdr[17]);
                uint32_t parsed_ps = (raw_ps == 1u) ? 65536u : (uint32_t)raw_ps;
                if (parsed_ps >= 512u && (parsed_ps & (parsed_ps - 1u)) == 0u) {
                    wf->page_size = parsed_ps;
                }
            }
        } else if (wf->page_size == 0 && iAmt >= 512 && (iAmt & (iAmt - 1)) == 0) {
            wf->page_size = (uint32_t)iAmt;
        }
        xcloom_vfs_record_page_range(wf, iOfst, iAmt);
    }
    return rc;
}

static int xcloom_io_write(sqlite3_file *pFile, const void *zBuf, int iAmt, sqlite3_int64 iOfst) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    if (wf->is_main_db && iOfst == 0 && iAmt >= 18 && zBuf != NULL) {
        const unsigned char *hdr = (const unsigned char *)zBuf;
        if (memcmp(hdr, "SQLite format 3\0", 16) == 0) {
            uint16_t raw_ps = (uint16_t)(((uint16_t)hdr[16] << 8) | (uint16_t)hdr[17]);
            uint32_t parsed_ps = (raw_ps == 1u) ? 65536u : (uint32_t)raw_ps;
            if (parsed_ps >= 512u && (parsed_ps & (parsed_ps - 1u)) == 0u) {
                wf->page_size = parsed_ps;
            }
        }
    }
    return wf->inner->pMethods->xWrite(wf->inner, zBuf, iAmt, iOfst);
}

static int xcloom_io_truncate(sqlite3_file *pFile, sqlite3_int64 size) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xTruncate(wf->inner, size);
}

static int xcloom_io_sync(sqlite3_file *pFile, int flags) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xSync(wf->inner, flags);
}

static int xcloom_io_file_size(sqlite3_file *pFile, sqlite3_int64 *pSize) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xFileSize(wf->inner, pSize);
}

static int xcloom_io_lock(sqlite3_file *pFile, int eLock) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xLock(wf->inner, eLock);
}

static int xcloom_io_unlock(sqlite3_file *pFile, int eLock) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xUnlock(wf->inner, eLock);
}

static int xcloom_io_check_reserved_lock(sqlite3_file *pFile, int *pResOut) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xCheckReservedLock(wf->inner, pResOut);
}

static int xcloom_io_file_control(sqlite3_file *pFile, int op, void *pArg) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xFileControl(wf->inner, op, pArg);
}

static int xcloom_io_sector_size(sqlite3_file *pFile) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xSectorSize(wf->inner);
}

static int xcloom_io_device_characteristics(sqlite3_file *pFile) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xDeviceCharacteristics(wf->inner);
}

static int xcloom_io_shm_map(
    sqlite3_file *pFile,
    int iPg,
    int pgsz,
    int bExtend,
    void volatile **pp
) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xShmMap(wf->inner, iPg, pgsz, bExtend, pp);
}

static int xcloom_io_shm_lock(sqlite3_file *pFile, int offset, int n, int flags) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xShmLock(wf->inner, offset, n, flags);
}

static void xcloom_io_shm_barrier(sqlite3_file *pFile) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    wf->inner->pMethods->xShmBarrier(wf->inner);
}

static int xcloom_io_shm_unmap(sqlite3_file *pFile, int deleteFlag) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xShmUnmap(wf->inner, deleteFlag);
}

static int xcloom_io_fetch(
    sqlite3_file *pFile,
    sqlite3_int64 iOfst,
    int iAmt,
    void **pp
) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    int rc = wf->inner->pMethods->xFetch(wf->inner, iOfst, iAmt, pp);
    if (rc == SQLITE_OK && pp != NULL && *pp != NULL && wf->is_main_db && iAmt > 0 && iOfst >= 0) {
        if (wf->page_size == 0 && iAmt >= 512 && (iAmt & (iAmt - 1)) == 0) {
            wf->page_size = (uint32_t)iAmt;
        }
        xcloom_vfs_record_page_range(wf, iOfst, iAmt);
    }
    return rc;
}

static int xcloom_io_unfetch(sqlite3_file *pFile, sqlite3_int64 iOfst, void *p) {
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    return wf->inner->pMethods->xUnfetch(wf->inner, iOfst, p);
}

static int xcloom_vfs_open(
    sqlite3_vfs *pVfs,
    const char *zName,
    sqlite3_file *pFile,
    int flags,
    int *pOutFlags
) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    xcloom_vfs_file *wf = (xcloom_vfs_file *)pFile;
    memset(wf, 0, offsetof(xcloom_vfs_file, inner_buf));
    wf->inner = (sqlite3_file *)wf->inner_buf;
    wf->is_main_db = (flags & SQLITE_OPEN_MAIN_DB) != 0;
    if (zName != NULL) {
        snprintf(wf->db_path, sizeof(wf->db_path), "%s", zName);
    }

    int rc = orig->xOpen(orig, zName, wf->inner, flags, pOutFlags);
    if (rc != SQLITE_OK || wf->inner->pMethods == NULL) {
        wf->base.pMethods = NULL;
        return rc;
    }

    const sqlite3_io_methods *im = wf->inner->pMethods;
    wf->methods.iVersion = im->iVersion > 3 ? 3 : im->iVersion;
    wf->methods.xClose = xcloom_io_close;
    wf->methods.xRead = xcloom_io_read;
    wf->methods.xWrite = xcloom_io_write;
    wf->methods.xTruncate = xcloom_io_truncate;
    wf->methods.xSync = xcloom_io_sync;
    wf->methods.xFileSize = xcloom_io_file_size;
    wf->methods.xLock = xcloom_io_lock;
    wf->methods.xUnlock = xcloom_io_unlock;
    wf->methods.xCheckReservedLock = xcloom_io_check_reserved_lock;
    wf->methods.xFileControl = xcloom_io_file_control;
    wf->methods.xSectorSize = xcloom_io_sector_size;
    wf->methods.xDeviceCharacteristics = xcloom_io_device_characteristics;
    if (wf->methods.iVersion >= 2) {
        wf->methods.xShmMap = im->xShmMap ? xcloom_io_shm_map : NULL;
        wf->methods.xShmLock = im->xShmLock ? xcloom_io_shm_lock : NULL;
        wf->methods.xShmBarrier = im->xShmBarrier ? xcloom_io_shm_barrier : NULL;
        wf->methods.xShmUnmap = im->xShmUnmap ? xcloom_io_shm_unmap : NULL;
    }
    if (wf->methods.iVersion >= 3) {
        wf->methods.xFetch = im->xFetch ? xcloom_io_fetch : NULL;
        wf->methods.xUnfetch = im->xUnfetch ? xcloom_io_unfetch : NULL;
    }
    wf->base.pMethods = &wf->methods;
    return rc;
}

static int xcloom_vfs_delete(sqlite3_vfs *pVfs, const char *zName, int syncDir) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xDelete(orig, zName, syncDir);
}

static int xcloom_vfs_access(sqlite3_vfs *pVfs, const char *zName, int flags, int *pResOut) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xAccess(orig, zName, flags, pResOut);
}

static int xcloom_vfs_full_pathname(sqlite3_vfs *pVfs, const char *zName, int nOut, char *zOut) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xFullPathname(orig, zName, nOut, zOut);
}

static void *xcloom_vfs_dlopen(sqlite3_vfs *pVfs, const char *zFilename) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xDlOpen ? orig->xDlOpen(orig, zFilename) : NULL;
}

static void xcloom_vfs_dlerror(sqlite3_vfs *pVfs, int nByte, char *zErrMsg) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    if (orig->xDlError) orig->xDlError(orig, nByte, zErrMsg);
}

static void (*xcloom_vfs_dlsym(sqlite3_vfs *pVfs, void *pHandle, const char *zSymbol))(void) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xDlSym ? orig->xDlSym(orig, pHandle, zSymbol) : NULL;
}

static void xcloom_vfs_dlclose(sqlite3_vfs *pVfs, void *pHandle) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    if (orig->xDlClose) orig->xDlClose(orig, pHandle);
}

static int xcloom_vfs_randomness(sqlite3_vfs *pVfs, int nByte, char *zOut) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xRandomness(orig, nByte, zOut);
}

static int xcloom_vfs_sleep(sqlite3_vfs *pVfs, int microseconds) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xSleep(orig, microseconds);
}

static int xcloom_vfs_current_time(sqlite3_vfs *pVfs, double *prNow) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xCurrentTime(orig, prNow);
}

static int xcloom_vfs_get_last_error(sqlite3_vfs *pVfs, int nBuf, char *zBuf) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xGetLastError ? orig->xGetLastError(orig, nBuf, zBuf) : 0;
}

static int xcloom_vfs_current_time_int64(sqlite3_vfs *pVfs, sqlite3_int64 *piNow) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xCurrentTimeInt64(orig, piNow);
}

static int xcloom_vfs_set_system_call(
    sqlite3_vfs *pVfs,
    const char *zName,
    sqlite3_syscall_ptr pNewFunc
) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xSetSystemCall ? orig->xSetSystemCall(orig, zName, pNewFunc) : SQLITE_NOTFOUND;
}

static sqlite3_syscall_ptr xcloom_vfs_get_system_call(sqlite3_vfs *pVfs, const char *zName) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xGetSystemCall ? orig->xGetSystemCall(orig, zName) : NULL;
}

static const char *xcloom_vfs_next_system_call(sqlite3_vfs *pVfs, const char *zName) {
    sqlite3_vfs *orig = (sqlite3_vfs *)pVfs->pAppData;
    return orig->xNextSystemCall ? orig->xNextSystemCall(orig, zName) : NULL;
}

__attribute__((visibility("default")))
int xcloom_sqlite_vfs_register(int make_default) {
    pthread_mutex_lock(&g_vfs_lock);
    if (g_vfs_registered) {
        if (make_default && !g_vfs_was_default) {
            int rc = sqlite3_vfs_register(&g_xcloom_vfs, 1);
            if (rc == SQLITE_OK) {
                g_vfs_was_default = 1;
            }
            pthread_mutex_unlock(&g_vfs_lock);
            return rc;
        }
        pthread_mutex_unlock(&g_vfs_lock);
        return SQLITE_OK;
    }

    if (!g_vfs_initialized) {
        sqlite3_vfs *orig = sqlite3_vfs_find(NULL);
        if (orig == NULL) {
            pthread_mutex_unlock(&g_vfs_lock);
            return SQLITE_ERROR;
        }
        if (strcmp(orig->zName, XCLOOM_SQLITE_VFS_NAME) == 0) {
            g_vfs_registered = 1;
            g_vfs_was_default = 1;
            pthread_mutex_unlock(&g_vfs_lock);
            return SQLITE_OK;
        }

        g_vfs_parent = orig;
        memset(&g_xcloom_vfs, 0, sizeof(g_xcloom_vfs));
        g_xcloom_vfs.iVersion = orig->iVersion > 3 ? 3 : orig->iVersion;
        g_xcloom_vfs.szOsFile = (int)offsetof(xcloom_vfs_file, inner_buf) + orig->szOsFile;
        g_xcloom_vfs.mxPathname = orig->mxPathname;
        g_xcloom_vfs.zName = XCLOOM_SQLITE_VFS_NAME;
        g_xcloom_vfs.pAppData = orig;
        g_xcloom_vfs.xOpen = xcloom_vfs_open;
        g_xcloom_vfs.xDelete = xcloom_vfs_delete;
        g_xcloom_vfs.xAccess = xcloom_vfs_access;
        g_xcloom_vfs.xFullPathname = xcloom_vfs_full_pathname;
        g_xcloom_vfs.xDlOpen = xcloom_vfs_dlopen;
        g_xcloom_vfs.xDlError = xcloom_vfs_dlerror;
        g_xcloom_vfs.xDlSym = xcloom_vfs_dlsym;
        g_xcloom_vfs.xDlClose = xcloom_vfs_dlclose;
        g_xcloom_vfs.xRandomness = xcloom_vfs_randomness;
        g_xcloom_vfs.xSleep = xcloom_vfs_sleep;
        g_xcloom_vfs.xCurrentTime = xcloom_vfs_current_time;
        g_xcloom_vfs.xGetLastError = xcloom_vfs_get_last_error;
        if (g_xcloom_vfs.iVersion >= 2 && orig->xCurrentTimeInt64) {
            g_xcloom_vfs.xCurrentTimeInt64 = xcloom_vfs_current_time_int64;
        }
        if (g_xcloom_vfs.iVersion >= 3) {
            g_xcloom_vfs.xSetSystemCall = orig->xSetSystemCall ? xcloom_vfs_set_system_call : NULL;
            g_xcloom_vfs.xGetSystemCall = orig->xGetSystemCall ? xcloom_vfs_get_system_call : NULL;
            g_xcloom_vfs.xNextSystemCall = orig->xNextSystemCall ? xcloom_vfs_next_system_call : NULL;
        }
        g_vfs_initialized = 1;
    }

    int rc = sqlite3_vfs_register(&g_xcloom_vfs, make_default ? 1 : 0);
    if (rc == SQLITE_OK) {
        g_vfs_registered = 1;
        g_vfs_was_default = make_default ? 1 : 0;
    }
    pthread_mutex_unlock(&g_vfs_lock);
    return rc;
}

__attribute__((visibility("default")))
int xcloom_sqlite_vfs_unregister(void) {
    pthread_mutex_lock(&g_vfs_lock);
    if (!g_vfs_registered) {
        pthread_mutex_unlock(&g_vfs_lock);
        return SQLITE_OK;
    }
    int rc = sqlite3_vfs_unregister(&g_xcloom_vfs);
    if (g_vfs_was_default && g_vfs_parent != NULL) {
        (void)sqlite3_vfs_register(g_vfs_parent, 1);
    }
    g_vfs_registered = 0;
    g_vfs_was_default = 0;
    pthread_mutex_unlock(&g_vfs_lock);
    return rc;
}

__attribute__((visibility("default")))
void xcloom_sqlite_vfs_reset(void) {
    if (pthread_mutex_lock(&g_vfs_lock) == 0) {
        g_vfs_event_head = 0;
        g_vfs_event_count = 0;
        pthread_mutex_unlock(&g_vfs_lock);
    }
}

static int xcloom_cmp_u32_asc(const void *a, const void *b) {
    uint32_t ua = *(const uint32_t *)a;
    uint32_t ub = *(const uint32_t *)b;
    if (ua < ub) return -1;
    if (ua > ub) return 1;
    return 0;
}

static int xcloom_path_ends_with(const char *path, const char *suffix) {
    if (!suffix || suffix[0] == '\0') return 1;
    if (!path) return 0;
    size_t plen = strlen(path);
    size_t slen = strlen(suffix);
    if (slen > plen) return 0;
    return strcmp(path + (plen - slen), suffix) == 0;
}

/*
 * Snapshot sorted, deduplicated 1-based page numbers read across ALL SQLite
 * connections matching `db_path_suffix` (or all main DBs if NULL / empty).
 * Returns the total number of unique read pages matching the filter and writes
 * up to `max_pages` entries into `out_pages` when non-NULL.
 */
__attribute__((visibility("default")))
size_t xcloom_sqlite_vfs_snapshot_pages(
    const char *db_path_suffix,
    uint32_t *out_pages,
    size_t max_pages
) {
    if (pthread_mutex_lock(&g_vfs_lock) != 0) {
        return 0;
    }
    size_t count = g_vfs_event_count;
    if (count == 0) {
        pthread_mutex_unlock(&g_vfs_lock);
        return 0;
    }

    uint32_t *scratch = (uint32_t *)malloc(count * sizeof(uint32_t));
    if (scratch == NULL) {
        pthread_mutex_unlock(&g_vfs_lock);
        return 0;
    }

    size_t matched = 0;
    for (size_t i = 0; i < count; ++i) {
        size_t idx = (g_vfs_event_head + i) % XCLOOM_SQLITE_MAX_PAGE_EVENTS;
        if (xcloom_path_ends_with(g_vfs_events[idx].db_path, db_path_suffix)) {
            scratch[matched++] = g_vfs_events[idx].page_number;
        }
    }
    pthread_mutex_unlock(&g_vfs_lock);

    if (matched == 0) {
        free(scratch);
        return 0;
    }

    qsort(scratch, matched, sizeof(uint32_t), xcloom_cmp_u32_asc);

    size_t unique = 0;
    for (size_t i = 0; i < matched; ++i) {
        if (unique == 0 || scratch[i] != scratch[unique - 1]) {
            scratch[unique++] = scratch[i];
        }
    }

    if (out_pages != NULL && max_pages > 0) {
        size_t to_copy = unique < max_pages ? unique : max_pages;
        memcpy(out_pages, scratch, to_copy * sizeof(uint32_t));
    }
    free(scratch);
    return unique;
}

static void xcloom_sqlite_fprint_json_str(FILE *fp, const char *s) {
    fputc('"', fp);
    if (s != NULL) {
        for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; ++p) {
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

/*
 * Flush all passively traced SQLite database read page sets to `out_path` in the
 * `xcloom-sqlite-vfs-trace-v1` JSON format consumable by `xcloom repro slice-sqlite --trace-json`.
 * Returns 0 on success, -1 on error.
 */
__attribute__((visibility("default")))
int xcloom_sqlite_vfs_flush_json(const char *out_path) {
    if (out_path == NULL || out_path[0] == '\0') {
        return -1;
    }

    char unique_dbs[64][512];
    size_t db_count = 0;

    if (pthread_mutex_lock(&g_vfs_lock) != 0) {
        return -1;
    }
    for (size_t i = 0; i < g_vfs_event_count; ++i) {
        size_t idx = (g_vfs_event_head + i) % XCLOOM_SQLITE_MAX_PAGE_EVENTS;
        const char *p = g_vfs_events[idx].db_path;
        if (p[0] == '\0') {
            continue;
        }
        int seen = 0;
        for (size_t d = 0; d < db_count; ++d) {
            if (strcmp(unique_dbs[d], p) == 0) {
                seen = 1;
                break;
            }
        }
        if (!seen && db_count < 64) {
            snprintf(unique_dbs[db_count], sizeof(unique_dbs[db_count]), "%s", p);
            db_count += 1;
        }
    }
    pthread_mutex_unlock(&g_vfs_lock);

    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return -1;
    }
    FILE *fp = fdopen(fd, "w");
    if (fp == NULL) {
        close(fd);
        return -1;
    }

    fputs("{\"format\":\"xcloom-sqlite-vfs-trace-v1\",\"databases\":[", fp);
    for (size_t d = 0; d < db_count; ++d) {
        if (d > 0) {
            fputc(',', fp);
        }
        fputs("{\"db_path\":", fp);
        xcloom_sqlite_fprint_json_str(fp, unique_dbs[d]);
        fputs(",\"pages\":[", fp);

        size_t total = xcloom_sqlite_vfs_snapshot_pages(unique_dbs[d], NULL, 0);
        if (total > 0) {
            uint32_t *pages = (uint32_t *)malloc(total * sizeof(uint32_t));
            if (pages != NULL) {
                size_t got = xcloom_sqlite_vfs_snapshot_pages(unique_dbs[d], pages, total);
                size_t emit = got < total ? got : total;
                for (size_t j = 0; j < emit; ++j) {
                    if (j > 0) {
                        fputc(',', fp);
                    }
                    fprintf(fp, "%u", (unsigned int)pages[j]);
                }
                free(pages);
            }
        }
        fputs("]}", fp);
    }
    fputs("]}\n", fp);
    int flush_rc = fflush(fp);
    int close_rc = fclose(fp);
    return (flush_rc == 0 && close_rc == 0) ? 0 : -1;
}

static char g_vfs_auto_out_path[1024] = {0};
static _Atomic int g_vfs_auto_enabled = 0;

static void xcloom_sqlite_vfs_auto_flush(void) {
    if (atomic_load_explicit(&g_vfs_auto_enabled, memory_order_acquire) == 0) {
        return;
    }
    if (g_vfs_auto_out_path[0] != '\0') {
        (void)xcloom_sqlite_vfs_flush_json(g_vfs_auto_out_path);
    }
}

__attribute__((constructor))
static void xcloom_sqlite_vfs_auto_init(void) {
    const char *out_path = getenv("XCLOOM_SQLITE_TRACE_OUT");
    const char *auto_flag = getenv("XCLOOM_SQLITE_TRACE_AUTO");
    int has_out = (out_path != NULL && out_path[0] != '\0');
    int want_auto = has_out || (auto_flag != NULL && strcmp(auto_flag, "1") == 0);
    if (!want_auto) {
        return;
    }
    if (has_out) {
        snprintf(g_vfs_auto_out_path, sizeof(g_vfs_auto_out_path), "%s", out_path);
    }
    if (xcloom_sqlite_vfs_register(1) == SQLITE_OK) {
        atomic_store_explicit(&g_vfs_auto_enabled, 1, memory_order_release);
        if (has_out) {
            atexit(xcloom_sqlite_vfs_auto_flush);
        }
    }
}

__attribute__((destructor))
static void xcloom_sqlite_vfs_auto_fini(void) {
    xcloom_sqlite_vfs_auto_flush();
}
