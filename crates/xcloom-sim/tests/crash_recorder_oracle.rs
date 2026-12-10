#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use tempfile::TempDir;
use xcloom_core::edge_tunnel::crash_report::{
    CrashReport, CrashSource, Lifecycle, RingSource, Termination, MAX_CRASH_REPORT_BYTES,
};
use xcloom_core::process_guard::output_within;
use xcloom_sim::device_agent_sources::{XCLOOM_CRASH_RECORDER_C, XCLOOM_HOT_KERNEL_SWIFT};

fn compile_crash_driver(td: &Path) -> PathBuf {
    let crash_c = td.join("xcloom_crash_recorder.c");
    let crash_o = td.join("xcloom_crash_recorder.o");
    let helper_c = td.join("xcloom_test_helpers.c");
    let helper_o = td.join("xcloom_test_helpers.o");
    let main_swift = td.join("main.swift");
    let bin = td.join("crash_driver");

    fs::write(&crash_c, XCLOOM_CRASH_RECORDER_C).unwrap();
    fs::write(
        &helper_c,
        r#"
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

extern void xcloom_crash_set_lifecycle(uint32_t lifecycle);
extern void xcloom_crash_heartbeat_tick(void);
extern void xcloom_crash_alive_tick(void);
extern uint64_t xcloom_crash_ring_write_idx(void);

#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ucontext.h>

void xcloom_test_wait_ring_advance(uint64_t target_idx) {
    for (int i = 0; i < 200000; i++) {
        if (xcloom_crash_ring_write_idx() >= target_idx) {
            return;
        }
        sched_yield();
    }
}

static char g_chain_marker_path[512];
static char g_exc_marker_path[512];
static char g_post_sig_marker_path[512];
static volatile sig_atomic_t g_prior_calls = 0;
static volatile sig_atomic_t g_prev_prev_calls = 0;
static volatile sig_atomic_t g_post_calls = 0;
static _Atomic int g_recoverable_calls = 0;
static _Atomic int g_concurrent_barrier = 0;
static volatile sig_atomic_t g_siglongjmp_calls = 0;
static volatile uint64_t g_siglongjmp_sp1 = 0;
static volatile uint64_t g_siglongjmp_sp2 = 0;
static volatile sig_atomic_t g_mprotect_calls = 0;
static volatile sig_atomic_t g_sigsys_calls = 0;
static sigjmp_buf g_test_jmp_buf;
static struct sigaction g_prev_prev_sa;
static struct sigaction g_post_prev_sa;
static int g_post_chain_to_prev = 0;

static void xcloom_test_copy_path(char *dst, size_t cap, const char *src) {
    if (!src || cap == 0) {
        if (cap > 0) dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

static void xcloom_test_write_marker(const char *path, const char *text, int append) {
    if (!path || path[0] == '\0' || !text) {
        return;
    }
    int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
    int fd = open(path, flags, 0600);
    if (fd >= 0) {
        (void)write(fd, text, strlen(text));
        close(fd);
    }
}

static void xcloom_test_prior_abrt_handler(int sig) {
    (void)sig;
    xcloom_test_write_marker(g_chain_marker_path, "CHAINED_OK\n", 0);
    _exit(72);
}

void xcloom_test_install_prior_abrt_handler(const char *marker_path) {
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = xcloom_test_prior_abrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGABRT, &sa, NULL);
}

/* Scenario 1: prior hardware-fault handler simply returns without fixing PC or calling _exit. */
static void xcloom_test_prior_segv_return_only_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    sig_atomic_t calls = ++g_prior_calls;
    char msg[] = "SEGV_RETURN_ONLY count=0\n";
    msg[23] = (char)('0' + (calls > 9 ? 9 : calls));
    xcloom_test_write_marker(g_chain_marker_path, msg, 0);
}

void xcloom_test_install_prior_segv_return_only_handler(const char *marker_path) {
    g_prior_calls = 0;
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = xcloom_test_prior_segv_return_only_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}

/* Scenario 2 & 6a: prior handler records invocation, calls raise(sig), and returns. */
static void xcloom_test_prior_reraise_handler(int sig, siginfo_t *info, void *uctx) {
    (void)info;
    (void)uctx;
    sig_atomic_t calls = ++g_prior_calls;
    char msg[] = "RERAISE_OK count=0\n";
    msg[17] = (char)('0' + (calls > 9 ? 9 : calls));
    xcloom_test_write_marker(g_chain_marker_path, msg, 0);
    raise(sig);
}

void xcloom_test_install_prior_reraise_handler(int sig, const char *marker_path) {
    g_prior_calls = 0;
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = xcloom_test_prior_reraise_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(sig, &sa, NULL);
}

/* Scenario 3: 2-level KSCrash/Crashlytics chain: prev restores prev_prev and raises sig. */
static void xcloom_test_two_level_prev_prev(int sig, siginfo_t *info, void *uctx) {
    (void)info;
    (void)uctx;
    sig_atomic_t calls = ++g_prev_prev_calls;
    char msg[] = "PREV_PREV count=0\n";
    msg[16] = (char)('0' + (calls > 9 ? 9 : calls));
    xcloom_test_write_marker(g_chain_marker_path, msg, 1);
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(sig, &dfl, NULL);
    raise(sig);
}

static void xcloom_test_two_level_prev(int sig, siginfo_t *info, void *uctx) {
    (void)info;
    (void)uctx;
    sig_atomic_t calls = ++g_prior_calls;
    char msg[] = "PREV count=0\n";
    msg[11] = (char)('0' + (calls > 9 ? 9 : calls));
    xcloom_test_write_marker(g_chain_marker_path, msg, 1);
    sigaction(sig, &g_prev_prev_sa, NULL);
    raise(sig);
}

void xcloom_test_install_two_level_chain(int sig, const char *marker_path) {
    g_prior_calls = 0;
    g_prev_prev_calls = 0;
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    (void)unlink(marker_path);

    struct sigaction sa_pp;
    memset(&sa_pp, 0, sizeof(sa_pp));
    sa_pp.sa_sigaction = xcloom_test_two_level_prev_prev;
    sigemptyset(&sa_pp.sa_mask);
    sa_pp.sa_flags = SA_SIGINFO;
    sigaction(sig, &sa_pp, NULL);

    memset(&g_prev_prev_sa, 0, sizeof(g_prev_prev_sa));
    struct sigaction sa_p;
    memset(&sa_p, 0, sizeof(sa_p));
    sa_p.sa_sigaction = xcloom_test_two_level_prev;
    sigemptyset(&sa_p.sa_mask);
    sa_p.sa_flags = SA_SIGINFO;
    sigaction(sig, &sa_p, &g_prev_prev_sa);
}

/* Scenario 4 & 7: recoverable SIGILL handler advances PC past the trapping instruction. */
static void xcloom_test_recoverable_sigill_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    atomic_fetch_add_explicit(&g_recoverable_calls, 1, memory_order_acq_rel);
    ucontext_t *uc = (ucontext_t *)uctx;
    if (uc && uc->uc_mcontext) {
#if defined(__aarch64__)
        uc->uc_mcontext->__ss.__pc += 4u;
#elif defined(__x86_64__)
        uc->uc_mcontext->__ss.__rip += 2u;
#endif
    }
}

static int xcloom_test_xcloom_handler_installed(int sig, void *host_handler) {
    struct sigaction cur;
    memset(&cur, 0, sizeof(cur));
    if (sigaction(sig, NULL, &cur) != 0) {
        return 0;
    }
    if ((cur.sa_flags & SA_SIGINFO) == 0 || cur.sa_sigaction == NULL) {
        return 0;
    }
    if ((void *)cur.sa_sigaction == (void *)SIG_DFL ||
        (void *)cur.sa_sigaction == (void *)SIG_IGN ||
        (void *)cur.sa_sigaction == host_handler) {
        return 0;
    }
    return 1;
}

void xcloom_test_install_recoverable_sigill_handler(const char *marker_path) {
    atomic_store_explicit(&g_recoverable_calls, 0, memory_order_release);
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = xcloom_test_recoverable_sigill_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGILL, &sa, NULL);
}

__attribute__((noinline))
void xcloom_test_trigger_recoverable_sigill_twice(void) {
#if defined(__aarch64__)
    __asm__ volatile("udf #0" ::: "memory");
    __asm__ volatile("udf #0" ::: "memory");
#elif defined(__x86_64__)
    __asm__ volatile("ud2" ::: "memory");
    __asm__ volatile("ud2" ::: "memory");
#endif
    int calls = atomic_load_explicit(&g_recoverable_calls, memory_order_acquire);
    int installed = xcloom_test_xcloom_handler_installed(
        SIGILL, (void *)xcloom_test_recoverable_sigill_handler);
    char msg[] = "RECOVERED count=0 installed=0\n";
    msg[16] = (char)('0' + (calls > 9 ? 9 : calls));
    msg[28] = (char)('0' + installed);
    xcloom_test_write_marker(g_chain_marker_path, msg, 0);
}

/* Scenario 7: two threads concurrently hitting PC-advancing SIGILL across a barrier. */
static void *xcloom_test_concurrent_sigill_worker(void *arg) {
    (void)arg;
    atomic_fetch_add_explicit(&g_concurrent_barrier, 1, memory_order_acq_rel);
    while (atomic_load_explicit(&g_concurrent_barrier, memory_order_acquire) < 2) {
        sched_yield();
    }
    for (int i = 0; i < 4; i++) {
#if defined(__aarch64__)
        __asm__ volatile("udf #0" ::: "memory");
#elif defined(__x86_64__)
        __asm__ volatile("ud2" ::: "memory");
#endif
    }
    return NULL;
}

void xcloom_test_trigger_concurrent_sigill(void) {
    atomic_store_explicit(&g_concurrent_barrier, 0, memory_order_release);
    pthread_t t1, t2;
    if (pthread_create(&t1, NULL, xcloom_test_concurrent_sigill_worker, NULL) != 0) {
        _exit(76);
    }
    if (pthread_create(&t2, NULL, xcloom_test_concurrent_sigill_worker, NULL) != 0) {
        _exit(77);
    }
    (void)pthread_join(t1, NULL);
    (void)pthread_join(t2, NULL);
    int calls = atomic_load_explicit(&g_recoverable_calls, memory_order_acquire);
    int installed = xcloom_test_xcloom_handler_installed(
        SIGILL, (void *)xcloom_test_recoverable_sigill_handler);
    char msg[] = "CONCURRENT count=0 installed=0\n";
    msg[17] = (char)('0' + (calls > 9 ? 9 : calls));
    msg[29] = (char)('0' + installed);
    xcloom_test_write_marker(g_chain_marker_path, msg, 0);
}

/* Scenario 8: worker thread (no altstack) unwinds via siglongjmp, then hits a 2nd SIGSEGV at
 * a much deeper call frame (S2 < S1). FP-chain check must reclaim the stale slot instead of
 * killing the worker thread. */
static void xcloom_test_siglongjmp_segv_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    uint64_t sp = 0;
    if (uctx) {
        ucontext_t *uc = (ucontext_t *)uctx;
#if defined(__aarch64__)
        sp = uc->uc_mcontext->__ss.__sp;
#elif defined(__x86_64__)
        sp = uc->uc_mcontext->__ss.__rsp;
#endif
    }
    sig_atomic_t call = ++g_siglongjmp_calls;
    if (call == 1) {
        g_siglongjmp_sp1 = sp;
    } else if (call == 2) {
        g_siglongjmp_sp2 = sp;
    }
    siglongjmp(g_test_jmp_buf, 1);
}

void xcloom_test_install_siglongjmp_segv_handler(const char *marker_path) {
    g_siglongjmp_calls = 0;
    g_siglongjmp_sp1 = 0;
    g_siglongjmp_sp2 = 0;
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = xcloom_test_siglongjmp_segv_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}

__attribute__((noinline, disable_tail_calls))
static void xcloom_test_siglongjmp_deep_fault(int depth, uintptr_t fault_addr) {
    volatile uint8_t frame_pad[128];
    frame_pad[0] = (uint8_t)depth;
    frame_pad[127] = (uint8_t)(depth ^ 0x5Au);
    __asm__ volatile("" : "+m"(frame_pad) :: "memory");
    if (depth > 0) {
        xcloom_test_siglongjmp_deep_fault(depth - 1, fault_addr);
        __asm__ volatile("" : "+m"(frame_pad) :: "memory");
        return;
    }
    volatile uint64_t *p = (volatile uint64_t *)fault_addr;
    *p = (uint64_t)frame_pad[0] + (uint64_t)frame_pad[127] + 0xDEADBEEFULL;
}

static void *xcloom_test_siglongjmp_worker(void *arg) {
    (void)arg;
    if (sigsetjmp(g_test_jmp_buf, 1) == 0) {
        xcloom_test_siglongjmp_deep_fault(0, 0x10u);
    }
    if (sigsetjmp(g_test_jmp_buf, 1) == 0) {
        /* 16 extra frames deeper on worker stack without altstack: S2 << S1. */
        xcloom_test_siglongjmp_deep_fault(16, 0x20u);
    }
    return NULL;
}

__attribute__((noinline))
void xcloom_test_trigger_siglongjmp_segv_twice(void) {
    pthread_t worker;
    if (pthread_create(&worker, NULL, xcloom_test_siglongjmp_worker, NULL) != 0) {
        _exit(79);
    }
    (void)pthread_join(worker, NULL);
    sig_atomic_t calls = g_siglongjmp_calls;
    int installed_segv = xcloom_test_xcloom_handler_installed(
        SIGSEGV, (void *)xcloom_test_siglongjmp_segv_handler);
    int installed_bus = xcloom_test_xcloom_handler_installed(
        SIGBUS, (void *)xcloom_test_siglongjmp_segv_handler);
    int installed = (installed_segv && installed_bus) ? 1 : 0;
    int deeper = (g_siglongjmp_sp1 != 0u && g_siglongjmp_sp2 != 0u &&
                  g_siglongjmp_sp2 + 1024u < g_siglongjmp_sp1)
                     ? 1
                     : 0;
    char msg[] = "SIGLONGJMP count=0 installed=0 deeper=0\n";
    msg[17] = (char)('0' + (calls > 9 ? 9 : calls));
    msg[29] = (char)('0' + installed);
    msg[38] = (char)('0' + deeper);
    xcloom_test_write_marker(g_chain_marker_path, msg, 0);
}

/* Scenario 9: prev handler calls mprotect(RW) and returns (PC unchanged) -> 2nd fault survives. */
static void xcloom_test_mprotect_segv_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)uctx;
    g_mprotect_calls++;
    if (info && info->si_addr) {
        long ps = sysconf(_SC_PAGESIZE);
        if (ps > 0) {
            uintptr_t page = ((uintptr_t)info->si_addr) & ~((uintptr_t)ps - 1u);
            (void)mprotect((void *)page, (size_t)ps, PROT_READ | PROT_WRITE);
        }
    }
}

void xcloom_test_install_mprotect_segv_handler(const char *marker_path) {
    g_mprotect_calls = 0;
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = xcloom_test_mprotect_segv_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}

__attribute__((noinline))
void xcloom_test_trigger_mprotect_segv_twice(void) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t page_size = (ps > 0) ? (size_t)ps : 16384u;
    void *pages = mmap(NULL, page_size * 2u, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (pages == MAP_FAILED) {
        _exit(78);
    }
    volatile uint32_t *p0 = (volatile uint32_t *)pages;
    volatile uint32_t *p1 = (volatile uint32_t *)((uint8_t *)pages + page_size);
    *p0 = 0x11112222u;
    *p1 = 0x33334444u;
    int vals_ok = (*p0 == 0x11112222u && *p1 == 0x33334444u) ? 1 : 0;
    (void)munmap(pages, page_size * 2u);
    sig_atomic_t calls = g_mprotect_calls;
    int installed_segv = xcloom_test_xcloom_handler_installed(
        SIGSEGV, (void *)xcloom_test_mprotect_segv_handler);
    int installed_bus = xcloom_test_xcloom_handler_installed(
        SIGBUS, (void *)xcloom_test_mprotect_segv_handler);
    int installed = (installed_segv && installed_bus) ? 1 : 0;
    char msg[] = "MPROTECT count=0 vals=0 installed=0\n";
    msg[15] = (char)('0' + (calls > 9 ? 9 : calls));
    msg[22] = (char)('0' + vals_ok);
    msg[34] = (char)('0' + installed);
    xcloom_test_write_marker(g_chain_marker_path, msg, 0);
}

/* Scenario 11: prev(SIGSEGV/SIGBUS) invokes libc abort -> cross-signal nested SIGABRT must preserve
 * the original SIGSEGV/SIGBUS crash record untouched (never clobbered by SIGABRT). */
static void xcloom_test_segv_prev_aborts_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    sig_atomic_t calls = ++g_prior_calls;
    char msg[] = "SEGV_PREV_ABORT count=0\n";
    msg[22] = (char)('0' + (calls > 9 ? 9 : calls));
    xcloom_test_write_marker(g_chain_marker_path, msg, 0);
    const char *allow_real_crash = getenv("XCLOOM_ORACLE_ALLOW_REAL_CRASH");
    if (!allow_real_crash || allow_real_crash[0] != '1') {
        _exit(73);
    }
    abort();
}

void xcloom_test_install_segv_prev_aborts_handler(const char *marker_path) {
    g_prior_calls = 0;
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = xcloom_test_segv_prev_aborts_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
}

void xcloom_test_set_lifecycle(uint32_t lifecycle) {
    xcloom_crash_set_lifecycle(lifecycle);
}

/* Scenario 10: recoverable SIGSYS handler returning without raising stays clean. */
static void xcloom_test_recoverable_sigsys_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    g_sigsys_calls++;
}

void xcloom_test_install_recoverable_sigsys_handler(const char *marker_path) {
    g_sigsys_calls = 0;
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = xcloom_test_recoverable_sigsys_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSYS, &sa, NULL);
}

void xcloom_test_mark_recoverable_sigsys_done(void) {
    sig_atomic_t calls = g_sigsys_calls;
    int installed = xcloom_test_xcloom_handler_installed(
        SIGSYS, (void *)xcloom_test_recoverable_sigsys_handler);
    char msg[] = "SIGSYS_REC count=0 installed=0\n";
    msg[17] = (char)('0' + (calls > 9 ? 9 : calls));
    msg[29] = (char)('0' + installed);
    xcloom_test_write_marker(g_chain_marker_path, msg, 0);
}

/* Scenario 5: SIG_IGN preservation across xcloom_crash_install (both plain and SA_SIGINFO). */
void xcloom_test_install_sigign(int sig, int with_siginfo, const char *marker_path) {
    xcloom_test_copy_path(g_chain_marker_path, sizeof(g_chain_marker_path), marker_path);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sa.sa_flags = with_siginfo ? SA_SIGINFO : 0;
    sigemptyset(&sa.sa_mask);
    sigaction(sig, &sa, NULL);
}

void xcloom_test_mark_sigign_survived(void) {
    struct sigaction cur;
    memset(&cur, 0, sizeof(cur));
    int is_ign = (sigaction(SIGSYS, NULL, &cur) == 0 &&
                  (cur.sa_handler == SIG_IGN || (void *)cur.sa_sigaction == (void *)SIG_IGN))
                     ? 1
                     : 0;
    char msg[] = "SIGIGN_SURVIVED ign=0\n";
    msg[20] = (char)('0' + is_ign);
    xcloom_test_write_marker(g_chain_marker_path, msg, 0);
}

__attribute__((noinline))
void xcloom_test_raise_sig(int sig) {
    const char *allow_real_crash = getenv("XCLOOM_ORACLE_ALLOW_REAL_CRASH");
    if (!allow_real_crash || allow_real_crash[0] != '1') {
        _exit(73);
    }
    raise(sig);
}

void xcloom_test_set_exc_marker_path(const char *marker_path) {
    xcloom_test_copy_path(g_exc_marker_path, sizeof(g_exc_marker_path), marker_path);
}

void xcloom_test_record_host_exc(const char *prefix, const char *name, const char *reason) {
    if (g_exc_marker_path[0] == '\0') return;
    int fd = open(g_exc_marker_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    if (prefix) (void)write(fd, prefix, strlen(prefix));
    (void)write(fd, ":", 1);
    if (name) (void)write(fd, name, strlen(name));
    (void)write(fd, ":", 1);
    if (reason) (void)write(fd, reason, strlen(reason));
    (void)write(fd, "\n", 1);
    close(fd);
}

static void xcloom_test_post_abrt_handler(int sig, siginfo_t *info, void *uctx) {
    sig_atomic_t calls = ++g_post_calls;
    if (g_post_chain_to_prev) {
        char msg[] = "POST_SIG_CHAINED count=0\n";
        msg[23] = (char)('0' + (calls > 9 ? 9 : calls));
        xcloom_test_write_marker(g_post_sig_marker_path, msg, 0);
        if ((g_post_prev_sa.sa_flags & SA_SIGINFO) != 0 && g_post_prev_sa.sa_sigaction != NULL &&
            (void *)g_post_prev_sa.sa_sigaction != (void *)SIG_DFL &&
            (void *)g_post_prev_sa.sa_sigaction != (void *)SIG_IGN) {
            g_post_prev_sa.sa_sigaction(sig, info, uctx);
            return;
        }
        if (g_post_prev_sa.sa_handler != NULL && g_post_prev_sa.sa_handler != SIG_DFL &&
            g_post_prev_sa.sa_handler != SIG_IGN) {
            g_post_prev_sa.sa_handler(sig);
            return;
        }
    } else {
        xcloom_test_write_marker(g_post_sig_marker_path, "POST_SIG_OVERWRITE\n", 0);
    }
    _exit(75);
}

void xcloom_test_install_post_abrt_handler(const char *marker_path, int chain_to_prev) {
    g_post_calls = 0;
    xcloom_test_copy_path(g_post_sig_marker_path, sizeof(g_post_sig_marker_path), marker_path);
    g_post_chain_to_prev = chain_to_prev;
    memset(&g_post_prev_sa, 0, sizeof(g_post_prev_sa));
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = xcloom_test_post_abrt_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGABRT, &sa, &g_post_prev_sa);
}

__attribute__((noinline))
void xcloom_test_trigger_sigsegv(void) {
    volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)0x10;
    *p = 0xDEADBEEFULL;
}

__attribute__((noinline))
void xcloom_test_trigger_abort(void) {
    const char *allow_real_crash = getenv("XCLOOM_ORACLE_ALLOW_REAL_CRASH");
    if (!allow_real_crash || allow_real_crash[0] != '1') {
        _exit(73);
    }
    abort();
}

void xcloom_test_mark_active_and_tick(void) {
    xcloom_crash_set_lifecycle(1u);
    xcloom_crash_heartbeat_tick();
    xcloom_crash_alive_tick();
}

void xcloom_test_raw_exit(int code) {
    _exit(code);
}
"#,
    )
    .unwrap();

    for (src, obj) in [(&crash_c, &crash_o), (&helper_c, &helper_o)] {
        let cc = Command::new("/usr/bin/xcrun")
            .args(["clang", "-c", "-O2", "-g", "-Wall", "-Wextra", "-Werror"])
            .arg(src)
            .arg("-o")
            .arg(obj)
            .output()
            .expect("compile C object for crash oracle");
        assert!(
            cc.status.success(),
            "clang failed for {}:\n{}",
            src.display(),
            String::from_utf8_lossy(&cc.stderr)
        );
    }

    let driver_swift = format!(
        r#"{kernel}
#if DEBUG
@_silgen_name("xcloom_test_trigger_sigsegv")
func xcloom_test_trigger_sigsegv()
@_silgen_name("xcloom_test_trigger_abort")
func xcloom_test_trigger_abort()
@_silgen_name("xcloom_test_mark_active_and_tick")
func xcloom_test_mark_active_and_tick()
@_silgen_name("xcloom_test_raw_exit")
func xcloom_test_raw_exit(_ code: Int32)
@_silgen_name("xcloom_test_install_prior_abrt_handler")
func xcloom_test_install_prior_abrt_handler(_ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_install_prior_segv_return_only_handler")
func xcloom_test_install_prior_segv_return_only_handler(_ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_install_prior_reraise_handler")
func xcloom_test_install_prior_reraise_handler(_ sig: Int32, _ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_install_two_level_chain")
func xcloom_test_install_two_level_chain(_ sig: Int32, _ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_install_recoverable_sigill_handler")
func xcloom_test_install_recoverable_sigill_handler(_ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_trigger_recoverable_sigill_twice")
func xcloom_test_trigger_recoverable_sigill_twice()
@_silgen_name("xcloom_test_trigger_concurrent_sigill")
func xcloom_test_trigger_concurrent_sigill()
@_silgen_name("xcloom_test_install_siglongjmp_segv_handler")
func xcloom_test_install_siglongjmp_segv_handler(_ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_trigger_siglongjmp_segv_twice")
func xcloom_test_trigger_siglongjmp_segv_twice()
@_silgen_name("xcloom_test_install_mprotect_segv_handler")
func xcloom_test_install_mprotect_segv_handler(_ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_trigger_mprotect_segv_twice")
func xcloom_test_trigger_mprotect_segv_twice()
@_silgen_name("xcloom_test_install_recoverable_sigsys_handler")
func xcloom_test_install_recoverable_sigsys_handler(_ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_mark_recoverable_sigsys_done")
func xcloom_test_mark_recoverable_sigsys_done()
@_silgen_name("xcloom_test_install_segv_prev_aborts_handler")
func xcloom_test_install_segv_prev_aborts_handler(_ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_set_lifecycle")
func xcloom_test_set_lifecycle(_ lifecycle: UInt32)
@_silgen_name("xcloom_test_install_sigign")
func xcloom_test_install_sigign(_ sig: Int32, _ withSiginfo: Int32, _ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_mark_sigign_survived")
func xcloom_test_mark_sigign_survived()
@_silgen_name("xcloom_test_raise_sig")
func xcloom_test_raise_sig(_ sig: Int32)
@_silgen_name("xcloom_test_set_exc_marker_path")
func xcloom_test_set_exc_marker_path(_ markerPath: UnsafePointer<CChar>?)
@_silgen_name("xcloom_test_record_host_exc")
func xcloom_test_record_host_exc(
    _ prefix: UnsafePointer<CChar>?,
    _ name: UnsafePointer<CChar>?,
    _ reason: UnsafePointer<CChar>?
)
@_silgen_name("xcloom_test_install_post_abrt_handler")
func xcloom_test_install_post_abrt_handler(_ markerPath: UnsafePointer<CChar>?, _ chainToPrev: Int32)
@_silgen_name("xcloom_crash_ring_write_idx")
func xcloom_crash_ring_write_idx() -> UInt64
@_silgen_name("xcloom_test_wait_ring_advance")
func xcloom_test_wait_ring_advance(_ targetIdx: UInt64)

nonisolated(unsafe) var xcloomTestPostPrevExcHandler: (@convention(c) (NSException) -> Void)? = nil

func xcloomTestHostPreExcHandler(_ exception: NSException) {{
    let name = exception.name.rawValue
    let reason = exception.reason ?? ""
    "PRE_EXC_OK".withCString {{ p in
        name.withCString {{ n in
            reason.withCString {{ r in
                xcloom_test_record_host_exc(p, n, r)
            }}
        }}
    }}
}}

func xcloomTestHostPostExcHandler(_ exception: NSException) {{
    let name = exception.name.rawValue
    let reason = exception.reason ?? ""
    "POST_EXC_OK".withCString {{ p in
        name.withCString {{ n in
            reason.withCString {{ r in
                xcloom_test_record_host_exc(p, n, r)
            }}
        }}
    }}
    if let prev = xcloomTestPostPrevExcHandler {{
        prev(exception)
    }}
}}

@inline(never)
func crashInSwiftFatalError() -> Never {{
    let allowRealCrash = ProcessInfo.processInfo.environment["XCLOOM_ORACLE_ALLOW_REAL_CRASH"] == "1"
    if !allowRealCrash {{
        _exit(73)
    }}
    fatalError("xcloom_fatal_boom_42")
}}

@main
struct XCLoomCrashOracleDriver {{
    static func main() {{
        let args = CommandLine.arguments
        let mode = args.count > 1 ? args[1] : "harvest"
        let env = ProcessInfo.processInfo.environment
        let epoch = env["XCLOOM_TEST_EPOCH"] ?? UUID().uuidString.uppercased()
        let installId = env["XCLOOM_TEST_INSTALL_ID"] ?? "INST-ORACLE-001"
        let baseline = env["XCLOOM_TEST_BASELINE"] ?? "11111111-2222-3333-4444-555555555555"
        let buildId = env["XCLOOM_TEST_BUILD_ID"] ?? "buildnonce01"

        if mode == "chained_sigabrt", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_prior_abrt_handler($0) }}
        }}
        if mode == "pre_segv_return_only", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_prior_segv_return_only_handler($0) }}
        }}
        if mode == "pre_sigill_reraise", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_prior_reraise_handler(SIGILL, $0) }}
        }}
        if mode == "pre_two_level_sigill", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_two_level_chain(SIGILL, $0) }}
        }}
        if mode == "pre_recoverable_sigill_twice" || mode == "pre_concurrent_sigill",
           let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_recoverable_sigill_handler($0) }}
        }}
        if mode == "pre_siglongjmp_segv_twice", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_siglongjmp_segv_handler($0) }}
        }}
        if mode == "pre_mprotect_segv_twice", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_mprotect_segv_handler($0) }}
        }}
        if mode == "pre_recoverable_sigsys", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_recoverable_sigsys_handler($0) }}
        }}
        if mode == "pre_segv_prev_aborts", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_segv_prev_aborts_handler($0) }}
        }}
        if mode == "pre_sigign_sigsys", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_sigign(SIGSYS, 0, $0) }}
        }}
        if mode == "pre_sigign_siginfo_sigsys", let marker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
            marker.withCString {{ xcloom_test_install_sigign(SIGSYS, 1, $0) }}
        }}
        if mode == "pre_host_nsexception" {{
            if let sigMarker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
                sigMarker.withCString {{ xcloom_test_install_prior_reraise_handler(SIGABRT, $0) }}
            }}
            if let excMarker = env["XCLOOM_TEST_EXC_MARKER"] {{
                excMarker.withCString {{ xcloom_test_set_exc_marker_path($0) }}
            }}
            NSSetUncaughtExceptionHandler(xcloomTestHostPreExcHandler)
        }}

        XCLoomCrashRecorder.shared.installAndHarvestPreviousSession(
            processEpoch: epoch,
            installId: installId,
            baselineUuid: baseline,
            bundleBuildId: buildId
        )

        if mode == "post_host_chaining_sigabrt"
            || mode == "post_host_chaining_nsexception"
            || mode == "post_host_nonchaining_sigabrt" {{
            let chainFlag: Int32 = (mode == "post_host_nonchaining_sigabrt") ? 0 : 1
            if let sigMarker = env["XCLOOM_TEST_CHAIN_MARKER"] {{
                sigMarker.withCString {{ xcloom_test_install_post_abrt_handler($0, chainFlag) }}
            }}
            if let excMarker = env["XCLOOM_TEST_EXC_MARKER"] {{
                excMarker.withCString {{ xcloom_test_set_exc_marker_path($0) }}
            }}
            if chainFlag != 0 {{
                xcloomTestPostPrevExcHandler = NSGetUncaughtExceptionHandler()
            }} else {{
                xcloomTestPostPrevExcHandler = nil
            }}
            NSSetUncaughtExceptionHandler(xcloomTestHostPostExcHandler)
        }}

        switch mode {{
        case "fatal_error":
            xcloom_test_mark_active_and_tick()
            for i in 0..<10 {{
                XCLoomCrashRecorder.shared.appendKernelLog("step_\(i)_ok")
            }}
            // Multi-byte 3-byte UTF-8 payload > 96 bytes (using Unicode scalar escapes) to verify
            // safe UTF-8 splitting across 96-byte ring slots without raw CJK in source.
            XCLoomCrashRecorder.shared.appendBreadcrumb(
                "tap " + String(repeating: "\u{{4E00}}\u{{4E01}}\u{{4E02}}\u{{4E03}}\u{{4E04}}\u{{4E05}}\u{{4E06}}\u{{4E07}}\u{{4E08}}\u{{4E09}}", count: 8)
            )
            XCLoomCrashRecorder.shared.appendKernelLog("before_fatal_error")
            crashInSwiftFatalError()

        case "sigsegv":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_sigsegv")
            xcloom_test_trigger_sigsegv()

        case "nsexception":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_nsexception")
            NSException(
                name: NSExceptionName("XCLoomBoomException"),
                reason: "bad index 99",
                userInfo: nil
            ).raise()

        case "sigkill_active":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_sigkill_marker")
            print("READY")
            fflush(stdout)
            while true {{
                pause()
            }}

        case "clean_exit":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("clean_exit_run")
            exit(0)

        case "double_crash_install_only":
            print("INSTALLED")
            fflush(stdout)
            xcloom_test_raw_exit(71)

        case "overflow_ring_crash":
            xcloom_test_mark_active_and_tick()
            for i in 0..<600 {{
                XCLoomCrashRecorder.shared.appendKernelLog(
                    "overflow_entry_\(i)_" + String(repeating: "x", count: 64)
                )
            }}
            xcloom_test_trigger_abort()

        case "ansi_escape_overflow_crash":
            xcloom_test_mark_active_and_tick()
            // Every slot filled with 96 ESC (0x1B) control bytes -> 6x JSON expansion (\u001b)
            // overflows a 220 KiB C buffer (`> 300 KiB` raw JSON) to verify P0-1 escalation & trim.
            let escLine = String(repeating: "\u{{001B}}", count: 96)
            for _ in 0..<520 {{
                XCLoomCrashRecorder.shared.appendKernelLog(escLine)
            }}
            xcloom_test_trigger_abort()

        case "chained_sigabrt", "post_host_chaining_sigabrt", "post_host_nonchaining_sigabrt":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_chained_abort")
            xcloom_test_trigger_abort()

        case "pre_segv_return_only":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_segv_return_only")
            xcloom_test_trigger_sigsegv()

        case "pre_sigill_reraise", "pre_two_level_sigill":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_sigill_chain")
            xcloom_test_raise_sig(SIGILL)

        case "pre_recoverable_sigill_twice":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_recoverable_sigill")
            xcloom_test_trigger_recoverable_sigill_twice()
            // Transition to INACTIVE (does not clear g_crash) + _exit(0) (bypasses atexit)
            // to prove xcloom_signal_handler itself cleared pending_crash.bin.
            xcloom_test_set_lifecycle(2)
            xcloom_test_raw_exit(0)

        case "pre_concurrent_sigill":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_concurrent_sigill")
            xcloom_test_trigger_concurrent_sigill()
            xcloom_test_set_lifecycle(2)
            xcloom_test_raw_exit(0)

        case "pre_siglongjmp_segv_twice":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_siglongjmp_segv")
            xcloom_test_trigger_siglongjmp_segv_twice()
            // Simulate iOS backgrounding + SIGKILL eviction (bypassing atexit).
            xcloom_test_set_lifecycle(3)
            xcloom_test_raw_exit(0)

        case "pre_mprotect_segv_twice":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_mprotect_segv")
            xcloom_test_trigger_mprotect_segv_twice()
            // Transition to INACTIVE + _exit(0) (bypassing atexit AND BACKGROUND) to prove
            // xcloom_signal_handler cleared pending_crash.bin directly on return.
            xcloom_test_set_lifecycle(2)
            xcloom_test_raw_exit(0)

        case "pre_recoverable_sigsys":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_recoverable_sigsys")
            xcloom_test_raise_sig(SIGSYS)
            xcloom_test_raise_sig(SIGSYS)
            xcloom_test_mark_recoverable_sigsys_done()
            xcloom_test_set_lifecycle(2)
            xcloom_test_raw_exit(0)

        case "pre_sigign_sigsys", "pre_sigign_siginfo_sigsys":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_sigign_sigsys")
            xcloom_test_raise_sig(SIGSYS)
            xcloom_test_mark_sigign_survived()
            xcloom_test_set_lifecycle(2)
            xcloom_test_raw_exit(0)

        case "pre_segv_prev_aborts":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_segv_prev_aborts")
            xcloom_test_trigger_sigsegv()

        case "no_prev_raise_sigsegv":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_no_prev_raise_sigsegv")
            xcloom_test_raise_sig(SIGSEGV)
            xcloom_test_raw_exit(99)

        case "no_prev_raise_sigbus":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_no_prev_raise_sigbus")
            xcloom_test_raise_sig(SIGBUS)
            xcloom_test_raw_exit(99)

        case "no_prev_raise_sigill":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_no_prev_raise_sigill")
            xcloom_test_raise_sig(SIGILL)
            xcloom_test_raw_exit(99)

        case "pre_host_nsexception":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_pre_host_nsexception")
            NSException(
                name: NSExceptionName("HostCrashlyticsBoom"),
                reason: "preexisting chain check",
                userInfo: nil
            ).raise()

        case "post_host_chaining_nsexception":
            xcloom_test_mark_active_and_tick()
            XCLoomCrashRecorder.shared.appendKernelLog("before_post_host_nsexception")
            NSException(
                name: NSExceptionName("HostPostInstallBoom"),
                reason: "post-ctor chain check",
                userInfo: nil
            ).raise()

        case "stdio_tee_crash":
            xcloom_test_mark_active_and_tick()
            let beforeIdx = xcloom_crash_ring_write_idx()
            print("xcloom_tee_stdout_line_77")
            fflush(stdout)
            fputs("xcloom_tee_stderr_line_88\n", stderr)
            fflush(stderr)
            xcloom_test_wait_ring_advance(beforeIdx + 2)
            xcloom_test_trigger_abort()

        case "harvest":
            let queued = XCLoomCrashRecorder.shared.finalizeAndQueuePendingCrashIfNeeded(
                consecutiveLaunchCrashes: 1,
                rolledBack: false
            )
            print("OUTBOX=\(queued ?? "NONE")")
            if let prev = XCLoomCrashRecorder.shared.previousSessionFacts,
               let d = xcSafeJSONData(prev, options: [.sortedKeys]),
               let s = String(data: d, encoding: .utf8) {{
                print("PREV_SESSION=\(s)")
            }} else {{
                print("PREV_SESSION=NONE")
            }}

        default:
            fputs("unknown mode: \(mode)\n", stderr)
            exit(2)
        }}
    }}
}}
#endif
"#,
        kernel = XCLOOM_HOT_KERNEL_SWIFT
    );
    fs::write(&main_swift, driver_swift).unwrap();

    let build = Command::new("/usr/bin/xcrun")
        .args([
            "swiftc",
            "-swift-version",
            "6",
            "-DDEBUG",
            "-g",
            "-parse-as-library",
            "-framework",
            "Foundation",
            "-framework",
            "Security",
            "-framework",
            "Network",
            "-framework",
            "CryptoKit",
            "-framework",
            "QuartzCore",
            "-lcompression",
            "-lobjc",
        ])
        .arg(&main_swift)
        .arg(&crash_o)
        .arg(&helper_o)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("swiftc crash oracle driver");
    assert!(
        build.status.success(),
        "swiftc crash oracle failed:\n{}",
        String::from_utf8_lossy(&build.stderr)
    );
    bin
}

struct HarvestResult {
    outbox_path: Option<PathBuf>,
    prev_session_json: Option<String>,
}

fn run_driver_harvest(bin: &Path, home: &Path, state_dir: &Path, epoch: &str) -> HarvestResult {
    let out = Command::new(bin)
        .arg("harvest")
        .env("HOME", home)
        .env("XCLOOM_CRASH_STATE_DIR", state_dir)
        .env("XCLOOM_CRASH_TEST_EXIT", "1")
        .env("XCLOOM_TEST_EPOCH", epoch)
        .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
        .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
        .output()
        .expect("run harvest");
    assert!(
        out.status.success(),
        "harvest failed ({}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut outbox_path = None;
    let mut prev_session_json = None;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("OUTBOX=")
            && rest != "NONE"
        {
            outbox_path = Some(PathBuf::from(rest));
        }
        if let Some(rest) = line.strip_prefix("PREV_SESSION=")
            && rest != "NONE"
        {
            prev_session_json = Some(rest.to_string());
        }
    }
    HarvestResult {
        outbox_path,
        prev_session_json,
    }
}

fn run_crashing_child(bin: &Path, mode: &str, home: &Path, state_dir: &Path, epoch: &str) -> i32 {
    let out = Command::new(bin)
        .arg(mode)
        .env("HOME", home)
        .env("XCLOOM_CRASH_STATE_DIR", state_dir)
        .env("XCLOOM_CRASH_TEST_EXIT", "1")
        .env("XCLOOM_ORACLE_ALLOW_REAL_CRASH", "1")
        .env("XCLOOM_TEST_EPOCH", epoch)
        .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
        .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
        .output()
        .expect("run crashing child");
    out.status.code().unwrap_or(-1)
}

#[test]
fn real_darwin_crash_recorder_captures_swift_fatal_sigsegv_nsexception_sigkill_and_ring_bounds() {
    let td = TempDir::new().unwrap();
    let bin = compile_crash_driver(td.path());

    // Scenario 1: Real Swift fatalError("xcloom_fatal_boom_42") -> __DATA,__crash_info + SIGTRAP + UTF-8 ring!
    {
        let home = td.path().join("s1_home");
        let state = td.path().join("s1_state");
        fs::create_dir_all(&home).unwrap();
        let code = run_crashing_child(&bin, "fatal_error", &home, &state, "EPOCH-FATAL-1");
        assert_eq!(
            code, 70,
            "fatalError child must exit cleanly via handler _exit(70) without ReportCrash dialog"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-HARVEST-1");
        let outbox = h.outbox_path.expect("expected crash_report in outbox");
        let raw = fs::read(&outbox).unwrap();
        assert!(raw.len() <= MAX_CRASH_REPORT_BYTES);
        let report = CrashReport::from_slice(&raw)
            .expect("Swift crash_report JSON must pass strict Rust CrashReport::from_slice");
        assert_eq!(report.source, CrashSource::Recorder);
        assert_eq!(report.crash_id.as_str(), "EPOCH-FATAL-1-1");
        assert_eq!(report.previous_session.process_epoch, "EPOCH-FATAL-1");
        assert_eq!(report.current_session.process_epoch, "EPOCH-HARVEST-1");
        assert_eq!(report.consecutive_launch_crashes, 1);
        assert!(!report.rolled_back);
        assert!(
            matches!(
                report.termination,
                Some(Termination::Signal { signal, .. }) if signal == libc::SIGTRAP
            ),
            "expected SIGTRAP for Swift fatalError, got {:?}",
            report.termination
        );
        assert!(
            report
                .crash_info_messages
                .iter()
                .any(|m| m.contains("xcloom_fatal_boom_42")),
            "expected Swift fatalError message in __DATA,__crash_info, got: {:?}",
            report.crash_info_messages
        );
        assert!(
            report.frames.len() >= 2,
            "expected >= 2 unwound stack frames, got {}",
            report.frames.len()
        );
        let pc = report.registers.expect("expected registers").pc;
        assert_ne!(pc, 0);
        assert!(
            !report.images.is_empty(),
            "expected non-empty loaded image table"
        );
        let ring = report.ring.expect("expected flight ring");
        assert!(
            ring.records
                .iter()
                .any(|r| r.src == RingSource::Kernel && r.text == "before_fatal_error"),
            "expected kernel log in ring: {:?}",
            ring.records
        );
        assert!(
            ring.records.iter().any(|r| r.src == RingSource::Breadcrumb),
            "expected UTF-8 breadcrumb record in ring"
        );
        assert!(
            h.prev_session_json.is_some(),
            "expected previous_session facts for hello"
        );
        // .prev files must be cleared after outbox persistence!
        assert!(!state.join("pending_crash.bin.prev").exists());
    }

    // Scenario 2: Real SIGSEGV (bad address 0x10).
    {
        let home = td.path().join("s2_home");
        let state = td.path().join("s2_state");
        fs::create_dir_all(&home).unwrap();
        let code = run_crashing_child(&bin, "sigsegv", &home, &state, "EPOCH-SEGV-1");
        assert_eq!(code, 70);
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-SEGV-H");
        let raw = fs::read(h.outbox_path.expect("expected SIGSEGV report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert!(
            matches!(
                report.termination,
                Some(Termination::Signal { signal, addr, .. })
                    if (signal == libc::SIGSEGV || signal == libc::SIGBUS) && addr == 0x10
            ),
            "expected SIGSEGV/SIGBUS at 0x10, got {:?}",
            report.termination
        );
        assert!(!report.frames.is_empty());
        assert!(
            report.images.iter().any(|im| im.contains(report.frames[0])),
            "top SIGSEGV frame {:#x} must map to a recorded image: {:?}",
            report.frames[0],
            report.images
        );
    }

    // Scenario 3: Two-phase Objective-C NSException -> unified single crash_id + Exception termination.
    {
        let home = td.path().join("s3_home");
        let state = td.path().join("s3_state");
        fs::create_dir_all(&home).unwrap();
        let code = run_crashing_child(&bin, "nsexception", &home, &state, "EPOCH-EXC-1");
        assert_eq!(code, 70);
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-EXC-H");
        let raw = fs::read(h.outbox_path.expect("expected NSException report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-EXC-1-1");
        assert!(
            matches!(
                &report.termination,
                Some(Termination::Exception { name, reason, signal })
                    if name == "XCLoomBoomException"
                        && reason == "bad index 99"
                        && *signal == Some(libc::SIGABRT)
            ),
            "expected unified NSException + SIGABRT, got {:?}",
            report.termination
        );
        assert!(!report.frames.is_empty());
        assert!(
            report.registers.is_none(),
            "NSException frames are callStackReturnAddresses, not fault registers"
        );
    }

    // Scenario 4: Real SIGKILL while ACTIVE -> XNU MAP_SHARED ring & sentinel survive without any handler!
    {
        let home = td.path().join("s4_home");
        let state = td.path().join("s4_state");
        fs::create_dir_all(&home).unwrap();
        let mut child = Command::new(&bin)
            .arg("sigkill_active")
            .env("HOME", &home)
            .env("XCLOOM_CRASH_STATE_DIR", &state)
            .env("XCLOOM_CRASH_TEST_EXIT", "1")
            .env("XCLOOM_TEST_EPOCH", "EPOCH-KILL-1")
            .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
            .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn sigkill_active child");
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY");

        child.kill().expect("send SIGKILL");
        let _ = child.wait();

        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-KILL-H");
        let raw = fs::read(
            h.outbox_path
                .expect("expected foreground_termination report"),
        )
        .unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.termination, None);
        assert_eq!(report.previous_session.lifecycle, Lifecycle::Active);
        assert!(!report.previous_session.clean_exit);
        assert!(!report.previous_session.debugger_attached);
        assert!(report.previous_session.last_main_heartbeat_ms.is_some());
        assert!(report.previous_session.last_alive_ms.is_some());
        let ring = report
            .ring
            .expect("ring must survive SIGKILL via MAP_SHARED");
        assert!(
            ring.records
                .iter()
                .any(|r| r.text == "before_sigkill_marker"),
            "expected pre-SIGKILL log entry to survive in MAP_SHARED ring: {:?}",
            ring.records
        );
    }

    // Scenario 5: Clean exit (atexit) -> ZERO crash_report queued, previous_session still captured for hello!
    {
        let home = td.path().join("s5_home");
        let state = td.path().join("s5_state");
        fs::create_dir_all(&home).unwrap();
        let code = run_crashing_child(&bin, "clean_exit", &home, &state, "EPOCH-CLEAN-1");
        assert_eq!(code, 0);
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-CLEAN-H");
        assert!(
            h.outbox_path.is_none(),
            "clean exit must NOT queue a crash_report: {:?}",
            h.outbox_path
        );
        let prev = h
            .prev_session_json
            .expect("clean exit must still populate previous_session for hello");
        let val: serde_json::Value = serde_json::from_str(&prev).unwrap();
        assert_eq!(val["clean_exit"], serde_json::json!(true));
        assert_eq!(val["lifecycle"], serde_json::json!("terminating"));
    }

    // Scenario 6: Double startup crash preserves Launch 1's `.prev` crash report without clobbering!
    {
        let home = td.path().join("s6_home");
        let state = td.path().join("s6_state");
        fs::create_dir_all(&home).unwrap();
        assert_eq!(
            run_crashing_child(&bin, "sigsegv", &home, &state, "EPOCH-DBL-1"),
            70
        );
        // Launch 2 installs (rotates Launch 1 -> .prev) and dies before queuing outbox.
        assert_eq!(
            run_crashing_child(
                &bin,
                "double_crash_install_only",
                &home,
                &state,
                "EPOCH-DBL-2"
            ),
            71
        );
        // Launch 3 MUST still harvest Launch 1's crash intact!
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-DBL-3");
        let raw = fs::read(
            h.outbox_path
                .expect("Launch 1 crash must survive Launch 2 abort"),
        )
        .unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-DBL-1-1");
    }

    // Scenario 7: 600-entry ring overflow stays strictly bounded (<= 192 KiB, dropped >= 92) and valid!
    {
        let home = td.path().join("s7_home");
        let state = td.path().join("s7_state");
        fs::create_dir_all(&home).unwrap();
        assert_eq!(
            run_crashing_child(&bin, "overflow_ring_crash", &home, &state, "EPOCH-OVF-1"),
            70
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-OVF-H");
        let raw = fs::read(h.outbox_path.expect("expected overflow report")).unwrap();
        assert!(
            raw.len() <= MAX_CRASH_REPORT_BYTES,
            "encoded report {} > {}",
            raw.len(),
            MAX_CRASH_REPORT_BYTES
        );
        let report = CrashReport::from_slice(&raw).unwrap();
        let ring = report.ring.expect("expected ring");
        assert!(ring.records.len() <= 508);
        assert!(
            ring.dropped >= 92,
            "expected >= 92 overwritten slots, got {}",
            ring.dropped
        );
    }

    // Scenario 8: Chained previous SIGABRT handler still runs after our recorder persists READY!
    {
        let home = td.path().join("s8_home");
        let state = td.path().join("s8_state");
        let marker = td.path().join("s8_chain_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = Command::new(&bin)
            .arg("chained_sigabrt")
            .env("HOME", &home)
            .env("XCLOOM_CRASH_STATE_DIR", &state)
            .env("XCLOOM_ORACLE_ALLOW_REAL_CRASH", "1")
            .env("XCLOOM_TEST_EPOCH", "EPOCH-CHAIN-1")
            .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
            .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
            .env("XCLOOM_TEST_CHAIN_MARKER", &marker)
            .output()
            .expect("run chained_sigabrt");
        assert_eq!(
            out.status.code(),
            Some(72),
            "prior SIGABRT handler must run after xcloom recorder and exit 72"
        );
        assert_eq!(fs::read_to_string(&marker).unwrap(), "CHAINED_OK\n");
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-CHAIN-H");
        let raw = fs::read(h.outbox_path.expect("expected chained crash report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-CHAIN-1-1");
        assert!(matches!(
            report.termination,
            Some(Termination::Signal { signal, .. }) if signal == libc::SIGABRT
        ));
    }

    // Scenario 9: Opt-in `XCLOOM_STDIO_TEE=1` captures stdout/stderr lines into RingSource::Stdio.
    {
        let home = td.path().join("s9_home");
        let state = td.path().join("s9_state");
        fs::create_dir_all(&home).unwrap();
        let out = Command::new(&bin)
            .arg("stdio_tee_crash")
            .env("HOME", &home)
            .env("XCLOOM_CRASH_STATE_DIR", &state)
            .env("XCLOOM_CRASH_TEST_EXIT", "1")
            .env("XCLOOM_ORACLE_ALLOW_REAL_CRASH", "1")
            .env("XCLOOM_STDIO_TEE", "1")
            .env("XCLOOM_STDIO_TEE_FORCE", "1")
            .env("XCLOOM_TEST_EPOCH", "EPOCH-TEE-1")
            .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
            .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
            .output()
            .expect("run stdio_tee_crash");
        assert_eq!(out.status.code(), Some(70));
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-TEE-H");
        let raw = fs::read(h.outbox_path.expect("expected stdio tee crash report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        let ring = report.ring.expect("expected ring");
        assert!(
            ring.records
                .iter()
                .any(|r| r.src == RingSource::Stdio && r.text.contains("xcloom_tee_stdout_line_77")),
            "expected stdout line in Stdio ring: {:?}",
            ring.records
        );
        assert!(
            ring.records
                .iter()
                .any(|r| r.src == RingSource::Stdio && r.text.contains("xcloom_tee_stderr_line_88")),
            "expected stderr line in Stdio ring: {:?}",
            ring.records
        );
    }

    // Scenario 10 (P0-1 regression): 508 slots of 96 ESC control bytes expand 6x in JSON (> 300 KiB),
    // overflowing a 220 KiB buffer; Swift escalates buffer capacity, trims to <= 192 KiB, and clears `.prev`.
    {
        let home = td.path().join("s10_home");
        let state = td.path().join("s10_state");
        fs::create_dir_all(&home).unwrap();
        assert_eq!(
            run_crashing_child(
                &bin,
                "ansi_escape_overflow_crash",
                &home,
                &state,
                "EPOCH-ANSI-1"
            ),
            70
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-ANSI-H");
        let raw = fs::read(
            h.outbox_path
                .expect("ANSI escape heavy ring must escalate buffer and persist bounded report"),
        )
        .unwrap();
        assert!(
            raw.len() <= MAX_CRASH_REPORT_BYTES,
            "encoded report {} > {}",
            raw.len(),
            MAX_CRASH_REPORT_BYTES
        );
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-ANSI-1-1");
        assert!(report.truncated, "trimmed report must set truncated=true");
        assert!(
            !state.join("pending_crash.bin.prev").exists(),
            ".prev must be cleared after successful escalated harvest (no permanent wedge)"
        );
    }
}

fn run_chained_child_with_timeout(
    bin: &Path,
    mode: &str,
    home: &Path,
    state_dir: &Path,
    epoch: &str,
    sig_marker: &Path,
    exc_marker: Option<&Path>,
) -> std::process::Output {
    let mut cmd = Command::new(bin);
    cmd.arg(mode)
        .env("HOME", home)
        .env("XCLOOM_CRASH_STATE_DIR", state_dir)
        .env("XCLOOM_ORACLE_ALLOW_REAL_CRASH", "1")
        .env("XCLOOM_TEST_EPOCH", epoch)
        .env("XCLOOM_TEST_BUNDLE_CONTAINER", "/Apps/Container-A")
        .env("XCLOOM_TEST_OS_VERSION", "macOS 15.0.0")
        .env("XCLOOM_TEST_CHAIN_MARKER", sig_marker);
    if let Some(exc) = exc_marker {
        cmd.env("XCLOOM_TEST_EXC_MARKER", exc);
    }
    output_within(
        cmd,
        Duration::from_secs(10),
        true,
        &format!("crash_driver {mode}"),
    )
    .unwrap_or_else(|e| panic!("crash_driver {mode} failed or timed out (loop?): {e:#}"))
}

#[test]
fn real_darwin_crash_recorder_chains_preexisting_and_postinstall_host_handlers() {
    let td = TempDir::new().unwrap();
    let bin = compile_crash_driver(td.path());

    // Scenario 1: Hardware SIGSEGV/SIGBUS where pre-existing handler simply returns without
    // fixing PC or calling `_exit`. Must not infinite-loop: prior handler runs exactly once,
    // process terminates with SIGSEGV/SIGBUS via XCLoom's same-thread re-entry guard, and
    // XCLoom harvests the hardware fault report.
    {
        let home = td.path().join("c1_home");
        let state = td.path().join("c1_state");
        let sig_marker = td.path().join("c1_sig_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_segv_return_only",
            &home,
            &state,
            "EPOCH-SEGV-RET-1",
            &sig_marker,
            None,
        );
        let term_sig = out.status.signal();
        assert!(
            term_sig == Some(libc::SIGSEGV) || term_sig == Some(libc::SIGBUS),
            "expected SIGSEGV/SIGBUS termination without loop, got status {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "SEGV_RETURN_ONLY count=1\n",
            "prior handler that simply returns must run exactly once"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-SEGV-RET-H");
        let raw = fs::read(h.outbox_path.expect("expected SIGSEGV/SIGBUS report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-SEGV-RET-1-1");
        assert!(
            matches!(
                report.termination,
                Some(Termination::Signal { signal, addr, .. })
                    if Some(signal) == term_sig && addr == 0x10
            ),
            "expected matching SIGSEGV/SIGBUS at 0x10, got {:?}",
            report.termination
        );
    }

    // Scenario 2: Pre-existing SIGILL handler calls `raise(sig)` and returns (not `abort()`).
    // Must not infinite-loop: prior handler runs once, process dies with SIGILL, report harvested.
    {
        let home = td.path().join("c2_home");
        let state = td.path().join("c2_state");
        let sig_marker = td.path().join("c2_sig_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_sigill_reraise",
            &home,
            &state,
            "EPOCH-ILL-RERAISE-1",
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.signal(),
            Some(libc::SIGILL),
            "expected SIGILL termination, got status {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "RERAISE_OK count=1\n",
            "prior SIGILL handler calling raise(sig) must run once without looping"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-ILL-RERAISE-H");
        let raw = fs::read(h.outbox_path.expect("expected SIGILL report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-ILL-RERAISE-1-1");
        assert!(matches!(
            report.termination,
            Some(Termination::Signal { signal, .. }) if signal == libc::SIGILL
        ));
    }

    // Scenario 3: KSCrash/Crashlytics-style 2-level chain: `prev` restores `prev_prev` via
    // `sigaction` and calls `raise(sig)`; `prev_prev` restores `SIG_DFL` and calls `raise(sig)`.
    // Both `prev` and `prev_prev` run once in order, process dies with SIGILL, report harvested.
    {
        let home = td.path().join("c3_home");
        let state = td.path().join("c3_state");
        let sig_marker = td.path().join("c3_sig_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_two_level_sigill",
            &home,
            &state,
            "EPOCH-ILL-2LVL-1",
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.signal(),
            Some(libc::SIGILL),
            "expected SIGILL termination after 2-level chain, got status {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "PREV count=1\nPREV_PREV count=1\n",
            "both prev and prev_prev must run once in order"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-ILL-2LVL-H");
        let raw = fs::read(h.outbox_path.expect("expected 2-level SIGILL report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-ILL-2LVL-1-1");
        assert!(matches!(
            report.termination,
            Some(Termination::Signal { signal, .. }) if signal == libc::SIGILL
        ));
    }

    // Scenario 4: Recoverable hardware fault handler fires TWICE (advances ucontext PC past
    // trapping instruction). Process stays alive, exits 0, handler count == 2, and ZERO false
    // crash report is harvested on next launch.
    {
        let home = td.path().join("c4_home");
        let state = td.path().join("c4_state");
        let sig_marker = td.path().join("c4_sig_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_recoverable_sigill_twice",
            &home,
            &state,
            "EPOCH-REC-ILL-1",
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "recoverable SIGILL handler firing twice must exit 0, got status {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "RECOVERED count=2 installed=1\n",
            "recoverable handler must fire both times with XCLoom handler still installed"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-REC-ILL-H");
        assert!(
            h.outbox_path.is_none(),
            "recovered traps must not produce a false crash report: {:?}",
            h.outbox_path
        );
    }

    // Scenario 5: Intentionally ignored signal (`SIG_IGN` on `SIGSYS`, both plain and with
    // `SA_SIGINFO`) installed before `xcloom_crash_install` stays ignored; raising it exits 0
    // (via `_exit(0)`, bypassing `atexit`) with zero crash report.
    for (suffix, mode) in [
        ("C5A", "pre_sigign_sigsys"),
        ("C5B", "pre_sigign_siginfo_sigsys"),
    ] {
        let home = td.path().join(format!("{suffix}_home"));
        let state = td.path().join(format!("{suffix}_state"));
        let sig_marker = td.path().join(format!("{suffix}_sig_marker.txt"));
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            mode,
            &home,
            &state,
            &format!("EPOCH-SIGIGN-{suffix}"),
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "{mode} must stay ignored and exit 0, got status {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "SIGIGN_SURVIVED ign=1\n"
        );
        let h = run_driver_harvest(&bin, &home, &state, &format!("EPOCH-SIGIGN-{suffix}-H"));
        assert!(
            h.outbox_path.is_none(),
            "{mode} must not produce a false crash report: {:?}",
            h.outbox_path
        );
    }

    // Scenario 7: Two threads concurrently triggering PC-advancing SIGILL across a barrier
    // (4 traps each = 8 total). Both threads complete with zero deadlock, XCLoom handler stays
    // installed, process exits 0, and ZERO false crash report is harvested.
    {
        let home = td.path().join("c7_home");
        let state = td.path().join("c7_state");
        let sig_marker = td.path().join("c7_sig_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_concurrent_sigill",
            &home,
            &state,
            "EPOCH-CONC-ILL-1",
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "two-thread concurrent recoverable SIGILL must exit 0 without deadlock, got {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "CONCURRENT count=8 installed=1\n",
            "both concurrent threads must complete all traps with XCLoom still installed"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-CONC-ILL-H");
        assert!(
            h.outbox_path.is_none(),
            "concurrent recovered traps must not produce a false crash report: {:?}",
            h.outbox_path
        );
    }

    // Scenario 8: Prior SIGSEGV handler unwinds via `siglongjmp` twice on the same thread.
    // Releasing `g_crashing_thread` before invoking `prev` keeps the 2nd fault alive, XCLoom
    // remains installed, process exits 0, and ZERO false crash report is harvested.
    {
        let home = td.path().join("c8_home");
        let state = td.path().join("c8_state");
        let sig_marker = td.path().join("c8_sig_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_siglongjmp_segv_twice",
            &home,
            &state,
            "EPOCH-JMP-SEGV-1",
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "siglongjmp SIGSEGV recovery twice must exit 0, got {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "SIGLONGJMP count=2 installed=1 deeper=1\n",
            "siglongjmp handler must recover both faults on a deeper worker stack with XCLoom still installed"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-JMP-SEGV-H");
        assert!(
            h.outbox_path.is_none(),
            "siglongjmp recovery followed by clean exit must not produce a false crash report: {:?}",
            h.outbox_path
        );
    }

    // Scenario 9: Prior SIGSEGV handler calls `mprotect(PROT_READ|PROT_WRITE)` and returns with
    // PC unchanged, twice on the same thread. Both stores succeed, XCLoom stays installed,
    // process exits 0, and ZERO false crash report is harvested.
    {
        let home = td.path().join("c9_home");
        let state = td.path().join("c9_state");
        let sig_marker = td.path().join("c9_sig_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_mprotect_segv_twice",
            &home,
            &state,
            "EPOCH-MPROT-SEGV-1",
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "mprotect guard-page recovery twice must exit 0, got {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "MPROTECT count=2 vals=1 installed=1\n",
            "mprotect handler must recover both faults and preserve stores with XCLoom installed"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-MPROT-SEGV-H");
        assert!(
            h.outbox_path.is_none(),
            "mprotect recovery followed by clean exit must not produce a false crash report: {:?}",
            h.outbox_path
        );
    }

    // Scenario 10: Recoverable SIGSYS handler returns without re-raising, twice in a row.
    // Process exits 0 with XCLoom installed and ZERO false crash report harvested.
    {
        let home = td.path().join("c10_home");
        let state = td.path().join("c10_state");
        let sig_marker = td.path().join("c10_sig_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_recoverable_sigsys",
            &home,
            &state,
            "EPOCH-REC-SYS-1",
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "recoverable SIGSYS handler returning must exit 0, got {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "SIGSYS_REC count=2 installed=1\n"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-REC-SYS-H");
        assert!(
            h.outbox_path.is_none(),
            "recovered SIGSYS must not produce a false crash report: {:?}",
            h.outbox_path
        );
    }

    // Scenario 11: Cross-signal nested crash: `prev(SIGSEGV/SIGBUS)` calls `abort()` (and NO
    // `prev` is installed on `SIGABRT`). Active FP-chain Guard 1 detects the live `prev` frame,
    // terminates cleanly via `SIGABRT`, and preserves the ORIGINAL SIGSEGV/SIGBUS crash record
    // at 0x10 (never overwritten by SIGABRT).
    {
        let home = td.path().join("c11_home");
        let state = td.path().join("c11_state");
        let sig_marker = td.path().join("c11_sig_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_segv_prev_aborts",
            &home,
            &state,
            "EPOCH-SEGV-ABRT-1",
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.signal(),
            Some(libc::SIGABRT),
            "prev(SIGSEGV) -> libc abort must terminate with SIGABRT, got {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "SEGV_PREV_ABORT count=1\n"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-SEGV-ABRT-H");
        let raw = fs::read(
            h.outbox_path
                .expect("expected original SIGSEGV/SIGBUS report"),
        )
        .unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-SEGV-ABRT-1-1");
        assert!(
            matches!(
                report.termination,
                Some(Termination::Signal { signal, addr, .. })
                    if (signal == libc::SIGSEGV || signal == libc::SIGBUS) && addr == 0x10
            ),
            "nested SIGABRT inside prev(SIGSEGV) must preserve original SIGSEGV/SIGBUS at 0x10, got {:?}",
            report.termination
        );
    }

    // Scenario 12: Software-raised `SIGSEGV`, `SIGBUS`, and `SIGILL` with NO pre-existing handler
    // and NO `XCLOOM_CRASH_TEST_EXIT=1`. On arm64 Darwin XNU sets positive `si_code` even for
    // `raise()`; XCLoom must ALWAYS terminate cleanly with the matching signal (never return to
    // user code `_exit(99)`) and harvest the exact signal report.
    for (suffix, mode, expected_sig) in [
        ("C12-SEGV", "no_prev_raise_sigsegv", libc::SIGSEGV),
        ("C12-BUS", "no_prev_raise_sigbus", libc::SIGBUS),
        ("C12-ILL", "no_prev_raise_sigill", libc::SIGILL),
    ] {
        let home = td.path().join(format!("{suffix}_home"));
        let state = td.path().join(format!("{suffix}_state"));
        let sig_marker = td.path().join(format!("{suffix}_sig_marker.txt"));
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            mode,
            &home,
            &state,
            &format!("EPOCH-{suffix}"),
            &sig_marker,
            None,
        );
        assert_eq!(
            out.status.signal(),
            Some(expected_sig),
            "{mode} must terminate with signal {expected_sig} (never return to user code), got {:?}",
            out.status
        );
        let h = run_driver_harvest(&bin, &home, &state, &format!("EPOCH-{suffix}-H"));
        let raw = fs::read(h.outbox_path.expect("expected raised-signal crash report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert!(
            matches!(
                report.termination,
                Some(Termination::Signal { signal, .. }) if signal == expected_sig
            ),
            "expected signal {expected_sig} in report for {mode}, got {:?}",
            report.termination
        );
    }

    // Scenario 6a: Pre-existing host NSUncaughtExceptionHandler + SA_SIGINFO SIGABRT handler
    // calling `raise(sig)` (no `_exit`, no `XCLOOM_CRASH_TEST_EXIT=1`). Both host handlers run
    // once, process terminates with SIGABRT, and XCLoom harvests the unified Exception report.
    {
        let home = td.path().join("c6a_home");
        let state = td.path().join("c6a_state");
        let sig_marker = td.path().join("c6a_sig_marker.txt");
        let exc_marker = td.path().join("c6a_exc_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "pre_host_nsexception",
            &home,
            &state,
            "EPOCH-PRE-EXC-1",
            &sig_marker,
            Some(&exc_marker),
        );
        assert_eq!(
            out.status.signal(),
            Some(libc::SIGABRT),
            "uncaught NSException with pre-existing host handlers must terminate with SIGABRT, got {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&exc_marker).unwrap(),
            "PRE_EXC_OK:HostCrashlyticsBoom:preexisting chain check\n",
            "pre-existing host NSUncaughtExceptionHandler must be invoked via chaining"
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "RERAISE_OK count=1\n",
            "pre-existing host SIGABRT handler must run exactly once"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-PRE-EXC-H");
        let raw = fs::read(h.outbox_path.expect("expected XCLoom NSException report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-PRE-EXC-1-1");
        assert!(
            matches!(
                &report.termination,
                Some(Termination::Exception { name, reason, signal })
                    if name == "HostCrashlyticsBoom"
                        && reason == "preexisting chain check"
                        && *signal == Some(libc::SIGABRT)
            ),
            "expected unified NSException + SIGABRT report, got {:?}",
            report.termination
        );
        assert!(!report.frames.is_empty());
        assert!(report.registers.is_none());
    }

    // Scenario 6b: Post-install host SIGABRT + NSUncaughtExceptionHandler chaining back to XCLoom
    // WITHOUT `XCLOOM_CRASH_TEST_EXIT=1`. Both host and XCLoom handlers execute cleanly and the
    // process terminates with SIGABRT.
    {
        let home = td.path().join("c6b_sig_home");
        let state = td.path().join("c6b_sig_state");
        let sig_marker = td.path().join("c6b_sig_marker.txt");
        let exc_marker = td.path().join("c6b_exc_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "post_host_chaining_sigabrt",
            &home,
            &state,
            "EPOCH-POST-SIG-1",
            &sig_marker,
            Some(&exc_marker),
        );
        assert_eq!(
            out.status.signal(),
            Some(libc::SIGABRT),
            "post-install chaining SIGABRT must terminate with SIGABRT, got {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "POST_SIG_CHAINED count=1\n"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-POST-SIG-H");
        let raw = fs::read(h.outbox_path.expect("expected post-chain SIGABRT report")).unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-POST-SIG-1-1");
        assert!(matches!(
            report.termination,
            Some(Termination::Signal { signal, .. }) if signal == libc::SIGABRT
        ));
    }

    {
        let home = td.path().join("c6b_exc_home");
        let state = td.path().join("c6b_exc_state");
        let sig_marker = td.path().join("c6b_exc_sig_marker.txt");
        let exc_marker = td.path().join("c6b_exc_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "post_host_chaining_nsexception",
            &home,
            &state,
            "EPOCH-POST-EXC-1",
            &sig_marker,
            Some(&exc_marker),
        );
        assert_eq!(
            out.status.signal(),
            Some(libc::SIGABRT),
            "post-install chaining NSException must terminate with SIGABRT, got {:?}",
            out.status
        );
        assert_eq!(
            fs::read_to_string(&exc_marker).unwrap(),
            "POST_EXC_OK:HostPostInstallBoom:post-ctor chain check\n"
        );
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "POST_SIG_CHAINED count=1\n"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-POST-EXC-H");
        let raw = fs::read(
            h.outbox_path
                .expect("expected post-chain NSException report"),
        )
        .unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.crash_id.as_str(), "EPOCH-POST-EXC-1-1");
        assert!(
            matches!(
                &report.termination,
                Some(Termination::Exception { name, reason, signal })
                    if name == "HostPostInstallBoom"
                        && reason == "post-ctor chain check"
                        && *signal == Some(libc::SIGABRT)
            ),
            "expected unified post-chain NSException report, got {:?}",
            report.termination
        );
    }

    // Scenario 6c: Post-install host overwrites SIGABRT handler WITHOUT chaining -> XCLoom must
    // not crash, corrupt memory, or deadlock, and its MAP_SHARED sentinel + ring remain intact.
    {
        let home = td.path().join("c6c_home");
        let state = td.path().join("c6c_state");
        let sig_marker = td.path().join("c6c_sig_marker.txt");
        let exc_marker = td.path().join("c6c_exc_marker.txt");
        fs::create_dir_all(&home).unwrap();
        let out = run_chained_child_with_timeout(
            &bin,
            "post_host_nonchaining_sigabrt",
            &home,
            &state,
            "EPOCH-POST-OVR-1",
            &sig_marker,
            Some(&exc_marker),
        );
        assert_eq!(out.status.code(), Some(75));
        assert_eq!(
            fs::read_to_string(&sig_marker).unwrap(),
            "POST_SIG_OVERWRITE\n"
        );
        let h = run_driver_harvest(&bin, &home, &state, "EPOCH-POST-OVR-H");
        let raw =
            fs::read(h.outbox_path.expect(
                "MAP_SHARED sentinel must still produce clean foreground-termination report",
            ))
            .unwrap();
        let report = CrashReport::from_slice(&raw).unwrap();
        assert_eq!(report.previous_session.process_epoch, "EPOCH-POST-OVR-1");
        let ring = report
            .ring
            .expect("MAP_SHARED flight ring must stay intact");
        assert!(ring
            .records
            .iter()
            .any(|r| r.text == "before_chained_abort"));
    }
}
