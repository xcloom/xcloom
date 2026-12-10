#include <stdlib.h>

extern void xcloom_xctest_inject_init(void);
extern void _XCTestMain(void *config) __attribute__((noreturn));

void xcloom_call_xctest_main(void *config) {
    _XCTestMain(config);
    exit(1);
}

__attribute__((constructor)) static void xcloom_xctest_inject_ctor(void) {
    xcloom_xctest_inject_init();
}
