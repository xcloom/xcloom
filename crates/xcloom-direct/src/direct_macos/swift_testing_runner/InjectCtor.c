extern void xcloom_swift_testing_inject_init(void);
__attribute__((constructor)) static void xcloom_swift_testing_inject_ctor(void) {
    xcloom_swift_testing_inject_init();
}
