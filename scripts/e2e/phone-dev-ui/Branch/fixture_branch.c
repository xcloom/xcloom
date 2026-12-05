// A minimal branch dylib for the fixture's version list: the hot agent stores it as a branch and
// loads it with dlopen, so switching to it takes the real in-process path.
int xcloom_fixture_branch_marker(void) {
    return 1;
}
