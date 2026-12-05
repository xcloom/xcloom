// Multi-level inlining fixture for the symbolication differential check.
#include <stdio.h>
#include <stdlib.h>

static inline __attribute__((always_inline)) int level3(int x) {
    int y = x * 7 + 3;
    if (y % 5 == 0) y += getchar();
    return y ^ 0x55;
}

static inline __attribute__((always_inline)) int level2(int x) {
    int a = level3(x + 1);
    int b = level3(x * 2);
    return a + b;
}

static inline __attribute__((always_inline)) int level1(int x) {
    int s = 0;
    for (int i = 0; i < x; i++) s += level2(i);
    return s;
}

__attribute__((noinline)) int outer_a(int x) { return level1(x) + 1; }

__attribute__((noinline)) int outer_b(int x) {
    int r = level2(x);
    if (r & 1) r += level3(r);
    return r;
}

__attribute__((noinline)) static int helper_static(int x) { return outer_a(x) * outer_b(x); }

int main(int argc, char **argv) {
    int n = argc > 1 ? atoi(argv[1]) : 3;
    printf("%d\n", helper_static(n));
    return 0;
}
