/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* WenKernel 原生用户态库（M7 雏形）— 非内联辅助函数。 */
#include "libwenkernel.h"

size_t wn_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) {
        ++n;
    }
    return n;
}

long wn_puts(const char *s) { return wn_write(1, s, wn_strlen(s)); }

void wn_puthex(unsigned long v) {
    char buf[16];
    int i = 16;
    if (v == 0) {
        wn_puts("0");
        return;
    }
    while (v) {
        unsigned long d = v & 0xF;
        buf[--i] = (char)(d < 10 ? '0' + d : 'a' + (d - 10));
        v >>= 4;
    }
    wn_write(1, buf + i, (size_t)(16 - i));
}

void wn_putdec(unsigned long v) {
    char buf[20];
    int i = 20;
    if (v == 0) {
        wn_puts("0");
        return;
    }
    while (v) {
        buf[--i] = (char)('0' + (v % 10));
        v /= 10;
    }
    wn_write(1, buf + i, (size_t)(20 - i));
}