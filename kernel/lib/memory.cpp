/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/lib/memory.h"

/* volatile 防止 GCC 在 freestanding 下把循环优化成对 memcpy/memset 自身的调用。 */
extern "C" void* memcpy(void* dst, const void* src, unsigned long size) {
    auto* out = static_cast<volatile unsigned char*>(dst);
    const auto* in = static_cast<const volatile unsigned char*>(src);
    for (unsigned long i = 0; i < size; i++) {
        out[i] = in[i];
    }
    return dst;
}

extern "C" void* memmove(void* dst, const void* src, unsigned long size) {
    auto* out = static_cast<volatile unsigned char*>(dst);
    const auto* in = static_cast<const volatile unsigned char*>(src);
    if (out == in || size == 0) {
        return dst;
    }
    if (out < in) {
        for (unsigned long i = 0; i < size; i++) {
            out[i] = in[i];
        }
    } else {
        /* 反向复制，处理 dst 与 src 重叠且 dst 在后的情况。 */
        for (unsigned long i = size; i > 0; i--) {
            out[i - 1] = in[i - 1];
        }
    }
    return dst;
}

extern "C" void* memset(void* dst, int value, unsigned long size) {
    auto* out = static_cast<volatile unsigned char*>(dst);
    const unsigned char byte = static_cast<unsigned char>(value);
    for (unsigned long i = 0; i < size; i++) {
        out[i] = byte;
    }
    return dst;
}

extern "C" int memcmp(const void* a, const void* b, unsigned long size) {
    const auto* pa = static_cast<const volatile unsigned char*>(a);
    const auto* pb = static_cast<const volatile unsigned char*>(b);
    for (unsigned long i = 0; i < size; i++) {
        if (pa[i] != pb[i]) {
            return pa[i] < pb[i] ? -1 : 1;
        }
    }
    return 0;
}
