/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/lib/memory.h"

#include <stdint.h>

/* 方向标志在 SysV ABI 下恒为 0；每条 rep 前显式 cld，反向拷贝后恢复，
 * 不把 DF 留在置位状态。rep movsb/stosb 走 CPU 的字符串引擎（支持
 * ERMS/FSRM 时短串也有硬件优化），比逐字节 volatile 循环快一个量级。 */
extern "C" void* memcpy(void* dst, const void* src, unsigned long size) {
    void* out = dst;
    __asm__ volatile("cld; rep movsb"
                     : "+D"(dst), "+S"(src), "+c"(size)
                     :
                     : "cc", "memory");
    return out;
}

extern "C" void* memmove(void* dst, const void* src, unsigned long size) {
    if (dst == src || size == 0) {
        return dst;
    }
    void* out = dst;
    if (reinterpret_cast<uintptr_t>(dst) < reinterpret_cast<uintptr_t>(src)) {
        __asm__ volatile("cld; rep movsb"
                         : "+D"(dst), "+S"(src), "+c"(size)
                         :
                         : "cc", "memory");
    } else {
        /* 反向复制：从最后一字节开始，处理 dst 与 src 重叠且 dst 在后的情况。 */
        unsigned char* d = static_cast<unsigned char*>(dst) + size - 1;
        const unsigned char* s = static_cast<const unsigned char*>(src) + size - 1;
        __asm__ volatile("std; rep movsb; cld"
                         : "+D"(d), "+S"(s), "+c"(size)
                         :
                         : "cc", "memory");
    }
    return out;
}

extern "C" void* memset(void* dst, int value, unsigned long size) {
    void* out = dst;
    __asm__ volatile("cld; rep stosb"
                     : "+D"(dst), "+c"(size)
                     : "a"(static_cast<unsigned char>(value))
                     : "cc", "memory");
    return out;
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
