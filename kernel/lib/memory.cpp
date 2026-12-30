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
    if (size == 0) {
        return 0;
    }
    const unsigned char* pa = static_cast<const unsigned char*>(a);
    const unsigned char* pb = static_cast<const unsigned char*>(b);
    /* repe cmpsb 在首个不等字节处停下，或走完全部长度。两种情况都可直接
     * 取 SI/DI 刚比较过的那一字节（[-1]）：全部相等时两字节相同，差值为 0；
     * 不等时就是首个不等字节的有符号差。 */
    __asm__ volatile("cld; repe cmpsb"
                     : "+S"(pa), "+D"(pb), "+c"(size)
                     :
                     : "cc", "memory");
    return static_cast<int>(pa[-1]) - static_cast<int>(pb[-1]);
}
