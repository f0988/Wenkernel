/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_CPU_MSR_H
#define WENKERNEL_ARCH_X86_64_CPU_MSR_H

#include <stdint.h>

/* 模型特定寄存器（MSR）访问 */

namespace wenkernel::arch {

inline uint64_t read_msr(uint32_t msr) {
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return (static_cast<uint64_t>(hi) << 32) | lo;
}

inline void write_msr(uint32_t msr, uint64_t value) {
    uint32_t lo = static_cast<uint32_t>(value);
    uint32_t hi = static_cast<uint32_t>(value >> 32);
    __asm__ volatile("wrmsr" ::"c"(msr), "a"(lo), "d"(hi));
}

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_CPU_MSR_H */

