/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_CPU_CPUID_H
#define WENKERNEL_ARCH_X86_64_CPU_CPUID_H

#include <stdint.h>

/* CPUID 指令封装 */

namespace wenkernel::arch {

struct CpuidResult {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
};

inline CpuidResult cpuid(uint32_t leaf, uint32_t subleaf = 0) {
    CpuidResult r;
    __asm__ volatile("cpuid"
                     : "=a"(r.eax), "=b"(r.ebx), "=c"(r.ecx), "=d"(r.edx)
                     : "a"(leaf), "c"(subleaf));
    return r;
}

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_CPU_CPUID_H */

