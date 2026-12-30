/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/cpu/cpu.h"

#include "arch/x86_64/cpu/msr.h"

namespace wenkernel::arch {

Cpu g_cpus[kMaxCpus];

volatile unsigned g_cpu_online_count = 1;

unsigned cpu_online_count() {
    return g_cpu_online_count;
}

void cpu_early_init() {
    Cpu* c0 = &g_cpus[0];
    c0->self = c0;
    c0->index = 0;
    c0->apic_id = 0; /* 真实 APIC id 由 smp_init 用 lapic_id() 回填 */
    c0->online = 1;
    /* IA32_GS_BASE：内核只在 FS base (0xC0000100) 上承载用户 TLS，GS 空闲。
     * 注意 gdt_init() 的 reload_segments() 会从 GDT 重载 GS 隐藏基址（清零），
     * 故 gdt_init() 末尾会重写一次该 MSR；此处的写入只是让 kmain:302 与
     * gdt_init 之间潜在的 gs: 访问不至于读到全 0。 */
    write_msr(0xC0000101, (unsigned long long)(uintptr_t)c0);
}

} // namespace wenkernel::arch

