/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/cpu/smp.h"

#include <stdint.h>

#include "arch/x86_64/acpi/acpi.h"
#include "arch/x86_64/cpu/cpuid.h"
#include "arch/x86_64/apic/lapic.h"
#include "arch/x86_64/cpu/cpu.h"
#include "arch/x86_64/cpu/gdt.h"
#include "arch/x86_64/fpu/fpu.h"
#include "arch/x86_64/irq/idt.h"
#include "arch/x86_64/irq/pit.h"
#include "arch/x86_64/mm/pagetable.h"
#include "config/serial.h"
#include "kernel/sched/sched.h"
#include "kernel/time/timer.h"

/* objcopy 嵌入的蹦床二进制（见 wbuild.toml）。 */
extern "C" {
extern const unsigned char _binary_smp_trampoline_bin_start[];
extern const unsigned char _binary_smp_trampoline_bin_end[];
void ap_entry64();
}

namespace wenkernel::arch {

namespace {

constexpr unsigned AP_STACK_SIZE = 32768;
alignas(16) unsigned char s_ap_stacks[kMaxCpus][AP_STACK_SIZE];

/* 蹦床物理页与参数块（PMM 永不分配 <1 MiB）。 */
constexpr unsigned long long TRAMPOLINE_PHYS = 0x8000;

/* 逻辑 CPU 号分配（BSP 已占 0）。 */
unsigned s_cpu_count = 1;

void store_param16(unsigned long long addr, uint16_t v) {
    *(volatile uint16_t*)(uintptr_t)addr = v;
}
void store_param32(unsigned long long addr, uint32_t v) {
    *(volatile uint32_t*)(uintptr_t)addr = v;
}
void store_param64(unsigned long long addr, unsigned long long v) {
    *(volatile uint64_t*)(uintptr_t)addr = v;
}

} // namespace

/* AP 的 C 入口：蹦床已装好 GDT/TSS/GS/CR3/IDT 前的全部硬件状态。
 * 从这里开始走与 BSP 相同的内核约定（串口、日志、自旋锁都可用）。 */
void ap_entry64() {
    Cpu* me = this_cpu();

    idt_load();
    lapic_ap_setup();
    /* AP 复位清掉 CR0/CR4 的 FPU 控制位——不先恢复，后续任何
     * FXSAVE（含调度器切任务）都会 #UD。 */
    fpu::fpu_ap_init();

    /* AP 定时器：直接复用 BSP 校准出的周期（QEMU 各 vCPU 总线频率一致）。 */
    lapic_timer_prepare();
    const unsigned long long period = time::timer_apic_period();
    if (period >= 2) {
        lapic_timer_start_periodic((uint32_t)period);
    }

    /* 上线宣告（BSP 在 smp_init 里轮询此标志）。 */
    __asm__ volatile("" ::: "memory");
    me->online = 1;

    /* 进入调度器：第一次 schedule() 会把本上下文的 rsp 存进本 CPU 的
     * idle 任务（与 BSP 的 kmain 上下文同一套路）。 */
    me->current = me->idle;
    me->need_resched = 0;
    sched::schedule();

    /* 被切回 idle 上下文后在此空转：中断驱动重调度（与 BSP 的
     * idle_loop_forever 同构，但网络/PS2 轮询仍只在 BSP 上跑）。 */
    for (;;) {
        __asm__ volatile("hlt");
    }
}

bool smp_init() {
    if (!lapic_available()) {
        serial_puts_line("[smp] no local APIC; staying uniprocessor");
        return false;
    }
    const AcpiInfo& acpi = acpi_info();
    if (!acpi.has_madt) {
        serial_puts_line("[smp] no MADT; staying uniprocessor");
        return false;
    }
    const uint32_t bsp_apic = lapic_id();
    g_cpus[0].apic_id = bsp_apic;

    serial_write_str("[smp] bsp apic=");
    serial_write_dec(bsp_apic);
    serial_write_str(" madt cpus=");
    serial_write_dec(acpi.cpu_detail_count);
    serial_write_str("\n");

    int brought = 0;
    for (uint32_t e = 0; e < acpi.cpu_detail_count; ++e) {
        if (s_cpu_count >= kMaxCpus) {
            break;
        }
        const uint32_t apic_id = acpi.cpu_apic_ids[e];
        if (!acpi.cpu_enabled[e] || apic_id == bsp_apic) {
            continue;
        }

        const unsigned idx = s_cpu_count++;
        Cpu* cpu = &g_cpus[idx];
        cpu->self = cpu;
        cpu->index = idx;
        cpu->apic_id = apic_id;
        cpu->online = 0;
        cpu->need_resched = 0;

        const unsigned long long stack_top =
            (unsigned long long)(uintptr_t)&s_ap_stacks[idx][AP_STACK_SIZE];
        gdt_init_cpu(idx, stack_top);
        sched::sched_ap_prepare(idx, stack_top);

        /* 复制蹦床到 0x8000 并写参数块（恒等映射内直接写）。 */
        unsigned char* dst = (unsigned char*)(uintptr_t)TRAMPOLINE_PHYS;
        const unsigned char* src = _binary_smp_trampoline_bin_start;
        while (src != _binary_smp_trampoline_bin_end) {
            *dst++ = *src++;
        }
        store_param16(0x8300, (uint16_t)gdt_table_limit());
        store_param32(0x8302, (uint32_t)gdt_table_addr(idx));
        store_param64(0x8310, pagetable_current_root());
        store_param64(0x8318, stack_top);
        store_param64(0x8320, (unsigned long long)(uintptr_t)&ap_entry64);
        store_param64(0x8328, (unsigned long long)(uintptr_t)cpu);
        store_param32(0x8330, idx);
        __asm__ volatile("" ::: "memory");

        /* INIT-SIPI；100ms 未上线再补一个 SIPI（绝不通发两个 SIPI：
         * 第二个 SIPI 会把已在跑的 AP 重置回 16 位入口）。 */
        lapic_send_init(apic_id);
        pit_wait_ms(10);
        lapic_send_startup(apic_id, (uint32_t)(TRAMPOLINE_PHYS >> 12));

        bool online = false;
        for (int w = 0; w < 100; ++w) {
            if (cpu->online) {
                online = true;
                break;
            }
            pit_wait_ms(1);
        }
        if (!online) {
            lapic_send_startup(apic_id, (uint32_t)(TRAMPOLINE_PHYS >> 12));
            for (int w = 0; w < 100; ++w) {
                if (cpu->online) {
                    online = true;
                    break;
                }
                pit_wait_ms(1);
            }
        }

        if (online) {
            g_cpu_online_count = g_cpu_online_count + 1;
            brought++;
            serial_write_str("[smp] cpu ");
            serial_write_dec(idx);
            serial_write_str(" up (apic=");
            serial_write_dec(apic_id);
            serial_write_str(")\n");
        } else {
            serial_write_str("[smp] cpu ");
            serial_write_dec(idx);
            serial_write_str(" FAILED to start (apic=");
            serial_write_dec(apic_id);
            serial_write_str(")\n");
            s_cpu_count = idx; /* 回收逻辑槽位，但物理栈/GDT 槽不再复用 */
        }
    }

    serial_write_str("[smp] online cpus: ");
    serial_write_dec(g_cpu_online_count);
    serial_write_str("\n");
    if (g_cpu_online_count > 1) {
        /* 已知风险（docs/refactor_plan.md §5 的 SMP 遗留项）：页表修改只在本
         * CPU 上 invlpg，没有跨 CPU TLB shootdown IPI。共享 mm 的多线程进程
         * 在一个 CPU 上 munmap/mprotect/换出后，另一个 CPU 的 TLB 仍可能
         * 命中旧映射。触发条件是「共享地址空间 + 并发改映射」，单线程进程
         * 与 fork 出来的独立地址空间不受影响。 */
        serial_write_str("[smp] WARNING: no cross-CPU TLB shootdown; ");
        serial_puts_line("concurrent munmap/mprotect on a shared mm is unsafe");
    }
    return brought > 0;
}

} // namespace wenkernel::arch

extern "C" uint32_t wenkernel_cpu_count(void) {
    return (uint32_t)wenkernel::arch::g_cpu_online_count;
}

extern "C" void wenkernel_cpuinfo_ids(uint32_t* vendor0, uint32_t* vendor1, uint32_t* vendor2,
                                      uint32_t* family, uint32_t* model, uint32_t* stepping) {
    using wenkernel::arch::cpuid;
    const auto v = cpuid(0);
    if (vendor0) *vendor0 = v.ebx;
    if (vendor1) *vendor1 = v.edx;
    if (vendor2) *vendor2 = v.ecx;
    const auto f = cpuid(1);
    const uint32_t a = f.eax;
    const uint32_t base_family = (a >> 8) & 0xF;
    const uint32_t ext_family = (a >> 20) & 0xFF;
    const uint32_t base_model = (a >> 4) & 0xF;
    const uint32_t ext_model = (a >> 16) & 0xF;
    if (family) *family = base_family + ((base_family == 0xF) ? ext_family : 0);
    if (model) *model = (base_family == 0x6 || base_family == 0xF) ? ((ext_model << 4) | base_model) : base_model;
    if (stepping) *stepping = a & 0xF;
}

extern "C" uint32_t wenkernel_cpuinfo_brand(char* buf, uint32_t bufsz) {
    if (!buf || bufsz == 0) return 0;
    using wenkernel::arch::cpuid;
    const auto ext = cpuid(0x80000000u);
    if (ext.eax < 0x80000004u) {
        buf[0] = 0;
        return 0;
    }
    uint32_t n = 0;
    for (uint32_t leaf = 0x80000002u; leaf <= 0x80000004u; ++leaf) {
        const auto r = cpuid(leaf);
        const uint32_t v[4] = {r.eax, r.ebx, r.ecx, r.edx};
        for (int i = 0; i < 4 && n + 4 < bufsz; ++i) {
            for (int b = 0; b < 4 && n + 1 < bufsz; ++b) {
                const char c = (char)((v[i] >> (b * 8)) & 0xFF);
                if (c == 0) { buf[n] = 0; return n; }
                buf[n++] = c;
            }
        }
    }
    while (n > 0 && (buf[n - 1] == 0 || buf[n - 1] == ' ')) --n;
    buf[n] = 0;
    return n;
}

