/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/time/timer.h"
#include "arch/x86_64/apic/lapic.h"
#include "arch/x86_64/cpu/cpuid.h"
#include "arch/x86_64/irq/pic.h"
#include "arch/x86_64/irq/pit.h"

/* M29：Linux .ko 的 jiffies 需要随滴答递增；实现见 linux_modexport.cpp。 */
extern "C" void wenkernel_linux_jiffies_tick(void);

namespace wenkernel::time {
namespace {

volatile unsigned long long s_ticks = 0;
unsigned long long s_frequency = 100;
unsigned long long s_apic_period = 0; /* M11.1：BSP 校准出的 LAPIC 周期，AP 直接复用 */
/* M26：TSC 标定结果；0 表示不可用（无 invariant TSC 或标定失败）。 */
unsigned long long s_tsc_hz = 0;
/* 标定结束时刻的 TSC 计数，作为单调时钟零点。真机 TSC 上电值任意（可能
 * 已经是几万亿），不减基线的话启动瞬间的墙钟就会跳到几天后。 */
unsigned long long s_tsc_base = 0;

volatile unsigned long long s_cpu_user_ticks = 0;
volatile unsigned long long s_cpu_system_ticks = 0;
volatile unsigned long long s_cpu_idle_ticks = 0;
volatile unsigned long long s_cpu_irq_ticks = 0;
volatile unsigned long long s_context_switches = 0;

/* CPUID 8000_0007H:EDX bit8 = invariant TSC：频率不随 P-state/深度睡眠变化，
 * 只有这种 TSC 才能当墙钟用。裸机上没有这一位就回退滴答（笔记本变频会把
 * 墙钟拉歪）；虚拟机里 TSC 由 VMM 提供，恒定速率，hypervisor 位（CPUID.1:
 * ECX bit31）即可作为判据——QEMU 的 qemu64 默认并不置 invariant 位。 */
bool tsc_usable() {
    const arch::CpuidResult max = arch::cpuid(0x80000000u);
    if (max.eax >= 0x80000007u) {
        const arch::CpuidResult caps = arch::cpuid(0x80000007u);
        if ((caps.edx & (1u << 8)) != 0) {
            return true;
        }
    }
    const arch::CpuidResult base = arch::cpuid(1);
    return (base.ecx & (1u << 31)) != 0;
}

/* 用 PIT 通道 2 忙等 100 ms 标定 TSC 频率。pit_wait_ms 不依赖中断，
 * 因此可以在 timer_init 的 sti 之前调用。 */
void tsc_calibrate() {
    s_tsc_hz = 0;
    s_tsc_base = 0;
    if (!tsc_usable()) {
        return;
    }
    const unsigned long long t0 = tsc_now();
    for (int i = 0; i < 10; ++i) {
        arch::pit_wait_ms(10);
    }
    const unsigned long long t1 = tsc_now();
    if (t1 <= t0) {
        return;
    }
    s_tsc_hz = (t1 - t0) * 10ull;
    /* 标定结束即零点：与 timer_ticks() 的起点对齐（差 100 ms 的标定窗口）。 */
    s_tsc_base = t1;
}

} // namespace

void timer_init(unsigned hz) {
    if (hz == 0) {
        hz = 100;
    }
    s_frequency = hz;
    s_ticks = 0;

    arch::pit_init(hz);
    /* M26：滴答只有 10 ms 分辨率，clock_gettime/ping 这类需要亚毫秒的
     * 场景靠 TSC。标定放在开中断之前，避免 IRQ0 打断忙等窗口。 */
    tsc_calibrate();
    arch::pic_unmask(0);

    __asm__ volatile("sti");
}

bool timer_apic_init(unsigned hz) {
    if (hz == 0) {
        hz = 100;
    }
    if (!arch::lapic_init()) {
        return false;
    }

    /* 用 PIT 通道 2 忙等 100 ms（不依赖中断）来校准 LAPIC 定时器。 */
    arch::lapic_timer_prepare();
    for (int i = 0; i < 10; ++i) {
        arch::pit_wait_ms(10);
    }
    uint32_t remaining = arch::lapic_timer_current();
    uint32_t elapsed = 0xFFFFFFFFu - remaining;
    unsigned long long per_second = static_cast<unsigned long long>(elapsed) * 10;

    uint32_t period = static_cast<uint32_t>(per_second / hz);
    if (period < 2) {
        period = 2;
    }
    s_apic_period = period;
    arch::lapic_timer_start_periodic(period);

    /* 关闭 PIT 中断，此后滴答由 LAPIC 定时器驱动。 */
    arch::pic_mask(0);
    return true;
}

unsigned long long timer_ticks() {
    return s_ticks;
}

unsigned long long timer_frequency() {
    return s_frequency;
}

void timer_on_tick() {
    s_ticks = s_ticks + 1;
    /* M29：Linux .ko 通过 kallsyms 读 jiffies。SMP 下各 CPU 的 LAPIC
     * 定时器都会进来，用原子加避免丢计数。 */
    wenkernel_linux_jiffies_tick();
}

unsigned long long timer_apic_period() {
    return s_apic_period;
}

unsigned long long timer_tsc_hz() {
    return s_tsc_hz;
}

unsigned long long tsc_now() {
    unsigned lo = 0;
    unsigned hi = 0;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return (static_cast<unsigned long long>(hi) << 32) | lo;
}

unsigned long long tsc_base() {
    return s_tsc_base;
}

} // namespace wenkernel::time

/* 暴露给 Rust 原生 ABI 的内核桥（uptime / 频率 / RTC boot epoch）。 */
#include "drivers/rtc/rtc.h"

extern "C" unsigned long long wenkernel_uptime_ticks() {
    return wenkernel::time::timer_ticks();
}

extern "C" unsigned long long wenkernel_timer_frequency() {
    return wenkernel::time::timer_frequency();
}

extern "C" long long wenkernel_rtc_boot_epoch() {
    return rtc_boot_epoch();
}

extern "C" void wenkernel_time_account_tick(int is_user, int is_idle) {
    if (is_idle) {
        wenkernel::time::s_cpu_idle_ticks = wenkernel::time::s_cpu_idle_ticks + 1;
    } else if (is_user) {
        wenkernel::time::s_cpu_user_ticks = wenkernel::time::s_cpu_user_ticks + 1;
    } else {
        wenkernel::time::s_cpu_system_ticks = wenkernel::time::s_cpu_system_ticks + 1;
    }
}

extern "C" void wenkernel_time_account_context_switch(void) {
    wenkernel::time::s_context_switches = wenkernel::time::s_context_switches + 1;
}

extern "C" void wenkernel_time_cpu_stats(unsigned long long* user,
                                         unsigned long long* nice,
                                         unsigned long long* system,
                                         unsigned long long* idle,
                                         unsigned long long* iowait,
                                         unsigned long long* irq,
                                         unsigned long long* softirq,
                                         unsigned long long* steal,
                                         unsigned long long* ctxt) {
    if (user) *user = wenkernel::time::s_cpu_user_ticks;
    if (nice) *nice = 0;
    if (system) *system = wenkernel::time::s_cpu_system_ticks;
    if (idle) *idle = wenkernel::time::s_cpu_idle_ticks;
    if (iowait) *iowait = 0;
    if (irq) *irq = wenkernel::time::s_cpu_irq_ticks;
    if (softirq) *softirq = 0;
    if (steal) *steal = 0;
    if (ctxt) *ctxt = wenkernel::time::s_context_switches;
}

/* M26：单调时钟纳秒值。优先 TSC（亚微秒分辨率），未标定时回退到滴答换算
 * （10 ms 粒度）。gettimeofday/clock_gettime/time 都从这里取，这样 ping 之类
 * 测 RTT 的程序不会看到"全是整数毫秒"。 */
extern "C" unsigned long long wenkernel_monotonic_ns() {
    /* 注意：内核用 -nostdlib 链接，没有 libgcc 的 __udivti3，不能出现
     * 128 位除法。这里统一拆成「整秒 + 余数」：余数 < hz ≤ ~4e9，
     * 乘 1e9 仍在 64 位内。 */
    const unsigned long long hz = wenkernel::time::timer_tsc_hz();
    if (hz != 0) {
        const unsigned long long ticks =
            wenkernel::time::tsc_now() - wenkernel::time::tsc_base();
        const unsigned long long sec = ticks / hz;
        const unsigned long long rem = ticks % hz;
        return sec * 1000000000ull + (rem * 1000000000ull) / hz;
    }
    const unsigned long long freq = wenkernel::time::timer_frequency();
    if (freq == 0) {
        return 0;
    }
    const unsigned long long ticks = wenkernel::time::timer_ticks();
    const unsigned long long sec = ticks / freq;
    const unsigned long long rem = ticks % freq;
    return sec * 1000000000ull + (rem * 1000000000ull) / freq;
}


