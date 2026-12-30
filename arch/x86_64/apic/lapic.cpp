/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/apic/lapic.h"

#include "arch/x86_64/cpu/msr.h"
#include "arch/x86_64/mm/pagetable.h"

namespace wenkernel::arch {

namespace {

constexpr unsigned long long LAPIC_VADDR = 0xFFFFD00000000000ULL; /* PML4 槽 416 */

constexpr uint32_t REG_ID = 0x020;
constexpr uint32_t REG_TPR = 0x080;
constexpr uint32_t REG_EOI = 0x0B0;
constexpr uint32_t REG_SVR = 0x0F0;
constexpr uint32_t REG_ICR_LOW = 0x300;
constexpr uint32_t REG_ICR_HIGH = 0x310;
constexpr uint32_t REG_LVT_TIMER = 0x320;
constexpr uint32_t REG_TIMER_INIT = 0x380;
constexpr uint32_t REG_TIMER_CUR = 0x390;
constexpr uint32_t REG_TIMER_DIV = 0x3E0;

constexpr uint32_t MSR_APIC_BASE = 0x1B;

volatile uint32_t* s_lapic = nullptr;

inline void reg_write(uint32_t off, uint32_t val) {
    s_lapic[off / 4] = val;
}

inline uint32_t reg_read(uint32_t off) {
    return s_lapic[off / 4];
}

bool cpuid_has_apic() {
    uint32_t edx;
    __asm__ volatile("cpuid" : "=d"(edx) : "a"(1u) : "ebx", "ecx");
    return (edx & (1u << 9)) != 0;
}

} // namespace

bool lapic_init() {
    if (!cpuid_has_apic()) {
        return false;
    }
    unsigned long long base = read_msr(MSR_APIC_BASE);
    base &= ~(1ULL << 10); /* 强制 xAPIC 模式 */
    base |= (1ULL << 11);  /* APIC 全局使能 */
    write_msr(MSR_APIC_BASE, base);

    const unsigned long long phys = base & 0x000FFFFFFFFFF000ULL;
    if (!pagetable_map(LAPIC_VADDR, phys, PTE_PRESENT | PTE_WRITE | PTE_PCD)) {
        return false;
    }
    s_lapic = (volatile uint32_t*)(uintptr_t)LAPIC_VADDR;

    reg_write(REG_TPR, 0);
    reg_write(REG_SVR, 0x100 | LAPIC_SPURIOUS_VECTOR);
    reg_write(REG_LVT_TIMER, 1u << 16); /* 先屏蔽 */
    return true;
}

bool lapic_available() {
    return s_lapic != nullptr;
}

unsigned lapic_id() {
    return s_lapic ? (reg_read(REG_ID) >> 24) : 0;
}

void lapic_eoi() {
    if (s_lapic) {
        reg_write(REG_EOI, 0);
    }
}

void lapic_timer_prepare() {
    if (!s_lapic) {
        return;
    }
    reg_write(REG_TIMER_DIV, 3); /* ÷16 */
    reg_write(REG_LVT_TIMER, 1u << 16);
    reg_write(REG_TIMER_INIT, 0xFFFFFFFFu);
}

unsigned lapic_timer_current() {
    return s_lapic ? reg_read(REG_TIMER_CUR) : 0;
}

void lapic_timer_start_periodic(uint32_t count) {
    if (!s_lapic) {
        return;
    }
    reg_write(REG_LVT_TIMER, LAPIC_TIMER_VECTOR | (1u << 17)); /* 周期模式 */
    reg_write(REG_TIMER_INIT, count);
}

void lapic_ap_setup() {
    if (!s_lapic) {
        return;
    }
    /* AP 复位后 MSR 里的 APIC 使能位可能被清；重新使能（xAPIC 模式）。 */
    unsigned long long base = read_msr(MSR_APIC_BASE);
    base &= ~(1ULL << 10);
    base |= (1ULL << 11);
    write_msr(MSR_APIC_BASE, base);

    reg_write(REG_TPR, 0);
    reg_write(REG_SVR, 0x100 | LAPIC_SPURIOUS_VECTOR);
    reg_write(REG_LVT_TIMER, 1u << 16);
}

namespace {

/* ICR 写入前等待 Delivery Status 回 idle（位 12）。 */
void wait_icr_idle() {
    for (int i = 0; i < 100000; ++i) {
        if ((reg_read(REG_ICR_LOW) & (1u << 12)) == 0) {
            return;
        }
        __asm__ volatile("pause");
    }
}

} // namespace

void lapic_send_init(uint32_t apic_id) {
    if (!s_lapic) {
        return;
    }
    wait_icr_idle();
    reg_write(REG_ICR_HIGH, (uint32_t)apic_id << 24);
    reg_write(REG_ICR_LOW, 0x4500u); /* INIT，向量 0 */
}

void lapic_send_startup(uint32_t apic_id, uint32_t page_vector) {
    if (!s_lapic) {
        return;
    }
    wait_icr_idle();
    reg_write(REG_ICR_HIGH, (uint32_t)apic_id << 24);
    reg_write(REG_ICR_LOW, page_vector | (6u << 8)); /* SIPI */
}

void lapic_send_resched() {
    if (!s_lapic) {
        return;
    }
    wait_icr_idle();
    reg_write(REG_ICR_HIGH, 0);
    reg_write(REG_ICR_LOW,
              LAPIC_RESCHED_VECTOR | (3u << 18)); /* all-excl-self */
}

} // namespace wenkernel::arch

