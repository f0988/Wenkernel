/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_APIC_LAPIC_H
#define WENKERNEL_ARCH_X86_64_APIC_LAPIC_H

#include <stdint.h>

namespace wenkernel::arch {

constexpr uint32_t LAPIC_TIMER_VECTOR = 0x40;
/* M11.1：跨 CPU 重调度 IPI（无 handler 数据工作，只置 need_resched）。 */
constexpr uint32_t LAPIC_RESCHED_VECTOR = 0x41;
constexpr uint32_t LAPIC_SPURIOUS_VECTOR = 0xFF;

/* BSP：探测 APIC、把本 CPU LAPIC 映射进内核高位虚地址并启用。
 * 只允许调用一次（映射建在当前 CR3 = 内核根上）。 */
bool lapic_init();

bool lapic_available();

/* 本 CPU 的 APIC ID。 */
unsigned lapic_id();

void lapic_eoi();

void lapic_timer_prepare();
unsigned lapic_timer_current();
void lapic_timer_start_periodic(uint32_t count);

/* M11.1：AP 侧的 per-CPU 寄存器设置（SVR/TPR/LVT 屏蔽）。
 * 不重复映射：xAPIC 下所有 CPU 的 LAPIC 共享同一物理地址
 * （总线路由），BSP 建好的 LAPIC_VADDR 映射对每个 CPU 都有效。 */
void lapic_ap_setup();

/* M11.1：INIT-SIPI-SIPI 上电序列与重调度 IPI。 */
void lapic_send_init(uint32_t apic_id);
void lapic_send_startup(uint32_t apic_id, uint32_t page_vector);
/* 广播（不含自身）：让所有 AP 立即重调度。 */
void lapic_send_resched();

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_APIC_LAPIC_H */

