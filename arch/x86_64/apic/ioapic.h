/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_APIC_IOAPIC_H
#define WENKERNEL_ARCH_X86_64_APIC_IOAPIC_H

#include <stdint.h>

/* M9.2：I/O APIC（xAPIC MMIO）。当前只使用 MADT 中第一个、GSI base 为 0
 * 的 I/O APIC；超出 24 个 GSI 或不可用时由 IRQ 核心降级到 8259 PIC。 */

namespace wenkernel::arch {

constexpr unsigned IOAPIC_MAX_GSI = 24; /* 与 IDT 向量 0x20..0x37 对应 */

bool ioapic_init();
bool ioapic_available();

uint8_t  ioapic_id();
uint32_t ioapic_version();
uint32_t ioapic_gsi_base();
unsigned ioapic_gsi_count();

/* 配置一条重定向表项。vector 通常为 0x20 + gsi；masked=true 时先屏蔽。
 * 返回 false 表示该 GSI 超出本 I/O APIC 范围。 */
bool ioapic_program(uint32_t gsi, uint8_t vector, bool level,
                    bool active_low, bool masked);

/* 只修改屏蔽位，保留已配置的 vector/极性/触发方式。 */
bool ioapic_mask(uint32_t gsi, bool masked);

bool ioapic_is_level(uint32_t gsi);

/* 电平触发中断在 LAPIC EOI 之后还需要写 I/O APIC EOI 寄存器。 */
void ioapic_eoi(uint32_t gsi);

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_APIC_IOAPIC_H */

