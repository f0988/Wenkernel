/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_IRQ_IRQ_H
#define WENKERNEL_ARCH_X86_64_IRQ_IRQ_H

#include <stdint.h>

/* M9.2：统一 IRQ 核心。GSI 0..23 固定使用 IDT 向量 0x20..0x37；
 * 有 I/O APIC 时走 I/O APIC，否则 GSI 0..15 降级到 8259 PIC。
 * GSI 0（定时器）和 GSI 2（PIC 级联）保留给既有路径，不在此注册。 */

namespace wenkernel::arch {

constexpr unsigned IRQ_MAX_GSI = 24;
constexpr uint8_t IRQ_VECTOR_BASE = 0x20;

/* ACPI MADT Interrupt Source Override flags。 */
constexpr uint16_t IRQ_FLAG_ACTIVE_LOW = 1u << 0;
constexpr uint16_t IRQ_FLAG_LEVEL      = 1u << 1;

using IrqHandler = bool (*)(unsigned gsi, void* ctx);

bool irq_init();

/* 注册 GSI；初始保持屏蔽，需再调用 irq_enable。 */
bool irq_request(unsigned gsi, uint16_t flags, IrqHandler handler,
                 void* ctx, const char* name);
/* 带 WRC owner 的注册变体；owner 为 0 时使用内核默认 owner。 */
bool irq_request_owned(unsigned gsi, uint16_t flags, IrqHandler handler,
                       void* ctx, const char* name, uint64_t owner);
/* 返回 GSI 的 WRC owner；未注册/越界返回 0。 */
uint64_t irq_owner(unsigned gsi);
/* 注销 IRQ 前必须先 irq_disable 并确保 handler 已返回；仍使能或
 * in_service 时 irq_free 返回 false，不改变槽位与记账。 */
bool irq_free(unsigned gsi);

bool irq_enable(unsigned gsi);
bool irq_disable(unsigned gsi);

/* 硬件分发路径使用：只有已注册且已使能的 GSI 才由 IRQ 核心接管。 */
bool irq_owns(unsigned gsi);
void irq_dispatch(unsigned gsi);
void irq_note_spurious(unsigned gsi);

/* ACPI ISA IRQ -> GSI（含 Interrupt Source Override）；无覆盖时恒等映射。 */
bool irq_isa_to_gsi(uint8_t isa_irq, uint32_t* gsi, uint16_t* flags);

/* 等待一次该 GSI 的中断；超时返回 false。调用时中断必须已开启。 */
bool irq_wait(unsigned gsi, unsigned long long timeout_ticks);

bool irq_using_ioapic();
unsigned irq_unhandled_count();
unsigned irq_spurious_count();
unsigned irq_duplicate_count();

/* 不接触真实设备的注册/分发/重复 EOI/未注册分发自测。 */
bool irq_selftest();

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_IRQ_IRQ_H */

