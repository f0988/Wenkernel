/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_IRQ_MSI_H
#define WENKERNEL_ARCH_X86_64_IRQ_MSI_H

/* M9.14：MSI/MSI-X 消息中断核心（LAPIC 直投向量，不经 IOAPIC）。
 *
 * 向量池 0x50..0xFE 共 175 个，桩在 isr.asm（msi_isr_table），
 * idt_init 逐向量装门；interrupt_dispatch 把该范围转给 msi_dispatch
 * 并做 LAPIC EOI（MSI 为边沿投递，无 IOAPIC EOI 寄存器交互）。
 *
 * 与 IRQ 核心的差异：没有 enable/disable 状态 —— 掩蔽发生在设备侧
 * （MSI 向量不编程/MSI-X entry 的 Vector Control bit0，设备即不投递），
 * 向量注册成功即视为可用。 */

namespace wenkernel::arch {

constexpr unsigned char MSI_VECTOR_BASE = 0x50;
constexpr unsigned MSI_VECTOR_COUNT = 0xAF; /* 175 */

using MsiHandler = bool (*)(unsigned vector, void* ctx);

/* 启动时清槽并打印核心就绪行。 */
bool msi_init();

/* 注册一个 MSI 向量，返回向量号（0x50..0xFE）或 -1（池满/参数错）。
 * WRC 计费与 Guardian 资源登记与 irq_request_owned 同构。 */
int msi_request(MsiHandler handler, void* ctx, const char* name);

/* 释放向量；in_service（处理中）时拒绝。 */
bool msi_free(unsigned vector);

/* 由 interrupt_dispatch 调用（0x50..0xFE 范围）。 */
void msi_dispatch(unsigned vector);

/* 观测接口。 */
unsigned msi_count();
unsigned msi_unhandled_count();
unsigned msi_duplicate_count();

/* 无硬件自测：注册/派发（模拟）/重入计数/释放。 */
bool msi_selftest();

} /* namespace wenkernel::arch */

#endif /* WENKERNEL_ARCH_X86_64_IRQ_MSI_H */

