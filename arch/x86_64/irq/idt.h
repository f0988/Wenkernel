/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_IRQ_IDT_H
#define WENKERNEL_ARCH_X86_64_IRQ_IDT_H

namespace wenkernel::arch {

/* 建立 256 项 IDT 并装载（0..31 异常，#DF 使用 IST1）。 */
void idt_init();

/* M11.1：SMP——AP 上重新装载全局 IDT（表本身共享，lidt 是 per-CPU 寄存器）。 */
void idt_load();

}

#endif /* WENKERNEL_ARCH_X86_64_IRQ_IDT_H */

