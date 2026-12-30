/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_IRQ_PIC_H
#define WENKERNEL_ARCH_X86_64_IRQ_PIC_H

#include <stdint.h>

/* 8259A 可编程中断控制器（级联主/从片） */

namespace wenkernel::arch {

/* 把主片重映射到向量 0x20..0x27，从片到 0x28..0x2F，并屏蔽所有中断。 */
void pic_init();

void pic_mask(uint8_t irq);
void pic_unmask(uint8_t irq);

/* 发送中断结束命令（从片需先发从片 EOI）。 */
void pic_eoi(uint8_t irq);

/* 检测 IRQ7/IRQ15 伪中断（ISR 位未置位则不发 EOI）。 */
bool pic_is_spurious(uint8_t irq);

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_IRQ_PIC_H */

