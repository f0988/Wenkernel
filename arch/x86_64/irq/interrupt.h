/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_IRQ_INTERRUPT_H
#define WENKERNEL_ARCH_X86_64_IRQ_INTERRUPT_H

#include <stdint.h>

/*
 * 中断/异常帧。字段顺序与 arch/x86_64/irq/isr.asm 的 isr_common 压栈顺序一致：
 * 低地址在前 = rax..r15，随后 vector、error，最后由 CPU 压入 rip/cs/rflags。
 *
 * rsp/ss 仅在从 ring3（用户态）发生中断/异常时有效：此时 CPU 会紧随 rflags
 * 压入用户 rsp/ss，iretq 返回时也会从这里取值。M8.8 信号递送（中断路径）
 * 即通过改写这两个字段切换用户栈。
 */
struct InterruptFrame {
    uint64_t rax, rbx, rcx, rdx, rbp, rsi, rdi;
    uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
    uint64_t vector;
    uint64_t error;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
};

#ifdef __cplusplus
extern "C" {
#endif

void interrupt_dispatch(InterruptFrame* frame);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_ARCH_X86_64_IRQ_INTERRUPT_H */
