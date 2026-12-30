/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_CPU_GDT_H
#define WENKERNEL_ARCH_X86_64_CPU_GDT_H

#include "arch/x86_64/cpu/cpu.h"

namespace wenkernel::arch {

/* 填充 CPU0 的 GDT/TSS 并装载（lgdt/ltr）。 */
void gdt_init();

/* M11.1：填充第 idx 个 CPU 的 GDT/TSS（不装载——装载由 SMP 蹦床完成）。 */
void gdt_init_cpu(unsigned idx, unsigned long long kstack_top);

/* 当前任务内核栈顶（TSS.rsp0 与 per-CPU kstack_top 同步更新）。 */
void tss_set_rsp0(unsigned long long top);

/* CPU0 idle 使用的启动内核栈顶（boot.asm 栈之外的常驻内核栈）。 */
unsigned long long boot_kernel_stack_top();

/* M11.1：per-CPU GDT 表基址（SMP 蹦床参数块引用）。 */
unsigned long long gdt_table_addr(unsigned idx);

/* GDT 表 limit（7 项 × 8 字节 - 1，全部 CPU 相同）。 */
unsigned gdt_table_limit();

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_CPU_GDT_H */

