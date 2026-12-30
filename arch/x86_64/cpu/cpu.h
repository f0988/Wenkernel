/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_CPU_CPU_H
#define WENKERNEL_ARCH_X86_64_CPU_CPU_H

#include <stddef.h>
#include <stdint.h>

namespace wenkernel::arch {

constexpr unsigned kMaxCpus = 8;

/*
 * M11.1：per-CPU 描述符。
 *
 * IA32_GS_BASE (MSR 0xC0000101) 指向本结构的实例；内核全树此前只用
 * FS base (0xC0000100) 做用户 TLS，GS 寄存器空闲，据此征用。
 * 布局被 syscall_entry.asm 以 gs: 偏移硬引用（0x00 内核栈顶、0x10 用户
 * rsp 暂存），改动偏移前必须同步汇编。
 */
struct Cpu {
    unsigned long long kstack_top;  /* +0x00 当前任务内核栈顶（gs:0x00） */
    Cpu*              self;        /* +0x08 自指针（this_cpu() gs:0x08） */
    unsigned long long user_rsp;    /* +0x10 syscall 入口暂存用户 rsp（gs:0x10） */
    void*             current;     /* +0x18 当前任务（sched::Task*） */
    void*             idle;        /* +0x20 本 CPU 的 idle 任务（sched::Task*） */
    void*             prev_task;   /* +0x28 本 CPU 上一次切走的任务（on_cpu 协议） */
    void*             tss;         /* +0x30 本 CPU 的 TSS */
    uint32_t          index;       /* +0x38 逻辑 CPU 号（BSP=0） */
    uint32_t          apic_id;     /* +0x3C */
    volatile uint32_t need_resched; /* +0x40 */
    volatile uint32_t online;      /* +0x44 */
};

static_assert(sizeof(Cpu) == 0x48, "Cpu layout is ABI for gs: offsets");
static_assert(offsetof(Cpu, kstack_top) == 0x00, "gs:0x00");
static_assert(offsetof(Cpu, self) == 0x08, "gs:0x08");
static_assert(offsetof(Cpu, user_rsp) == 0x10, "gs:0x10");
static_assert(offsetof(Cpu, current) == 0x18, "gs:0x18");
static_assert(offsetof(Cpu, index) == 0x38, "cpu index");

extern Cpu g_cpus[kMaxCpus];

/* smp.cpp 维护的在线 CPU 计数（BSP 恒在线，初值 1）。 */
extern volatile unsigned g_cpu_online_count;
unsigned cpu_online_count();

/* kmain 的第一条语句：登记 CPU0 并装载 GS base。
 * 必须先于任何可能触发异常/串口输出的代码执行。 */
void cpu_early_init();

inline Cpu* this_cpu() {
    Cpu* c;
    __asm__ volatile("movq %%gs:8, %0" : "=r"(c) :: "memory");
    return c;
}

inline unsigned cpu_index() {
    return this_cpu()->index;
}

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_CPU_CPU_H */

