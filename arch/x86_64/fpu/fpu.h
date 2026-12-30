/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_FPU_FPU_H
#define WENKERNEL_ARCH_X86_64_FPU_FPU_H

#include "kernel/sched/task.h"

/*
 * M9.3：每任务 x87/SSE 上下文。
 *
 * 策略：
 *  - 用户态允许 x87/SSE2；AVX 不启用（不设置 CR4.OSXSAVE/XCR0）。
 *  - 内核编译选项 -mgeneral-regs-only，普通内核代码不产生 FPU/SIMD 指令。
 *  - 任务切换使用 FXSAVE64/FXRSTOR64 保存/恢复 512 字节状态。
 *  - 内核若确需使用 FPU，必须用 kernel_begin()/kernel_end() 包裹，且期间
 *    不得睡眠或主动调度；当前内核没有 FPU 使用者。
 *  - SMP 前内核备份是单 CPU 全局变量；启用 SMP 时必须改为 per-CPU。
 */

namespace wenkernel::arch::fpu {

/* 检测 CPUID 并配置 CR0/CR4；返回是否启用 FPU 上下文。 */
bool init();

bool available();

/* M11.1：SMP——AP 上电后恢复 CR0/CR4 的 FPU 控制位（AP 复位会清掉
 * EM/TS/MP/NE 与 OSFXSR/OSXMMEXCPT，FXSAVE 在 OSFXSR=0 时 #UD）。
 * 不做探测、不改全局可用性；由 ap_entry64 调用。 */
void fpu_ap_init();

/* 把任务槽初始化为默认 FPU 状态（不改变当前 live 状态）。 */
bool init_task(sched::Task* t);

/* 保存/恢复任务槽；失败会计入 errors() 并返回 false。 */
bool save_task(sched::Task* t);
bool restore_task(sched::Task* t);

/* 把 current() 的 live 状态写入其任务槽。 */
bool save_live();

/* M8.8 信号帧：把 live 状态写入调用者提供的 512 字节、16 字节对齐缓冲区，
 * 以及从这样的缓冲区恢复 live 状态。两者都不经过任务槽，因此不会破坏
 * current 的已保存上下文；FPU 不可用时返回 false 且不写内存。 */
bool save_to(void* area);
bool restore_from(const void* area);

/* fork/clone：保存父任务 live 状态后复制到子任务槽。 */
bool inherit_state(sched::Task* parent, sched::Task* child);

/* 调度器切换点：保存 prev、恢复 next（不可用时空操作）。 */
void switch_tasks(sched::Task* prev, sched::Task* next);

/* 内核 FPU 使用临界区（单 CPU；内部关中断，禁止睡眠/调度）。 */
bool kernel_begin();
void kernel_end();

/* execve 成功：把 current 的 live 状态复位为 ABI 默认（不清 XMM 内容）。 */
void reset_live();

/* 不依赖调度的状态保存/恢复自测。 */
bool selftest();

/* 两个内核线程交替 yield 的上下文切换自测：先 start，调度结束后取结果。
 * result: -1=未完成，0=失败，1=通过。 */
bool context_selftest_start();
int context_selftest_result();

unsigned long long errors();

} // namespace wenkernel::arch::fpu

#endif /* WENKERNEL_ARCH_X86_64_FPU_FPU_H */

