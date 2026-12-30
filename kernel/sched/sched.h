/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_SCHED_SCHED_H
#define WENKERNEL_KERNEL_SCHED_SCHED_H

#include "kernel/sched/task.h"

/*
 * EEVDF 调度器（M4）。
 * 每个物理滴答推进一次虚拟时间；按“虚拟截止时间最早者优先”选择合格任务。
 */

namespace wenkernel::sched {

constexpr u64 SCHED_VIRT_PER_TICK = 1000;   /* 每滴答的虚拟时间单位 */
constexpr u64 SCHED_BASE_SLICE_TICKS = 2;   /* nice 0 的基础时间片（滴答数） */

/* nice(-20..19) → 权重（nice 0 权重 1024）。 */
u64 sched_weight_from_nice(int nice);

/* 把当前上下文登记为 idle 任务并初始化调度器。 */
void sched_init();

/* M11.4：idle（内核线程共用）根页表物理地址；bootstrap 顶层用户任务
 * 的用户页也驻留其中。 */
unsigned long long sched_idle_root();

/* 开启抢占并切换到第一个就绪任务。 */
void sched_start();

/* M11.1：SMP——AP 上线前为其准备 per-CPU idle 任务（idx 从 1 起）。 */
void sched_ap_prepare(unsigned idx, unsigned long long kstack_top);

/* 触发一次调度（内部会管理中断开关）。 */
void schedule();

/* M11.1 修正：切换完成钩子——清掉被换出任务的 on_cpu。
 * 新任务首次被调度进来的入口（task_start_entry / task_clone_child_entry）
 * 必须调用它，否则被换出的父任务会一直是 Ready+on_cpu，pick_next 永久
 * 跳过它（单核上表现为父进程 wait4 永不返回）。 */
void sched_switch_done();

/* 由定时器中断调用：推进当前任务的虚拟时间并可能置位重调度标志。 */
void sched_tick();

/* 是否已请求重调度。 */
bool sched_need_resched();

/* 抢占禁用计数（per-CPU，M36）。
 * irqwait_wait() 在 `sti; hlt` 窗口里临时开中断等设备完成；如果此时定时器
 * 中断调 schedule() 把等待者换出，而等待者正持有设备 io_lock（blkdev）或
 * ext2 日志锁，单核上接手的另一个任务会在 IF=0 下自旋等同一把锁，持锁者
 * 永远回不来 → 整机静默死锁（无异常、无日志、无 [diag]）。
 * 进入该窗口前置位计数，schedule() 见计数非零直接返回，等 I/O 完成、锁
 * 释放后再允许抢占。 */
void sched_preempt_disable();
void sched_preempt_enable();
bool sched_preempt_disabled();

/* 当前任务主动让出 CPU。 */
void sched_yield();

/* 把任务加入就绪队列。 */
void sched_add_task(Task* t);

/* 新任务起始虚拟时间（取当前运行任务的 vruntime）。 */
i64 sched_now_vruntime();

/* 分配下一个 PID。 */
u64 sched_next_pid();

/* M8.6：阻塞当前任务（置 Blocked 后切换走；由 task_wake 恢复）。 */
void task_block();

/* M8.6：唤醒一个阻塞中的任务（置 Ready 并入就绪队列）。 */
void task_wake(Task* t);

/* 定时睡眠：当前任务阻塞 `ticks` 个时钟滴答，到点由 sched_tick 唤醒。
 *
 * 内核线程等周期事件**必须**用它，不能用 `hlt` 忙等：hlt 轮询的线程在
 * 调度器眼里永远处于 Ready，而 BSP 上的 idle 任务就是 kmain 的启动上下文
 * （不进就绪队列，只在 pick_next 返回空时才被选中）。一旦有线程长驻 Ready，
 * pick_next 永不返回空，启动上下文从此再也得不到 CPU——表现为串口在某个
 * 位置之后一行不出、且没有任何异常/锁诊断（2026-11-21 定位的 initramfs
 * 解包卡死即此形态：kflushd 在 [initramfs] entry 1 之后抢走 CPU 再不归还）。
 * idle 上下文调用本函数时退化为带中断的 hlt 等点（没有别的路径会唤醒它）。 */
void task_sleep_ticks(unsigned long long ticks);

/* 由 sched_tick 每滴答调用：唤醒睡眠到期的任务（返回时不影响当前任务）。 */
void task_sleep_tick();

/* M8.7：调用方已关中断时的就绪队列操作（futex/exec_group 等临界区使用）。 */
void sched_enqueue_ready_locked(Task* t);
void sched_remove_ready_locked(Task* t);

} // namespace wenkernel::sched

#endif /* WENKERNEL_KERNEL_SCHED_SCHED_H */

