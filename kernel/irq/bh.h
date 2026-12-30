/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_IRQ_BH_H
#define WENKERNEL_KERNEL_IRQ_BH_H

/* M9.14：底半部（bottom half）回调队列。
 *
 * ISR 只做“确认 + 置完成标志/入队”，重活（net::receive 与协议栈
 * 处理、错误恢复）在任务/空闲上下文跑 —— 内核结构（VFS dcache、
 * net 栈）当前无锁，M9.12 的前提是“处理程序内不重入”。
 *
 * 排空点：kmain 空闲循环（net::poll 之前）与 irqwait_wait 循环内。 */

namespace wenkernel::irq {

using BhFunc = void (*)(void* ctx);

bool bh_init();

/* ISR 安全：cli 下入队；满则计 overflow 并返回 false（调用方自行
 * 丢弃该次完成，靠下一次 poll/中断补上）。 */
bool bh_schedule(BhFunc fn, void* ctx);

/* 弹出并运行全部待办（回调在临界区外执行）。返回运行的回调数。
 * 重入保护：运行中再次进入直接返回 0（新入队的项留待下次）。 */
unsigned bh_run_pending();

bool bh_pending();
unsigned bh_overflow_count();
unsigned bh_run_total();

/* 无硬件自测：入队/排空/嵌套。 */
bool bh_selftest();

} /* namespace wenkernel::irq */

#endif /* WENKERNEL_KERNEL_IRQ_BH_H */

