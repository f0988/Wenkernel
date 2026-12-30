/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_IRQ_IRQWAIT_H
#define WENKERNEL_KERNEL_IRQ_IRQWAIT_H

/* M9.14：设备完成等待原语。
 *
 * 驱动上下文（含系统调用内，syscall 入口整体 cli、IF=0）等待设备
 * 完成时不再忙等：在检查序号与超时之后开一个极窄的 "sti; hlt" 窗口
 * —— sti 的生效延迟到下一条指令之后，hlt 一定以 IF=1 进入睡眠，
 * 设备 MSI/GSI 中断或下一次 LAPIC/PIT tick 都会把它唤醒；随后恢复
 * 调用方的 RFLAGS。窗口内等待任务不持有任何共享内核不变式（blk 的
 * io_lock 是自旋锁，唤醒后重取），tick 驱动的抢占是安全的。
 *
 * signal 侧（ISR 上下文）只做一次原子自增，唤醒靠 hlt 天然发生。 */

namespace wenkernel::irq {

struct IrqWait {
    volatile unsigned long long seq;
    unsigned long long seen; /* poll/wait 消费到的水位 */
};

void irqwait_init(IrqWait* w);

/* ISR 安全：中断上下文调用，只做原子自增。 */
void irqwait_signal(IrqWait* w);

/* 只查一次（不睡眠）：自 init/上次消费后是否收到过 signal。 */
bool irqwait_poll(IrqWait* w);

/* 阻塞等待（窄 hlt 窗口 + bh 排空 + 兜底自旋/超时）。
 * timeout_ticks 为 0 表示不设时限（仍受自旋预算约束）。 */
bool irqwait_wait(IrqWait* w, unsigned long long timeout_ticks);

/* 观测。 */
unsigned long long irqwait_signals();

/* 无硬件自测：直接 signal 后 poll/verify。 */
bool irqwait_selftest();

} /* namespace wenkernel::irq */

#endif /* WENKERNEL_KERNEL_IRQ_IRQWAIT_H */

