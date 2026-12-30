/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_TIME_TIMER_H
#define WENKERNEL_KERNEL_TIME_TIMER_H

namespace wenkernel::time {

/* 初始化系统滴答：编程 PIT、开放 IRQ0 并开启中断。 */
void timer_init(unsigned hz);

/* 切换到本地 APIC 定时器：使能 LAPIC，用 PIT 滴答校准后以周期模式运行，
 * 并屏蔽 PIT/IRQ0。返回是否成功（无 LAPIC 时返回 false）。 */
bool timer_apic_init(unsigned hz);

/* 自 timer_init 起的物理滴答计数。 */
unsigned long long timer_ticks();

/* 当前滴答频率（Hz）。 */
unsigned long long timer_frequency();

/* 由中断分发器在每次 IRQ0 时调用。 */
void timer_on_tick();

/* M11.1：SMP——BSP 校准出的 LAPIC 定时器周期（AP 直接复用同一值）。
 * 未校准时返回 0，AP 应跳过定时器编程。 */
unsigned long long timer_apic_period();

/* M26：TSC 高精度单调钟。PIT 标定一次（100 ms 忙等），标定失败或 CPU 无
 * invariant TSC 时 timer_tsc_hz() 返回 0，调用方须回退到滴答换算。 */
unsigned long long timer_tsc_hz();

/* 读 TSC 原始计数（已校准才有意义）。 */
unsigned long long tsc_now();

/* 单调时钟零点（标定结束时刻的 TSC）。 */
unsigned long long tsc_base();

} // namespace wenkernel::time

#endif /* WENKERNEL_KERNEL_TIME_TIMER_H */

