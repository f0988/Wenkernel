/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_IRQ_PIT_H
#define WENKERNEL_ARCH_X86_64_IRQ_PIT_H

#include <stdint.h>

/* 8253/8254 可编程间隔定时器（PIT） */

namespace wenkernel::arch {

/* 以给定频率（Hz）在通道 0 上编程方波模式，用于 IRQ0。 */
void pit_init(uint32_t hz);

/* 用通道 2 单次计数忙等约 ms 毫秒（不依赖中断，用于定时器校准）。 */
void pit_wait_ms(uint32_t ms);

/* PIT 输入时钟频率（Hz）。 */
constexpr uint32_t PIT_BASE_FREQUENCY = 1193182;

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_IRQ_PIT_H */

