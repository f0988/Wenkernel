/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_RES_WRC_ACCOUNT_H
#define WENKERNEL_KERNEL_RES_WRC_ACCOUNT_H

#include <stdint.h>

#include "kernel/res/wrc.h"

namespace wenkernel::sched {
struct Task;
}


namespace wenkernel::wrc::account {

bool enable();
bool enabled();

bool memory_alloc(uint64_t bytes);
void memory_free(uint64_t bytes);

void task_created(sched::Task* task);
void task_destroyed(sched::Task* task);
void cpu_tick(sched::Task* task);

void fd_allocated();
void fd_released();

/*
 * DMA / IRQ / 设备注册记账。DMA 以实际分配的字节数记 Dma，owner 由分配
 * 调用者提供（默认 kOwnerKernel）；IRQ 以注册条目数记 Irq，owner 与
 * IRQ 槽绑定；块设备与网络接口按注册条目数分别记 BlockDevice /
 * NetworkPort。记 Dma 失败时调用者必须释放已拿到的物理页；记 Irq 失败
 * 时不得写入 IRQ 槽或编程硬件。
 */
bool dma_alloc(uint64_t bytes, OwnerId owner, uint64_t device);
void dma_free(uint64_t bytes, OwnerId owner);
bool irq_acquired(OwnerId owner);
void irq_released(OwnerId owner);
bool block_registered();
void block_unregistered();
bool net_interface_registered();
void net_interface_unregistered();

Status set_cpu_budget(uint64_t global_ticks, uint64_t owner_ticks);
Status cpu_usage(OwnerId owner, uint64_t* ticks);
bool cpu_budget_exceeded(const sched::Task* task);

bool selftest();

} // namespace wenkernel::wrc::account

#endif /* WENKERNEL_KERNEL_RES_WRC_ACCOUNT_H */

