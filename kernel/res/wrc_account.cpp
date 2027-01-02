/* SPDX-License-Identifier: GPL-3.0-or-later */


#include "config/build.h"
#include "kernel/res/wrc_account.h"
#include "kernel/res/wrc_mod.h"

#include "kernel/sched/task.h"

namespace wenkernel::wrc {
/* 定义在 kernel/res/wrc.cpp：返回当前已安装的模块 ops 表（可空）。 */
const wenkernel_wrc_modops* modops_current();
} // namespace wenkernel::wrc

/* ops 表指针定义在 kernel/res/wrc.cpp 的匿名空间，本文件无法直接
 * 访问；account trampoline 经 wrc.cpp 提供的共享访问器
 * wenkernel::wrc::modops_current() 取表。 */

namespace wenkernel::wrc::account {

bool enabled() {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    return ops != nullptr && ops->account_enabled();
}

bool enable() {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return ops->account_enable();
    }
    return false;
}

bool memory_alloc(uint64_t bytes) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return ops->memory_alloc(bytes);
    }
    return true; /* 未加载：放行分配 */
}

void memory_free(uint64_t bytes) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->memory_free(bytes);
    }
}

void task_created(sched::Task* task) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->task_created(task);
    }
}

void task_destroyed(sched::Task* task) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->task_destroyed(task);
    }
}

void cpu_tick(sched::Task* task) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->cpu_tick(task);
    }
}

void fd_allocated() {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->fd_allocated();
    }
}

void fd_released() {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->fd_released();
    }
}

bool dma_alloc(uint64_t bytes, OwnerId owner, uint64_t device) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return ops->dma_alloc(bytes, owner, device);
    }
    return true; /* 未加载：放行分配 */
}

void dma_free(uint64_t bytes, OwnerId owner) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->dma_free(bytes, owner);
    }
}

bool irq_acquired(OwnerId owner) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return ops->irq_acquired(owner);
    }
    return true; /* 未加载：放行注册 */
}

void irq_released(OwnerId owner) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->irq_released(owner);
    }
}

bool block_registered() {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return ops->block_registered();
    }
    return true; /* 未加载：放行注册 */
}

void block_unregistered() {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->block_unregistered();
    }
}

bool net_interface_registered() {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return ops->net_interface_registered();
    }
    return true; /* 未加载：放行注册 */
}

void net_interface_unregistered() {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        ops->net_interface_unregistered();
    }
}

Status set_cpu_budget(uint64_t global_ticks, uint64_t owner_ticks) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return static_cast<Status>(
            ops->set_cpu_budget(global_ticks, owner_ticks));
    }
    return WrcNotInitialized;
}

Status cpu_usage(OwnerId owner, uint64_t* ticks) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return static_cast<Status>(ops->cpu_usage(owner, ticks));
    }
    return WrcNotInitialized;
}

bool cpu_budget_exceeded(const sched::Task* task) {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return ops->cpu_budget_exceeded(task);
    }
    return task != nullptr && task->wrc_cpu_budget_exceeded;
}

#if WENKERNEL_SELFTEST
bool selftest() {
    const wenkernel_wrc_modops* ops = wrc::modops_current();
    if (ops != nullptr) {
        return ops->account_selftest();
    }
    return false;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::wrc::account


