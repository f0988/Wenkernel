/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_RES_WRC_MOD_H
#define WENKERNEL_KERNEL_RES_WRC_MOD_H


#include "kernel/res/wrc.h"
#include "kernel/res/wrc_account.h"

#ifdef __cplusplus
extern "C" {
#endif

struct wenkernel_wrc_modops {
    /* ---- wrc 核心（wrc.h） ---- */
    wenkernel::wrc::Status (*init)();
    wenkernel::wrc::Status (*shutdown)();
    bool (*ready)();
    wenkernel::wrc::Status (*set_quota)(wenkernel::wrc::Kind kind,
                                    uint64_t global_limit,
                                    uint64_t owner_limit);
    wenkernel::wrc::Status (*reserve)(const wenkernel::wrc::Request& request,
                                  wenkernel::wrc::Handle* out);
    wenkernel::wrc::Status (*charge)(wenkernel::wrc::Kind kind,
                                 wenkernel::wrc::OwnerId owner, uint64_t amount);
    wenkernel::wrc::Status (*uncharge)(wenkernel::wrc::Kind kind,
                                   wenkernel::wrc::OwnerId owner,
                                   uint64_t amount);
    wenkernel::wrc::Status (*commit)(wenkernel::wrc::Handle handle,
                                 wenkernel::wrc::ReleaseFn release_fn,
                                 void* release_ctx);
    wenkernel::wrc::Status (*rollback)(wenkernel::wrc::Handle handle);
    wenkernel::wrc::Status (*release)(wenkernel::wrc::Handle handle);
    wenkernel::wrc::Status (*query)(wenkernel::wrc::Handle handle,
                                wenkernel::wrc::Info* out);
    wenkernel::wrc::Status (*kind_usage)(wenkernel::wrc::Kind kind,
                                     uint64_t* global_used);
    wenkernel::wrc::Status (*owner_usage)(wenkernel::wrc::OwnerId owner,
                                      wenkernel::wrc::Kind kind, uint64_t* used);
    wenkernel::wrc::Status (*group_create)(wenkernel::wrc::GroupId parent,
                                       wenkernel::wrc::GroupId* out);
    wenkernel::wrc::Status (*group_destroy)(wenkernel::wrc::GroupId group);
    wenkernel::wrc::Status (*group_set_quota)(wenkernel::wrc::GroupId group,
                                          wenkernel::wrc::Kind kind,
                                          uint64_t hard_limit,
                                          uint64_t soft_limit);
    wenkernel::wrc::Status (*group_bind_owner)(wenkernel::wrc::OwnerId owner,
                                           wenkernel::wrc::GroupId group);
    wenkernel::wrc::Status (*group_usage)(wenkernel::wrc::GroupId group,
                                      wenkernel::wrc::Kind kind, uint64_t* used,
                                      uint64_t* peak, bool* pressure);
    wenkernel::wrc::Status (*owner_group)(wenkernel::wrc::OwnerId owner,
                                      wenkernel::wrc::GroupId* out);
    wenkernel::wrc::Status (*pressure_subscribe)(
        wenkernel::wrc::GroupId group, wenkernel::wrc::Kind kind,
        wenkernel::wrc::PressureFn fn, void* ctx,
        wenkernel::wrc::SubscriptionId* out);
    wenkernel::wrc::Status (*pressure_unsubscribe)(
        wenkernel::wrc::SubscriptionId id);
    bool (*selftest)();

    /* ---- account 记账钩子（wrc_account.h） ---- */
    bool (*account_enable)();
    bool (*account_enabled)();
    bool (*memory_alloc)(uint64_t bytes);
    void (*memory_free)(uint64_t bytes);
    void (*task_created)(wenkernel::sched::Task* task);
    void (*task_destroyed)(wenkernel::sched::Task* task);
    void (*cpu_tick)(wenkernel::sched::Task* task);
    void (*fd_allocated)();
    void (*fd_released)();
    bool (*dma_alloc)(uint64_t bytes, wenkernel::wrc::OwnerId owner,
                      uint64_t device);
    void (*dma_free)(uint64_t bytes, wenkernel::wrc::OwnerId owner);
    bool (*irq_acquired)(wenkernel::wrc::OwnerId owner);
    void (*irq_released)(wenkernel::wrc::OwnerId owner);
    bool (*block_registered)();
    void (*block_unregistered)();
    bool (*net_interface_registered)();
    void (*net_interface_unregistered)();
    wenkernel::wrc::Status (*set_cpu_budget)(uint64_t global_ticks,
                                         uint64_t owner_ticks);
    wenkernel::wrc::Status (*cpu_usage)(wenkernel::wrc::OwnerId owner, uint64_t* ticks);
    bool (*cpu_budget_exceeded)(const wenkernel::sched::Task* task);
    bool (*account_selftest)();
};

/* 注：set_cpu_budget / cpu_usage 返回 wrc::Status（wrc_account.h 原型）。 */

/*
 * 模块安装/卸除 ops（模块 init/exit 调用）。ops==NULL 表示卸除。
 * 返回 0 成功；非 0 表示安装失败（如已安装）。
 */
int wenkernel_wrc_modops_install(const struct wenkernel_wrc_modops* ops);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_RES_WRC_MOD_H */

