/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_DRIVER_GUARDIAN_MOD_H
#define WENKERNEL_KERNEL_DRIVER_GUARDIAN_MOD_H

/*
 * Driver Guardian 模块化 ABI（M9.13）。
 *
 * Guardian 实现搬入 modules/guardian_mod.cpp 编译为可加载 .ko 模块；
 * kernel/driver/guardian.cpp 只保留 trampoline stub：头文件
 * kernel/driver/guardian.h 的 C++ 接口不变，调用方（device/irq/dma/
 * link/驱动）零改动，运行时经本 ops 表转发到模块内实现。
 *
 * 布局约束：本头被核心与模块两侧 include，函数指针类型直接引用
 * guardian.h 的 POD/函数签名，两侧同编译器（仅 -mcmodel 不同），
 * ABI 布局一致。模块 init() 时安装 ops，exit() 时以 NULL 卸除。
 * 未安装（模块未加载/加载失败）时 stub 走降级路径：所有守护 API
 * 返回失败/空，设备模型退回无守护直接 probe。
 */

#include "kernel/driver/guardian.h"

#ifdef __cplusplus
extern "C" {
#endif

struct wenkernel_guardian_modops {
    wenkernel::guardian::Handle (*register_driver)(
        const char* name, const wenkernel::guardian::Ops& ops, void* ctx);
    bool (*init)(wenkernel::guardian::Handle handle);
    bool (*init_absent_ok)(wenkernel::guardian::Handle handle);
    bool (*start)(wenkernel::guardian::Handle handle);
    bool (*stop)(wenkernel::guardian::Handle handle);
    bool (*reset)(wenkernel::guardian::Handle handle);
    bool (*unload)(wenkernel::guardian::Handle handle);

    bool (*add_resource)(wenkernel::guardian::Handle handle,
                         wenkernel::guardian::ResourceKind kind, uint64_t tag,
                         wenkernel::guardian::ReleaseFn release, void* ctx);
    unsigned (*release_all)(wenkernel::guardian::Handle handle);

    void (*push_context)(wenkernel::guardian::Handle handle, uint64_t wrc_owner);
    void (*pop_context)();
    wenkernel::guardian::Handle (*current_handle)();
    uint64_t (*current_owner)();
    bool (*track_resource)(wenkernel::guardian::ResourceKind kind, uint64_t tag,
                           wenkernel::guardian::ReleaseFn release, void* ctx);

    bool (*report_fault)(wenkernel::guardian::Handle handle,
                         wenkernel::guardian::FaultKind kind, long code,
                         const char* detail);
    bool (*recover)(wenkernel::guardian::Handle handle);

    bool (*set_timeout)(wenkernel::guardian::Handle handle,
                        unsigned long long timeout_ticks);
    bool (*note_progress)(wenkernel::guardian::Handle handle);
    bool (*check_timeout)(wenkernel::guardian::Handle handle,
                          unsigned long long now_ticks);

    wenkernel::guardian::State (*state)(wenkernel::guardian::Handle handle);
    bool (*status)(wenkernel::guardian::Handle handle,
                   wenkernel::guardian::Status* out);
    bool (*fault_at)(wenkernel::guardian::Handle handle, unsigned index,
                     wenkernel::guardian::Fault* out);
    unsigned (*count)();
    wenkernel::guardian::Handle (*handle_at)(unsigned index);

    const char* (*state_name)(wenkernel::guardian::State state);
    const char* (*resource_name)(wenkernel::guardian::ResourceKind kind);
    const char* (*fault_name)(wenkernel::guardian::FaultKind kind);
    void (*log_summary)();

    bool (*selftest)();
};

/*
 * 模块安装/卸除 ops。ops==NULL 表示卸除（模块 exit 路径）。
 * 返回 0 成功；非 0 表示安装失败（如已安装）。
 * 核心侧定义（guardian.cpp trampoline），经 kallsyms 导出给模块。
 */
int wenkernel_guardian_modops_install(const struct wenkernel_guardian_modops* ops);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_KERNEL_DRIVER_GUARDIAN_MOD_H */

