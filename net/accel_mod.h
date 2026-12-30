/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_NET_ACCEL_MOD_H
#define WENKERNEL_NET_ACCEL_MOD_H

/*
 * 内核网络加速器模块化 ABI（M9.13）。
 *
 * 加速器实现搬入 modules/accel_mod.cpp 编译为可加载 .ko 模块；
 * net/accel.cpp 只保留 trampoline：net/accel.h 的 C++ 接口不变，
 * net/link.cpp 与 virtio-net 等调用方零改动，运行时经本 ops 表转发。
 *
 * 模块未加载（或加载失败）时 stub 走降级路径：available() 恒 false，
 * link 层收发/轮询自动回退通用驱动路径（与 M9.12 的回退设计一致）；
 * register_device 返回 -1（驱动照常走通用路径）。
 *
 * 布局约束：本头被核心与模块两侧 include，类型直接引用 net/accel.h，
 * 两侧同编译器（仅 -mcmodel 不同），ABI 布局一致。
 */

#include "net/accel.h"

#ifdef __cplusplus
extern "C" {
#endif

struct wenkernel_accel_modops {
    void (*init)();
    int (*register_device)(unsigned ifindex,
                           const wenkernel::net::accel::DeviceConfig& config,
                           const wenkernel::net::accel::Ops* ops, void* ctx);
    void (*unregister_device)(unsigned ifindex);

    bool (*available)(unsigned ifindex);

    void (*set_enabled)(bool on);
    bool (*enabled)();
    unsigned (*queue_count)(unsigned ifindex);
    unsigned (*queue_cpu)(unsigned ifindex, unsigned queue);
    wenkernel::net::accel::QueueState (*queue_state)(unsigned ifindex,
                                                 unsigned queue);

    bool (*transmit)(unsigned ifindex, const void* frame, unsigned length);
    unsigned (*transmit_batch)(unsigned ifindex, const void* const* frames,
                               const unsigned* lengths, unsigned count);
    bool (*transmit_mapped)(unsigned ifindex, uint64_t dma_phys,
                            unsigned length);

    void (*receive)(unsigned ifindex, const void* frame, unsigned length);
    unsigned (*poll)(unsigned ifindex);

    bool (*reset)(unsigned ifindex);

    const wenkernel::net::accel::Stats* (*stats)(unsigned ifindex);

    int (*attach_dma_region)(unsigned ifindex, void* virt, uint64_t phys,
                             unsigned size);
    bool (*detach_dma_region)(unsigned ifindex);
    int (*dma_buffer_alloc)(unsigned ifindex, unsigned size, void** virt,
                            uint64_t* phys);
    bool (*dma_buffer_free)(unsigned ifindex, const void* virt);
    unsigned (*dma_buffers_live)(unsigned ifindex);

    bool (*selftest)();
};

/*
 * 模块安装/卸除 ops（模块 init/exit 调用）。ops==NULL 表示卸除。
 * 返回 0 成功；非 0 表示安装失败（如已安装）。
 */
int wenkernel_accel_modops_install(const struct wenkernel_accel_modops* ops);

#ifdef __cplusplus
}
#endif

#endif /* WENKERNEL_NET_ACCEL_MOD_H */

