/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * 内核网络加速器核心侧 trampoline（M9.13 模块化）。
 *
 * 实现已迁移至 modules/accel_mod.cpp（可加载 .ko 模块）。本文件保留
 * net/accel.h 声明的全部 C++ 接口：调用方（net/link.cpp、virtio-net
 * 等）零改动，运行时经 wenkernel_accel_modops_install 安装的 ops 表转发
 * 到模块实现；模块未加载时走降级路径（见各分支）。
 *
 * 降级语义（与 M9.12 的回退设计一致）：
 *   - available() 恒 false，link 层收发/轮询自动回退通用驱动路径；
 *   - register_device 返回 -1（驱动照常走通用路径）；
 *   - stats 返回 nullptr、queue_state 返回 Disabled、计数类返回 0；
 *   - 接收侧 receive 直接退化为接收方自身处理：模块未加载时暂存环
 *     不存在，调用方（link 层 set_rx_handler 的 handler 链）在
 *     available()==false 的判定下不会走到本路径；保留直传以策安全。
 */

#include "config/build.h"
#include "net/accel.h"
#include "net/accel_mod.h"

#include "net/link.h"

namespace wenkernel::net::accel {

namespace {

const wenkernel_accel_modops* g_ops = nullptr;

} // namespace

void init() {
    if (g_ops != nullptr) {
        g_ops->init();
    }
}

int register_device(unsigned ifindex, const DeviceConfig& config,
                    const Ops* ops, void* ctx) {
    if (g_ops != nullptr) {
        return g_ops->register_device(ifindex, config, ops, ctx);
    }
    return -1;
}

void unregister_device(unsigned ifindex) {
    if (g_ops != nullptr) {
        g_ops->unregister_device(ifindex);
    }
}

bool available(unsigned ifindex) {
    if (g_ops != nullptr) {
        return g_ops->available(ifindex);
    }
    return false;
}

void set_enabled(bool on) {
    if (g_ops != nullptr) {
        g_ops->set_enabled(on);
    }
}

bool enabled() {
    if (g_ops != nullptr) {
        return g_ops->enabled();
    }
    return false;
}

unsigned queue_count(unsigned ifindex) {
    if (g_ops != nullptr) {
        return g_ops->queue_count(ifindex);
    }
    return 0;
}

unsigned queue_cpu(unsigned ifindex, unsigned queue) {
    if (g_ops != nullptr) {
        return g_ops->queue_cpu(ifindex, queue);
    }
    return 0;
}

QueueState queue_state(unsigned ifindex, unsigned queue) {
    if (g_ops != nullptr) {
        return g_ops->queue_state(ifindex, queue);
    }
    return QueueState::Disabled;
}

bool transmit(unsigned ifindex, const void* frame, unsigned length) {
    if (g_ops != nullptr) {
        return g_ops->transmit(ifindex, frame, length);
    }
    return false;
}

unsigned transmit_batch(unsigned ifindex, const void* const* frames,
                        const unsigned* lengths, unsigned count) {
    if (g_ops != nullptr) {
        return g_ops->transmit_batch(ifindex, frames, lengths, count);
    }
    return 0;
}

bool transmit_mapped(unsigned ifindex, uint64_t dma_phys, unsigned length) {
    if (g_ops != nullptr) {
        return g_ops->transmit_mapped(ifindex, dma_phys, length);
    }
    return false;
}

void receive(unsigned ifindex, const void* frame, unsigned length) {
    if (g_ops != nullptr) {
        g_ops->receive(ifindex, frame, length);
        return;
    }
    /* 降级：无暂存环，直接上交链路层接收暂存区。 */
    receive_staged(ifindex, frame, length);
}

unsigned poll(unsigned ifindex) {
    if (g_ops != nullptr) {
        return g_ops->poll(ifindex);
    }
    return 0;
}

bool reset(unsigned ifindex) {
    if (g_ops != nullptr) {
        return g_ops->reset(ifindex);
    }
    return false;
}

const Stats* stats(unsigned ifindex) {
    if (g_ops != nullptr) {
        return g_ops->stats(ifindex);
    }
    return nullptr;
}

int attach_dma_region(unsigned ifindex, void* virt, uint64_t phys,
                     unsigned size) {
    if (g_ops != nullptr) {
        return g_ops->attach_dma_region(ifindex, virt, phys, size);
    }
    return -1;
}

bool detach_dma_region(unsigned ifindex) {
    if (g_ops != nullptr) {
        return g_ops->detach_dma_region(ifindex);
    }
    return false;
}

int dma_buffer_alloc(unsigned ifindex, unsigned size, void** virt,
                     uint64_t* phys) {
    if (g_ops != nullptr) {
        return g_ops->dma_buffer_alloc(ifindex, size, virt, phys);
    }
    return -1;
}

bool dma_buffer_free(unsigned ifindex, const void* virt) {
    if (g_ops != nullptr) {
        return g_ops->dma_buffer_free(ifindex, virt);
    }
    return false;
}

unsigned dma_buffers_live(unsigned ifindex) {
    if (g_ops != nullptr) {
        return g_ops->dma_buffers_live(ifindex);
    }
    return 0;
}

#if WENKERNEL_SELFTEST
bool selftest() {
    if (g_ops != nullptr) {
        return g_ops->selftest();
    }
    return false;
}
#endif /* WENKERNEL_SELFTEST */

/*
 * 模块 ops 安装入口（kallsyms 导出，模块 init/exit 调用）。
 * 重复安装拒绝（模块表保证同名模块唯一，防御性返回错误）。
 * 定义在 namespace 内以直接访问匿名空间的 g_ops。
 */
extern "C" int wenkernel_accel_modops_install(
    const struct wenkernel_accel_modops* ops) {
    if (g_ops != nullptr && ops != nullptr) {
        return -1; /* 已在运行，拒绝热替换 */
    }
    g_ops = ops;
    return 0;
}

} // namespace wenkernel::net::accel

