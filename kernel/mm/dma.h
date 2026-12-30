/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_DMA_H
#define WENKERNEL_KERNEL_MM_DMA_H

#include <stdint.h>

/* M9.2：DMA 缓冲区。x86_64 无 IOMMU 时物理地址即设备 DMA 地址；
 * 内存与设备缓存一致性由 x86 硬件保证，sync 仅作为内存屏障。 */

namespace wenkernel::mm {

struct DmaBuffer {
    void*    virt;
    uint64_t phys;
    uint64_t size;
    unsigned order;
    bool     valid;
    uint64_t owner;     /* WRC owner（默认 kOwnerKernel） */
    uint64_t device;    /* 关联设备标识，供记账/诊断使用 */
    unsigned in_flight; /* 设备仍可能访问的引用计数 */
};

/* 分配 2^order 个连续页，清零并通过直接映射返回虚拟地址。
 * 默认 owner 为 WRC 的 kOwnerKernel、device 为 0；dma_alloc_owned 允许
 * 驱动用 owner_driver()/设备号标记归属。分配失败或配额拒绝时不改变状态。 */
bool dma_alloc(uint64_t bytes, DmaBuffer* out);
bool dma_alloc_owned(uint64_t bytes, uint64_t owner, uint64_t device,
                     DmaBuffer* out);

/* 设备开始/结束访问。driver 必须在把物理地址交给设备前 acquire，并在
 * 设备完成且驱动不再访问后 release。in_flight 非 0 时 dma_free 拒绝释放，
 * 防止设备仍在访问的 DMA 内存被回收。 */
bool dma_acquire(DmaBuffer* buffer);
void dma_release(DmaBuffer* buffer);

/* 释放缓冲区；in_flight 非 0 或无效时返回 false 且不释放。 */
bool dma_free(DmaBuffer* buffer);

/* 当前所有有效 DMA 缓冲区字节数（用于 WRC 启用时建立基线）。 */
uint64_t dma_total_bytes();

/* 直接映射区虚拟地址 -> 物理地址；失败返回 0。 */
uint64_t dma_virt_to_phys(const void* virt);

void dma_sync_for_cpu(const DmaBuffer& buffer);
void dma_sync_for_device(const DmaBuffer& buffer);

/* 分配/清零/物理地址/释放自测。 */
bool dma_selftest();

} // namespace wenkernel::mm

#endif /* WENKERNEL_KERNEL_MM_DMA_H */

