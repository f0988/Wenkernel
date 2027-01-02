/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "kernel/mm/dma.h"
#include "arch/x86_64/mm/pagetable.h"
#include "kernel/driver/guardian.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/pmm.h"
#include "kernel/res/wrc.h"
#include "kernel/res/wrc_account.h"
#include "config/serial.h"

namespace wenkernel::mm {

namespace {

constexpr uint64_t kPageSize = 4096;
constexpr unsigned kMaxOrder = WENKERNEL_PMM_MAX_ORDER;

uint64_t s_total_bytes = 0;

void sync_barrier() {
    __asm__ volatile("" ::: "memory");
}

} // namespace

bool dma_alloc(uint64_t bytes, DmaBuffer* out) {
    /* 记账启用前统一挂到内核 owner，与 enable() 用快照建立基线保持一致；
     * 启用后驱动 probe 期间的分配才归属 owner_driver(id)。 */
    uint64_t owner = wenkernel::guardian::current_owner();
    if (!wrc::account::enabled()) {
        owner = wrc::kOwnerKernel;
    }
    return dma_alloc_owned(bytes, owner, 0, out);
}

bool dma_alloc_owned(uint64_t bytes, uint64_t owner, uint64_t device,
                     DmaBuffer* out) {
    if (out == nullptr || bytes == 0) {
        return false;
    }
    if (owner == wrc::kOwnerNone) {
        owner = wrc::kOwnerKernel;
    }

    const uint64_t pages = (bytes + kPageSize - 1) / kPageSize;
    unsigned order = 0;
    while (order < kMaxOrder && (1ULL << order) < pages) {
        order++;
    }
    if ((1ULL << order) < pages) {
        return false;
    }

    const uint64_t phys = pmm_alloc_pages(order);
    if (phys == 0) {
        return false;
    }

    void* virt = reinterpret_cast<void*>(wenkernel::arch::direct_map(phys));
    if (virt == nullptr) {
        pmm_release_pages(phys, order);
        return false;
    }

    const uint64_t allocated = 1ULL << (order + WENKERNEL_PAGE_SHIFT);
    if (!wrc::account::dma_alloc(allocated, owner, device)) {
        pmm_release_pages(phys, order);
        return false;
    }

    memset(virt, 0, allocated);
    __atomic_add_fetch(&s_total_bytes, allocated, __ATOMIC_RELAXED);

    out->virt = virt;
    out->phys = phys;
    out->size = allocated;
    out->order = order;
    out->valid = true;
    out->owner = owner;
    out->device = device;
    out->in_flight = 0;
    /* DMA 生命周期归驱动显式管理（selftest 除外，且驱动侧 DmaBuffer 均
     * 为静态/长寿命成员）：内核不再把调用者的 DmaBuffer* 自动登记进
     * Guardian 资源表——那会保存一个无生命周期保障的指针（常是栈地址），
     * 延迟或二次 release 时对悬垂指针 dma_free，进而把在用物理页归还
     * PMM 造成双重分配互踩。需要 Guardian 回收的驱动应自行 add_resource。 */
    return true;
}

bool dma_acquire(DmaBuffer* buffer) {
    if (buffer == nullptr || !buffer->valid) {
        return false;
    }
    __atomic_add_fetch(&buffer->in_flight, 1u, __ATOMIC_ACQ_REL);
    return true;
}

void dma_release(DmaBuffer* buffer) {
    if (buffer == nullptr || !buffer->valid) {
        return;
    }
    unsigned current = __atomic_load_n(&buffer->in_flight, __ATOMIC_ACQUIRE);
    while (current != 0) {
        if (__atomic_compare_exchange_n(&buffer->in_flight, &current,
                                        current - 1, false, __ATOMIC_ACQ_REL,
                                        __ATOMIC_ACQUIRE)) {
            return;
        }
    }
}

bool dma_free(DmaBuffer* buffer) {
    if (buffer == nullptr || !buffer->valid) {
        return false;
    }
    if (__atomic_load_n(&buffer->in_flight, __ATOMIC_ACQUIRE) != 0) {
        return false;
    }

    const uint64_t phys = buffer->phys;
    const unsigned order = buffer->order;
    const uint64_t bytes = buffer->size;
    const uint64_t owner = buffer->owner;
    *buffer = DmaBuffer{};
    __atomic_sub_fetch(&s_total_bytes, bytes, __ATOMIC_RELAXED);
    pmm_release_pages(phys, order);
    wrc::account::dma_free(bytes, owner);
    return true;
}

uint64_t dma_total_bytes() {
    return __atomic_load_n(&s_total_bytes, __ATOMIC_ACQUIRE);
}

uint64_t dma_virt_to_phys(const void* virt) {
    const uint64_t address = reinterpret_cast<uint64_t>(virt);
    if (address < wenkernel::arch::DIRECT_MAP_BASE) {
        return 0;
    }
    return address - wenkernel::arch::DIRECT_MAP_BASE;
}

void dma_sync_for_cpu(const DmaBuffer& buffer) {
    (void)buffer;
    sync_barrier();
}

void dma_sync_for_device(const DmaBuffer& buffer) {
    (void)buffer;
    sync_barrier();
}

#if WENKERNEL_SELFTEST
bool dma_selftest() {
    DmaBuffer buffer{};
    if (!dma_alloc(8192, &buffer)) {
        serial_puts_line("[dma] alloc failed");
        return false;
    }

    bool ok = buffer.valid && buffer.virt != nullptr && buffer.phys != 0 &&
              buffer.phys % kPageSize == 0 && buffer.size >= 8192 &&
              dma_virt_to_phys(buffer.virt) == buffer.phys;

    auto* bytes = static_cast<unsigned char*>(buffer.virt);
    for (uint64_t i = 0; i < buffer.size; i++) {
        if (bytes[i] != 0) {
            ok = false;
            break;
        }
    }
    bytes[0] = 0x5A;
    bytes[buffer.size - 1] = 0xA5;
    if (bytes[0] != 0x5A || bytes[buffer.size - 1] != 0xA5) {
        ok = false;
    }

    if (!dma_acquire(&buffer)) {
        ok = false;
    }
    if (dma_free(&buffer) || !buffer.valid) {
        ok = false;
    }
    dma_release(&buffer);
    if (!dma_free(&buffer)) {
        ok = false;
    }
    if (buffer.valid || buffer.virt != nullptr) {
        ok = false;
    }
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::mm


