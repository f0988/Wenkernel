/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/virtio/virtio_blk.h"

#include "arch/x86_64/mm/pagetable.h"
#include "config/serial.h"
#include "drivers/virtio/virtio_pci.h"
#include "kernel/blk/blkdev.h"
#include "kernel/device/device.h"
#include "kernel/driver/guardian.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/mm/pmm.h"
#include "kernel/time/timer.h"

namespace wenkernel::virtio {

namespace {

/* virtio-blk 的 PCI device id：transitional 0x1001 / modern-only 0x1042。 */
constexpr uint16_t kVendorId = 0x1AF4;
constexpr uint16_t kDeviceIdLegacy = 0x1001;
constexpr uint16_t kDeviceIdModern = 0x1042;

constexpr unsigned kQueueSize = 8;
constexpr unsigned kRequestTimeoutSeconds = 5;

constexpr uint16_t kDescNext = 0x1;
constexpr uint16_t kDescWrite = 0x2;

struct VirtqDesc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
};

struct VirtqAvail {
    uint16_t flags;
    uint16_t idx;
    uint16_t ring[kQueueSize];
};

struct VirtqUsedElem {
    uint32_t id;
    uint32_t len;
};

struct VirtqUsed {
    uint16_t flags;
    uint16_t idx;
    VirtqUsedElem ring[kQueueSize];
};

static_assert(sizeof(VirtqDesc) == 16, "virtqueue descriptor must be 16 bytes");
static_assert(sizeof(VirtqUsedElem) == 8, "virtqueue used element must be 8 bytes");

struct VirtioBlkReqHdr {
    uint32_t type; /* 0 = 读（IN），1 = 写（OUT） */
    uint32_t ioprio;
    uint64_t sector;
};

/* 一次 dma_alloc 的固定布局。 */
constexpr unsigned kDescOff = 0x000;
constexpr unsigned kAvailOff = 0x100;
constexpr unsigned kUsedOff = 0x200;
constexpr unsigned kReqHdrOff = 0x400;
constexpr unsigned kReqStatusOff = 0x420;
constexpr unsigned kDataOff = 0x800;
constexpr unsigned kDmaBytes = 8192;

struct VirtioBlk {
    PciTransport transport;
    wenkernel::mm::DmaBuffer dma;
    volatile VirtqDesc* desc;
    volatile VirtqAvail* avail;
    volatile VirtqUsed* used;
    VirtioBlkReqHdr* req_hdr;
    unsigned char* req_status;
    unsigned char* data;
    uint64_t capacity; /* 512B 扇区数 */
    uint16_t used_idx;
    int blk_index;
    uint32_t guardian;
    bool in_use;
};

VirtioBlk g_blk;

inline void barrier() {
    __asm__ volatile("" ::: "memory");
}

void reset_queue(VirtioBlk* dev) {
    (void)pci_transport_reset(dev->transport);
    memset(const_cast<VirtqDesc*>(dev->desc), 0, sizeof(VirtqDesc) * kQueueSize);
    dev->avail->flags = 0;
    dev->avail->idx = 0;
    dev->used->flags = 0;
    dev->used->idx = 0;
    dev->used_idx = 0;
    barrier();
    if (!pci_transport_setup_queue(dev->transport, 0, dev->dma.phys + kDescOff,
                                   dev->dma.phys + kAvailOff, dev->dma.phys + kUsedOff,
                                   kQueueSize)) {
        return;
    }
    (void)pci_transport_start(dev->transport);
}

void release_blk_device(void* ctx) {
    VirtioBlk* dev = static_cast<VirtioBlk*>(ctx);
    if (dev == nullptr) {
        return;
    }
    if (dev->blk_index >= 0) {
        blk::blk_unregister(static_cast<unsigned>(dev->blk_index));
        dev->blk_index = -1;
    }
}

void release_dma_buffer(void* ctx) {
    VirtioBlk* dev = static_cast<VirtioBlk*>(ctx);
    if (dev != nullptr && dev->dma.valid) {
        wenkernel::mm::dma_free(&dev->dma);
    }
}

bool reset_device(wenkernel::device::Device& device) {
    VirtioBlk* dev = static_cast<VirtioBlk*>(device.driver_data);
    if (dev == nullptr || !dev->in_use) {
        return false;
    }
    reset_queue(dev);
    return true;
}

long blk_io(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write) {
    VirtioBlk* dev = static_cast<VirtioBlk*>(ctx);
    if (dev == nullptr || !dev->in_use || sectors == 0) {
        return -WENKERNEL_EINVAL;
    }
    /* M10.11 诊断+自愈：g_blk 在 BSS，已知 MM 双重释放/野写会污染它。
     * req_hdr 被踩会让下面的 ->sector 写触发内核 #PF panic（实测 fault
     * 在 direct_map(phys≈255MiB)>RAM）。这里先校验 req_hdr 是否仍等于
     * dma.virt+kReqHdrOff：不一致即打印 req_hdr/expect/dma.phys 定位是
     * 单指针还是整个 dma 结构被覆写；dma.virt 仍有效时从它重建全部指针
     * 自愈，避免 panic 并让 boot 继续暴露后续症状。 */
    {
        unsigned char* base = static_cast<unsigned char*>(dev->dma.virt);
        VirtioBlkReqHdr* expect_hdr = reinterpret_cast<VirtioBlkReqHdr*>(base + kReqHdrOff);
        const uint64_t virt_phys = wenkernel::mm::dma_virt_to_phys(dev->dma.virt);
        const uint64_t ram = wenkernel::mm::pmm_total_bytes();
        const bool phys_ok = dev->dma.phys != 0 && dev->dma.phys + kDmaBytes <= ram;
        /* 关键：range/一致性检查抓不到「被覆写成自洽 bogus 值」的 dma
         * （virt=direct_map(bogus_phys)、req_hdr=virt+0x400 三者互相一致，
         * 且 bogus_phys 在 ram 范围内但 direct_map 实际未映射该页）。必须
         * 查 req_hdr 目标页是否真的 present，否则下面写 ->sector 直接 #PF。 */
        /* M10.17：DMA 缓冲在直接映射区，由 2 MiB 大页承载；pagetable_get
         * 只认 4 KiB 叶子，会把正常缓冲误判为未映射，必须用大页感知版本。 */
        const bool hdr_mapped =
            wenkernel::arch::pagetable_is_mapped(reinterpret_cast<uint64_t>(dev->req_hdr));
        if (dev->req_hdr != expect_hdr || virt_phys != dev->dma.phys || !phys_ok || !hdr_mapped) {
            serial_write_str("[virtio] blk CORRUPT req_hdr=");
            serial_write_hex(reinterpret_cast<uint64_t>(dev->req_hdr));
            serial_write_str(" expect=");
            serial_write_hex(reinterpret_cast<uint64_t>(expect_hdr));
            serial_write_str(" dma.phys=");
            serial_write_hex(dev->dma.phys);
            serial_write_str(" dma.virt=");
            serial_write_hex(reinterpret_cast<uint64_t>(dev->dma.virt));
            serial_write_str(" virt->phys=");
            serial_write_hex(virt_phys);
            serial_write_str(" ram=");
            serial_write_hex(ram);
            serial_write_str(" hdr_mapped=");
            serial_write_dec(hdr_mapped ? 1 : 0);
            serial_puts_line("");
            const bool expect_mapped =
                wenkernel::arch::pagetable_is_mapped(reinterpret_cast<uint64_t>(expect_hdr));
            if (phys_ok && virt_phys == dev->dma.phys && expect_mapped) {
                /* dma 自洽、phys 在 RAM 内、expect_hdr 已映射：仅 req_hdr 被踩，重建自愈。 */
                dev->desc = reinterpret_cast<volatile VirtqDesc*>(base + kDescOff);
                dev->avail = reinterpret_cast<volatile VirtqAvail*>(base + kAvailOff);
                dev->used = reinterpret_cast<volatile VirtqUsed*>(base + kUsedOff);
                dev->req_hdr = expect_hdr;
                dev->req_status = base + kReqStatusOff;
                dev->data = base + kDataOff;
            } else {
                /* dma.phys 越界 / dma 结构被覆写 / expect_hdr 也未映射：返回 EIO 避免 #PF panic。 */
                return -WENKERNEL_EIO;
            }
        }
    }
    if (dev->capacity == 0 || lba + sectors > dev->capacity) {
        return -WENKERNEL_EIO;
    }
    const unsigned bytes = sectors * blk::kSectorSize;
    if (bytes > blk::kMaxIoBytes) {
        return -WENKERNEL_EINVAL;
    }

    if (write) {
        memcpy(dev->data, buf, bytes);
    }
    dev->req_hdr->type = write ? 1u : 0u;
    dev->req_hdr->ioprio = 0;
    dev->req_hdr->sector = lba;
    *dev->req_status = 0xFF;

    dev->desc[0].addr = dev->dma.phys + kReqHdrOff;
    dev->desc[0].len = sizeof(VirtioBlkReqHdr);
    dev->desc[0].flags = kDescNext;
    dev->desc[0].next = 1;
    dev->desc[1].addr = dev->dma.phys + kDataOff;
    dev->desc[1].len = bytes;
    dev->desc[1].flags = static_cast<uint16_t>(kDescNext | (write ? 0 : kDescWrite));
    dev->desc[1].next = 2;
    dev->desc[2].addr = dev->dma.phys + kReqStatusOff;
    dev->desc[2].len = 1;
    dev->desc[2].flags = kDescWrite;
    dev->desc[2].next = 0;
    barrier();

    const uint16_t slot = static_cast<uint16_t>(dev->avail->idx % kQueueSize);
    dev->avail->ring[slot] = 0;
    barrier();
    dev->avail->idx = static_cast<uint16_t>(dev->avail->idx + 1);
    barrier();
    pci_transport_notify(dev->transport);

    const uint64_t frequency = wenkernel::time::timer_frequency();
    const uint64_t deadline = wenkernel::time::timer_ticks() +
                              (frequency == 0 ? 1000000 : frequency) *
                                  kRequestTimeoutSeconds;
    /* 该阶段可能处于 IF=0（例如启动期自测），timer_ticks() 不会前进，
     * 因此额外用 spin 上限保证超时路径一定可达。 */
    constexpr unsigned long long kTimeoutSpins = 50000000ULL;
    unsigned long long spins = 0;
    while (dev->used->idx == dev->used_idx) {
        /* M9.14：中断驱动化后等待走 irqwait（sti;hlt 窗口 + bh 排空），
         * CPU 在设备完成前真正睡眠；轮询降级路径保留旧逻辑
         * （timer_ticks + spin 上限），供 MSI/MSI-X/INTx 全部失败时使用。 */
        if (dev->transport.irq_ready) {
            if (!pci_transport_wait_queue(
                    dev->transport, 0,
                    (frequency == 0 ? 1000000 : frequency) *
                        kRequestTimeoutSeconds)) {
                serial_puts_line("[virtio] blk request timeout");
                if (dev->guardian != wenkernel::guardian::kInvalidHandle) {
                    (void)wenkernel::guardian::report_fault(
                        dev->guardian, wenkernel::guardian::FaultKind::Timeout,
                        -WENKERNEL_ETIMEDOUT, "blk request timeout");
                    if (!wenkernel::guardian::recover(dev->guardian)) {
                        serial_puts_line(
                            "[virtio] blk timeout budget exhausted, device isolated");
                        dev->in_use = false;
                        return -WENKERNEL_EIO;
                    }
                } else {
                    reset_queue(dev);
                }
                return -WENKERNEL_EIO;
            }
            continue; /* seq 已推进，重查 used->idx */
        }
        if (wenkernel::time::timer_ticks() >= deadline || ++spins >= kTimeoutSpins) {
            serial_puts_line("[virtio] blk request timeout");
            if (dev->guardian != wenkernel::guardian::kInvalidHandle) {
                (void)wenkernel::guardian::report_fault(
                    dev->guardian, wenkernel::guardian::FaultKind::Timeout,
                    -WENKERNEL_ETIMEDOUT, "blk request timeout");
                if (!wenkernel::guardian::recover(dev->guardian)) {
                    serial_puts_line(
                        "[virtio] blk timeout budget exhausted, device isolated");
                    dev->in_use = false;
                    return -WENKERNEL_EIO;
                }
            } else {
                reset_queue(dev);
            }
            return -WENKERNEL_EIO;
        }
        __asm__ volatile("pause");
    }
    barrier();

    const uint16_t done_slot = static_cast<uint16_t>(dev->used_idx % kQueueSize);
    const uint32_t id = dev->used->ring[done_slot].id;
    dev->used_idx = static_cast<uint16_t>(dev->used_idx + 1);
    barrier();

    if (id != 0 || *dev->req_status != 0) {
        serial_puts_line("[virtio] blk request error, resetting queue");
        if (dev->guardian != wenkernel::guardian::kInvalidHandle) {
            (void)wenkernel::guardian::report_fault(
                dev->guardian, wenkernel::guardian::FaultKind::ErrorReturn,
                -WENKERNEL_EIO, "blk request error");
        }
        reset_queue(dev);
        return -WENKERNEL_EIO;
    }
    if (!write) {
        memcpy(buf, dev->data, bytes);
    }
    return 0;
}

bool match(const wenkernel::device::Device& device) {
    if (device.vendor_id != kVendorId) {
        return false;
    }
    return device.device_id == kDeviceIdLegacy || device.device_id == kDeviceIdModern;
}

bool probe(wenkernel::device::Device& device) {
    if (g_blk.in_use) {
        return false;
    }
    g_blk = VirtioBlk{};
    VirtioBlk* dev = &g_blk;

    if (!pci_transport_init(device, &dev->transport)) {
        return false;
    }
    if (!wenkernel::mm::dma_alloc(kDmaBytes, &dev->dma)) {
        serial_puts_line("[virtio] blk dma_alloc failed");
        return false;
    }
    if (!wenkernel::guardian::add_resource(
            device.guardian, wenkernel::guardian::ResourceKind::Dma,
            dev->dma.phys, release_dma_buffer, dev)) {
        serial_puts_line("[virtio] blk guardian dma track failed");
        wenkernel::mm::dma_free(&dev->dma);
        return false;
    }
    unsigned char* base = static_cast<unsigned char*>(dev->dma.virt);
    dev->desc = reinterpret_cast<volatile VirtqDesc*>(base + kDescOff);
    dev->avail = reinterpret_cast<volatile VirtqAvail*>(base + kAvailOff);
    dev->used = reinterpret_cast<volatile VirtqUsed*>(base + kUsedOff);
    dev->req_hdr = reinterpret_cast<VirtioBlkReqHdr*>(base + kReqHdrOff);
    dev->req_status = base + kReqStatusOff;
    dev->data = base + kDataOff;

    const uint64_t capacity = pci_transport_read_config_u64(dev->transport);
    if (capacity == 0) {
        serial_puts_line("[virtio] blk capacity is zero");
        return false;
    }
    dev->capacity = capacity;

    if (!pci_transport_setup_queue(dev->transport, 0, dev->dma.phys + kDescOff,
                                   dev->dma.phys + kAvailOff, dev->dma.phys + kUsedOff,
                                   kQueueSize)) {
        serial_puts_line("[virtio] blk queue setup failed");
        return false;
    }
    /* 环形索引按编译期 kQueueSize 取模，实际队列大小必须一致。 */
    if (dev->transport.queue_size != kQueueSize) {
        serial_puts_line("[virtio] blk queue size mismatch");
        return false;
    }
    /* M9.14：在 DRIVER_OK 之前编程 MSI-X/MSI/INTx（启用后再切会在
     * 设备活跃时改投递模式）。失败则继续轮询（irq_ready = false）。 */
    (void)pci_transport_enable_irq(dev->transport, device, 1, "virtio-blk");
    if (!pci_transport_start(dev->transport)) {
        serial_puts_line("[virtio] blk DRIVER_OK failed");
        return false;
    }

    dev->blk_index = blk::blk_register("vda", capacity, blk::kSectorSize, blk_io, dev);
    if (dev->blk_index < 0) {
        serial_puts_line("[virtio] blk_register failed");
        return false;
    }
    if (!wenkernel::guardian::add_resource(
            device.guardian, wenkernel::guardian::ResourceKind::DeviceHandle,
            static_cast<uint64_t>(dev->blk_index), release_blk_device, dev)) {
        serial_puts_line("[virtio] blk guardian device track failed");
        blk::blk_unregister(static_cast<unsigned>(dev->blk_index));
        dev->blk_index = -1;
        return false;
    }

    dev->guardian = device.guardian;
    dev->in_use = true;
    device.driver_data = dev;
    serial_write_str("[virtio] blk vda: capacity=");
    serial_write_dec(capacity);
    serial_write_str(" sectors (");
    serial_write_dec(capacity / 2048);
    serial_puts_line(" MiB)");
    serial_write_str("[virtio] blk vda irq=");
    serial_puts_line(pci_transport_irq_mode(dev->transport));
    return true;
}

void remove(wenkernel::device::Device& device) {
    VirtioBlk* dev = static_cast<VirtioBlk*>(device.driver_data);
    if (dev != nullptr) {
        dev->in_use = false;
    }
    device.driver_data = nullptr;
}

const wenkernel::device::Driver kDriver{
    "virtio-blk", match, probe, remove, nullptr, nullptr, reset_device, nullptr};

} // namespace

void register_blk_driver() {
    (void)wenkernel::device::driver_register(&kDriver);
}

#if WENKERNEL_SELFTEST
int blk_selftest() {
    const VirtioBlk* dev = &g_blk;
    if (!dev->in_use) {
        return -1;
    }
    /* 无损写读校验（blk 层共享实现：对最后一个 LBA 读原内容 → 写 pattern →
     * 比对 → 写回原内容 → 比对），对真机盘开启也安全，不毁 GPT 备份头。 */
    return blk::blk_selftest_rw(static_cast<unsigned>(dev->blk_index));
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::virtio


