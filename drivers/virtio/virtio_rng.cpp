/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/virtio/virtio_rng.h"

#include "config/serial.h"
#include "drivers/virtio/virtio_pci.h"
#include "kernel/device/device.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"

namespace wenkernel::virtio {

namespace {

/* virtio-rng 的 PCI device id：transitional 0x1005 / modern-only 0x1044
 * （VIRTIO_ID_RNG = 4）。请求熵只占用队列 0；设备侧没有额外特性位。 */
constexpr uint16_t kVendorId = 0x1AF4;
constexpr uint16_t kDeviceIdLegacy = 0x1005;
constexpr uint16_t kDeviceIdModern = 0x1044;

constexpr unsigned kQueueSize = 8;
constexpr unsigned kRngMaxLen = 512;
constexpr unsigned kFillTimeoutPolls = 200000u;
/* M9.14：中断模式下单次熵请求的等待上限（秒）。 */
constexpr unsigned kFillTimeoutSeconds = 5u;

/* 请求状态机：
 * kIdle     —— 无未决请求，可提交新请求；
 * kInFlight —— 已 notify，尚未确认完成期间禁止再次提交；
 * kFailed   —— 超时或完成记录可疑，需确认完成或复位后才能重新提交；
 * kDead     —— 复位失败，设备不可用；DMA 内存保持占用不再释放，
 *              防止设备在复位未成功时写入已被复用的物理页。 */
enum RngState { kIdle = 0, kInFlight = 1, kFailed = 2, kDead = 3 };

/* 单描述符请求布局（请求 0x600B，按 2 的幂实际分配 4096B）。 */
constexpr unsigned kDescOff = 0x000;
constexpr unsigned kAvailOff = 0x100;
constexpr unsigned kUsedOff = 0x200;
constexpr unsigned kBufOff = 0x400;
constexpr unsigned kDmaBytes = kBufOff + kRngMaxLen;

struct VirtioRng {
    PciTransport transport;
    wenkernel::mm::DmaBuffer dma;

    volatile VqDesc* desc;
    volatile VqAvailElem* avail;
    volatile VqUsed* used;
    unsigned char* buffer;
    uint16_t used_base;
    RngState state;
    bool in_use;
};

VirtioRng g_rng;

inline void barrier() {
    __asm__ volatile("" ::: "memory");
}

void release(VirtioRng* rng) {
    if (rng == nullptr) {
        return;
    }
    if (rng->state == kDead) {
        /* 设备可能仍持有 DMA 描述符/缓冲：传输不可复位即不 free，
         * 该 DMA 区保持占用，后续不再使用。 */
        rng->in_use = false;
        return;
    }
    if (rng->transport.ready) {
        (void)pci_transport_reset(rng->transport);
    }
    if (rng->dma.valid) {
        wenkernel::mm::dma_free(&rng->dma);
    }
    rng->in_use = false;
}

bool match(const wenkernel::device::Device& device) {
    if (device.vendor_id != kVendorId) {
        return false;
    }
    return device.device_id == kDeviceIdLegacy || device.device_id == kDeviceIdModern;
}

bool probe(wenkernel::device::Device& device) {
    if (g_rng.in_use) {
        serial_puts_line("[virtio] rng device slots exhausted");
        return false;
    }
    VirtioRng rng{};
    rng.desc = nullptr;
    rng.avail = nullptr;
    rng.used = nullptr;
    rng.buffer = nullptr;

    if (!pci_transport_init(device, &rng.transport, 0)) {
        return false;
    }
    if (!wenkernel::mm::dma_alloc(kDmaBytes, &rng.dma)) {
        serial_puts_line("[virtio] rng dma_alloc failed");
        rng.transport.ready = false;
        return false;
    }
    rng.state = kIdle;

    unsigned char* base = static_cast<unsigned char*>(rng.dma.virt);
    rng.desc = reinterpret_cast<volatile VqDesc*>(base + kDescOff);
    rng.avail = reinterpret_cast<volatile VqAvailElem*>(base + kAvailOff);
    rng.used = reinterpret_cast<volatile VqUsed*>(base + kUsedOff);
    rng.buffer = base + kBufOff;

    if (!pci_transport_setup_queue(rng.transport, 0,
                                   rng.dma.phys + kDescOff,
                                   rng.dma.phys + kAvailOff,
                                   rng.dma.phys + kUsedOff, kQueueSize) ||
        rng.transport.queues[0].size != kQueueSize) {
        serial_puts_line("[virtio] rng queue setup failed");
        release(&rng);
        return false;
    }
    /* M9.14：先落到全局槽再编程中断，MSI/MSI-X 的 handler ctx 必须是
     * 稳定地址 &g_rng.transport，指向 probe 内的局部副本会悬空；
     * 编程仍发生在 DRIVER_OK 之前。 */
    g_rng = rng;
    (void)pci_transport_enable_irq(g_rng.transport, device, 1, "virtio-rng");
    if (!pci_transport_start(g_rng.transport)) {
        serial_puts_line("[virtio] rng DRIVER_OK failed");
        release(&g_rng);
        return false;
    }

    g_rng.in_use = true;
    device.driver_data = &g_rng;
    serial_puts_line("[virtio] rng ready (entropy source up to 512B/req)");
    return true;
}

void remove(wenkernel::device::Device& device) {
    if (device.driver_data == &g_rng) {
        release(&g_rng);
        device.driver_data = nullptr;
    }
}

const wenkernel::device::Driver kDriver{"virtio-rng", match, probe, remove};

} // namespace

void register_rng_driver() {
    (void)wenkernel::device::driver_register(&kDriver);
}

unsigned rng_device_count() {
    return g_rng.in_use ? 1u : 0u;
}

namespace {

/* 单次熵请求：仅使用描述符 0，avail/used 各推进一格。
 * 完成（used 记录）必须与当前请求匹配：state 为 kInFlight、
 * used ring 恰好推进一格、elem.id 指向描述符 0、长度合法。 */
bool rng_recover(VirtioRng* rng);
unsigned rng_fill_impl(void* buffer, unsigned long long length) {
    VirtioRng* rng = &g_rng;
    if (!rng->in_use || buffer == nullptr || length == 0 ||
        length > kRngMaxLen) {
        return 0;
    }
    if (rng->dma.valid == false || rng->desc == nullptr) {
        return 0;
    }
    if (rng->state != kIdle) {
        if (rng->state != kFailed || !rng_recover(rng)) {
            return 0; /* kInFlight 等待完成；kFailed 复位失败即 kDead。 */
        }
    }

    /* 先取 used 索引快照（notify 前读，防设备瞬间完成导致的误判超时）。 */
    const uint16_t before = rng->used->idx;
    rng->used_base = before;

    rng->desc[0].addr = rng->dma.phys + kBufOff;
    rng->desc[0].len = static_cast<uint32_t>(length);
    rng->desc[0].flags = kVqDescWrite;
    rng->desc[0].next = 0;
    barrier();

    rng->avail->flags = 0;
    rng->avail->ring[rng->avail->idx % kQueueSize] = 0;
    barrier();
    rng->avail->idx = static_cast<uint16_t>(rng->avail->idx + 1);
    barrier();

    rng->state = kInFlight;
    pci_transport_notify(rng->transport);

    if (rng->transport.irq_ready) {
        const uint64_t frequency = wenkernel::time::timer_frequency();
        (void)pci_transport_wait_queue(
            rng->transport, 0,
            (frequency == 0 ? 1000000 : frequency) * kFillTimeoutSeconds);
    } else {
        for (unsigned i = 0; i < kFillTimeoutPolls && rng->used->idx == before; i++) {
            __asm__ volatile("pause");
        }
    }
    /* 超时或完成记录可疑：标记 kFailed，等待确认完成或复位后再提交。 */
    if (rng->used->idx == before) {
        rng->state = kFailed;
        return 0;
    }
    barrier();

    /* 只接受恰好完成一格的当前请求；推进异常按 kFailed 处理。 */
    if (static_cast<uint16_t>(rng->used->idx - before) != 1) {
        rng->state = kFailed;
        return 0;
    }
    const volatile VqUsedElem& elem = rng->used->ring[before % kQueueSize];
    if (elem.id != 0 || elem.len == 0 || elem.len > kRngMaxLen) {
        rng->state = kFailed; /* 描述符/长度与当前请求不匹配。 */
        return 0;
    }
    const unsigned copied =
        elem.len < static_cast<unsigned>(length) ? elem.len
                                                 : static_cast<unsigned>(length);
    memcpy(buffer, rng->buffer, copied);
    barrier();

    /* 设备侧回收完毕；描述符 0 已从 used 摘除，回到 kIdle 可重新提交。 */
    rng->state = kIdle;
    return copied;
}

/* kFailed 恢复：先给设备一段确认期，看未决请求是否最终完成；
 * 完成不了就复位设备并重建队列；复位失败则标记 kDead，
 * DMA 内存保持占用不再释放（防止设备仍持有描述符时页被复用）。 */
bool rng_recover(VirtioRng* rng) {
    /* 先给设备一段确认期：used 索引相对提交时快照推进即视为
     * 未决请求最终完成，提前解除禁止提交。 */
    for (unsigned i = 0; i < kFillTimeoutPolls; i++) {
        if (rng->used->idx != rng->used_base) {
            const volatile VqUsedElem& elem =
                rng->used->ring[rng->used_base % kQueueSize];
            if (elem.id == 0 && elem.len > 0 && elem.len <= kRngMaxLen) {
                rng->state = kIdle;
                return true;
            }
            break; /* 迟到的完成记录与提交不符，走复位路径。 */
        }
        __asm__ volatile("pause");
    }

    if (!pci_transport_reset(rng->transport)) {
        goto dead;
    }
    if (!pci_transport_setup_queue(rng->transport, 0,
                                   rng->dma.phys + kDescOff,
                                   rng->dma.phys + kAvailOff,
                                   rng->dma.phys + kUsedOff, kQueueSize) ||
        !pci_transport_start(rng->transport)) {
        goto dead;
    }
    /* 复位/重挂后驱动侧 vring 索引归零，与快照基线保持一致。 */
    rng->avail->flags = 0;
    rng->avail->idx = 0;
    rng->used_base = 0;
    barrier();
    rng->state = kIdle;
    return true;

dead:
    rng->state = kDead;
    serial_puts_line("[virtio] rng reset failed, device marked unusable ( dma kept )");
    return false;
}

} // namespace

extern "C" unsigned long long wenkernel_rng_hw_fill(void* buffer, unsigned long long length) {
    return rng_fill_impl(buffer, length);
}

#if WENKERNEL_SELFTEST
int rng_selftest() {
    if (!g_rng.in_use) {
        return -1;
    }
    unsigned char first[kRngMaxLen];
    unsigned char second[kRngMaxLen];
    memset(first, 0, sizeof(first));
    memset(second, 0, sizeof(second));

    const unsigned len = 256;
    if (rng_fill_impl(first, len) == len && rng_fill_impl(second, len) == len) {
        bool any_nonzero = false;
        for (unsigned i = 0; i < len; i++) {
            if (first[i] != 0) {
                any_nonzero = true;
                break;
            }
        }
        bool differs = false;
        for (unsigned i = 0; i < len; i++) {
            if (first[i] != second[i]) {
                differs = true;
                break;
            }
        }
        return (any_nonzero && differs) ? 1 : 0;
    }
    return 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::virtio


