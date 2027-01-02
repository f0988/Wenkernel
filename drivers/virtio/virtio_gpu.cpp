/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/virtio/virtio_gpu.h"

#include "config/serial.h"
#include "drivers/virtio/virtio_pci.h"
#include "kernel/device/device.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"

namespace wenkernel::virtio {

namespace {

/* virtio-gpu：modern-only（legacy 不存在），PCI id 0x1AF4:0x1050。 */
constexpr uint16_t kVendorId = 0x1AF4;
constexpr uint16_t kDeviceIdModern = 0x1050;

constexpr unsigned kQueueSize = 8;
constexpr unsigned kQueueIndex = 0;   /* virtio-gpu 控制队列编号 */
constexpr unsigned kCommandTimeoutSpins = 50000000u;
/* M9.14：中断模式下单次控制命令的等待上限（秒），换算成定时器 tick。 */
constexpr unsigned kCommandTimeoutSeconds = 5u;

/* virtio-gpu 协议命令/响应（规范自重建；响应 = 命令 | 0x1000）。 */
constexpr uint32_t kCmdGetDisplayInfo = 0x100;
constexpr uint32_t kCmdResourceCreate2d = 0x101;
constexpr uint32_t kCmdResourceUnref = 0x102;
constexpr uint32_t kCmdSetScanout = 0x103;
constexpr uint32_t kCmdTransferHost2d = 0x105;
constexpr uint32_t kCmdResourceFlush = 0x104;
constexpr uint32_t kCmdResourceAttachBacking = 0x106;
constexpr uint32_t kRespOk = 0x1100;
constexpr uint32_t kRespErrUnspec = 0x1200;
constexpr uint32_t kFormatB8G8R8X8 = 1; /* VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM */

/* M11.2：控制队列锁（DRM ioctl 与自测可能在任务上下文并发进入）。 */
inline unsigned long long gpu_irq_save() {
    unsigned long long flags;
    __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

inline void gpu_irq_restore(unsigned long long flags) {
    if ((flags & (1ULL << 9)) != 0) {
        __asm__ volatile("sti" ::: "memory");
    }
}

class GpuLockGuard {
public:
    explicit GpuLockGuard(volatile bool& lock) : lock_(lock) {
        for (;;) {
            const unsigned long long flags = gpu_irq_save();
            if (!__atomic_test_and_set(&lock_, __ATOMIC_ACQUIRE)) {
                flags_ = flags;
                return;
            }
            gpu_irq_restore(flags);
            __asm__ volatile("pause");
        }
    }

    ~GpuLockGuard() {
        __atomic_clear(&lock_, __ATOMIC_RELEASE);
        gpu_irq_restore(flags_);
    }

    GpuLockGuard(const GpuLockGuard&) = delete;
    GpuLockGuard& operator=(const GpuLockGuard&) = delete;

private:
    volatile bool& lock_;
    unsigned long long flags_ = 0;
};

constexpr uint32_t kFramebufferWidth = 64;
constexpr uint32_t kFramebufferHeight = 64;
constexpr uint32_t kResourceId = 1;

/* DMA 布局（32KB）：desc/avail/used + 请求/响应 + 帧缓冲。 */
constexpr unsigned kDescOff = 0x0000;      /* 8*16B */
constexpr unsigned kAvailOff = 0x0100;     /* 2+2*8 */
constexpr unsigned kUsedOff = 0x0200;      /* 2+2+8*8 */
constexpr unsigned kRequestOff = 0x0300;   /* 64B：header(24B) + payload */
constexpr unsigned kResponseOff = 0x0400;  /* 32B header 响应区 */
constexpr unsigned kFramebufferOff = 0x0800;
constexpr unsigned kFramebufferBytes =
    kFramebufferWidth * kFramebufferHeight * 4; /* 16KB */
constexpr unsigned kDmaBytes = kFramebufferOff + kFramebufferBytes;

static_assert(kResponseOff >= kRequestOff + 0x100, "request/response overlap");
static_assert(kFramebufferOff >= kResponseOff + 0x100, "response overlaps fb");

inline void barrier() {
    __asm__ volatile("" ::: "memory");
}

struct VirtioGpu {
    PciTransport transport;
    wenkernel::mm::DmaBuffer dma;

    volatile VqDesc* desc;
    volatile VqAvailElem* avail;
    volatile VqUsed* used;
    unsigned char* request;
    unsigned char* response;
    uint16_t used_idx;
    volatile bool ctrl_lock;
    bool in_use;
};

/* 24 字节控制头（LE：type/flags/fence_id/ctx_id/ring_idx+pad）。 */
void put_header(unsigned char* buf, uint32_t type) {
    memset(buf, 0, 24);
    const uint32_t v32 = type;
    memcpy(buf, &v32, 4);
}

uint32_t get_response_type(const unsigned char* response) {
    uint32_t type = 0;
    memcpy(&type, response, 4);
    return type;
}

} // namespace

namespace {

VirtioGpu g_gpu;

/* 控制队列单请求停等：desc[0]=请求(设备读)、desc[1]=响应(设备写)。
 * M11.2：加锁（M9.14 起 DRM ioctl 路径与自测可能并发），并把响应长度
 * 参数化（GET_DISPLAY_INFO 响应体 408B，其余命令 64B 即可）。 */
bool ctrl_request(VirtioGpu* dev, uint32_t type, const void* payload,
                  unsigned payload_len, unsigned resp_len = 64) {
    if (!dev->in_use) {
        return false;
    }
    if (resp_len < 64) {
        resp_len = 64;
    }
    if (resp_len > kFramebufferOff - kResponseOff) {
        return false; /* 响应超出 DMA 响应区 */
    }
    GpuLockGuard guard(dev->ctrl_lock);
    unsigned char* request = dev->request;
    unsigned char* response = dev->response;
    put_header(request, type);
    if (payload != nullptr && payload_len > 0) {
        memcpy(request + 24, payload, payload_len);
    }

    /* 单描述符链：desc0 请求、desc1 响应。 */
    dev->desc[0].addr = dev->dma.phys + kRequestOff;
    dev->desc[0].len = 24 + payload_len;
    dev->desc[0].flags = kVqDescNext;
    dev->desc[0].next = 1;
    dev->desc[1].addr = dev->dma.phys + kResponseOff;
    dev->desc[1].len = resp_len;
    dev->desc[1].flags = kVqDescWrite;
    dev->desc[1].next = 0;
    memset(response, 0, resp_len);
    barrier();

    const uint16_t before = dev->used->idx;
    dev->avail->flags = 0;
    dev->avail->ring[dev->avail->idx % kQueueSize] = 0;
    barrier();
    dev->avail->idx = static_cast<uint16_t>(dev->avail->idx + 1);
    barrier();
    pci_transport_notify_queue(dev->transport, kQueueIndex);

    if (dev->transport.irq_ready) {
        /* M9.14：队列中断到达（或超时）后回到 used ring 判定，
         * 不再空转；响应体仍在任务上下文读取。 */
        const uint64_t frequency = wenkernel::time::timer_frequency();
        (void)pci_transport_wait_queue(
            dev->transport, kQueueIndex,
            (frequency == 0 ? 1000000 : frequency) * kCommandTimeoutSeconds);
    } else {
        for (unsigned i = 0; i < kCommandTimeoutSpins && dev->used->idx == before; i++) {
            __asm__ volatile("pause");
        }
    }
    if (dev->used->idx == before) {
        return false; /* 设备未应答 */
    }
    barrier();
    dev->used_idx = static_cast<uint16_t>(dev->used_idx + 1);
    const uint32_t responded = get_response_type(response);
    return responded == kRespOk && responded != kRespErrUnspec;
}

void release(VirtioGpu* dev) {
    if (dev->transport.ready) {
        (void)pci_transport_reset(dev->transport);
    }
    if (dev->dma.valid) {
        wenkernel::mm::dma_free(&dev->dma);
    }
    dev->in_use = false;
}

bool match(const wenkernel::device::Device& device) {
    if (device.vendor_id != kVendorId) {
        return false;
    }
    return device.device_id == kDeviceIdModern;
}

bool probe(wenkernel::device::Device& device) {
    if (g_gpu.in_use) {
        serial_puts_line("[virtio] gpu device slots exhausted");
        return false;
    }
    g_gpu = VirtioGpu{};

    if (!pci_transport_init(device, &g_gpu.transport, 0)) {
        return false;
    }
    if (!dma_alloc(kDmaBytes, &g_gpu.dma)) {
        serial_puts_line("[virtio] gpu dma_alloc failed");
        return false;
    }
    unsigned char* base = static_cast<unsigned char*>(g_gpu.dma.virt);
    g_gpu.desc = reinterpret_cast<volatile VqDesc*>(base + kDescOff);
    g_gpu.avail = reinterpret_cast<volatile VqAvailElem*>(base + kAvailOff);
    g_gpu.used = reinterpret_cast<volatile VqUsed*>(base + kUsedOff);
    g_gpu.request = base + kRequestOff;
    g_gpu.response = base + kResponseOff;
    g_gpu.used_idx = 0;

    if (!pci_transport_setup_queue(g_gpu.transport, kQueueIndex,
                                   g_gpu.dma.phys + kDescOff,
                                   g_gpu.dma.phys + kAvailOff,
                                   g_gpu.dma.phys + kUsedOff, kQueueSize) ||
        g_gpu.transport.queues[kQueueIndex].size != kQueueSize) {
        serial_puts_line("[virtio] gpu queue setup failed");
        release(&g_gpu);
        return false;
    }
    /* M9.14：在 DRIVER_OK 之前编程 MSI-X/MSI/INTx（队列 0），
     * 失败时 irq_ready 保持 false，ctrl_request 退回 pause 空转。 */
    if (pci_transport_enable_irq(g_gpu.transport, device, 1, "virtio-gpu")) {
        serial_write_str("[virtio] gpu irq=");
        serial_write_str(pci_transport_irq_mode(g_gpu.transport));
        serial_write_str("\r\n");
    }
    if (!pci_transport_start(g_gpu.transport)) {
        serial_puts_line("[virtio] gpu DRIVER_OK failed");
        release(&g_gpu);
        return false;
    }

    g_gpu.in_use = true;
    device.driver_data = &g_gpu;
    serial_puts_line("[virtio] gpu ready (64x64 2D resource probe)");
    return true;
}

void remove(wenkernel::device::Device& device) {
    VirtioGpu* dev = static_cast<VirtioGpu*>(device.driver_data);
    if (dev != nullptr && dev == &g_gpu) {
        release(dev);
        device.driver_data = nullptr;
    }
}

const wenkernel::device::Driver kDriver{"virtio-gpu", match, probe, remove};

} // namespace

void register_gpu_driver() {
    (void)wenkernel::device::driver_register(&kDriver);
}

#if WENKERNEL_SELFTEST
int gpu_selftest() {
    VirtioGpu* dev = &g_gpu;
    if (!dev->in_use) {
        return -1;
    }

    /* 帧缓冲填一条可识别的螺旋纹（自检仅要求命令 OK，像素内容不外显）。 */
    unsigned char* fb = reinterpret_cast<unsigned char*>(dev->dma.virt) + kFramebufferOff;
    for (unsigned i = 0; i < kFramebufferBytes; i++) {
        fb[i] = static_cast<unsigned char>((i * 7 + 3) & 0xFF);
    }
    barrier();

    /* 1. create 2d resource. */
    struct {
        uint32_t resource_id;
        uint32_t format;
        uint32_t width;
        uint32_t height;
    } create_payload = {kResourceId, kFormatB8G8R8X8, kFramebufferWidth,
                        kFramebufferHeight};
    if (!ctrl_request(dev, kCmdResourceCreate2d, &create_payload,
                      sizeof(create_payload))) {
        return 0;
    }

    struct {
        uint32_t resource_id;
        uint32_t num_entries;
    } attach_head = {kResourceId, 1};
    struct {
        uint64_t addr;
        uint64_t len;
    } attach_entry = {dev->dma.phys + kFramebufferOff, kFramebufferBytes};
    struct {
        unsigned char head[8];
        unsigned char entry[16];
    } attach_payload;
    memset(&attach_payload, 0, sizeof(attach_payload));
    memcpy(attach_payload.head, &attach_head, sizeof(attach_head));
    memcpy(attach_payload.entry, &attach_entry, sizeof(attach_entry));
    if (!ctrl_request(dev, kCmdResourceAttachBacking, &attach_payload,
                      sizeof(attach_payload))) {
        return 0;
    }

    struct {
        uint32_t x;
        uint32_t y;
        uint32_t w;
        uint32_t h;
    } rect = {0, 0, kFramebufferWidth, kFramebufferHeight};
    struct {
        unsigned char rect[16];
        uint64_t offset;
        uint32_t resource_id;
        uint32_t padding;
    } transfer_payload;
    memset(&transfer_payload, 0, sizeof(transfer_payload));
    memcpy(transfer_payload.rect, &rect, sizeof(rect));
    transfer_payload.offset = 0;
    transfer_payload.resource_id = kResourceId;
    if (!ctrl_request(dev, kCmdTransferHost2d, &transfer_payload,
                      sizeof(transfer_payload))) {
        return 0;
    }

    struct {
        unsigned char rect[16];
        uint32_t resource_id;
        uint32_t padding;
    } flush_payload;
    memset(&flush_payload, 0, sizeof(flush_payload));
    memcpy(flush_payload.rect, &rect, sizeof(rect));
    flush_payload.resource_id = kResourceId;
    if (!ctrl_request(dev, kCmdResourceFlush, &flush_payload,
                      sizeof(flush_payload))) {
        return 0;
    }

    return 1;
}
#endif /* WENKERNEL_SELFTEST */

/* ---- M11.2：DRM KMS-lite 后端（drivers/drm/drm.cpp 专用）---- */

bool gpu_drm_ready() {
    return g_gpu.in_use;
}

bool gpu_drm_display_mode(unsigned* width, unsigned* height) {
    if (!g_gpu.in_use || width == nullptr || height == nullptr) {
        return false;
    }
    /* GET_DISPLAY_INFO 响应：24B 头 + 16 个 pmode（rect 4×u32 + enabled +
     * flags，各 24B，共 408B）。取首个 enabled 的 pmode。 */
    if (!ctrl_request(&g_gpu, kCmdGetDisplayInfo, nullptr, 0, 408)) {
        return false;
    }
    const unsigned char* r = g_gpu.response;
    for (unsigned i = 0; i < 16; i++) {
        const unsigned char* p = r + 24 + i * 24;
        uint32_t w = 0, h = 0, enabled = 0;
        memcpy(&w, p + 8, 4);
        memcpy(&h, p + 12, 4);
        memcpy(&enabled, p + 16, 4);
        if (enabled != 0 && w != 0 && h != 0) {
            *width = w;
            *height = h;
            return true;
        }
    }
    return false;
}

bool gpu_drm_resource_create_2d(unsigned resource_id, unsigned width,
                                unsigned height) {
    struct {
        uint32_t resource_id;
        uint32_t format;
        uint32_t width;
        uint32_t height;
    } payload;
    payload.resource_id = resource_id;
    payload.format = kFormatB8G8R8X8;
    payload.width = width;
    payload.height = height;
    return ctrl_request(&g_gpu, kCmdResourceCreate2d, &payload, sizeof(payload));
}

bool gpu_drm_resource_attach(unsigned resource_id,
                             unsigned long long phys_addr,
                             unsigned long long len) {
    struct {
        uint32_t resource_id;
        uint32_t num_entries;
        uint64_t addr;
        uint64_t len;
    } payload;
    memset(&payload, 0, sizeof(payload));
    payload.resource_id = resource_id;
    payload.num_entries = 1;
    payload.addr = phys_addr;
    payload.len = len;
    return ctrl_request(&g_gpu, kCmdResourceAttachBacking, &payload,
                        sizeof(payload));
}

bool gpu_drm_set_scanout(unsigned width, unsigned height,
                         unsigned resource_id) {
    struct {
        uint32_t x;
        uint32_t y;
        uint32_t width;
        uint32_t height;
        uint32_t scanout_id;
        uint32_t resource_id;
        uint32_t padding;
    } payload;
    memset(&payload, 0, sizeof(payload));
    payload.width = width;
    payload.height = height;
    payload.scanout_id = 0;
    payload.resource_id = resource_id;
    return ctrl_request(&g_gpu, kCmdSetScanout, &payload, sizeof(payload));
}

bool gpu_drm_transfer(unsigned resource_id, unsigned width, unsigned height) {
    struct {
        uint32_t x;
        uint32_t y;
        uint32_t width;
        uint32_t height;
        uint64_t offset;
        uint32_t resource_id;
        uint32_t padding;
    } payload;
    memset(&payload, 0, sizeof(payload));
    payload.width = width;
    payload.height = height;
    payload.resource_id = resource_id;
    return ctrl_request(&g_gpu, kCmdTransferHost2d, &payload, sizeof(payload));
}

bool gpu_drm_flush(unsigned resource_id, unsigned width, unsigned height) {
    struct {
        uint32_t x;
        uint32_t y;
        uint32_t width;
        uint32_t height;
        uint32_t resource_id;
        uint32_t padding;
    } payload;
    memset(&payload, 0, sizeof(payload));
    payload.width = width;
    payload.height = height;
    payload.resource_id = resource_id;
    return ctrl_request(&g_gpu, kCmdResourceFlush, &payload, sizeof(payload));
}

bool gpu_drm_resource_unref(unsigned resource_id) {
    struct {
        uint32_t resource_id;
        uint32_t padding;
    } payload;
    memset(&payload, 0, sizeof(payload));
    payload.resource_id = resource_id;
    return ctrl_request(&g_gpu, kCmdResourceUnref, &payload, sizeof(payload));
}

} // namespace wenkernel::virtio


