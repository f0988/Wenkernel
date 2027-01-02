/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/virtio/virtio_fs.h"

#include <stdint.h>

#include "config/serial.h"
#include "drivers/virtio/virtio_pci.h"
#include "kernel/device/device.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"

namespace wenkernel::virtio {

namespace {

/* virtio-fs = device id 26：modern 0x105A，transitional 0x101A。 */
constexpr uint16_t kVendorId = 0x1AF4;
constexpr uint16_t kDeviceIdModern = 0x105A;
constexpr uint16_t kDeviceIdLegacy = 0x101A;

constexpr unsigned kQueueSize = 8;
constexpr unsigned kHiprioQueue = 0;
constexpr unsigned kRequestQueue = 1;
constexpr unsigned kIoMax = 65536;
constexpr unsigned kMaxReq = 40 + 40 + kIoMax;
constexpr unsigned kMaxResp = 16 + kIoMax + 256;
constexpr unsigned kTimeoutSeconds = 10;

/* 一次 dma_alloc 的固定布局（两个队列的 ring + 请求/响应区）。 */
constexpr unsigned kDesc0Off = 0x000;
constexpr unsigned kAvail0Off = 0x100;
constexpr unsigned kUsed0Off = 0x200;
constexpr unsigned kDesc1Off = 0x400;
constexpr unsigned kAvail1Off = 0x500;
constexpr unsigned kUsed1Off = 0x600;
constexpr unsigned kReqOff = 0x800;
constexpr unsigned kRespOff = 0x11000;
constexpr unsigned kDmaBytes = kRespOff + kMaxResp;

struct VirtioFs {
    PciTransport transport;
    wenkernel::mm::DmaBuffer dma;
    volatile VqDesc* desc0;
    volatile VqAvailElem* avail0;
    volatile VqUsed* used0;
    volatile VqDesc* desc1;
    volatile VqAvailElem* avail1;
    volatile VqUsed* used1;
    unsigned char* request;
    unsigned char* response;
    uint16_t used1_idx;
    uint32_t lock;
    bool in_use;
    /* 超时后传输层与设备失步（请求描述符仍挂在 used 环外，设备随时可能补投
     * 完成）。继续用会把旧完成当成新完成读进别人的缓冲区，所以整条连接
     * 一次性隔离：后续请求一律 -EIO，由上层报错而不是静默返回错数据。 */
    bool failed;
    bool failed_logged;
    char tag[37];
    uint32_t num_queues;
};

VirtioFs g_fs;

inline void barrier() {
    __asm__ volatile("" ::: "memory");
}

struct FsLockGuard {
    explicit FsLockGuard(uint32_t& lock) : lock_(lock) {
        unsigned long long flags;
        __asm__ volatile("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
        saved_ = flags;
        while (__atomic_test_and_set(&lock_, __ATOMIC_ACQUIRE)) {
            __asm__ volatile("pause");
        }
    }
    ~FsLockGuard() {
        __atomic_clear(&lock_, __ATOMIC_RELEASE);
        if (saved_ & (1ULL << 9)) {
            __asm__ volatile("sti" ::: "memory");
        }
    }
    uint32_t& lock_;
    unsigned long long saved_;
};

/* 单请求停等：desc[0]=FUSE 请求（设备读）、desc[1]=响应（设备写）。
 * 返回设备写回 used ring 的字节数（含 16B out_header），负值表示失败。 */
long long request_locked(VirtioFs* dev, const void* req, unsigned req_len,
                         void* out, unsigned out_cap) {
    if (req_len > kMaxReq || out_cap > kMaxResp) {
        return -22; /* EINVAL */
    }
    if (dev->failed) {
        return -5; /* EIO：连接已隔离 */
    }
    memcpy(dev->request, req, req_len);
    memset(dev->response, 0, out_cap);

    dev->desc1[0].addr = dev->dma.phys + kReqOff;
    dev->desc1[0].len = req_len;
    dev->desc1[0].flags = kVqDescNext;
    dev->desc1[0].next = 1;
    dev->desc1[1].addr = dev->dma.phys + kRespOff;
    dev->desc1[1].len = out_cap;
    dev->desc1[1].flags = kVqDescWrite;
    dev->desc1[1].next = 0;
    barrier();

    const uint16_t before = dev->used1->idx;
    dev->avail1->flags = 0;
    dev->avail1->ring[dev->avail1->idx % kQueueSize] = 0;
    barrier();
    dev->avail1->idx = static_cast<uint16_t>(dev->avail1->idx + 1);
    barrier();
    pci_transport_notify_queue(dev->transport, kRequestQueue);

    if (dev->transport.irq_ready) {
        const uint64_t freq = wenkernel::time::timer_frequency();
        (void)pci_transport_wait_queue(
            dev->transport, kRequestQueue,
            (freq == 0 ? 1000000 : freq) * kTimeoutSeconds);
    } else {
        for (unsigned i = 0; i < 80000000u && dev->used1->idx == before; i++) {
            __asm__ volatile("pause");
        }
    }
    if (dev->used1->idx == before) {
        /* 设备未应答：avail1->idx 已经增过，设备随后补投的完成会让
         * used1->idx 与 used1_idx 永久差一，下一次请求就会把旧完成当成
         * 新完成读进别的缓冲区。先把已到达的完成吃掉，再隔离整条连接。 */
        while (dev->used1_idx != dev->used1->idx) {
            dev->used1_idx = static_cast<uint16_t>(dev->used1_idx + 1);
        }
        dev->failed = true;
        if (!dev->failed_logged) {
            dev->failed_logged = true;
            serial_puts_line("[virtiofs] request timed out; connection isolated");
        }
        return -5; /* EIO：设备未应答 */
    }
    barrier();
    const uint32_t used_len = dev->used1->ring[dev->used1_idx % kQueueSize].len;
    dev->used1_idx = static_cast<uint16_t>(dev->used1_idx + 1);
    if (used_len > out_cap) {
        /* 设备写了比我们给的缓冲区还多：协议失步，不再信任这条连接。 */
        dev->failed = true;
        if (!dev->failed_logged) {
            dev->failed_logged = true;
            serial_puts_line("[virtiofs] response overflow; connection isolated");
        }
        return -5;
    }
    memcpy(out, dev->response, used_len);
    return static_cast<long long>(used_len);
}

bool match(const wenkernel::device::Device& device) {
    if (device.vendor_id != kVendorId) {
        return false;
    }
    return device.device_id == kDeviceIdModern || device.device_id == kDeviceIdLegacy;
}

void release(VirtioFs* dev) {
    if (dev->transport.ready) {
        (void)pci_transport_reset(dev->transport);
    }
    if (dev->dma.valid) {
        wenkernel::mm::dma_free(&dev->dma);
    }
    dev->in_use = false;
}

bool probe(wenkernel::device::Device& device) {
    if (g_fs.in_use) {
        return false;
    }
    g_fs = VirtioFs{};
    VirtioFs* dev = &g_fs;

    if (!pci_transport_init(device, &dev->transport)) {
        return false;
    }
    if (!wenkernel::mm::dma_alloc(kDmaBytes, &dev->dma)) {
        serial_puts_line("[virtiofs] dma_alloc failed");
        return false;
    }
    unsigned char* base = static_cast<unsigned char*>(dev->dma.virt);
    dev->desc0 = reinterpret_cast<volatile VqDesc*>(base + kDesc0Off);
    dev->avail0 = reinterpret_cast<volatile VqAvailElem*>(base + kAvail0Off);
    dev->used0 = reinterpret_cast<volatile VqUsed*>(base + kUsed0Off);
    dev->desc1 = reinterpret_cast<volatile VqDesc*>(base + kDesc1Off);
    dev->avail1 = reinterpret_cast<volatile VqAvailElem*>(base + kAvail1Off);
    dev->used1 = reinterpret_cast<volatile VqUsed*>(base + kUsed1Off);
    dev->request = base + kReqOff;
    dev->response = base + kRespOff;
    dev->used1_idx = 0;

    /* device config：char tag[36] + num_request_queues。 */
    dev->tag[0] = 0;
    if (dev->transport.device_cfg != nullptr && dev->transport.device_cfg_len >= 36) {
        for (unsigned i = 0; i < 36; i++) {
            dev->tag[i] = static_cast<char>(dev->transport.device_cfg[i]);
        }
        dev->tag[36] = 0;
    }
    if (dev->tag[0] == 0) {
        memcpy(dev->tag, "virtiofs", 9);
    }
    if (dev->transport.device_cfg != nullptr && dev->transport.device_cfg_len >= 40) {
        dev->num_queues = static_cast<uint32_t>(dev->transport.device_cfg[36]) |
                          (static_cast<uint32_t>(dev->transport.device_cfg[37]) << 8) |
                          (static_cast<uint32_t>(dev->transport.device_cfg[38]) << 16) |
                          (static_cast<uint32_t>(dev->transport.device_cfg[39]) << 24);
    }

    if (!pci_transport_setup_queue(dev->transport, kHiprioQueue,
                                   dev->dma.phys + kDesc0Off,
                                   dev->dma.phys + kAvail0Off,
                                   dev->dma.phys + kUsed0Off, kQueueSize) ||
        !pci_transport_setup_queue(dev->transport, kRequestQueue,
                                   dev->dma.phys + kDesc1Off,
                                   dev->dma.phys + kAvail1Off,
                                   dev->dma.phys + kUsed1Off, kQueueSize) ||
        dev->transport.queues[kHiprioQueue].size != kQueueSize ||
        dev->transport.queues[kRequestQueue].size != kQueueSize) {
        serial_puts_line("[virtiofs] queue setup failed");
        release(dev);
        return false;
    }
    if (pci_transport_enable_irq(dev->transport, device, 2, "virtio-fs")) {
        serial_write_str("[virtiofs] irq=");
        serial_write_str(pci_transport_irq_mode(dev->transport));
        serial_write_str("\r\n");
    }
    if (!pci_transport_start(dev->transport)) {
        serial_puts_line("[virtiofs] DRIVER_OK failed");
        release(dev);
        return false;
    }

    dev->in_use = true;
    device.driver_data = dev;
    serial_write_str("[virtiofs] tag=");
    serial_write_str(dev->tag);
    serial_write_str(" queues=");
    serial_write_dec(dev->num_queues == 0 ? 1 : dev->num_queues);
    serial_write_str("\r\n");
    return true;
}

void remove(wenkernel::device::Device& device) {
    VirtioFs* dev = static_cast<VirtioFs*>(device.driver_data);
    if (dev != nullptr) {
        release(dev);
    }
    device.driver_data = nullptr;
}

bool reset(wenkernel::device::Device& device) {
    VirtioFs* dev = static_cast<VirtioFs*>(device.driver_data);
    if (dev == nullptr || !dev->in_use) {
        return false;
    }
    release(dev);
    return probe(device);
}

const wenkernel::device::Driver kDriver{
    "virtio-fs", match, probe, remove, nullptr, nullptr, reset, nullptr};

} // namespace

void register_fs_driver() {
    (void)wenkernel::device::driver_register(&kDriver);
}

extern "C" long long wenkernel_fuse_virtio_request(void* xport, const void* req,
                                               unsigned long long req_len,
                                               void* out, unsigned long long out_cap) {
    VirtioFs* dev = static_cast<VirtioFs*>(xport);
    if (dev == nullptr || !dev->in_use) {
        return -5; /* EIO */
    }
    if (req_len > kMaxReq || out_cap > kMaxResp) {
        return -22;
    }
    FsLockGuard guard(dev->lock);
    return request_locked(dev, req, static_cast<unsigned>(req_len), out,
                          static_cast<unsigned>(out_cap));
}

#if WENKERNEL_SELFTEST
int fs_selftest() {
    return g_fs.in_use ? 1 : -1;
}
#endif /* WENKERNEL_SELFTEST */

const char* fs_tag() {
    return g_fs.in_use ? g_fs.tag : "";
}

/* Rust FUSE 后端入口（rust/wenkernel-sys/src/fuse.rs）。 */
extern "C" int wenkernel_fuse_mount_virtio(void* xport, const char* path, uint32_t rootmode);

int fs_mount_at(const char* path) {
    if (!g_fs.in_use || path == nullptr) {
        return -1;
    }
    (void)wenkernel_vfs_mkdir(path);
    const int rc = wenkernel_fuse_mount_virtio(&g_fs, path, 040755);
    if (rc != 0) {
        serial_write_str("[virtiofs] mount failed: ");
        serial_write_dec(static_cast<unsigned long long>(-rc));
        serial_write_str("\r\n");
        return 0;
    }
    return 1;
}

} // namespace wenkernel::virtio


