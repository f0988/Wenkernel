/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/virtio/virtio_9p.h"

#include <stdint.h>

#include "config/serial.h"
#include "drivers/virtio/virtio_pci.h"
#include "kernel/device/device.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"

namespace wenkernel::virtio {

namespace {

/* virtio-9p = device id 9：transitional 0x1009、modern-only 0x1049。 */
constexpr uint16_t kVendorId = 0x1AF4;
constexpr uint16_t kDeviceIdLegacy = 0x1009;
constexpr uint16_t kDeviceIdModern = 0x1049;

/* VIRTIO_9P_MOUNT_TAG（spec 5.11 特性位 0）。QEMU 无条件提供。 */
constexpr uint64_t kFeatureMountTag = 1ULL << 0;

constexpr unsigned kQueueSize = 8;
/* 与 Rust 侧 9P msize 一致：单条消息（含 7 字节头）上限 8192。 */
constexpr unsigned kMsize = 8192;
/* 单个描述符缓冲上限：4 KiB。设备侧按 iov 分段收，链上每段都要独立地址，
 * 分页切分比一整块 8 KiB 更好核对物理连续性。 */
constexpr unsigned kSegMax = 4096;
constexpr unsigned kTimeoutSeconds = 5;
constexpr unsigned kTimeoutPolls = 40000000u;
constexpr unsigned kLockSpins = 200000000u;
/* 设备 config 里的 tag 上限（virtio spec：tag 最多 32 字节，不含 NUL）。 */
constexpr unsigned kTagMax = 32;

/* 一次 dma_alloc 的固定布局：desc 环 + avail + used + 请求区 + 响应区。 */
constexpr unsigned kDescOff = 0x000; /* 8 * 16 = 128 B */
constexpr unsigned kAvailOff = 0x100;
constexpr unsigned kUsedOff = 0x200;
constexpr unsigned kReqOff = 0x400;
constexpr unsigned kRespOff = kReqOff + kMsize;
constexpr unsigned kDmaBytes = kRespOff + kMsize;

struct Virtio9p {
    PciTransport transport;
    wenkernel::mm::DmaBuffer dma;
    volatile VqDesc* desc;
    volatile VqAvailElem* avail;
    volatile VqUsed* used;
    unsigned char* request;
    unsigned char* response;
    uint16_t used_idx;
    uint16_t tag_len;
    char tag[kTagMax + 1];
    uint32_t lock;
    bool in_use;
    /* 超时后传输层与设备失步（请求描述符仍挂在 used 环外，设备随时可能补投
     * 完成）。继续用会把旧完成当成新完成读进别的缓冲区，所以整条连接一次性
     * 隔离：后续请求一律 -EIO，由上层报错而不是静默返回错数据。 */
    bool failed;
    bool failed_logged;
};

Virtio9p g_9p;
bool s_bind_failed = false;

inline void barrier() {
    __asm__ volatile("" ::: "memory");
}

/* 单请求停等的互斥锁。
 * 刻意**不改 IF**：等待完成时要靠 `sti; hlt` 收中断（irqwait_wait 自己会开后
 * 再恢复），如果临界区全程带 cli，抢占一旦落在临界区里就会把持有者换下去，
 * 另一个任务在锁上自旋且中断被关，形成死锁。这里只自旋 pause，中断始终开着，
 * 单 CPU 下持有者一定能被调度回来跑完。 */
struct RpcLockGuard {
    explicit RpcLockGuard(uint32_t& lock) : lock_(lock), acquired_(false) {
        unsigned spins = 0;
        while (__atomic_test_and_set(&lock_, __ATOMIC_ACQUIRE)) {
            __asm__ volatile("pause");
            if (++spins >= kLockSpins) {
                /* 极端情况下（持有者消失）不死等：放弃抢锁，本次请求返回 -EIO。 */
                return;
            }
        }
        acquired_ = true;
    }
    ~RpcLockGuard() {
        if (acquired_) {
            __atomic_clear(&lock_, __ATOMIC_RELEASE);
        }
    }
    bool acquired() const { return acquired_; }

private:
    uint32_t& lock_;
    bool acquired_;
};

inline void wr16le(unsigned char* p, uint16_t v) {
    p[0] = static_cast<unsigned char>(v & 0xFF);
    p[1] = static_cast<unsigned char>((v >> 8) & 0xFF);
}

inline void wr32le(unsigned char* p, uint32_t v) {
    p[0] = static_cast<unsigned char>(v & 0xFF);
    p[1] = static_cast<unsigned char>((v >> 8) & 0xFF);
    p[2] = static_cast<unsigned char>((v >> 16) & 0xFF);
    p[3] = static_cast<unsigned char>((v >> 24) & 0xFF);
}

inline uint16_t rd16le(const unsigned char* p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8));
}

inline uint32_t rd32le(const unsigned char* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

bool bytes_equal(const unsigned char* a, const unsigned char* b, unsigned n) {
    for (unsigned i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            return false;
        }
    }
    return true;
}

/* 隔离整条连接（超时/协议失步后不再尝试恢复：设备可能仍持有描述符）。 */
void isolate(Virtio9p* dev, const char* why) {
    dev->failed = true;
    if (!dev->failed_logged) {
        dev->failed_logged = true;
        serial_write_str("[virtio9p] ");
        serial_write_str(why);
        serial_write_str("; connection isolated\r\n");
    }
}

/* 单请求停等：desc[0..n-1] = 9P 请求（设备读，NEXT 链），desc[n..] = 响应
 * （设备写，WRITE 标志）。返回 used ring 报告的实际响应字节数，负值为 errno。
 * 调用方必须持有 dev->lock。 */
long long rpc_locked(Virtio9p* dev, const void* req, unsigned req_len, void* out,
                     unsigned out_cap) {
    if (req == nullptr || out == nullptr || req_len < 7 || req_len > kMsize ||
        out_cap < 7) {
        return -22; /* EINVAL */
    }
    if (dev->failed) {
        return -5; /* EIO：连接已隔离 */
    }
    const unsigned cap = out_cap > kMsize ? kMsize : out_cap;

    memcpy(dev->request, req, req_len);
    memset(dev->response, 0, cap);

    /* 请求段在前、响应段在后，链头恒为描述符 0。 */
    const unsigned req_segs = (req_len + kSegMax - 1) / kSegMax;
    const unsigned resp_segs = (cap + kSegMax - 1) / kSegMax;
    if (req_segs + resp_segs > kQueueSize) {
        return -22; /* 链长超队列：只可能是参数写错 */
    }

    unsigned d = 0;
    for (unsigned i = 0; i < req_segs; i++) {
        const unsigned off = i * kSegMax;
        const unsigned left = req_len - off;
        const unsigned len = left > kSegMax ? kSegMax : left;
        dev->desc[d].addr = dev->dma.phys + kReqOff + off;
        dev->desc[d].len = len;
        dev->desc[d].flags = kVqDescNext;
        dev->desc[d].next = static_cast<uint16_t>(d + 1);
        d++;
    }
    for (unsigned i = 0; i < resp_segs; i++) {
        const unsigned off = i * kSegMax;
        const unsigned left = cap - off;
        const unsigned len = left > kSegMax ? kSegMax : left;
        const bool more = (i + 1) < resp_segs;
        dev->desc[d].addr = dev->dma.phys + kRespOff + off;
        dev->desc[d].len = len;
        dev->desc[d].flags = more
                                 ? static_cast<uint16_t>(kVqDescWrite | kVqDescNext)
                                 : kVqDescWrite;
        dev->desc[d].next = static_cast<uint16_t>(d + 1);
        d++;
    }
    barrier();

    const uint16_t before = dev->used->idx;
    dev->avail->flags = 0;
    dev->avail->ring[dev->avail->idx % kQueueSize] = 0;
    barrier();
    dev->avail->idx = static_cast<uint16_t>(dev->avail->idx + 1);
    barrier();
    pci_transport_notify(dev->transport);

    if (dev->transport.irq_ready) {
        const uint64_t freq = wenkernel::time::timer_frequency();
        (void)pci_transport_wait_queue(
            dev->transport, 0,
            (freq == 0 ? 1000000 : freq) * kTimeoutSeconds);
    } else {
        for (unsigned i = 0; i < kTimeoutPolls && dev->used->idx == before; i++) {
            __asm__ volatile("pause");
        }
    }
    if (dev->used->idx == before) {
        /* 设备未应答：avail->idx 已经推进，设备随后补投的完成会让 used->idx 与
         * used_idx 永久差一，后续请求会把旧完成当成新完成。隔离整条连接。 */
        isolate(dev, "request timed out");
        return -5;
    }
    barrier();
    const volatile VqUsedElem& elem = dev->used->ring[dev->used_idx % kQueueSize];
    const uint32_t used_id = elem.id;
    const uint32_t used_len = elem.len;
    dev->used_idx = static_cast<uint16_t>(dev->used_idx + 1);
    if (used_id != 0) {
        isolate(dev, "unexpected descriptor id");
        return -5;
    }
    if (used_len > cap) {
        isolate(dev, "response overflow");
        return -5;
    }
    if (used_len < 7) {
        isolate(dev, "response too short");
        return -5;
    }
    /* used ring 的 len 就是 QEMU virtqueue_push(..., pdu->size) 的长度，即整条
     * R 消息（含 7 字节头）。9P 头里的 size 字段由 Rust 侧再核一次。 */
    memcpy(out, dev->response, used_len);
    return static_cast<long long>(used_len);
}

bool match(const wenkernel::device::Device& device) {
    if (device.vendor_id != kVendorId) {
        return false;
    }
    return device.device_id == kDeviceIdLegacy || device.device_id == kDeviceIdModern;
}

void release(Virtio9p* dev) {
    if (dev->transport.ready) {
        (void)pci_transport_reset(dev->transport);
    }
    if (dev->dma.valid) {
        wenkernel::mm::dma_free(&dev->dma);
    }
    dev->in_use = false;
}

/* 从 device config（struct virtio_9p_config { le16 tag_len; char tag[]; }）
 * 取 mount tag。QEMU 的 config_size = 2 + strlen(tag)，不写 NUL。 */
void read_tag(Virtio9p* dev) {
    dev->tag[0] = 0;
    dev->tag_len = 0;
    if (dev->transport.device_cfg == nullptr || dev->transport.device_cfg_len < 2) {
        return;
    }
    unsigned want = pci_transport_read_config_u16(dev->transport, 0);
    const unsigned avail = dev->transport.device_cfg_len - 2;
    if (want > avail) {
        want = avail;
    }
    if (want > kTagMax) {
        want = kTagMax;
    }
    for (unsigned i = 0; i < want; i++) {
        dev->tag[i] = static_cast<char>(dev->transport.device_cfg[2 + i]);
    }
    dev->tag[want] = 0;
    dev->tag_len = static_cast<uint16_t>(want);
}

bool probe(wenkernel::device::Device& device) {
    if (g_9p.in_use) {
        return false;
    }
    g_9p = Virtio9p{};
    Virtio9p* dev = &g_9p;

    if (!pci_transport_init(device, &dev->transport, kFeatureMountTag)) {
        return false;
    }
    if (!wenkernel::mm::dma_alloc(kDmaBytes, &dev->dma)) {
        serial_puts_line("[virtio9p] dma_alloc failed");
        dev->transport.ready = false;
        return false;
    }
    unsigned char* base = static_cast<unsigned char*>(dev->dma.virt);
    dev->desc = reinterpret_cast<volatile VqDesc*>(base + kDescOff);
    dev->avail = reinterpret_cast<volatile VqAvailElem*>(base + kAvailOff);
    dev->used = reinterpret_cast<volatile VqUsed*>(base + kUsedOff);
    dev->request = base + kReqOff;
    dev->response = base + kRespOff;
    dev->used_idx = 0;
    dev->failed = false;
    dev->failed_logged = false;
    dev->lock = 0;

    read_tag(dev);

    /* 只有一个队列：9P 的请求与响应在同一条描述符链里（spec 5.11.3）。 */
    if (!pci_transport_setup_queue(dev->transport, 0, dev->dma.phys + kDescOff,
                                   dev->dma.phys + kAvailOff,
                                   dev->dma.phys + kUsedOff, kQueueSize) ||
        dev->transport.queues[0].size != kQueueSize) {
        serial_puts_line("[virtio9p] queue setup failed");
        release(dev);
        return false;
    }
    if (pci_transport_enable_irq(dev->transport, device, 1, "virtio-9p")) {
        serial_write_str("[virtio9p] irq=");
        serial_write_str(pci_transport_irq_mode(dev->transport));
        serial_write_str("\r\n");
    }
    if (!pci_transport_start(dev->transport)) {
        serial_puts_line("[virtio9p] DRIVER_OK failed");
        release(dev);
        return false;
    }

    dev->in_use = true;
    device.driver_data = dev;
    serial_write_str("[virtio9p] tag=");
    serial_write_str(dev->tag_len != 0 ? dev->tag : "(none)");
    serial_write_str(" msize=");
    serial_write_dec(static_cast<unsigned long long>(kMsize));
    serial_write_str("\r\n");
    return true;
}

void remove(wenkernel::device::Device& device) {
    Virtio9p* dev = static_cast<Virtio9p*>(device.driver_data);
    if (dev != nullptr) {
        release(dev);
    }
    device.driver_data = nullptr;
}

bool reset_device(wenkernel::device::Device& device) {
    Virtio9p* dev = static_cast<Virtio9p*>(device.driver_data);
    if (dev == nullptr || !dev->in_use) {
        return false;
    }
    release(dev);
    return probe(device);
}

const wenkernel::device::Driver kDriver{
    "virtio-9p", match, probe, remove, nullptr, nullptr, reset_device, nullptr};

} // namespace

void register_9p_driver() {
    (void)wenkernel::device::driver_register(&kDriver);
}

#if WENKERNEL_SELFTEST
int virtio_9p_selftest() {
    if (!g_9p.in_use) {
        return -1;
    }
    /* Tversion：size[4]=21 type[1]=100 tag[2]=NOTAG msize[4] version[s]
     * 7 字节头 + 4（msize）+ 2（串长）+ 8（"9P2000.L"）= 21 字节
     * （任务书里写的 19 字节漏了 version 的 u16 长度前缀）。 */
    unsigned char req[21];
    wr32le(req, 21);
    req[4] = 100;            /* Tversion */
    wr16le(req + 5, 0xFFFF); /* NOTAG */
    wr32le(req + 7, kMsize);
    wr16le(req + 11, 8);
    memcpy(req + 13, "9P2000.L", 8);

    unsigned char resp[64];
    memset(resp, 0, sizeof(resp));
    const long n = wenkernel_virtio_9p_rpc(req, sizeof(req), resp, sizeof(resp));
    if (n < 21) {
        serial_write_str("[virtio9p] self-test: Tversion failed rc=");
        serial_write_dec(static_cast<unsigned long long>(n < 0 ? -n : n));
        serial_write_str("\r\n");
        return 0;
    }
    if (resp[4] != 101) { /* Rversion */
        serial_puts_line("[virtio9p] self-test: unexpected reply type");
        return 0;
    }
    if (rd16le(resp + 5) != 0xFFFF) {
        serial_puts_line("[virtio9p] self-test: tag mismatch");
        return 0;
    }
    const unsigned msize = rd32le(resp + 7);
    const unsigned vlen = rd16le(resp + 11);
    if (msize < 7 || msize > kMsize ||
        vlen > static_cast<unsigned>(n) - 13) {
        serial_puts_line("[virtio9p] self-test: bad Rversion fields");
        return 0;
    }
    if (vlen != 8 ||
        !bytes_equal(resp + 13, reinterpret_cast<const unsigned char*>("9P2000.L"),
                     8)) {
        serial_puts_line("[virtio9p] self-test: version string mismatch");
        return 0;
    }
    return 1;
}
#endif /* WENKERNEL_SELFTEST */

extern "C" int wenkernel_virtio_9p_probe(void) {
    if (g_9p.in_use) {
        return 0;
    }
    if (s_bind_failed) {
        return -1;
    }
    const unsigned count = wenkernel::device::device_count();
    for (unsigned i = 0; i < count; i++) {
        wenkernel::device::Device* device = wenkernel::device::device_at(i);
        if (device == nullptr || device->driver != nullptr) {
            continue;
        }
        if (!match(*device)) {
            continue;
        }
        (void)wenkernel::device::device_bind(*device, kDriver);
        if (g_9p.in_use) {
            return 0;
        }
        /* 找到候选设备但绑不上（队列/DMA/DRIVER_OK 失败）：不再反复重试。 */
        s_bind_failed = true;
        return -1;
    }
    return -1;
}

extern "C" int wenkernel_virtio_9p_tag(char* out, int cap) {
    if (!g_9p.in_use || out == nullptr || cap <= 0) {
        return -1;
    }
    unsigned n = g_9p.tag_len;
    if (n > static_cast<unsigned>(cap)) {
        n = static_cast<unsigned>(cap);
    }
    for (unsigned i = 0; i < n; i++) {
        out[i] = g_9p.tag[i];
    }
    return static_cast<int>(n);
}

extern "C" long wenkernel_virtio_9p_rpc(const void* req, unsigned long req_len,
                                    void* resp, unsigned long resp_cap) {
    if (!g_9p.in_use) {
        return -19; /* ENODEV：队列未就绪 */
    }
    RpcLockGuard guard(g_9p.lock);
    if (!guard.acquired()) {
        return -5; /* EIO：抢锁超时（正常路径下不会发生） */
    }
    const long long rc = rpc_locked(&g_9p, req, static_cast<unsigned>(req_len),
                                    resp, static_cast<unsigned>(resp_cap));
    return static_cast<long>(rc);
}

} // namespace wenkernel::virtio


