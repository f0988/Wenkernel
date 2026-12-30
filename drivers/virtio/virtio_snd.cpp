/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "drivers/virtio/virtio_snd.h"

#include "config/serial.h"
#include "drivers/virtio/virtio_pci.h"
#include "kernel/device/device.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"

/*
 * M23：virtio-snd（VIRTIO_ID_SOUND = 25）最小实现。
 *
 * 规范要点：
 *   - PCI vendor 0x1AF4，modern device id 0x1059 / transitional 0x1019。
 *   - 4 个 virtqueue：CONTROL=0、EVENT=1、TX=2、RX=3。
 *   - device config 前 4 个 u32：jacks/streams/chmaps/controls。
 *   - 控制消息以 virtio_snd_hdr{ u32 code } 开头，响应首 4 字节是
 *     code | VIRTIO_SND_S_OK(0x8000)（成功时高位为 1）。
 *
 * 本实现覆盖：探测 + 读 config + 控制队列 PCM_INFO/SET_PARAMS/PREPARE/
 * START/STOP/RELEASE + TX 队列播放数据提交。轮询等待完成（不用中断），
 * 因为控制消息极少、TX 数据量小，轮询足够且避免中断上下文复杂性。
 *
 * 偏差：单 playback stream（stream 0）、队列深度 8、无 EVENT 队列处理、
 * 无 mmap/ALSA 插件层；VFS 的 /dev/snd 节点与 SNDRV ioctl 未接（见文档）。
 */

namespace wenkernel::virtio {

namespace {

constexpr uint16_t kVendorId = 0x1AF4;
constexpr uint16_t kDeviceIdLegacy = 0x1019;
constexpr uint16_t kDeviceIdModern = 0x1059;

constexpr unsigned kQueueSize = 8;
constexpr unsigned kNumQueues = 4;
constexpr unsigned kVqControl = 0;
constexpr unsigned kVqEvent = 1;
constexpr unsigned kVqTx = 2;
constexpr unsigned kVqRx = 3;

/* 控制消息码。 */
constexpr uint32_t kVirtioSndRPcmInfo = 0x0100;
constexpr uint32_t kVirtioSndRPcmSetParams = 0x0101;
constexpr uint32_t kVirtioSndRPcmPrepare = 0x0102;
constexpr uint32_t kVirtioSndRPcmRelease = 0x0103;
constexpr uint32_t kVirtioSndRPcmStart = 0x0104;
constexpr uint32_t kVirtioSndRPcmStop = 0x0105;
constexpr uint32_t kStatusOk = 0x8000;

/* 每个队列的 ring 段（0x400 字节）+ 数据缓冲段。 */
constexpr unsigned kVqStride = 0x400;
constexpr unsigned kDescOff = 0x000;
constexpr unsigned kAvailOff = 0x100;
constexpr unsigned kUsedOff = 0x200;
constexpr unsigned kDataOff = 0x300;
constexpr unsigned kDataBytes = 0x100; /* 每队列 256B 数据区 */
/* 控制队列需要 3 描述符：请求(32B)+状态头(4B)+数据(32B)，都放数据区。 */
constexpr unsigned kControlReqBytes = 64;
constexpr unsigned kDmaBytes = kVqStride * kNumQueues;

/* virtio_snd_pcm_info（32B，按规范布局）。 */
struct PcmInfo {
    uint32_t hda_fn_nid;
    uint32_t features;
    uint64_t formats;
    uint64_t rates;
    uint8_t direction;
    uint8_t channels_min;
    uint8_t channels_max;
    uint8_t pad[5];
};
static_assert(sizeof(PcmInfo) == 32, "virtio_snd_pcm_info ABI");

struct SndQueue {
    volatile VqDesc* desc;
    volatile VqAvailElem* avail;
    volatile VqUsed* used;
    uint8_t* data;
    uint64_t data_phys;
    uint16_t next_desc;
    uint16_t next_avail;
    uint16_t used_seen;
};

struct VirtioSnd {
    PciTransport transport;
    wenkernel::mm::DmaBuffer dma;
    SndQueue queues[kNumQueues];
    uint32_t streams;
    bool in_use;
    bool ready;
};

VirtioSnd g_snd;

inline void barrier() { __asm__ volatile("" ::: "memory"); }

void queue_init(SndQueue& q, uint8_t* base, uint64_t phys) {
    q.desc = reinterpret_cast<volatile VqDesc*>(base + kDescOff);
    q.avail = reinterpret_cast<volatile VqAvailElem*>(base + kAvailOff);
    q.used = reinterpret_cast<volatile VqUsed*>(base + kUsedOff);
    q.data = base + kDataOff;
    q.data_phys = phys + kDataOff;
    q.next_desc = 0;
    q.next_avail = 0;
    q.used_seen = 0;
    q.avail->flags = 0;
    q.avail->idx = 0;
    barrier();
}

bool match(const wenkernel::device::Device& device) {
    if (device.vendor_id != kVendorId) return false;
    return device.device_id == kDeviceIdLegacy || device.device_id == kDeviceIdModern;
}

void release(VirtioSnd* snd) {
    if (snd == nullptr) return;
    if (snd->transport.ready) (void)pci_transport_reset(snd->transport);
    if (snd->dma.valid) wenkernel::mm::dma_free(&snd->dma);
    snd->in_use = false;
    snd->ready = false;
}

bool probe(wenkernel::device::Device& device) {
    if (g_snd.in_use) {
        serial_puts_line("[virtio] snd device slots exhausted");
        return false;
    }
    VirtioSnd snd{};
    if (!pci_transport_init(device, &snd.transport, 0)) return false;
    if (!wenkernel::mm::dma_alloc(kDmaBytes, &snd.dma)) {
        serial_puts_line("[virtio] snd dma_alloc failed");
        snd.transport.ready = false;
        return false;
    }
    uint8_t* base = static_cast<uint8_t*>(snd.dma.virt);
    for (unsigned i = 0; i < kNumQueues; ++i) {
        queue_init(snd.queues[i], base + kVqStride * i, snd.dma.phys + kVqStride * i);
        if (!pci_transport_setup_queue(snd.transport, i,
                                       snd.dma.phys + kVqStride * i + kDescOff,
                                       snd.dma.phys + kVqStride * i + kAvailOff,
                                       snd.dma.phys + kVqStride * i + kUsedOff,
                                       kQueueSize)) {
            serial_puts_line("[virtio] snd queue setup failed");
            release(&snd);
            return false;
        }
    }
    /* device config: jacks@0, streams@4, chmaps@8, controls@12 */
    snd.streams = pci_transport_read_config_u16(snd.transport, 4);
    if (snd.streams == 0) snd.streams = 1; /* 有些 QEMU 版本不填 streams */

    g_snd = snd;
    (void)pci_transport_enable_irq(g_snd.transport, device, 1, "virtio-snd");
    if (!pci_transport_start(g_snd.transport)) {
        serial_puts_line("[virtio] snd DRIVER_OK failed");
        release(&g_snd);
        return false;
    }
    g_snd.in_use = true;
    g_snd.ready = true;
    device.driver_data = &g_snd;
    serial_puts_line("[virtio] snd ready (control+event+tx+rx, 1 playback stream)");
    return true;
}

void remove(wenkernel::device::Device& device) {
    if (device.driver_data == &g_snd) {
        release(&g_snd);
        device.driver_data = nullptr;
    }
}

const wenkernel::device::Driver kDriver{"virtio-snd", match, probe, remove};

/* ---- 队列提交 helpers ---- */

/* 提交 descriptor 链并等待 used 推进一格。desc_ids 是要放入 avail ring 的
 * 描述符下标（已配置好）。返回 true 表示设备已消费。 */
bool submit_and_wait(SndQueue& q, const uint16_t* desc_ids, unsigned n) {
    if (!g_snd.ready || n == 0 || n > kQueueSize) return false;
    const uint16_t before = q.used->idx;
    for (unsigned i = 0; i < n; ++i) {
        const uint16_t d = desc_ids[i];
        q.avail->ring[(q.next_avail + i) % kQueueSize] = d;
    }
    barrier();
    q.next_avail = static_cast<uint16_t>(q.next_avail + n);
    q.avail->idx = q.next_avail;
    barrier();
    pci_transport_notify_queue(g_snd.transport,
        &q == &g_snd.queues[kVqControl] ? kVqControl :
        &q == &g_snd.queues[kVqTx] ? kVqTx : kVqEvent);

    /* 轮询等待（控制/TX 数据量小，轮询足够）。 */
    for (unsigned spins = 0; spins < 2000000u && q.used->idx == before; ++spins) {
        __asm__ volatile("pause");
    }
    if (q.used->idx == before) return false;
    q.used_seen = q.used->idx;
    return true;
}

/* 配置一个描述符：addr/len/flags/next。 */
void set_desc(volatile VqDesc& d, uint64_t addr, uint32_t len, uint16_t flags, uint16_t next) {
    d.addr = addr;
    d.len = len;
    d.flags = flags;
    d.next = next;
    barrier();
}

/* 控制请求：payload 是紧跟 hdr 之后的请求体；resp 接收响应数据（可为 null）。
 * code 由调用方放在 payload[0..4]。返回状态码（含 S_OK 时成功），失败返回 0。 */
uint32_t control_request(uint32_t code, const void* body, unsigned body_len,
                         void* resp, unsigned resp_len) {
    SndQueue& q = g_snd.queues[kVqControl];
    uint8_t* area = q.data;
    /* 布局：请求头+body 在 area[0..]；状态头在 area[64]；响应数据在 area[96]。 */
    uint32_t* req = reinterpret_cast<uint32_t*>(area);
    req[0] = code;
    if (body != nullptr && body_len > 0 && body_len <= kControlReqBytes - 4) {
        memcpy(area + 4, body, body_len);
    }
    const uint32_t req_len = 4 + (body != nullptr ? body_len : 0);
    uint8_t* status_area = area + 64;
    uint8_t* resp_area = area + 96;
    memset(status_area, 0, 4);
    if (resp != nullptr && resp_len > 0) memset(resp_area, 0, resp_len);

    const uint16_t d0 = q.next_desc;
    const uint16_t d1 = static_cast<uint16_t>(d0 + 1);
    const uint16_t d2 = static_cast<uint16_t>(d0 + 2);
    set_desc(q.desc[d0], q.data_phys, req_len, 0, d1);            /* 设备读请求 */
    set_desc(q.desc[d1], q.data_phys + 64, 4, kVqDescWrite, d2);  /* 设备写状态 */
    set_desc(q.desc[d2], q.data_phys + 96, resp_len, kVqDescWrite, 0); /* 设备写响应体 */
    barrier();

    const uint16_t ids[3] = {d0, d1, d2};
    q.next_desc = static_cast<uint16_t>(d0 + 3);
    if (!submit_and_wait(q, ids, 3)) return 0;

    uint32_t status;
    memcpy(&status, status_area, 4);
    if ((status & kStatusOk) == 0) return 0;
    if (resp != nullptr && resp_len > 0) memcpy(resp, resp_area, resp_len);
    return status;
}

/* 简单控制命令：只有 hdr（stream_id 类命令在 body 里放 u32 stream_id）。 */
uint32_t stream_cmd(uint32_t code, unsigned stream_id) {
    uint32_t sid = stream_id;
    return control_request(code, &sid, 4, nullptr, 0);
}

} // namespace

int snd_device_count() { return g_snd.in_use && g_snd.ready ? 1 : 0; }

int snd_pcm_info(unsigned stream_id, void* out, unsigned long len) {
    if (!g_snd.ready || out == nullptr || len < sizeof(PcmInfo)) return 0;
    /* PCM_INFO 请求体：start_id(u32) + count(u32) + size(u32) = 12 字节。 */
    uint32_t body[3] = {stream_id, 1, sizeof(PcmInfo)};
    PcmInfo info{};
    if (control_request(kVirtioSndRPcmInfo, body, sizeof(body), &info, sizeof(info)) == 0) {
        return 0;
    }
    memcpy(out, &info, sizeof(info));
    return 1;
}

int snd_pcm_set_params(unsigned stream_id, const void* params, unsigned long len) {
    if (!g_snd.ready || params == nullptr || len == 0) return -1;
    /* 调用方给的 params 应当以 stream_id(u32) 开头（virtio_snd_pcm_set_params
     * 布局：hdr 后紧跟 stream_id）。这里按原始 body 透传。 */
    return control_request(kVirtioSndRPcmSetParams, params,
                           static_cast<unsigned>(len), nullptr, 0) != 0 ? 0 : -1;
}

int snd_pcm_prepare(unsigned stream_id) {
    return stream_cmd(kVirtioSndRPcmPrepare, stream_id) != 0 ? 0 : -1;
}
int snd_pcm_start(unsigned stream_id) {
    return stream_cmd(kVirtioSndRPcmStart, stream_id) != 0 ? 0 : -1;
}
int snd_pcm_stop(unsigned stream_id) {
    return stream_cmd(kVirtioSndRPcmStop, stream_id) != 0 ? 0 : -1;
}

long snd_pcm_write(const void* buf, unsigned long len) {
    if (!g_snd.ready || buf == nullptr || len == 0) return -1;
    uint8_t* area = g_snd.queues[kVqTx].data;
    const unsigned n = len > kDataBytes ? kDataBytes : static_cast<unsigned>(len);
    memcpy(area, buf, n);
    SndQueue& q = g_snd.queues[kVqTx];
    const uint16_t d = q.next_desc;
    set_desc(q.desc[d], q.data_phys, n, 0, 0); /* 设备读 PCM 数据 */
    const uint16_t ids[1] = {d};
    q.next_desc = static_cast<uint16_t>(d + 1);
    if (!submit_and_wait(q, ids, 1)) return -1;
    return static_cast<long>(n);
}

void register_snd_driver() {
    (void)wenkernel::device::driver_register(&kDriver);
}

} // namespace wenkernel::virtio
