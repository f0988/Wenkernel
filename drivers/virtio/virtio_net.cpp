/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/virtio/virtio_net.h"

#include "config/serial.h"
#include "drivers/virtio/virtio_pci.h"
#include "kernel/device/device.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"
#include "net/accel.h"
#include "net/link.h"

namespace wenkernel::virtio {

namespace {

/* virtio-net 的 PCI device id：transitional 0x1000 / modern-only 0x1041。 */
constexpr uint16_t kVendorId = 0x1AF4;
constexpr uint16_t kDeviceIdLegacy = 0x1000;
constexpr uint16_t kDeviceIdModern = 0x1041;

/* 只请求驱动真正使用的特性；MAC/STATUS 不存在时退化。 */
constexpr uint64_t kFeatureMac = 1ULL << 5;
constexpr uint64_t kFeatureStatus = 1ULL << 16;

/* RX queue 0 / TX queue 1。队列深度 8，索引按编译期常量取模。 */
constexpr unsigned kQueueSize = 8;
/* QEMU 对 VIRTIO 1.0 modern 设备统一使用 12B 头
 * （virtio_net_hdr_mrg_rxbuf 的大小），即使未协商 MRG_RXBUF。
 * 若只写 10B，QEMU 会从帧头多剥掉 2B，导致 ARP/以太网帧错位。 */
constexpr unsigned kNetHdrSize = 12;
constexpr unsigned kRxBufSize = 2048;
constexpr unsigned kTxBufSize = 1536;
/* M11 perf 轮：TX 超时改用真实滴答时间（默认 100Hz 即 1 秒）判定。
 * 旧实现按 poll 次数计数：net::poll 在收发紧循环里每毫秒被调多次，
 * 高负载时 100000 次 poll 不到 1 秒就触发"假超时"整环复位丢帧；
 * 空闲 idle 下又退化成 1000 秒不触发（真丢帧不恢复）。 */
constexpr unsigned kTxTimeoutSeconds = 1;
constexpr unsigned kMaxNetDevices = 4;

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

struct VirtioNetHdr {
    uint8_t flags;
    uint8_t gso_type;
    uint16_t hdr_len;
    uint16_t gso_size;
    uint16_t csum_start;
    uint16_t csum_offset;
    uint16_t num_buffers;
};

static_assert(sizeof(VirtioNetHdr) == kNetHdrSize,
              "virtio_net_hdr_mrg_rxbuf must be 12 bytes");

/* RX 一次 dma_alloc 的固定布局（请求 0x4400，按 2 的幂实际分配 32768B）。 */
constexpr unsigned kRxDescOff = 0x000;
constexpr unsigned kRxAvailOff = 0x100;
constexpr unsigned kRxUsedOff = 0x200;
constexpr unsigned kRxBufOff = 0x400;
constexpr unsigned kRxDmaBytes = kRxBufOff + kRxBufSize * kQueueSize;

/* TX 布局（8 个槽 × 2 个描述符；请求 0x3400，实际分配 16384B）。 */
constexpr unsigned kTxDescOff = 0x000;
constexpr unsigned kTxAvailOff = 0x100;
constexpr unsigned kTxUsedOff = 0x200;
constexpr unsigned kTxBufOff = 0x400;
constexpr unsigned kTxDmaBytes = kTxBufOff + kTxBufSize * kQueueSize;

struct TxSlot {
    bool in_flight;
    unsigned length;
    uint64_t submit_tick;
};

struct VirtioNet {
    PciTransport transport;
    wenkernel::mm::DmaBuffer rx_dma;
    wenkernel::mm::DmaBuffer tx_dma;

    volatile VirtqDesc* rx_desc;
    volatile VirtqAvail* rx_avail;
    volatile VirtqUsed* rx_used;
    unsigned char* rx_buffer;
    uint16_t rx_used_idx;

    volatile VirtqDesc* tx_desc;
    volatile VirtqAvail* tx_avail;
    volatile VirtqUsed* tx_used;
    unsigned char* tx_buffer;
    uint16_t tx_used_idx;
    TxSlot tx_slots[kQueueSize];
    unsigned tx_pending;
    unsigned tx_next_slot;


    int ifindex;
    net::NetInterface* iface;
    bool link_up;
    bool in_use;
};

VirtioNet g_nets[kMaxNetDevices];

inline void barrier() {
    __asm__ volatile("" ::: "memory");
}

bool read_link_status(const VirtioNet* dev) {
    if ((dev->transport.features & kFeatureStatus) == 0 ||
        dev->transport.device_cfg_len < 8) {
        return true;
    }
    const uint16_t status = pci_transport_read_config_u16(dev->transport, 6);
    return (status & 0x1u) != 0;
}

void post_rx_buffers(VirtioNet* dev) {
    memset(const_cast<VirtqDesc*>(dev->rx_desc), 0,
           sizeof(VirtqDesc) * kQueueSize);
    for (unsigned i = 0; i < kQueueSize; i++) {
        dev->rx_desc[i].addr = dev->rx_dma.phys + kRxBufOff + i * kRxBufSize;
        dev->rx_desc[i].len = kRxBufSize;
        dev->rx_desc[i].flags = kDescWrite;
        dev->rx_desc[i].next = 0;
        dev->rx_avail->ring[i] = static_cast<uint16_t>(i);
    }
    barrier();
    dev->rx_avail->idx = kQueueSize;
    barrier();
}

void tx_reclaim(VirtioNet* dev) {
    barrier();
    unsigned processed = 0;
    while (dev->tx_used_idx != dev->tx_used->idx && processed < kQueueSize) {
        const unsigned slot = dev->tx_used_idx % kQueueSize;
        const uint32_t id = dev->tx_used->ring[slot].id;
        dev->tx_used_idx++;
        processed++;
        barrier();
        const unsigned index = id;
        if (index >= kQueueSize) {
            if (dev->iface != nullptr) {
                dev->iface->stats.tx_errors++;
            }
            continue;
        }
        TxSlot& tx = dev->tx_slots[index];
        if (tx.in_flight) {
            tx.in_flight = false;
            if (dev->tx_pending > 0) {
                dev->tx_pending--;
            }
            if (dev->iface != nullptr) {
                dev->iface->stats.tx_completed++;
            }
        }
    }
}

void rx_reclaim(VirtioNet* dev) {
    bool posted = false;
    barrier();
    unsigned processed = 0;
    while (dev->rx_used_idx != dev->rx_used->idx && processed < kQueueSize) {
        const unsigned slot = dev->rx_used_idx % kQueueSize;
        const uint32_t id = dev->rx_used->ring[slot].id;
        const uint32_t len = dev->rx_used->ring[slot].len;
        dev->rx_used_idx++;
        processed++;
        barrier();

        const bool valid_id = id < kQueueSize;
        const bool valid_len =
            len >= kNetHdrSize + net::kEthHeaderLen && len <= kRxBufSize;
        if (!valid_id || !valid_len) {
            if (dev->iface != nullptr) {
                dev->iface->stats.rx_errors++;
                dev->iface->stats.rx_dropped++;
            }
        }

        if (valid_id && valid_len) {
            const unsigned char* buffer = dev->rx_buffer + id * kRxBufSize;
            net::receive(static_cast<unsigned>(dev->ifindex),
                         buffer + kNetHdrSize, len - kNetHdrSize);
        }

        /* 立即归还描述符，避免 RX 队列耗尽；长度异常但 id 合法时也归还，
         * 否则连续异常帧会使可用描述符永久枯竭。id 非法时无法安全复用。 */
        if (valid_id) {
            dev->rx_avail->ring[dev->rx_avail->idx % kQueueSize] =
                static_cast<uint16_t>(id);
            barrier();
            dev->rx_avail->idx = static_cast<uint16_t>(dev->rx_avail->idx + 1);
            barrier();
            posted = true;
        }
    }
    if (posted) {
        pci_transport_notify_queue(dev->transport, 0);
    }
}

void update_link(VirtioNet* dev) {
    const bool up = read_link_status(dev);
    if (up == dev->link_up) {
        return;
    }
    dev->link_up = up;
    if (dev->iface != nullptr) {
        net::if_set_link(static_cast<unsigned>(dev->ifindex), up);
        serial_write_str("[virtio] net ");
        serial_write_str(dev->iface->name);
        serial_write_str(" link -> ");
        serial_puts_line(up ? "up" : "down");
    }
}

bool reset_queues(VirtioNet* dev) {
    if (!pci_transport_reset(dev->transport)) {
        serial_puts_line("[virtio] net reset failed");
        return false;
    }
    memset(const_cast<VirtqDesc*>(dev->tx_desc), 0,
           sizeof(VirtqDesc) * kQueueSize * 2);
    dev->rx_avail->flags = 0;
    dev->rx_avail->idx = 0;
    dev->rx_used->flags = 0;
    dev->rx_used->idx = 0;
    dev->tx_avail->flags = 0;
    dev->tx_avail->idx = 0;
    dev->tx_used->flags = 0;
    dev->tx_used->idx = 0;
    dev->rx_used_idx = 0;
    dev->tx_used_idx = 0;
    dev->tx_pending = 0;
    dev->tx_next_slot = 0;
    for (unsigned i = 0; i < kQueueSize; i++) {
        dev->tx_slots[i] = TxSlot{};
    }

    if (!pci_transport_setup_queue(dev->transport, 0,
                                   dev->rx_dma.phys + kRxDescOff,
                                   dev->rx_dma.phys + kRxAvailOff,
                                   dev->rx_dma.phys + kRxUsedOff, kQueueSize) ||
        !pci_transport_setup_queue(dev->transport, 1,
                                   dev->tx_dma.phys + kTxDescOff,
                                   dev->tx_dma.phys + kTxAvailOff,
                                   dev->tx_dma.phys + kTxUsedOff, kQueueSize)) {
        serial_puts_line("[virtio] net queue re-setup failed");
        return false;
    }
    post_rx_buffers(dev);
    if (!pci_transport_start(dev->transport)) {
        serial_puts_line("[virtio] net DRIVER_OK failed after reset");
        return false;
    }
    pci_transport_notify_queue(dev->transport, 0);
    return true;
}

void net_poll(void* ctx) {
    VirtioNet* dev = static_cast<VirtioNet*>(ctx);
    if (dev == nullptr || !dev->in_use) {
        return;
    }
    tx_reclaim(dev);

    if (dev->tx_pending > 0) {
        const uint64_t now = wenkernel::time::timer_ticks();
        const uint64_t timeout =
            wenkernel::time::timer_frequency() * kTxTimeoutSeconds;
        uint64_t oldest = now;
        for (unsigned i = 0; i < kQueueSize; i++) {
            if (dev->tx_slots[i].in_flight &&
                dev->tx_slots[i].submit_tick < oldest) {
                oldest = dev->tx_slots[i].submit_tick;
            }
        }
        if (now - oldest > timeout) {
            if (dev->iface != nullptr) {
                dev->iface->stats.tx_timeout += dev->tx_pending;
            }
            serial_puts_line("[virtio] net tx timeout, resetting queues");
            if (!reset_queues(dev)) {
                dev->in_use = false;
                if (dev->iface != nullptr) {
                    net::if_set_link(static_cast<unsigned>(dev->ifindex), false);
                }
                /* 设备已不可用：不要再读 config status 把链路“恢复”为 up。 */
                return;
            }
        }
    }

    rx_reclaim(dev);
    update_link(dev);
}

bool net_transmit(void* ctx, const void* frame, unsigned length) {
    VirtioNet* dev = static_cast<VirtioNet*>(ctx);
    if (dev == nullptr || !dev->in_use || frame == nullptr ||
        length < net::kEthHeaderLen || length > net::kEthMaxFrame) {
        return false;
    }
    tx_reclaim(dev);
    if (dev->tx_pending >= kQueueSize) {
        return false;
    }

    unsigned slot_index = kQueueSize;
    for (unsigned i = 0; i < kQueueSize; i++) {
        const unsigned candidate = (dev->tx_next_slot + i) % kQueueSize;
        if (!dev->tx_slots[candidate].in_flight) {
            slot_index = candidate;
            break;
        }
    }
    if (slot_index == kQueueSize) {
        return false;
    }

    unsigned char* buffer = dev->tx_buffer + slot_index * kTxBufSize;
    memset(buffer, 0, kNetHdrSize);
    memcpy(buffer + kNetHdrSize, frame, length);

    volatile VirtqDesc* data_desc = &dev->tx_desc[slot_index];
    const uint64_t buffer_phys =
        dev->tx_dma.phys + kTxBufOff + slot_index * kTxBufSize;
    data_desc->addr = buffer_phys;
    data_desc->len = kNetHdrSize + length;
    data_desc->flags = 0;
    data_desc->next = 0;
    barrier();

    /* 先标记槽位，再提交 avail/notify：设备可能在 notify 后立刻完成，
     * 若此时槽位尚未标记，下一次回收会漏减 tx_pending。 */
    TxSlot& slot = dev->tx_slots[slot_index];
    slot.in_flight = true;
    slot.length = length;
    slot.submit_tick = wenkernel::time::timer_ticks();
    dev->tx_pending++;
    dev->tx_next_slot = (slot_index + 1) % kQueueSize;
    barrier();

    dev->tx_avail->ring[dev->tx_avail->idx % kQueueSize] =
        static_cast<uint16_t>(slot_index);
    barrier();
    dev->tx_avail->idx = static_cast<uint16_t>(dev->tx_avail->idx + 1);
    barrier();
    pci_transport_notify_queue(dev->transport, 1);
    return true;
}

const net::LinkOps kNetOps = {net_transmit, net_poll};

/* 加速器适配：单队列、借用帧指针（接口层不再复制）。 */
bool accel_submit(void* ctx, unsigned queue, const net::accel::TxFrame& frame) {
    (void)queue;
    return net_transmit(ctx, frame.data, frame.length);
}

void accel_poll(void* ctx, unsigned queue) {
    (void)queue;
    net_poll(ctx);
}

const net::accel::Ops kAccelOps = {accel_submit, accel_poll, nullptr, nullptr};

bool match(const wenkernel::device::Device& device) {
    if (device.vendor_id != kVendorId) {
        return false;
    }
    return device.device_id == kDeviceIdLegacy || device.device_id == kDeviceIdModern;
}

void release(VirtioNet* dev) {
    if (dev == nullptr) {
        return;
    }
    if (dev->transport.ready) {
        (void)pci_transport_reset(dev->transport);
    }
    if (dev->ifindex >= 0) {
        net::accel::unregister_device(static_cast<unsigned>(dev->ifindex));
        net::if_unregister(static_cast<unsigned>(dev->ifindex));
        dev->ifindex = -1;
        dev->iface = nullptr;
    }
    if (dev->rx_dma.valid) {
        wenkernel::mm::dma_free(&dev->rx_dma);
    }
    if (dev->tx_dma.valid) {
        wenkernel::mm::dma_free(&dev->tx_dma);
    }
    dev->in_use = false;
}

bool probe(wenkernel::device::Device& device) {
    VirtioNet* dev = nullptr;
    for (unsigned i = 0; i < kMaxNetDevices; i++) {
        if (!g_nets[i].in_use) {
            dev = &g_nets[i];
            break;
        }
    }
    if (dev == nullptr) {
        serial_puts_line("[virtio] net device slots exhausted");
        return false;
    }
    *dev = VirtioNet{};
    dev->ifindex = -1;
    const unsigned slot = static_cast<unsigned>(dev - g_nets);
    char name[8] = {'e', 't', 'h', static_cast<char>('0' + slot), '\0'};

    if (!pci_transport_init(device, &dev->transport,
                            kFeatureMac | kFeatureStatus)) {
        return false;
    }

    if (!wenkernel::mm::dma_alloc(kRxDmaBytes, &dev->rx_dma)) {
        serial_puts_line("[virtio] net rx dma_alloc failed");
        release(dev);
        return false;
    }
    if (!wenkernel::mm::dma_alloc(kTxDmaBytes, &dev->tx_dma)) {
        serial_puts_line("[virtio] net tx dma_alloc failed");
        release(dev);
        return false;
    }

    unsigned char* rx_base = static_cast<unsigned char*>(dev->rx_dma.virt);
    dev->rx_desc = reinterpret_cast<volatile VirtqDesc*>(rx_base + kRxDescOff);
    dev->rx_avail = reinterpret_cast<volatile VirtqAvail*>(rx_base + kRxAvailOff);
    dev->rx_used = reinterpret_cast<volatile VirtqUsed*>(rx_base + kRxUsedOff);
    dev->rx_buffer = rx_base + kRxBufOff;

    unsigned char* tx_base = static_cast<unsigned char*>(dev->tx_dma.virt);
    dev->tx_desc = reinterpret_cast<volatile VirtqDesc*>(tx_base + kTxDescOff);
    dev->tx_avail = reinterpret_cast<volatile VirtqAvail*>(tx_base + kTxAvailOff);
    dev->tx_used = reinterpret_cast<volatile VirtqUsed*>(tx_base + kTxUsedOff);
    dev->tx_buffer = tx_base + kTxBufOff;

    net::MacAddress mac{};
    if ((dev->transport.features & kFeatureMac) != 0 &&
        dev->transport.device_cfg_len >= 6) {
        for (unsigned i = 0; i < net::kEthAddrLen; i++) {
            mac.bytes[i] = dev->transport.device_cfg[i];
        }
    }
    if (net::mac_is_zero(mac)) {
        /* 未协商 MAC 特性时由驱动生成一个本地管理地址。 */
        mac = net::MacAddress{{0x02, 0x00, 0x00, 0x00, 0x00, 0x02}};
        serial_puts_line("[virtio] net no MAC feature, using local address");
    }
    dev->link_up = read_link_status(dev);

    if (!pci_transport_setup_queue(dev->transport, 0,
                                   dev->rx_dma.phys + kRxDescOff,
                                   dev->rx_dma.phys + kRxAvailOff,
                                   dev->rx_dma.phys + kRxUsedOff, kQueueSize) ||
        !pci_transport_setup_queue(dev->transport, 1,
                                   dev->tx_dma.phys + kTxDescOff,
                                   dev->tx_dma.phys + kTxAvailOff,
                                   dev->tx_dma.phys + kTxUsedOff, kQueueSize)) {
        serial_puts_line("[virtio] net queue setup failed");
        release(dev);
        return false;
    }
    if (dev->transport.queues[0].size != kQueueSize ||
        dev->transport.queues[1].size != kQueueSize) {
        serial_puts_line("[virtio] net queue size mismatch");
        release(dev);
        return false;
    }

    /* M9.14：两队列（RX=0/TX=1）各分一个 MSI-X 向量；不足则降级
     * MSI 单向量/INTx/轮询。RX 投递仍由 net::poll（空闲循环）完成 ——
     * 中断负责把 CPU 从 hlt 唤醒，net::receive 不进 ISR。 */
    (void)pci_transport_enable_irq(dev->transport, device, 2, "virtio-net");
    post_rx_buffers(dev);
    if (!pci_transport_start(dev->transport)) {
        serial_puts_line("[virtio] net DRIVER_OK failed");
        release(dev);
        return false;
    }
    pci_transport_notify_queue(dev->transport, 0);

    const int index = net::if_register(name, mac, net::kEthMaxFrame - net::kEthHeaderLen,
                                       false, &kNetOps, dev);
    if (index < 0) {
        serial_puts_line("[virtio] net if_register failed");
        release(dev);
        return false;
    }

    dev->ifindex = index;
    dev->iface = net::if_at(static_cast<unsigned>(index));
    net::if_set_link(static_cast<unsigned>(index), dev->link_up);
    dev->in_use = true;
    device.driver_data = dev;

    net::accel::QueueConfig queue_cfg{kQueueSize, 0};
    net::accel::DeviceConfig accel_cfg{name, net::accel::kCapTxZeroCopy,
                                       &queue_cfg, 1};
    if (net::accel::register_device(static_cast<unsigned>(index), accel_cfg,
                                    &kAccelOps, dev) < 0) {
        serial_puts_line("[virtio] net accel registration failed (generic path)");
    }

    serial_write_str("[virtio] net ");
    serial_write_str(name);
    serial_write_str(" irq=");
    serial_puts_line(pci_transport_irq_mode(dev->transport));

    char mac_text[18];
    net::mac_to_string(mac, mac_text, sizeof(mac_text));
    serial_write_str("[virtio] net ");
    serial_write_str(name);
    serial_write_str(": mac=");
    serial_write_str(mac_text);
    serial_write_str(" link=");
    serial_puts_line(dev->link_up ? "up" : "down");
    return true;
}

void remove(wenkernel::device::Device& device) {
    VirtioNet* dev = static_cast<VirtioNet*>(device.driver_data);
    if (dev != nullptr) {
        release(dev);
    }
    device.driver_data = nullptr;
}

const wenkernel::device::Driver kDriver{"virtio-net", match, probe, remove};

} // namespace

void register_net_driver() {
    (void)wenkernel::device::driver_register(&kDriver);
}

unsigned net_device_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxNetDevices; i++) {
        if (g_nets[i].in_use) {
            count++;
        }
    }
    return count;
}

#if WENKERNEL_SELFTEST
int net_selftest() {
    VirtioNet* dev = nullptr;
    for (unsigned i = 0; i < kMaxNetDevices; i++) {
        if (g_nets[i].in_use) {
            dev = &g_nets[i];
            break;
        }
    }
    if (dev == nullptr || dev->iface == nullptr) {
        return -1;
    }
    net_poll(dev);
    if (!dev->iface->link_up) {
        return 0;
    }

    const unsigned index = static_cast<unsigned>(dev->ifindex);
    net::NetInterface* iface = dev->iface;
    unsigned char frame[64];
    for (unsigned i = 0; i < sizeof(frame); i++) {
        frame[i] = static_cast<unsigned char>((i * 11 + 1) & 0xFF);
    }
    for (unsigned i = 0; i < net::kEthAddrLen; i++) {
        frame[i] = 0xFF;
        frame[net::kEthAddrLen + i] = iface->mac.bytes[i];
    }
    frame[12] = 0x88;
    frame[13] = 0xB5;

    bool ok = true;

    /* 失败注入 1：把软件在途计数临时设为队列深度，验证“队列满”分支
     * 及链路层 tx_dropped 计数；不改动真实 avail/used ring。 */
    const uint64_t drop_before = iface->stats.tx_dropped;
    const unsigned saved_pending = dev->tx_pending;
    dev->tx_pending = kQueueSize;
    const bool full_rejected =
        !net::transmit(index, frame, sizeof(frame));
    dev->tx_pending = saved_pending;
    const bool full_ok = full_rejected &&
        iface->stats.tx_dropped == drop_before + 1;
    serial_write_str("[virtio] net tx-full branch -> ");
    serial_puts_line(full_ok ? "PASS" : "FAIL");
    ok = ok && full_ok;

    /* 失败注入 2：伪造一个超期在途槽，验证超时统计与队列复位。 */
    const uint64_t timeout_before = iface->stats.tx_timeout;
    dev->tx_pending = 1;
    dev->tx_slots[0] = TxSlot{};
    dev->tx_slots[0].in_flight = true;
    /* 回绕安全：now - (now - T - 1) == T + 1 > T，必触发超时分支。 */
    dev->tx_slots[0].submit_tick =
        wenkernel::time::timer_ticks() -
        (wenkernel::time::timer_frequency() * kTxTimeoutSeconds + 1);
    net_poll(dev);
    const bool timeout_ok = dev->in_use &&
        iface->stats.tx_timeout >= timeout_before + 1 &&
        dev->tx_pending == 0;
    serial_write_str("[virtio] net tx-timeout branch -> ");
    serial_puts_line(timeout_ok ? "PASS" : "FAIL");
    ok = ok && timeout_ok;

    /* 失败注入 3：伪造一个长度非法的 RX used 项，验证计数、立即重投
     * 描述符以及 RX 队列可继续使用（RX 耗尽恢复路径）。 */
    if (dev->in_use) {
        const uint64_t rx_drop_before = iface->stats.rx_dropped;
        const uint16_t avail_before = dev->rx_avail->idx;
        const uint16_t used_before = dev->rx_used_idx;
        dev->rx_used->ring[used_before % kQueueSize].id = 0;
        dev->rx_used->ring[used_before % kQueueSize].len = 0;
        barrier();
        dev->rx_used->idx = static_cast<uint16_t>(used_before + 1);
        barrier();
        net_poll(dev);
        const bool rx_ok = dev->rx_used_idx ==
                               static_cast<uint16_t>(used_before + 1) &&
            dev->rx_avail->idx == static_cast<uint16_t>(avail_before + 1) &&
            iface->stats.rx_dropped == rx_drop_before + 1;
        serial_write_str("[virtio] net rx-exhaustion branch -> ");
        serial_puts_line(rx_ok ? "PASS" : "FAIL");
        ok = ok && rx_ok;

        /* 伪造 used 项会让设备与驱动的 used 索引失步；立即复位队列，
         * 让 QEMU 内部索引归零，避免影响后续真实 ARP/UDP 收包。 */
        if (!reset_queues(dev)) {
            ok = false;
        }
    } else {
        ok = false;
    }

    if (!dev->in_use) {
        return 0;
    }

    const uint64_t completed = iface->stats.tx_completed;
    if (!net::transmit(index, frame, sizeof(frame))) {
        return 0;
    }
    /* 等待设备回收 TX 描述符；正常 QEMU 只需数轮。上限略高于超时阈值，
     * 让超时复位路径有机会执行，同时避免失败时拖住启动。 */
    for (unsigned i = 0; i < 200000 && dev->tx_pending > 0; i++) {
        net_poll(dev);
        __asm__ volatile("pause");
    }
    if (dev->tx_pending != 0) {
        return 0;
    }
    ok = ok && iface->stats.tx_completed >= completed + 1;
    return ok ? 1 : 0;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::virtio


