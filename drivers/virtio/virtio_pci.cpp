/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "drivers/virtio/virtio_pci.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/pci/pci.h"
#include "config/serial.h"
#include "kernel/device/device.h"

namespace wenkernel::virtio {

namespace {

using wenkernel::arch::PciAddress;

/* PCI vendor-specific capability（id 0x09）。 */
constexpr unsigned char kCapVendor = 0x09;
/* virtio capability 的 cfg_type。 */
constexpr unsigned char kCfgCommon = 1;
constexpr unsigned char kCfgNotify = 2;
constexpr unsigned char kCfgIsr = 3;
constexpr unsigned char kCfgDevice = 4;

/* device_status 位。 */
constexpr unsigned char kStatusAck = 1;
constexpr unsigned char kStatusDriver = 2;
constexpr unsigned char kStatusDriverOk = 4;
constexpr unsigned char kStatusFeaturesOk = 8;

/* VIRTIO_F_VERSION_1（device feature bit 32）。 */
constexpr uint64_t kFeatureVersion1 = 1ULL << 32;

/* common cfg 偏移（virtio 1.0 spec 4.1.4.3）。 */
constexpr unsigned kCommonDeviceFeatureSelect = 0x00;
constexpr unsigned kCommonDeviceFeature = 0x04;
constexpr unsigned kCommonDriverFeatureSelect = 0x08;
constexpr unsigned kCommonDriverFeature = 0x0C;
constexpr unsigned kCommonDeviceStatus = 0x14;
constexpr unsigned kCommonQueueSelect = 0x16;
constexpr unsigned kCommonQueueSize = 0x18;
constexpr unsigned kCommonQueueMsixVector = 0x1A;
constexpr unsigned kCommonQueueEnable = 0x1C;
constexpr unsigned kCommonQueueNotifyOff = 0x1E;
constexpr unsigned kCommonQueueDesc = 0x20;
constexpr unsigned kCommonQueueDriver = 0x28;
constexpr unsigned kCommonQueueDevice = 0x30;

struct CapInfo {
    unsigned char bar;
    uint32_t offset;
    uint32_t length;
};

struct Caps {
    CapInfo common;
    CapInfo notify;
    CapInfo isr;
    CapInfo device;
    uint32_t notify_multiplier;
};

uint16_t read16(const volatile unsigned char* base, unsigned off) {
    return *reinterpret_cast<const volatile uint16_t*>(base + off);
}

uint32_t read32(const volatile unsigned char* base, unsigned off) {
    return *reinterpret_cast<const volatile uint32_t*>(base + off);
}

uint64_t read64(const volatile unsigned char* base, unsigned off) {
    return *reinterpret_cast<const volatile uint64_t*>(base + off);
}

void write8(volatile unsigned char* base, unsigned off, unsigned char value) {
    base[off] = value;
}

void write16(volatile unsigned char* base, unsigned off, uint16_t value) {
    *reinterpret_cast<volatile uint16_t*>(base + off) = value;
}

void write32(volatile unsigned char* base, unsigned off, uint32_t value) {
    *reinterpret_cast<volatile uint32_t*>(base + off) = value;
}

void write64(volatile unsigned char* base, unsigned off, uint64_t value) {
    *reinterpret_cast<volatile uint64_t*>(base + off) = value;
}

/* 读取 BAR 的 MMIO 物理基址（跳过 I/O BAR；处理 64 位 BAR）。 */
bool bar_phys(PciAddress address, unsigned char bar, uint64_t* out) {
    if (bar >= 6) {
        return false;
    }
    const uint32_t low = wenkernel::arch::pci_read32(
        address, static_cast<uint8_t>(0x10 + bar * 4));
    if ((low & 1u) != 0) {
        return false;
    }
    uint64_t phys = low & ~0xFULL;
    if (((low >> 1) & 3u) == 2u && bar < 5) {
        const uint32_t high = wenkernel::arch::pci_read32(
            address, static_cast<uint8_t>(0x10 + (bar + 1) * 4));
        phys |= static_cast<uint64_t>(high) << 32;
    }
    if (phys == 0) {
        return false;
    }
    *out = phys;
    return true;
}

void parse_vendor_cap(PciAddress address, unsigned char cap, Caps* caps) {
    /* 16 字节 cap + 可能的 notify multiplier；必须完整落在 256 字节配置空间内。 */
    if (static_cast<unsigned>(cap) + 16 > 0x100) {
        return;
    }
    /* virtio_pci_cap 布局：cap+3 = cfg_type，cap+4 = bar，cap+8 = offset，
     * cap+12 = length。cap+4 起的 dword 只有最低字节是 bar，其余是 id/padding，
     * 不能再从中取 cfg_type。 */
    const uint32_t w0 = wenkernel::arch::pci_read32(address, cap);
    const uint32_t w1 = wenkernel::arch::pci_read32(
        address, static_cast<uint8_t>(cap + 4));
    const unsigned char cfg_type = static_cast<unsigned char>((w0 >> 24) & 0xFF);
    const unsigned char bar = static_cast<unsigned char>(w1 & 0xFF);
    const uint32_t offset = wenkernel::arch::pci_read32(
        address, static_cast<uint8_t>(cap + 8));
    const uint32_t length = wenkernel::arch::pci_read32(
        address, static_cast<uint8_t>(cap + 12));

    CapInfo info{bar, offset, length};
    if (cfg_type == kCfgCommon) {
        caps->common = info;
    } else if (cfg_type == kCfgNotify) {
        caps->notify = info;
        if (static_cast<unsigned>(cap) + 20 <= 0x100) {
            caps->notify_multiplier = wenkernel::arch::pci_read32(
                address, static_cast<uint8_t>(cap + 16));
        }
    } else if (cfg_type == kCfgIsr) {
        caps->isr = info;
    } else if (cfg_type == kCfgDevice) {
        caps->device = info;
    }
}

bool map_cap(PciAddress address, const CapInfo& info, uint32_t* out_len,
             volatile unsigned char** out_ptr) {
    if (info.length == 0) {
        return false;
    }
    uint64_t phys = 0;
    if (!bar_phys(address, info.bar, &phys)) {
        return false;
    }
    const uint64_t virt = wenkernel::arch::mmio_map(phys + info.offset, info.length);
    if (virt == 0) {
        return false;
    }
    *out_len = info.length;
    *out_ptr = reinterpret_cast<volatile unsigned char*>(virt);
    return true;
}

uint32_t low32(uint64_t value) {
    return static_cast<uint32_t>(value & 0xFFFFFFFFULL);
}

uint32_t high32(uint64_t value) {
    return static_cast<uint32_t>(value >> 32);
}

bool status_ok(const PciTransport& transport) {
    return (transport.common[0x14] & kStatusFeaturesOk) != 0;
}

} // namespace

bool pci_transport_init(const device::Device& dev, PciTransport* out,
                        uint64_t requested_features) {
    if (out == nullptr) {
        return false;
    }
    *out = PciTransport{};

    const PciAddress address{dev.bus_number, dev.device_number, dev.function_number};
    if (!wenkernel::arch::pci_enable_device(address, false, true, true)) {
        serial_puts_line("[virtio] pci enable failed");
        return false;
    }

    /* 配置空间必须支持 capability list。 */
    const uint32_t command_status = wenkernel::arch::pci_read32(address, 0x04);
    if (((command_status >> 16) & (1u << 4)) == 0) {
        serial_puts_line("[virtio] no pci capabilities");
        return false;
    }

    Caps caps{};
    unsigned char cap = static_cast<unsigned char>(wenkernel::arch::pci_read32(address, 0x34) & 0xFC);
    unsigned guard = 0;
    while (cap != 0 && guard++ < 48) {
        const uint32_t word = wenkernel::arch::pci_read32(address, cap);
        const unsigned char id = static_cast<unsigned char>(word & 0xFF);
        const unsigned char next = static_cast<unsigned char>((word >> 8) & 0xFF);
        if (id == kCapVendor) {
            parse_vendor_cap(address, cap, &caps);
        }
        if (next == 0 || next == cap) {
            break;
        }
        cap = static_cast<unsigned char>(next & 0xFC);
    }

    if (caps.common.length == 0 || caps.notify.length == 0) {
        serial_puts_line("[virtio] missing common/notify capability");
        return false;
    }

    uint32_t common_len = 0;
    uint32_t notify_len = 0;
    if (!map_cap(address, caps.common, &common_len, &out->common)) {
        serial_puts_line("[virtio] common cfg map failed");
        return false;
    }
    if (!map_cap(address, caps.notify, &notify_len, &out->notify)) {
        serial_puts_line("[virtio] notify cfg map failed");
        return false;
    }
    /* ISR 状态（INTx 降级路径需要；读即清）。缺失只影响 INTx 分支。 */
    if (caps.isr.length != 0) {
        uint32_t isr_len = 0;
        if (map_cap(address, caps.isr, &isr_len, &out->isr)) {
            out->isr_len = isr_len;
        }
    }
    if (caps.device.length != 0) {
        uint32_t device_len = 0;
        if (!map_cap(address, caps.device, &device_len, &out->device_cfg)) {
            serial_puts_line("[virtio] device cfg map failed");
            return false;
        }
        out->device_cfg_len = device_len;
    }
    out->common_len = common_len;
    out->notify_len = notify_len;
    out->notify_off_multiplier =
        caps.notify_multiplier != 0 ? caps.notify_multiplier : 1;
    /* 需要至少覆盖 queue_device（0x30 + 8）。 */
    if (out->common_len < 0x38) {
        serial_puts_line("[virtio] common cfg too small");
        return false;
    }

    /* 复位并重新协商：至少接受 VIRTIO_F_VERSION_1（modern 设备）。 */
    write8(out->common, kCommonDeviceStatus, 0);
    write8(out->common, kCommonDeviceStatus, kStatusAck);
    write8(out->common, kCommonDeviceStatus, kStatusAck | kStatusDriver);

    /* device_feature_select 选择低/高 32 位，device_feature 读当前页。 */
    write32(out->common, kCommonDeviceFeatureSelect, 0);
    const uint32_t feature_low = read32(out->common, kCommonDeviceFeature);
    write32(out->common, kCommonDeviceFeatureSelect, 1);
    const uint32_t feature_high = read32(out->common, kCommonDeviceFeature);
    const uint64_t device_features =
        (static_cast<uint64_t>(feature_high) << 32) | feature_low;
    if ((device_features & kFeatureVersion1) == 0) {
        serial_puts_line("[virtio] device is not virtio 1.0 modern");
        return false;
    }

    /* driver_feature_select 同样分两页写入；不能把 0x0C 当成高 32 位数据。 */
    const uint64_t negotiated =
        kFeatureVersion1 | (requested_features & device_features);
    write32(out->common, kCommonDriverFeatureSelect, 0);
    write32(out->common, kCommonDriverFeature, low32(negotiated));
    write32(out->common, kCommonDriverFeatureSelect, 1);
    write32(out->common, kCommonDriverFeature, high32(negotiated));
    out->features = negotiated;

    const unsigned char status = out->common[kCommonDeviceStatus];
    write8(out->common, kCommonDeviceStatus, status | kStatusFeaturesOk);
    if (!status_ok(*out)) {
        serial_puts_line("[virtio] FEATURES_OK rejected");
        return false;
    }

    for (unsigned i = 0; i < kVirtioMaxQueues; ++i) {
        wenkernel::irq::irqwait_init(&out->queue_wait[i]);
    }
    out->irq_ready = false;
    out->ready = true;
    return true;
}

bool pci_transport_setup_queue(PciTransport& transport, unsigned queue_index,
                               uint64_t desc_phys, uint64_t avail_phys,
                               uint64_t used_phys, uint16_t queue_size) {
    if (!transport.ready || transport.common == nullptr ||
        queue_index >= kVirtioMaxQueues) {
        return false;
    }
    write16(transport.common, kCommonQueueSelect, static_cast<uint16_t>(queue_index));
    const uint16_t max_size = read16(transport.common, kCommonQueueSize);
    if (max_size == 0) {
        return false;
    }

    uint16_t size = queue_size == 0 ? 1 : queue_size;
    if (size > max_size) {
        size = max_size;
    }
    /* split ring 要求 2 的幂。 */
    uint16_t pow2 = 1;
    while (pow2 < size) {
        pow2 = static_cast<uint16_t>(pow2 << 1);
    }
    if (pow2 > max_size) {
        pow2 = max_size;
    }

    write16(transport.common, kCommonQueueSize, pow2);
    write64(transport.common, kCommonQueueDesc, desc_phys);
    write64(transport.common, kCommonQueueDriver, avail_phys);
    write64(transport.common, kCommonQueueDevice, used_phys);
    write16(transport.common, kCommonQueueEnable, 1);

    const uint16_t actual_size = read16(transport.common, kCommonQueueSize);
    const uint16_t notify_off = read16(transport.common, kCommonQueueNotifyOff);
    transport.queues[queue_index].size = actual_size;
    transport.queues[queue_index].notify_off = notify_off;
    transport.queues[queue_index].configured = actual_size == pow2;
    transport.queue_size = actual_size;
    transport.queue_notify_off = notify_off;
    return actual_size == pow2;
}

bool pci_transport_start(PciTransport& transport) {
    if (!transport.ready) {
        return false;
    }
    const unsigned char status = transport.common[kCommonDeviceStatus];
    write8(transport.common, kCommonDeviceStatus,
           static_cast<unsigned char>(status | kStatusDriverOk));
    return (transport.common[kCommonDeviceStatus] & kStatusDriverOk) != 0;
}

bool pci_transport_reset(PciTransport& transport) {
    if (!transport.ready) {
        return false;
    }
    for (unsigned i = 0; i < kVirtioMaxQueues; i++) {
        transport.queues[i] = PciQueueInfo{};
        /* 复位后旧的完成信号作废。 */
        wenkernel::irq::irqwait_init(&transport.queue_wait[i]);
    }
    transport.queue_size = 0;
    transport.queue_notify_off = 0;

    write8(transport.common, kCommonDeviceStatus, 0);
    write8(transport.common, kCommonDeviceStatus, kStatusAck);
    write8(transport.common, kCommonDeviceStatus, kStatusAck | kStatusDriver);

    /* 按 init 协商的结果重新写 driver feature（两页）。 */
    write32(transport.common, kCommonDriverFeatureSelect, 0);
    write32(transport.common, kCommonDriverFeature, low32(transport.features));
    write32(transport.common, kCommonDriverFeatureSelect, 1);
    write32(transport.common, kCommonDriverFeature, high32(transport.features));

    const unsigned char status = transport.common[kCommonDeviceStatus];
    write8(transport.common, kCommonDeviceStatus,
           static_cast<unsigned char>(status | kStatusFeaturesOk));
    return status_ok(transport);
}

void pci_transport_notify_queue(const PciTransport& transport, unsigned queue_index) {
    if (transport.notify == nullptr || queue_index >= kVirtioMaxQueues) {
        return;
    }
    const PciQueueInfo& queue = transport.queues[queue_index];
    if (!queue.configured) {
        return;
    }
    const uint64_t off = static_cast<uint64_t>(queue.notify_off) *
                         transport.notify_off_multiplier;
    if (off + 2 > transport.notify_len) {
        return;
    }
    write16(transport.notify, static_cast<unsigned>(off),
            static_cast<uint16_t>(queue_index));
}

void pci_transport_notify(const PciTransport& transport) {
    pci_transport_notify_queue(transport, 0);
}

uint16_t pci_transport_read_config_u16(const PciTransport& transport, unsigned offset) {
    if (transport.device_cfg == nullptr ||
        static_cast<uint64_t>(offset) + 2 > transport.device_cfg_len) {
        return 0;
    }
    return read16(transport.device_cfg, offset);
}

uint64_t pci_transport_read_config_u64(const PciTransport& transport) {
    if (transport.device_cfg == nullptr || transport.device_cfg_len < 8) {
        return 0;
    }
    return read64(transport.device_cfg, 0);
}

namespace {

using wenkernel::arch::PciIrqMode;

PciAddress device_address(const device::Device& dev) {
    return PciAddress{dev.bus_number, dev.device_number, dev.function_number};
}

const wenkernel::arch::PciDeviceInfo* find_device_info(PciAddress address) {
    const unsigned n = wenkernel::arch::pci_device_info_count();
    for (unsigned i = 0; i < n; ++i) {
        const wenkernel::arch::PciDeviceInfo* info =
            wenkernel::arch::pci_device_info(i);
        if (info != nullptr && info->address.bus == address.bus &&
            info->address.device == address.device &&
            info->address.function == address.function) {
            return info;
        }
    }
    return nullptr;
}

void signal_configured_queues(PciTransport* transport) {
    for (unsigned i = 0; i < kVirtioMaxQueues; ++i) {
        if (transport->queues[i].configured) {
            wenkernel::irq::irqwait_signal(&transport->queue_wait[i]);
        }
    }
}

/* MSI-X 与 MSI 共用：MSI-X 按向量号定位队列，MSI 单向量无法区分，
 * 保守唤醒全部已配置队列（等待方各自再看 used->idx）。 */
bool virtio_msi_handler(unsigned vector, void* ctx) {
    PciTransport* transport = static_cast<PciTransport*>(ctx);
    if (transport == nullptr) {
        return false;
    }
    if (transport->irq.mode == PciIrqMode::MsiX) {
        for (unsigned i = 0; i < transport->irq.count &&
                            i < kVirtioMaxQueues; ++i) {
            if (transport->irq.vectors[i] >= 0 &&
                static_cast<unsigned>(transport->irq.vectors[i]) == vector) {
                wenkernel::irq::irqwait_signal(&transport->queue_wait[i]);
                return true;
            }
        }
    }
    signal_configured_queues(transport);
    return true;
}

/* INTx：读 ISR 状态（读即清）；bit0 = 队列中断，bit1 = 配置变更。
 * ISR 能力缺失时无法判断，保守唤醒（电平线由 irq 核心的 EOI 处理）。 */
bool virtio_intx_handler(unsigned gsi, void* ctx) {
    (void)gsi;
    PciTransport* transport = static_cast<PciTransport*>(ctx);
    if (transport == nullptr) {
        return false;
    }
    unsigned char isr = 0;
    if (transport->isr != nullptr && transport->isr_len >= 1) {
        isr = transport->isr[0];
        if ((isr & 0x03u) == 0) {
            return false; /* 不是本设备的队列/配置中断 */
        }
    }
    signal_configured_queues(transport);
    return true;
}

} // namespace

bool pci_transport_enable_irq(PciTransport& transport,
                              const device::Device& dev,
                              unsigned queue_count, const char* name) {
    if (!transport.ready || queue_count == 0 ||
        queue_count > kVirtioMaxQueues) {
        return false;
    }
    for (unsigned i = 0; i < kVirtioMaxQueues; ++i) {
        wenkernel::irq::irqwait_init(&transport.queue_wait[i]);
    }
    transport.irq_ready = false;

    const PciAddress address = device_address(dev);
    const wenkernel::arch::PciDeviceInfo* info = find_device_info(address);

    int rc = wenkernel::arch::pci_msix_enable(address, info, queue_count,
                                         virtio_msi_handler, &transport,
                                         name, &transport.irq);
    if (rc >= static_cast<int>(queue_count)) {
        /* virtio 1.0 modern：每个队列要显式写 common cfg 的
         * queue_msix_vector（偏移 0x1A）选择 MSI-X 表项，默认值是
         * VIRTIO_MSI_NO_VECTOR(0xFFFF)——不写的话设备完成了请求也不会
         * 发中断，等待方只能一路超时到设备被隔离。表项 i 对应 vectors[i]，
         * 所以队列 i 选表项 i。 */
        for (unsigned i = 0; i < queue_count; ++i) {
            write16(transport.common, kCommonQueueSelect,
                    static_cast<uint16_t>(i));
            write16(transport.common, kCommonQueueMsixVector,
                    static_cast<uint16_t>(i));
        }
        transport.irq_ready = true;
        return true;
    }
    if (rc > 0) {
        /* 向量数不足：回收后降级到 MSI 单向量。 */
        wenkernel::arch::pci_irq_disable(address, &transport.irq);
    }

    rc = wenkernel::arch::pci_msi_enable(address, virtio_msi_handler, &transport,
                                    name, &transport.irq);
    if (rc >= 0) {
        transport.irq_ready = true;
        return true;
    }

    rc = wenkernel::arch::pci_intx_enable(address, info, virtio_intx_handler,
                                     &transport, name, &transport.irq);
    if (rc >= 0) {
        transport.irq_ready = true;
        return true;
    }
    return false;
}

bool pci_transport_wait_queue(PciTransport& transport, unsigned queue_index,
                              unsigned long long timeout_ticks) {
    if (!transport.irq_ready || queue_index >= kVirtioMaxQueues) {
        return false;
    }
    return wenkernel::irq::irqwait_wait(&transport.queue_wait[queue_index],
                                    timeout_ticks);
}

const char* pci_transport_irq_mode(const PciTransport& transport) {
    if (!transport.irq_ready) {
        return "poll";
    }
    switch (transport.irq.mode) {
        case PciIrqMode::MsiX:
            return "msi-x";
        case PciIrqMode::Msi:
            return "msi";
        case PciIrqMode::Intx:
            return "intx";
        default:
            return "poll";
    }
}

} // namespace wenkernel::virtio


