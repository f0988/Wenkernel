/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/e1000/e1000.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/pci/pci.h"
#include "arch/x86_64/pci/pci_msi.h"
#include "config/serial.h"
#include "kernel/device/device.h"
#include "kernel/irq/irqwait.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"
#include "net/link.h"

namespace wenkernel::e1000 {

namespace {

/* 设备识别：82540EM（QEMU -device e1000 默认）与 82545EM（备用）。 */
constexpr uint16_t kVendorId = 0x8086;
constexpr uint16_t kDeviceId82540em = 0x100E;
constexpr uint16_t kDeviceId82545em = 0x100F;
constexpr unsigned kMaxDevices = 2;

/* 队列深度：TDLEN/RDLEN 需 128 字节倍数；16 个 16B 描述符 = 256B。 */
constexpr unsigned kRingDescs = 16;
constexpr unsigned kRxBufSize = 2048;   /* 与 RCTL BSIZE 0b00 一致 */
constexpr unsigned kTxBufSize = 1536;
/* M11 perf 轮：TX 超时改用真实滴答时间（默认 100Hz 即 1 秒）判定，
 * 不再按 poll 次数计数（收发紧循环下 poll 频率失真导致假超时复位）。 */
constexpr unsigned kTxTimeoutSeconds = 1;

/* 单块 DMA 布局（对齐到 128B 的描述符环 + 固定大小的收发缓冲）。 */
constexpr unsigned kTxRingOff = 0x000;                      /* 16*16B */
constexpr unsigned kRxRingOff = 0x200;                      /* 16*16B */
constexpr unsigned kTxBufOff  = 0x400;                      /* 16*1536B */
constexpr unsigned kRxBufOff  = 0x400 + kTxBufSize * kRingDescs; /* 0x4400 */
constexpr unsigned kDmaBytes  = kRxBufOff + kRxBufSize * kRingDescs;
static_assert(kTxRingOff % 128 == 0, "tx ring must be 128-byte aligned");
static_assert(kRxRingOff % 128 == 0, "rx ring must be 128-byte aligned");

/* 8254x 传统 CSR（依据 Intel SDM 公开寄存器表）。 */
constexpr uint32_t CTRL = 0x0000, STATUS = 0x0008, ICR = 0x00C0,
                   IMS = 0x00D0, IMC = 0x00D8, RCTL = 0x0100, TCTL = 0x0400,
                   TIPG = 0x0410,
                   RDBAL = 0x2800, RDBAH = 0x2804, RDLEN = 0x2808, RDH = 0x2810,
                   RDT = 0x2818, TDBAL = 0x3800, TDBAH = 0x3804,
                   TDLEN = 0x3808, TDH = 0x3810, TDT = 0x3818,
                   RAL = 0x5400, RAH = 0x5404;

constexpr uint32_t CTRL_SLU = 1u << 6;
constexpr uint32_t STATUS_LU = 1u << 1;
/* M9.14：ICR/IMS 中断原因位：TXDW（发送完成写回）、LSC（链路变化）、
 * RXT0（接收到达，传统中断计时器到 0）。读 ICR 自身即清零。 */
constexpr uint32_t IRQ_TXDW = 1u << 0;
constexpr uint32_t IRQ_LSC = 1u << 2;
constexpr uint32_t IRQ_RXT0 = 1u << 7;
constexpr uint32_t IRQ_ENABLE = IRQ_TXDW | IRQ_LSC | IRQ_RXT0;
constexpr uint32_t RXCTL = (1u << 1) | (1u << 3) | (1u << 4) | (1u << 15);
constexpr uint32_t TXCTL = (1u << 1) | (1u << 4);
constexpr uint32_t TXCMD_EOP = 0x01, TXCMD_IFCS = 0x02, TXCMD_RS = 0x08;
constexpr uint8_t RXSTATUS_DD = 0x01, RXSTATUS_EOP = 0x02;
constexpr uint32_t RAH_AV = 1u << 31;

struct LegacyTxd {
    uint64_t addr;
    uint16_t length;
    uint8_t  cso;
    uint8_t  cmd;
    uint8_t  status;
    uint8_t  csum;
    uint16_t special;
} __attribute__((packed));
static_assert(sizeof(LegacyTxd) == 16, "legacy tx descriptor must be 16 bytes");

struct LegacyRxd {
    uint64_t addr;
    uint16_t length;
    uint16_t csum;
    uint8_t  status;
    uint8_t  errors;
    uint16_t special;
} __attribute__((packed));
static_assert(sizeof(LegacyRxd) == 16, "legacy rx descriptor must be 16 bytes");

struct TxSlot {
    bool in_flight;
    unsigned length;
    uint64_t submit_tick;
};

struct E1000Device {
    volatile unsigned char* regs;
    wenkernel::mm::DmaBuffer dma;
    volatile LegacyTxd* tx_ring;
    volatile LegacyRxd* rx_ring;
    unsigned char* tx_buffer;
    unsigned char* rx_buffer;

    uint64_t tx_ring_phys;
    uint64_t rx_ring_phys;
    uint64_t tx_buf_phys;
    uint64_t rx_buf_phys;

    unsigned tx_next;       /* 下一个要写入的 TX 描述符槽 */
    unsigned tx_reclaim;    /* 已经回收到该下标 */
    unsigned tx_pending;

    unsigned rx_next_used;  /* 从该下标开始消费 RX 描述符 */

    int ifindex;
    net::NetInterface* iface;
    bool link_up;
    bool in_use;

    TxSlot tx_slots[kRingDescs];

    /* M9.14：中断化（MSI-X → MSI → INTx → 轮询）。中断只负责唤醒
     * idle 的 hlt，收发处理仍在 net::poll 的任务上下文里跑。 */
    wenkernel::arch::PciAddress pci_addr;
    wenkernel::arch::PciMsiState irq;
    bool irq_ready;
    wenkernel::irq::IrqWait poll_wait;
};

E1000Device g_devs[kMaxDevices];


inline void barrier() {
    __asm__ volatile("" ::: "memory");
}


uint32_t reg_read(const E1000Device* dev, uint32_t offset) {
    return *reinterpret_cast<const volatile uint32_t*>(dev->regs + offset);
}

/* M9.14：读 ICR（读清）→ 唤醒 poll_wait。ICR 为 0 说明不是本卡的
 * 中断（共享 INTx 线），返 false 让 IRQ 核心继续找别的持有者；
 * 不在 ISR 里收帧/清 ring——net::receive 必须留在任务上下文。 */
bool e1000_irq_handler(unsigned /*vector_or_gsi*/, void* ctx) {
    E1000Device* dev = static_cast<E1000Device*>(ctx);
    if (dev == nullptr || dev->regs == nullptr) {
        return false;
    }
    const uint32_t icr = reg_read(dev, ICR);
    if (icr == 0) {
        return false;
    }
    wenkernel::irq::irqwait_signal(&dev->poll_wait);
    return true;
}

void reg_write(const E1000Device* dev, uint32_t offset, uint32_t value) {
    *reinterpret_cast<volatile uint32_t*>(dev->regs + offset) = value;
}

/* TDLEN/RDLEN 的合法值按描述符数决定（N*16，向上取整到 128 的倍数）。 */
constexpr uint32_t ring_len_bytes(unsigned descs) {
    return static_cast<uint32_t>(((descs * sizeof(LegacyTxd)) + 127) & ~127u);
}

void post_rx_descriptors(E1000Device* dev) {
    for (unsigned i = 0; i < kRingDescs; i++) {
        volatile LegacyRxd& desc = dev->rx_ring[i];
        desc.addr = dev->rx_buf_phys + i * kRxBufSize;
        desc.length = 0;
        desc.csum = 0;
        desc.status = 0;
        desc.errors = 0;
        desc.special = 0;
    }
    barrier();
    reg_write(dev, RDH, 0);
    reg_write(dev, RDT, kRingDescs - 1); /* 全环已递交设备 */
    dev->rx_next_used = 0;
}

void setup_rings(E1000Device* dev) {
    /* TX */
    memset(const_cast<LegacyTxd*>(dev->tx_ring), 0, sizeof(LegacyTxd) * kRingDescs);
    reg_write(dev, TDBAL, static_cast<uint32_t>(dev->tx_ring_phys));
    reg_write(dev, TDBAH, static_cast<uint32_t>(dev->tx_ring_phys >> 32));
    reg_write(dev, TDLEN, ring_len_bytes(kRingDescs));
    reg_write(dev, TDH, 0);
    reg_write(dev, TDT, 0);
    for (unsigned i = 0; i < kRingDescs; i++) {
        dev->tx_slots[i] = TxSlot{};
    }
    dev->tx_next = 0;
    dev->tx_reclaim = 0;
    dev->tx_pending = 0;
    reg_write(dev, TCTL, TXCTL);
    reg_write(dev, TIPG, 0x602008);

    /* RX */
    memset(const_cast<LegacyRxd*>(dev->rx_ring), 0, sizeof(LegacyRxd) * kRingDescs);
    reg_write(dev, RDBAL, static_cast<uint32_t>(dev->rx_ring_phys));
    reg_write(dev, RDBAH, static_cast<uint32_t>(dev->rx_ring_phys >> 32));
    reg_write(dev, RDLEN, ring_len_bytes(kRingDescs));
    post_rx_descriptors(dev);
    /* 接收缓冲长度为 RCTL BSIZE 0b00 = 2048；UPE/MPE 放开过滤，BAM 收广播。 */
    reg_write(dev, RCTL, RXCTL);
}

void tx_reclaim(E1000Device* dev) {
    barrier();
    unsigned processed = 0;
    while (dev->tx_reclaim != reg_read(dev, TDH) && processed < kRingDescs) {
        const unsigned slot = dev->tx_reclaim;
        dev->tx_reclaim = (dev->tx_reclaim + 1) % kRingDescs;
        processed++;
        barrier();
        if (dev->tx_slots[slot].in_flight) {
            dev->tx_slots[slot].in_flight = false;
            if (dev->tx_pending > 0) {
                dev->tx_pending--;
            }
            if (dev->iface != nullptr) {
                dev->iface->stats.tx_completed++;
            }
        }
    }
}

void update_link(E1000Device* dev) {
    const bool up = (reg_read(dev, STATUS) & STATUS_LU) != 0;
    if (up == dev->link_up) {
        return;
    }
    dev->link_up = up;
    if (dev->iface != nullptr) {
        net::if_set_link(static_cast<unsigned>(dev->ifindex), up);
        serial_write_str("[e1000] ");
        serial_write_str(dev->iface->name);
        serial_write_str(" link -> ");
        serial_puts_line(up ? "up" : "down");
    }
}

void rx_reclaim(E1000Device* dev) {
    barrier();
    unsigned processed = 0;
    while (dev->rx_next_used != reg_read(dev, RDH) && processed < kRingDescs) {
        const unsigned i = dev->rx_next_used;
        dev->rx_next_used = (dev->rx_next_used + 1) % kRingDescs;
        processed++;
        barrier();

        const volatile LegacyRxd& desc = dev->rx_ring[i];
        const bool valid = (desc.status & RXSTATUS_DD) != 0 &&
                           (desc.status & RXSTATUS_EOP) != 0 &&
                           desc.errors == 0;
        const uint32_t length = desc.length;
        const bool valid_len = length >= net::kEthMinFrame && length <= kRxBufSize;
        if (!valid || !valid_len) {
            if (dev->iface != nullptr) {
                dev->iface->stats.rx_errors++;
            }
        } else {
            net::receive(static_cast<unsigned>(dev->ifindex),
                         dev->rx_buffer + i * kRxBufSize, length);
        }
        /* 描述符重投：重写缓冲地址与清空状态字段，交给设备复用同一缓冲。 */
        volatile LegacyRxd& redo = dev->rx_ring[i];
        redo.addr = dev->rx_buf_phys + i * kRxBufSize;
        redo.length = 0;
        redo.csum = 0;
        redo.status = 0;
        redo.errors = 0;
        redo.special = 0;
        barrier();
        reg_write(dev, RDT, i);
    }
}

void e1000_poll(void* ctx) {
    E1000Device* dev = static_cast<E1000Device*>(ctx);
    if (dev == nullptr || !dev->in_use) {
        return;
    }
    tx_reclaim(dev);

    if (dev->tx_pending > 0) {
        const uint64_t now = wenkernel::time::timer_ticks();
        const uint64_t timeout =
            wenkernel::time::timer_frequency() * kTxTimeoutSeconds;
        uint64_t oldest = now;
        for (unsigned i = 0; i < kRingDescs; i++) {
            if (dev->tx_slots[i].in_flight && dev->tx_slots[i].submit_tick < oldest) {
                oldest = dev->tx_slots[i].submit_tick;
            }
        }
        if (now - oldest > timeout) {
            if (dev->iface != nullptr) {
                dev->iface->stats.tx_timeout += dev->tx_pending;
            }
            serial_puts_line("[e1000] tx timeout, re-initializing rings");
            reg_write(dev, IMC, 0xFFFFFFFFu);
            reg_write(dev, RCTL, reg_read(dev, RCTL) & ~(1u << 1));
            reg_write(dev, TCTL, reg_read(dev, TCTL) & ~(1u << 1));
            setup_rings(dev);
            reg_write(dev, RCTL, RXCTL);
            reg_write(dev, TCTL, TXCTL);
        }
    }

    rx_reclaim(dev);
    update_link(dev);
}

bool e1000_transmit(void* ctx, const void* frame, unsigned length) {
    E1000Device* dev = static_cast<E1000Device*>(ctx);
    if (dev == nullptr || !dev->in_use || frame == nullptr ||
        length < net::kEthHeaderLen || length > net::kEthMaxFrame) {
        return false;
    }
    tx_reclaim(dev);
    if (dev->tx_pending >= kRingDescs) {
        return false;
    }

    const unsigned slot = dev->tx_next;
    unsigned char* buffer = dev->tx_buffer + slot * kTxBufSize;
    memcpy(buffer, frame, length);

    volatile LegacyTxd& desc = dev->tx_ring[slot];
    desc.addr = dev->tx_buf_phys + slot * kTxBufSize;
    desc.length = static_cast<uint16_t>(length);
    desc.cso = 0;
    desc.cmd = TXCMD_EOP | TXCMD_IFCS | TXCMD_RS;
    desc.status = 0;
    desc.csum = 0;
    desc.special = 0;
    barrier();

    dev->tx_slots[slot] = TxSlot{};
    dev->tx_slots[slot].in_flight = true;
    dev->tx_slots[slot].length = length;
    dev->tx_slots[slot].submit_tick = wenkernel::time::timer_ticks();
    dev->tx_pending++;
    dev->tx_next = (slot + 1) % kRingDescs;
    barrier();
    reg_write(dev, TDT, (slot + 1) % kRingDescs);
    return true;
}

const net::LinkOps kNetOps = {e1000_transmit, e1000_poll};

bool match(const wenkernel::device::Device& device) {
    if (device.vendor_id != kVendorId) {
        return false;
    }
    return device.device_id == kDeviceId82540em ||
           device.device_id == kDeviceId82545em;
}

/* 在一个 DMA 布局里放下 TX/RX 描述符环及收发数据缓冲。 */
bool setup_dma(E1000Device* dev) {
    if (!wenkernel::mm::dma_alloc(kDmaBytes, &dev->dma)) {
        return false;
    }
    unsigned char* base = static_cast<unsigned char*>(dev->dma.virt);
    dev->tx_ring = reinterpret_cast<volatile LegacyTxd*>(base + kTxRingOff);
    dev->rx_ring = reinterpret_cast<volatile LegacyRxd*>(base + kRxRingOff);
    dev->tx_buffer = base + kTxBufOff;
    dev->rx_buffer = base + kRxBufOff;

    dev->tx_ring_phys = dev->dma.phys + kTxRingOff;
    dev->rx_ring_phys = dev->dma.phys + kRxRingOff;
    dev->tx_buf_phys = dev->dma.phys + kTxBufOff;
    dev->rx_buf_phys = dev->dma.phys + kRxBufOff;
    return true;
}

void release(E1000Device* dev) {
    if (dev->in_use && dev->regs != nullptr) {
        reg_write(dev, IMC, 0xFFFFFFFFu);
        reg_write(dev, RCTL, reg_read(dev, RCTL) & ~(1u << 1));
        reg_write(dev, TCTL, reg_read(dev, TCTL) & ~(1u << 1));
        /* 关闭 EN 后设备可能仍在做收发 DMA：等 head 收敛回 tail
         * （有界轮询）再释放 DMA，防止停机后写入已归还的物理页。 */
        for (unsigned i = 0; i < 100000u; i++) {
            const uint32_t rdt_target = reg_read(dev, RDT);
            if (reg_read(dev, RDH) == rdt_target) {
                break;
            }
            __asm__ volatile("pause");
        }
        for (unsigned i = 0; i < 100000u; i++) {
            const uint32_t tdt_target = reg_read(dev, TDT);
            if (reg_read(dev, TDH) == tdt_target) {
                break;
            }
            __asm__ volatile("pause");
        }
    }
    /* M9.14：中断先于 MMIO 窗口释放拆掉（IMC 已在上面屏蔽硬件侧）。 */
    if (dev->irq_ready || dev->irq.mode != wenkernel::arch::PciIrqMode::None) {
        wenkernel::arch::pci_irq_disable(dev->pci_addr, &dev->irq);
    }
    dev->irq_ready = false;
    if (dev->ifindex >= 0) {
        net::if_unregister(static_cast<unsigned>(dev->ifindex));
        dev->ifindex = -1;
        dev->iface = nullptr;
    }
    if (dev->dma.valid) {
        wenkernel::mm::dma_free(&dev->dma);
    }
    dev->regs = nullptr;
    dev->in_use = false;
}

bool probe(wenkernel::device::Device& device) {
    E1000Device* dev = nullptr;
    for (unsigned i = 0; i < kMaxDevices; i++) {
        if (!g_devs[i].in_use) {
            dev = &g_devs[i];
            break;
        }
    }
    if (dev == nullptr) {
        serial_puts_line("[e1000] device slots exhausted");
        return false;
    }
    *dev = E1000Device{};
    dev->ifindex = -1;
    const unsigned slot = static_cast<unsigned>(dev - g_devs);
    char name[8] = {'e', 'n', static_cast<char>('0' + slot), '\0'};

    /* bus-master/MMIO 位由 pci_enable_device 打开，否则设备无法 DMA。 */
    wenkernel::arch::PciAddress pci_addr{device.bus_number, device.device_number,
                                     device.function_number};
    if (!wenkernel::arch::pci_enable_device(pci_addr, false, true, true)) {
        serial_puts_line("[e1000] pci_enable_device failed");
        return false;
    }

    /* 优先使用第一个存储器 BAR（BAR0 即 CSR 窗口）；I/O BAR 跳过。 */
    uint64_t bar_phys_addr = 0;
    uint64_t bar_size = 0;
    for (unsigned i = 0; i < device.bar_count; i++) {
        const auto& bar = device.bars[i];
        if (!bar.is_io && bar.address != 0 && bar.size >= 0x100) {
            bar_phys_addr = bar.address;
            bar_size = bar.size;
            break;
        }
    }
    if (bar_phys_addr == 0) {
        serial_puts_line("[e1000] no memory BAR");
        return false;
    }

    const uint64_t virt = wenkernel::arch::mmio_map(bar_phys_addr, bar_size);
    if (virt == 0) {
        serial_puts_line("[e1000] mmio_map failed");
        return false;
    }
    dev->regs = reinterpret_cast<volatile unsigned char*>(virt);

    if (!setup_dma(dev)) {
        serial_puts_line("[e1000] dma_alloc failed");
        release(dev);
        return false;
    }

    /* 屏蔽所有中断来源（轮询模型），清一次 ICR。 */
    reg_write(dev, IMC, 0xFFFFFFFFu);
    (void)reg_read(dev, ICR);
    /* SLU：模拟器上与链路判定相关；真实硬件由 PHY 协商。 */
    reg_write(dev, CTRL, CTRL_SLU);

    setup_rings(dev);

    /* MAC 地址：RAL/RAH；未编程时生成本地管理地址并写回。 */
    net::MacAddress mac{};
    const uint32_t ral = reg_read(dev, RAL);
    const uint32_t rah = reg_read(dev, RAH);
    for (unsigned i = 0; i < 4; i++) {
        mac.bytes[i] = static_cast<unsigned char>((ral >> (i * 8)) & 0xFF);
    }
    for (unsigned i = 0; i < 2; i++) {
        mac.bytes[4 + i] = static_cast<unsigned char>((rah >> (i * 8)) & 0xFF);
    }
    if (net::mac_is_zero(mac)) {
        mac = net::MacAddress{{0x02, 0x00, 0x00, 0x00, 0x00,
                               static_cast<unsigned char>(0xE0 + slot)}};
        uint32_t write_ral = 0;
        for (unsigned i = 0; i < 4; i++) {
            write_ral |= static_cast<uint32_t>(mac.bytes[i]) << (i * 8);
        }
        uint32_t write_rah = RAH_AV;
        for (unsigned i = 0; i < 2; i++) {
            write_rah |= static_cast<uint32_t>(mac.bytes[4 + i]) << (i * 8);
        }
        reg_write(dev, RAL, write_ral);
        reg_write(dev, RAH, write_rah);
        serial_puts_line("[e1000] no programmed MAC, using local address");
    }

    dev->link_up = (reg_read(dev, STATUS) & STATUS_LU) != 0;

    const int index = net::if_register(
        name, mac, net::kEthMaxFrame - net::kEthHeaderLen, false, &kNetOps, dev);
    if (index < 0) {
        serial_puts_line("[e1000] if_register failed");
        release(dev);

        return false;
    }
    dev->ifindex = index;
    dev->iface = net::if_at(static_cast<unsigned>(index));
    net::if_set_link(static_cast<unsigned>(index), dev->link_up);
    dev->in_use = true;
    device.driver_data = dev;

    /* M9.14：MSI-X → MSI → INTx → 轮询。中断只负责把 idle 的 hlt 打醒
     * （irqwait_signal(poll_wait)），帧的收取/发送回收仍在 net::poll
     * 的任务上下文里做。IMC 已在前面全屏蔽，这里最后再开 IMS。 */
    dev->pci_addr = pci_addr;
    wenkernel::irq::irqwait_init(&dev->poll_wait);
    {
        const wenkernel::arch::PciDeviceInfo* info = nullptr;
        const unsigned count = wenkernel::arch::pci_device_info_count();
        for (unsigned i = 0; i < count; i++) {
            const wenkernel::arch::PciDeviceInfo* it =
                wenkernel::arch::pci_device_info(i);
            if (it == nullptr) {
                continue;
            }
            if (it->address.bus == pci_addr.bus &&
                it->address.device == pci_addr.device &&
                it->address.function == pci_addr.function) {
                info = it;
                break;
            }
        }
        int rc = 0;
        if (info != nullptr) {
            rc = wenkernel::arch::pci_msix_enable(
                pci_addr, info, 1, e1000_irq_handler, dev, "e1000", &dev->irq);
            if (rc < 1) {
                wenkernel::arch::pci_irq_disable(pci_addr, &dev->irq);
                rc = wenkernel::arch::pci_msi_enable(
                    pci_addr, e1000_irq_handler, dev, "e1000", &dev->irq);
            }
            if (rc < 1 && info->irq_pin != 0) {
                wenkernel::arch::pci_irq_disable(pci_addr, &dev->irq);
                rc = wenkernel::arch::pci_intx_enable(
                    pci_addr, info, e1000_irq_handler, dev, "e1000",
                    &dev->irq);
            }
        }
        dev->irq_ready = rc > 0;
        if (dev->irq_ready) {
            reg_write(dev, IMS, IRQ_ENABLE);
            serial_write_str("[e1000] ");
            serial_write_str(name);
            serial_write_str(" irq=");
            if (dev->irq.mode == wenkernel::arch::PciIrqMode::MsiX) {
                serial_puts_line("msi-x");
            } else if (dev->irq.mode == wenkernel::arch::PciIrqMode::Msi) {
                serial_puts_line("msi");
            } else {
                serial_puts_line("intx");
            }
        } else {
            serial_write_str("[e1000] ");
            serial_write_str(name);
            serial_puts_line(" irq unavailable; polling fallback");
        }
    }

    char mac_text[18];
    net::mac_to_string(mac, mac_text, sizeof(mac_text));
    serial_write_str("[e1000] ");
    serial_write_str(name);
    serial_write_str(": mac=");
    serial_write_str(mac_text);
    serial_write_str(" link=");
    serial_puts_line(dev->link_up ? "up" : "down");
    return true;
}

void remove(wenkernel::device::Device& device) {
    E1000Device* dev = static_cast<E1000Device*>(device.driver_data);
    if (dev == nullptr) {
        return;
    }
    release(dev);
    device.driver_data = nullptr;
}

const wenkernel::device::Driver kDriver{"e1000", match, probe, remove};

} // namespace

void register_driver() {
    (void)wenkernel::device::driver_register(&kDriver);
}

unsigned device_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < kMaxDevices; i++) {
        if (g_devs[i].in_use) {
            count++;
        }
    }
    return count;
}

#if WENKERNEL_SELFTEST
int selftest() {
    E1000Device* dev = nullptr;
    for (unsigned i = 0; i < kMaxDevices; i++) {
        if (g_devs[i].in_use) {
            dev = &g_devs[i];
            break;
        }
    }
    if (dev == nullptr || dev->iface == nullptr) {
        return -1;
    }

    /* 链路状态仅作诊断信息，不作为 TX 验证的门槛：8254x 的 STATUS.LU 在
     * 不同固件/模拟器上语义差异大，TX 完成与否才是可靠的出厂信号。 */
    unsigned char frame[64];
    for (unsigned i = 0; i < sizeof(frame); i++) {
        frame[i] = static_cast<unsigned char>((i * 13 + 7) & 0xFF);
    }
    for (unsigned i = 0; i < net::kEthAddrLen; i++) {
        frame[i] = 0xFF;
        frame[net::kEthAddrLen + i] = dev->iface->mac.bytes[i];
    }
    frame[12] = 0x88;
    frame[13] = 0xB5;

    const uint64_t completed = dev->iface->stats.tx_completed;
    if (!e1000_transmit(dev, frame, sizeof(frame))) {
        return 0;
    }
    /* 自测发送的限时等待：以真实滴答为期限（超时 + 2 秒余量）。 */
    const uint64_t deadline = wenkernel::time::timer_ticks() +
        wenkernel::time::timer_frequency() * (kTxTimeoutSeconds + 2);
    while (dev->tx_pending > 0 && wenkernel::time::timer_ticks() < deadline) {
        e1000_poll(dev);
        __asm__ volatile("pause");
    }
    if (dev->tx_pending != 0 || dev->iface == nullptr ||
        dev->iface->stats.tx_completed < completed + 1) {
        return 0;
    }
    return 1;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::e1000


