/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/ahci/ahci.h"

#include "arch/x86_64/mm/pagetable.h"
#include "arch/x86_64/pci/pci.h"
#include "arch/x86_64/pci/pci_msi.h"
#include "config/serial.h"
#include "kernel/blk/blkdev.h"
#include "kernel/device/device.h"
#include "kernel/fs/vfs.h"
#include "kernel/irq/irqwait.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/dma.h"
#include "kernel/time/timer.h"

namespace wenkernel::ahci {

namespace {

/* AHCI 1.x HBA 寄存器偏移（依据 AHCI 公开规范布局）。 */
constexpr uint32_t kRegCap = 0x00;
constexpr uint32_t kRegGhc = 0x04;
constexpr uint32_t kRegPi = 0x0C;

constexpr uint32_t kGhcAe = 1u << 31;
constexpr uint32_t kCapPortsMask = 0x1F;

constexpr uint32_t kPortBaseOff = 0x100;
constexpr uint32_t kPortStride = 0x80;
constexpr uint32_t kPortCountMax = 6;

/* 端口寄存器偏移（相对端口基地址）。 */
constexpr uint32_t kPxIs = 0x10;
constexpr uint32_t kPxIe = 0x14;
constexpr uint32_t kPxCmd = 0x18;
constexpr uint32_t kPxTfd = 0x20;
constexpr uint32_t kPxSsts = 0x28;
constexpr uint32_t kPxSctl = 0x2C;
constexpr uint32_t kPxCi = 0x38;

/* PxCMD 位（ST/SUD/POD/FRE/FR/CR）。 */
constexpr uint32_t kCmdSt = 1u << 0;
constexpr uint32_t kCmdSud = 1u << 1;
constexpr uint32_t kCmdPod = 1u << 2;
constexpr uint32_t kCmdFre = 1u << 4;
constexpr uint32_t kCmdFr = 1u << 14;
constexpr uint32_t kCmdCr = 1u << 15;

constexpr uint32_t kTfdBusy = 1u << 7;
constexpr uint32_t kTfdDrq = 1u << 6;
constexpr uint32_t kTfdErr = 1u << 0;

/* PxSSTS.DET：3 = 设备在位且 PHY 通信已建立。 */
constexpr uint32_t kSstsDetMask = 0xF;
constexpr uint32_t kSstsDetPresent = 0x3;

/* PxSCTL.DET=1 启动 COMRESET；写 0 释放。 */
constexpr uint32_t kSctlDet1 = 0x1;

/* H2D Register FIS 类型与 C 位；ATA 命令码。 */
constexpr unsigned char kFisH2dType = 0x27;
constexpr unsigned char kFisH2dC = 0x80;
constexpr unsigned char kDeviceLba = 0x40;

constexpr unsigned char kAtaIdentify = 0xEC;
constexpr unsigned char kAtaReadDma = 0xC8;   /* READ DMA，LBA28 */
constexpr unsigned char kAtaWriteDma = 0xCA;  /* WRITE DMA，LBA28 */
constexpr unsigned char kAtaReadExt = 0x25;   /* READ DMA EXT，LBA48 */
constexpr unsigned char kAtaWriteExt = 0x35;  /* WRITE DMA EXT，LBA48 */

/* 单命令停等：2 槽、每槽一张命令表、单 PRDT 条目（≤ 4KB）。 */
constexpr unsigned kSlots = 2;
constexpr unsigned kPrdtPerTable = 1;

constexpr unsigned kEngineWaitSpins = 5000000u;
constexpr unsigned kCommandTimeoutSpins = 50000000u;
/* M9.14：中断模式下单条命令的等待上限（秒）。 */
constexpr unsigned kCommandTimeoutSeconds = 5u;

/* PxIS/PxIE：bit0 = D2H Register FIS、bit3 = SDB FIS（两种完成路径都开）。 */
constexpr uint32_t kPxIrqDone = (1u << 0) | (1u << 3);

/* DMA 区域布局（12KB 由 dma_alloc 以 4KB 粒度对齐提供）。 */
constexpr unsigned kListOff = 0x000;
constexpr unsigned kFisRxOff = 0x100;
constexpr unsigned kTableOff = 0x200;
constexpr unsigned kWriteBufOff = 0x400;
constexpr unsigned kReadBufOff = 0x1400;
constexpr unsigned kIdentOff = 0x2400;
constexpr unsigned kDmaBytes = 0x3000;

static_assert(kListOff + kSlots * 32 <= kFisRxOff, "list overlaps FIS RX");
static_assert(kFisRxOff + 256 <= kTableOff, "FIS RX overlaps tables");
static_assert(kTableOff + kSlots * 0x90 <= kWriteBufOff, "tables overlap buffers");
static_assert(kWriteBufOff + blk::kMaxIoBytes <= kReadBufOff,
              "write buffer overruns read buffer");
static_assert(kReadBufOff + blk::kMaxIoBytes <= kIdentOff,
              "read buffer overruns identify");
static_assert(kIdentOff + 512 <= kDmaBytes, "DMA layout overflow");

/* 命令列表条目（32B）。 */
struct SlotHeader {
    uint32_t flags;       /* bits 0-4 CFL；bit6 W；bits 16-20 PRDT 数 */
    uint32_t transferred; /* RO：已传输字节数 */
    uint64_t table_base;
    uint32_t reserved[4];
} __attribute__((packed));
static_assert(sizeof(SlotHeader) == 32, "command header must be 32 bytes");

struct PrdtEntry {
    uint64_t dba;
    uint32_t dbc; /* 传输字节数-1 */
    uint32_t reserved;
} __attribute__((packed));
static_assert(sizeof(PrdtEntry) == 16, "PRDT entry must be 16 bytes");

/* 命令表：64B CFIS + 16B ATAPI + 48B 保留，PRDT 自 0x80 起。 */
struct CommandTable {
    unsigned char fis[64];
    unsigned char acmd[16];
    unsigned char reserved[48];
    PrdtEntry prdt[kPrdtPerTable];
} __attribute__((packed));
static_assert(sizeof(CommandTable) == 0x90, "command table layout broken");
static_assert(__builtin_offsetof(CommandTable, prdt) == 0x80,
              "PRDT must start at 0x80");

struct AhciDevice {
    volatile unsigned char* regs;
    wenkernel::mm::DmaBuffer dma;
    uint32_t port_index;
    uint64_t capacity;
    bool lba48;
    int blk_index;
    bool in_use;

    /* M9.14：中断化（INTx/MSI/MSI-X 任一）。irq_ready=false 时停等空转。 */
    arch::PciAddress pci_addr;
    arch::PciMsiState irq;
    bool irq_ready;
    wenkernel::irq::IrqWait cmd_wait;
};

AhciDevice g_devs[2];

inline void barrier() {
    __asm__ volatile("" ::: "memory");
}

uint32_t hba_read32(const AhciDevice* dev, uint32_t off) {
    return *reinterpret_cast<const volatile uint32_t*>(dev->regs + off);
}

void hba_write32(AhciDevice* dev, uint32_t off, uint32_t value) {
    *reinterpret_cast<volatile uint32_t*>(dev->regs + off) = value;
}

uint32_t port_read32(const AhciDevice* dev, uint32_t off) {
    const uint32_t base = kPortBaseOff + dev->port_index * kPortStride;
    return *reinterpret_cast<const volatile uint32_t*>(dev->regs + base + off);
}

void port_write32(AhciDevice* dev, uint32_t off, uint32_t value) {
    const uint32_t base = kPortBaseOff + dev->port_index * kPortStride;
    *reinterpret_cast<volatile uint32_t*>(dev->regs + base + off) = value;
}

/* M9.14：中断处理只做「读 PxIS → 清（写 1）→ 唤醒等待」。
 * PxIS 为 0 说明不是本控制器的中断（共享 INTx 线），返 false 让
 * IRQ 核心继续找别的持有者；不触碰命令表/CDBA 等共享 ring 状态。 */
bool ahci_irq_handler(unsigned /*vector_or_gsi*/, void* ctx) {
    AhciDevice* dev = static_cast<AhciDevice*>(ctx);
    if (dev == nullptr || dev->regs == nullptr) {
        return false;
    }
    const uint32_t is = port_read32(dev, kPxIs);
    if ((is & kPxIrqDone) == 0) {
        return false;
    }
    port_write32(dev, kPxIs, is & kPxIrqDone);
    wenkernel::irq::irqwait_signal(&dev->cmd_wait);
    return true;
}

/* off 寄存器上的 mask 位等待：set=等置 1，否则等清 0；自旋上限兜底。 */
bool port_wait_bits(AhciDevice* dev, uint32_t off, uint32_t mask, bool set) {
    for (unsigned i = 0; i < kEngineWaitSpins; i++) {
        const uint32_t value = port_read32(dev, off);
        if (((value & mask) != 0) == set) {
            return true;
        }
        __asm__ volatile("pause");
    }
    return false;
}

/* 等待 PxSSTS.DET 等于指定值（COMRESET 后重新建立 PHY 通信）。 */
bool port_wait_det(AhciDevice* dev, uint32_t det) {
    for (unsigned i = 0; i < kEngineWaitSpins; i++) {
        if ((port_read32(dev, kPxSsts) & kSstsDetMask) == det) {
            return true;
        }
        __asm__ volatile("pause");
    }
    return false;
}

/* 停止命令引擎与接收 FIS DMA（幂等）；PxIE 置 0、PxIS 全 1 清残留。 */
void port_reset_engine(AhciDevice* dev) {
    const uint32_t cmd = port_read32(dev, kPxCmd);
    if ((cmd & (kCmdSt | kCmdFre)) != 0) {
        port_write32(dev, kPxCmd, cmd & ~(kCmdSt | kCmdFre));
        (void)port_wait_bits(dev, kPxCmd, kCmdCr | kCmdFr, false);
    }
    port_write32(dev, kPxIe, 0);
    port_write32(dev, kPxIs, 0xFFFFFFFFu);
}

void port_start_engine(AhciDevice* dev) {
    port_reset_engine(dev);
    const uint32_t cmd =
        port_read32(dev, kPxCmd) | kCmdSud | kCmdPod | kCmdFre | kCmdSt;
    port_write32(dev, kPxCmd, cmd);
    (void)port_wait_bits(dev, kPxCmd, kCmdCr | kCmdFr, true);
}

/* H2D Register FIS 前 16 字节：类型+C 位、command、48 位 LBA、16 位扇区数。 */
void build_fis(unsigned char* fis, unsigned char command, unsigned char device,
               uint64_t lba, unsigned sectors) {
    memset(fis, 0, 16);
    fis[0] = static_cast<unsigned char>(kFisH2dType | kFisH2dC);
    fis[1] = command;
    fis[4] = static_cast<unsigned char>(lba & 0xFF);
    fis[5] = static_cast<unsigned char>((lba >> 8) & 0xFF);
    fis[6] = static_cast<unsigned char>((lba >> 16) & 0xFF);
    fis[7] = static_cast<unsigned char>(device | kDeviceLba);
    fis[8] = static_cast<unsigned char>((lba >> 24) & 0xFF);
    fis[9] = static_cast<unsigned char>((lba >> 32) & 0xFF);
    fis[10] = static_cast<unsigned char>((lba >> 40) & 0xFF);
    fis[12] = static_cast<unsigned char>(sectors & 0xFF);
    fis[13] = static_cast<unsigned char>((sectors >> 8) & 0xFF);
}

/* 停等提交：slot 头/表写好，置 PxCI，轮询该位清零后按 TFD 判定。 */
bool port_issue(AhciDevice* dev, unsigned slot, const unsigned char* fis,
                uint64_t data_phys, unsigned bytes, bool read) {
    auto* list = reinterpret_cast<volatile SlotHeader*>(
        static_cast<unsigned char*>(dev->dma.virt) + kListOff);
    auto* tables = reinterpret_cast<volatile CommandTable*>(
        static_cast<unsigned char*>(dev->dma.virt) + kTableOff);

    auto* table_raw = reinterpret_cast<CommandTable*>(
        const_cast<CommandTable*>(&tables[slot]));
    memset(table_raw, 0, sizeof(CommandTable));
    memcpy(table_raw->fis, fis, 16);
    tables[slot].prdt[0].dba = data_phys;
    tables[slot].prdt[0].dbc = static_cast<uint32_t>(bytes - 1);
    tables[slot].prdt[0].reserved = 0;

    list[slot].transferred = 0;
    list[slot].reserved[0] = 0;
    list[slot].reserved[1] = 0;
    list[slot].table_base = dev->dma.phys + kTableOff + slot * sizeof(CommandTable);
    list[slot].flags = 5u | (read ? 0u : (1u << 6)) | (kPrdtPerTable << 16);
    barrier();

    /* 提交前清残留中断状态。M9.14：中断模式下同时打开 D2H/SDB 完成
     * 中断使能（PxIE），port_reset_engine 会把它清掉。 */
    port_write32(dev, kPxIs, port_read32(dev, kPxIs));
    if (dev->irq_ready) {
        port_write32(dev, kPxIe, kPxIrqDone);
    }
    barrier();
    port_write32(dev, kPxCi, 1u << slot);

    for (unsigned i = 0; i < kCommandTimeoutSpins; i++) {
        if ((port_read32(dev, kPxCi) & (1u << slot)) == 0) {
            break;
        }
        if (dev->irq_ready) {
            /* M9.14：等本端口的完成中断；信号（假唤醒）回环重查 PxCI，
             * 超时（false）跳出走原有超时路径。 */
            const uint64_t frequency = wenkernel::time::timer_frequency();
            if (!wenkernel::irq::irqwait_wait(
                    &dev->cmd_wait,
                    (frequency == 0 ? 1000000 : frequency) *
                        kCommandTimeoutSeconds)) {
                break;
            }
            continue;
        }
        __asm__ volatile("pause");
    }
    barrier();

    const uint32_t tfd = port_read32(dev, kPxTfd);
    if ((port_read32(dev, kPxCi) & (1u << slot)) != 0 ||
        (tfd & (kTfdBusy | kTfdDrq | kTfdErr)) != 0) {
        /* 超时/忙/错误：重启引擎，保证后续命令可再次发起。 */
        serial_puts_line("[sata] command did not complete; engine reset");
        port_start_engine(dev);
        return false;
    }
    return true;
}

/* 第一个 DET=3 的端口即接入点。 */
bool pick_port(AhciDevice* dev) {
    const uint32_t pi = hba_read32(dev, kRegPi);
    const uint32_t port_count = (hba_read32(dev, kRegCap) & kCapPortsMask) + 1;
    for (uint32_t i = 0; i < port_count && i < kPortCountMax; i++) {
        if (((pi >> i) & 1u) == 0) {
            continue;
        }
        dev->port_index = i;
        if ((port_read32(dev, kPxSsts) & kSstsDetMask) == kSstsDetPresent) {
            return true;
        }
    }
    dev->port_index = 0;
    return false;
}

/* IDENTIFY：读回容量与 LBA48 能力位。 */
bool identify(AhciDevice* dev) {
    memset(static_cast<unsigned char*>(dev->dma.virt) + kIdentOff, 0, 512);

    unsigned char fis[16];
    build_fis(fis, kAtaIdentify, 0, 0, 1);
    if (!port_issue(dev, 0, fis, dev->dma.phys + kIdentOff, 512, true)) {
        return false;
    }
    barrier();

    const auto* ident =
        static_cast<const unsigned char*>(dev->dma.virt) + kIdentOff;
    const uint16_t word83 = static_cast<uint16_t>(
        ident[166] | (static_cast<uint16_t>(ident[167]) << 8));
    dev->lba48 = (word83 & (1u << 10)) != 0;

    uint64_t capacity = static_cast<uint64_t>(ident[120]) |
                        (static_cast<uint64_t>(ident[121]) << 8) |
                        (static_cast<uint64_t>(ident[122]) << 16) |
                        (static_cast<uint64_t>(ident[123]) << 24);
    if (dev->lba48) {
        capacity = static_cast<uint64_t>(ident[200]) |
                   (static_cast<uint64_t>(ident[201]) << 8) |
                   (static_cast<uint64_t>(ident[202]) << 16) |
                   (static_cast<uint64_t>(ident[203]) << 24) |
                   (static_cast<uint64_t>(ident[204]) << 32) |
                   (static_cast<uint64_t>(ident[205]) << 40);
    }
    dev->capacity = capacity;
    return capacity != 0;
}

/* Guardian reset 回调：COMRESET 后重启端口并重新 IDENTIFY，让超时熔断
 * 真正恢复而不是只能隔离。 */
bool reset(device::Device& device) {
    AhciDevice* dev = static_cast<AhciDevice*>(device.driver_data);
    if (dev == nullptr || !dev->in_use) {
        return false;
    }
    port_reset_engine(dev);
    port_write32(dev, kPxSctl, kSctlDet1);
    /* COMRESET 需保持 ≥1ms；QEMU 与真机都靠自旋兜底，失败由后续 DET 等待判定。 */
    for (unsigned i = 0; i < 100000; i++) {
        __asm__ volatile("pause");
    }
    port_write32(dev, kPxSctl, 0);
    if (!port_wait_det(dev, kSstsDetPresent)) {
        serial_puts_line("[sata] reset: device did not re-attach");
        return false;
    }
    port_start_engine(dev);
    if (!identify(dev)) {
        serial_puts_line("[sata] reset: identify failed");
        port_reset_engine(dev);
        return false;
    }
    serial_puts_line("[sata] reset ok");
    return true;
}

/* 块层回调：单命令停等；LBA48 设备用 EXT DMA 命令。 */
long blk_io(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write) {
    AhciDevice* dev = static_cast<AhciDevice*>(ctx);
    if (dev == nullptr || !dev->in_use || sectors == 0) {
        return -WENKERNEL_EINVAL;
    }
    if (lba + sectors > dev->capacity) {
        return -WENKERNEL_EIO;
    }
    const unsigned bytes = sectors * blk::kSectorSize;
    if (bytes > blk::kMaxIoBytes) {
        return -WENKERNEL_EINVAL;
    }

    const unsigned char command = write
                                      ? (dev->lba48 ? kAtaWriteExt : kAtaWriteDma)
                                      : (dev->lba48 ? kAtaReadExt : kAtaReadDma);
    unsigned char fis[16];
    build_fis(fis, command, 0, lba, sectors);

    if (write) {
        memcpy(static_cast<unsigned char*>(dev->dma.virt) + kWriteBufOff, buf, bytes);
        if (!port_issue(dev, 0, fis, dev->dma.phys + kWriteBufOff, bytes, false)) {
            return -WENKERNEL_EIO;
        }
    } else {
        if (!port_issue(dev, 1, fis, dev->dma.phys + kReadBufOff, bytes, true)) {
            return -WENKERNEL_EIO;
        }
        barrier();
        memcpy(buf,
               static_cast<const unsigned char*>(dev->dma.virt) + kReadBufOff,
               bytes);
    }
    return 0;
}

bool match(const device::Device& device) {
    return device.class_code == 0x01 && device.subclass == 0x06 &&
           device.prog_if == 0x01; /* SATA 控制器 + AHCI 1.0 */
}

bool probe(device::Device& device) {
    AhciDevice* dev = nullptr;
    for (unsigned i = 0; i < 2; i++) {
        if (!g_devs[i].in_use) {
            dev = &g_devs[i];
            break;
        }
    }
    if (dev == nullptr) {
        serial_puts_line("[sata] device slots exhausted");
        return false;
    }
    *dev = AhciDevice{};

    const arch::PciAddress pci_addr{device.bus_number, device.device_number,
                                    device.function_number};
    if (!arch::pci_enable_device(pci_addr, false, true, true)) {
        serial_puts_line("[sata] pci_enable_device failed");
        return false;
    }

    uint64_t bar_phys = 0;
    uint64_t bar_size = 0;
    for (unsigned i = 0; i < device.bar_count; i++) {
        const auto& bar = device.bars[i];
        if (!bar.is_io && bar.address != 0 &&
            bar.size >= kPortBaseOff + kPortStride) {
            bar_phys = bar.address;
            bar_size = bar.size;
            break;
        }
    }
    if (bar_phys == 0) {
        serial_puts_line("[sata] no MMIO BAR");
        return false;
    }

    const uint64_t virt = arch::mmio_map(bar_phys, bar_size);
    if (virt == 0) {
        serial_puts_line("[sata] mmio_map failed");
        return false;
    }
    dev->regs = reinterpret_cast<volatile unsigned char*>(virt);

    if (!dma_alloc(kDmaBytes, &dev->dma)) {
        serial_puts_line("[sata] dma_alloc failed");
        dev->regs = nullptr;
        return false;
    }

    /* GHC.AE：未置位时置位（只动这一位）。 */
    if ((hba_read32(dev, kRegGhc) & kGhcAe) == 0) {
        hba_write32(dev, kRegGhc, kGhcAe);
    }

    dev->blk_index = -1;
    if (!pick_port(dev)) {
        wenkernel::mm::dma_free(&dev->dma);
        dev->regs = nullptr;
        return false;
    }

    port_start_engine(dev);
    if (!identify(dev)) {
        port_reset_engine(dev);
        wenkernel::mm::dma_free(&dev->dma);
        dev->regs = nullptr;
        return false;
    }

    /* M9.14：IDENTIFY 成功后再接中断（降级链 MSI-X → MSI → INTx → 轮询；
     * handler 读 PxIS，共享 GSI 线上不会误吞别人的中断）。 */
    dev->pci_addr = pci_addr;
    wenkernel::irq::irqwait_init(&dev->cmd_wait);
    {
        const arch::PciDeviceInfo* info = nullptr;
        const unsigned count = arch::pci_device_info_count();
        for (unsigned i = 0; i < count; i++) {
            const arch::PciDeviceInfo* it = arch::pci_device_info(i);
            if (it != nullptr && it->address.bus == pci_addr.bus &&
                it->address.device == pci_addr.device &&
                it->address.function == pci_addr.function) {
                info = it;
                break;
            }
        }
        int rc = -1;
        if (info != nullptr) {
            rc = arch::pci_msix_enable(pci_addr, info, 1, ahci_irq_handler,
                                       dev, "ahci", &dev->irq);
            if (rc < 1) {
                rc = arch::pci_msi_enable(pci_addr, ahci_irq_handler, dev,
                                          "ahci", &dev->irq);
            }
            if (rc < 0 && info->irq_pin != 0) {
                rc = arch::pci_intx_enable(pci_addr, info, ahci_irq_handler,
                                           dev, "ahci", &dev->irq);
            }
        }
        dev->irq_ready = rc > 0;
        if (dev->irq_ready) {
            serial_write_str("[sata] irq=");
            serial_write_str(dev->irq.mode == arch::PciIrqMode::MsiX
                                 ? "msi-x"
                                 : (dev->irq.mode == arch::PciIrqMode::Msi
                                        ? "msi" : "intx"));
            serial_write_str("\r\n");
        } else {
            serial_puts_line("[sata] irq unavailable; polling fallback");
        }
    }

    dev->blk_index =
        blk::blk_register("sda", dev->capacity, blk::kSectorSize, blk_io, dev);
    if (dev->blk_index < 0) {
        if (dev->irq_ready || dev->irq.mode != arch::PciIrqMode::None) {
            arch::pci_irq_disable(pci_addr, &dev->irq);
            dev->irq_ready = false;
        }
        port_reset_engine(dev);
        wenkernel::mm::dma_free(&dev->dma);
        dev->regs = nullptr;
        return false;
    }

    dev->in_use = true;
    device.driver_data = dev;
    serial_write_str("[sata] ahci port=");
    serial_write_dec(dev->port_index);
    serial_write_str(" capacity=");
    serial_write_dec(dev->capacity);
    serial_write_str(" sectors (");
    serial_write_dec(dev->capacity / 2048);
    serial_write_str(dev->lba48 ? " MiB, LBA48)\r\n" : " MiB, LBA28)\r\n");
    return true;
}

void remove(device::Device& device) {
    AhciDevice* dev = static_cast<AhciDevice*>(device.driver_data);
    if (dev == nullptr) {
        return;
    }
    if (dev->irq_ready || dev->irq.mode != arch::PciIrqMode::None) {
        arch::pci_irq_disable(dev->pci_addr, &dev->irq);
        dev->irq_ready = false;
    }
    port_reset_engine(dev);
    if (dev->blk_index >= 0) {
        blk::blk_unregister(static_cast<unsigned>(dev->blk_index));
        dev->blk_index = -1;
    }
    if (dev->dma.valid) {
        wenkernel::mm::dma_free(&dev->dma);
    }
    dev->regs = nullptr;
    dev->in_use = false;
    device.driver_data = nullptr;
}

const device::Driver kDriver{"ahci", match, probe, remove, nullptr, nullptr,
                              reset, nullptr};

} // namespace

void register_driver() {
    (void)device::driver_register(&kDriver);
}

unsigned device_count() {
    unsigned count = 0;
    for (unsigned i = 0; i < 2; i++) {
        if (g_devs[i].in_use) {
            count++;
        }
    }
    return count;
}

#if WENKERNEL_SELFTEST
int selftest() {
    for (unsigned i = 0; i < 2; i++) {
        const AhciDevice* dev = &g_devs[i];
        if (!dev->in_use || dev->blk_index < 0) {
            continue;
        }
        /* 无损写读校验（blk 层共享实现：读原内容 → 写 pattern → 比对 →
         * 写回原内容 → 比对），对真机盘开启也安全，不毁 GPT 备份头。 */
        return blk::blk_selftest_rw(static_cast<unsigned>(dev->blk_index));
    }
    return -1;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::ahci


