/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/build.h"
#include "drivers/ide/ide.h"

#include "arch/x86_64/pci/pci.h"
#include "arch/x86_64/pci/pci_msi.h"
#include "config/serial.h"
#include "kernel/blk/blkdev.h"
#include "kernel/device/device.h"
#include "kernel/fs/vfs.h"
#include "kernel/irq/irqwait.h"
#include "kernel/lib/io.h"
#include "kernel/lib/memory.h"
#include "kernel/time/timer.h"

namespace wenkernel::ide {

namespace {

/* PCI IDE 类别（class 01 / subclass 01 —— “IDE 控制器”）。 */
constexpr uint8_t kClassMassStorage = 0x01;
constexpr uint8_t kSubclassIde = 0x01;

/* 兼容模式固定端口（PCI IDE 控制器规范）。 */
constexpr unsigned short kPrimaryBase = 0x1F0;
constexpr unsigned short kPrimaryCtrl = 0x3F6;

/* 主通道寄存器偏移（相对 base）。 */
constexpr unsigned kRegData = 0;
constexpr unsigned kRegSectorCount = 2;
constexpr unsigned kRegLbaLow = 3;
constexpr unsigned kRegLbaMid = 4;
constexpr unsigned kRegLbaHigh = 5;
constexpr unsigned kRegDevice = 6;
constexpr unsigned kRegStatus = 7;
/* 控制寄存器块偏移（相对 ctrl）。 */
constexpr unsigned kRegAltStatus = 0;

/* 控制寄存器块 bit2：软件复位（SRST）；bit1：屏蔽设备中断（NIEN）。 */
constexpr unsigned char kCtrlSrst = 0x04;
constexpr unsigned char kCtrlNien = 0x02;

/* 状态位。 */
constexpr unsigned char kStatusIntr = 0x01; /* INTR：读 base+7 清零，读 altstatus 不清 */
constexpr unsigned char kStatusBusy = 0x80;
constexpr unsigned char kStatusDrq = 0x08;
constexpr unsigned char kStatusDrdy = 0x40;
constexpr unsigned char kStatusErr = 0x01;

/* 设备寄存器标志：LBA 位；主盘位 0x00。 */
constexpr unsigned char kDeviceLba = 0x40;

/* ATA 命令（自实现，不源自 Linux）。 */
constexpr unsigned char kCmdIdentify = 0xEC;
constexpr unsigned char kCmdReadSectors = 0x20;  /* LBA28 */
constexpr unsigned char kCmdWriteSectors = 0x30; /* LBA28 */
constexpr unsigned char kCmdFlush = 0xE7;        /* FLUSH CACHE */

constexpr unsigned kSpinsMax = 5000000u;
constexpr unsigned kIoMaxSectors = blk::kMaxIoBytes / blk::kSectorSize;
/* M9.14：中断模式下单次 !BSY 等待上限（秒），以及单次调用里最多让出
 * 几轮 IRQ 等待——扇区级 DRQ 循环靠它逐扇区唤醒，上限防活锁。 */
constexpr unsigned kCommandTimeoutSeconds = 5u;
constexpr unsigned kMaxIrqWaits = 8u;

struct IdeDevice {
    unsigned short base;    /* 命令端口基址（兼容 0x1F0 或原生 BAR） */
    unsigned short ctrl;    /* 控制端口（兼容 0x3F6 或原生 BAR+6） */
    uint64_t capacity;      /* 512B 扇区数（LBA28 截断） */
    int blk_index;
    bool in_use;

    /* M9.14：中断化。irq_ready = 中断源已注册；irq_unmasked = NIEN 已清
     *（两者分开是因为 SRST 复位期间设备不再发中断）。 */
    arch::PciAddress pci_addr;
    arch::PciMsiState irq;
    bool irq_ready;
    bool irq_unmasked;
    wenkernel::irq::IrqWait cmd_wait;
};

IdeDevice g_dev;

unsigned char inb_alt(const IdeDevice* dev) {
    return io_inb(static_cast<unsigned short>(dev->ctrl + kRegAltStatus));
}

/* M9.14：中断处理只做「读命令块状态清 INTR → 唤醒等待」。INTR 为 0
 * 说明不是本通道的中断（共享 INTx 线），返 false 让 IRQ 核心继续找
 * 别的持有者；PIO 数据搬运仍留在任务上下文。 */
bool ide_irq_handler(unsigned /*vector_or_gsi*/, void* ctx) {
    IdeDevice* dev = static_cast<IdeDevice*>(ctx);
    if (dev == nullptr || !dev->in_use) {
        return false;
    }
    const unsigned char status =
        io_inb(static_cast<unsigned short>(dev->base + kRegStatus));
    if ((status & kStatusIntr) == 0) {
        return false;
    }
    wenkernel::irq::irqwait_signal(&dev->cmd_wait);
    return true;
}

void outb_reg(const IdeDevice* dev, unsigned off, unsigned char value) {
    io_outb(static_cast<unsigned short>(dev->base + off), value);
}

/* 等待 !BSY；超时返回 false。M9.14：中断就绪时改用 irqwait（内部
 * sti;hlt 窄窗口 + 定时器 tick 兜底），不再忙转；无中断时保持原空转。 */
bool wait_not_busy(IdeDevice* dev, unsigned spins) {
    const uint64_t frequency = wenkernel::time::timer_frequency();
    const uint64_t ticks =
        (frequency == 0 ? 1000000 : frequency) * kCommandTimeoutSeconds;
    unsigned irq_waits = 0;
    for (unsigned i = 0; i < spins; i++) {
        if ((inb_alt(dev) & kStatusBusy) == 0) {
            return true;
        }
        if (dev->irq_ready && dev->irq_unmasked && irq_waits < kMaxIrqWaits) {
            irq_waits++;
            if (!wenkernel::irq::irqwait_wait(&dev->cmd_wait, ticks)) {
                return false; /* 等待超时：按原语义失败 */
            }
            continue;
        }
        __asm__ volatile("pause");
    }
    return false;
}

/* 等待 DRDY 置位超时：无盘/不存在时走 SKIP。 */
bool wait_ready(IdeDevice* dev, unsigned spins) {
    for (unsigned i = 0; i < spins; i++) {
        const unsigned char status = inb_alt(dev);
        if ((status & (kStatusBusy | kStatusDrq)) == 0 &&
            (status & kStatusDrdy) != 0) {
            return true;
        }
        __asm__ volatile("pause");
    }
    return false;
}

bool select_master(IdeDevice* dev) {
    outb_reg(dev, kRegDevice, kDeviceLba);
    io_wait();
    return wait_ready(dev, kSpinsMax);
}

/* IDENTIFY：容量 words[60/61]；LBA48 驱动支持与否不使用——按 LBA28 截断注册。 */
bool identify(IdeDevice* dev, unsigned short words[256]) {
    if (!wait_not_busy(dev, kSpinsMax)) {
        return false;
    }
    outb_reg(dev, kRegSectorCount, 0);
    outb_reg(dev, kRegLbaLow, 0);
    outb_reg(dev, kRegLbaMid, 0);
    outb_reg(dev, kRegLbaHigh, 0);
    outb_reg(dev, kRegDevice, 0); /* 主盘，无 LBA 位（识别用 CHS 位型） */
    outb_reg(dev, kRegStatus, kCmdIdentify);

    for (unsigned i = 0; i < kSpinsMax; i++) {
        const unsigned char status = inb_alt(dev);
        if (status == 0) {
            return false; /* 端口无效/无盘 */
        }
        if ((status & kStatusBusy) != 0) {
            continue;
        }
        if ((status & kStatusErr) != 0) {
            return false; /* 无盘时递 ERR/ABRT */
        }
        if ((status & kStatusDrq) != 0) {
            break;
        }
        __asm__ volatile("pause");
    }
    const unsigned char final_status = inb_alt(dev);
    if ((final_status & (kStatusBusy | kStatusDrq)) != kStatusDrq) {
        return false;
    }
    io_insw(static_cast<unsigned short>(dev->base + kRegData), words, 256);
    return true;
}

/* PIO 传输：单命令最多 kIoMaxSectors 扇区。 */
bool pio_transfer(IdeDevice* dev, uint64_t lba, void* buf,
                  unsigned sectors, bool write) {
    if (!wait_not_busy(dev, kSpinsMax)) {
        return false;
    }
    outb_reg(dev, kRegSectorCount, static_cast<unsigned char>(sectors));
    outb_reg(dev, kRegLbaLow, static_cast<unsigned char>(lba & 0xFF));
    outb_reg(dev, kRegLbaMid, static_cast<unsigned char>((lba >> 8) & 0xFF));
    outb_reg(dev, kRegLbaHigh, static_cast<unsigned char>((lba >> 16) & 0xFF));
    outb_reg(dev, kRegDevice,
             static_cast<unsigned char>(kDeviceLba | ((lba >> 24) & 0x0F)));
    outb_reg(dev, kRegStatus, write ? kCmdWriteSectors : kCmdReadSectors);

    auto* words = static_cast<unsigned short*>(buf);
    for (unsigned sector = 0; sector < sectors; sector++) {
        if (!wait_not_busy(dev, kSpinsMax)) {
            return false;
        }
        const unsigned char status = inb_alt(dev);
        if ((status & kStatusErr) != 0 || (status & kStatusDrq) == 0) {
            return false;
        }
        if (write) {
            io_outsw(static_cast<unsigned short>(dev->base + kRegData),
                     words + sector * 256, 256);
        } else {
            io_insw(static_cast<unsigned short>(dev->base + kRegData),
                    words + sector * 256, 256);
        }
        io_wait();
    }
    return true;
}

long blk_io(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write) {
    IdeDevice* dev = static_cast<IdeDevice*>(ctx);
    if (dev == nullptr || dev->blk_index < 0 || !dev->in_use || sectors == 0 ||
        buf == nullptr) {
        return -WENKERNEL_EINVAL;
    }
    if (sectors > kIoMaxSectors) {
        return -WENKERNEL_EINVAL;
    }
    if (lba + sectors > dev->capacity) {
        return -WENKERNEL_EIO;
    }
    if (!pio_transfer(dev, lba, buf, sectors, write)) {
        return -WENKERNEL_EIO;
    }
    if (write) {
        /* 写后尽力 flush 写缓存；失败不回滚写本身。 */
        if (wait_not_busy(dev, kSpinsMax)) {
            outb_reg(dev, kRegDevice, kDeviceLba);
            outb_reg(dev, kRegStatus, kCmdFlush);
            (void)wait_not_busy(dev, kSpinsMax);
        }
    }
    return 0;
}

unsigned g_dev_count = 0;

/* 主通道探测：IDENTIFY 主盘；失败（无盘）返回 false。 */
bool probe_primary(IdeDevice* dev) {
    unsigned short words[256];
    if (!select_master(dev)) {
        return false;
    }
    if (!identify(dev, words)) {
        return false;
    }
    const uint64_t w60 = static_cast<uint64_t>(words[60]) |
                         (static_cast<uint64_t>(words[61]) << 16);
    if (w60 == 0) {
        return false;
    }
    /* LBA28 上限截断：0x0FFFFFFF+1 扇区。 */
    constexpr uint64_t kLba28MaxSectors = 0x10000000ULL;
    dev->capacity = w60 > kLba28MaxSectors ? kLba28MaxSectors : w60;
    return true;
}

/* Guardian reset 回调：ATA 软件复位（SRST）后重新识别主盘。 */
bool reset(wenkernel::device::Device& device) {
    IdeDevice* dev = static_cast<IdeDevice*>(device.driver_data);
    if (dev == nullptr || !dev->in_use) {
        return false;
    }
    /* M9.14：复位前先丢掉遗留信号；SRST 期间设备不发中断，结束后按
     * irq_ready 决定是否重新清 NIEN。 */
    wenkernel::irq::irqwait_init(&dev->cmd_wait);
    if (dev->irq_unmasked) {
        io_outb(dev->ctrl, kCtrlNien);
        dev->irq_unmasked = false;
    }
    io_outb(dev->ctrl, kCtrlSrst);
    /* SRST 至少保持 5us；自旋兜底，随后等待 BSY 落。 */
    for (unsigned i = 0; i < 10000; i++) {
        __asm__ volatile("pause");
    }
    io_outb(dev->ctrl, dev->irq_ready ? 0 : kCtrlNien);
    dev->irq_unmasked = dev->irq_ready;
    if (!wait_not_busy(dev, kSpinsMax)) {
        serial_puts_line("[ide] reset: device stays busy");
        return false;
    }
    unsigned short words[256];
    if (!select_master(dev) || !identify(dev, words)) {
        serial_puts_line("[ide] reset: identify failed");
        return false;
    }
    serial_puts_line("[ide] reset ok");
    return true;
}

bool match(const wenkernel::device::Device& device) {
    return device.class_code == kClassMassStorage && device.subclass == kSubclassIde;
}

bool probe(wenkernel::device::Device& device) {
    if (g_dev.in_use) {
        return false;
    }
    IdeDevice dev{};

    /* 端口选择：原生模式用 BAR（[0] 命令块、[1] 控制块，控制寄存器在 +2）；
     * 否则回落兼容端口 0x1F0/0x3F6。 */
    if (device.bar_count >= 2 && device.bars[0].is_io &&
        device.bars[0].address != 0) {
        dev.base = static_cast<unsigned short>(device.bars[0].address);
        dev.ctrl = static_cast<unsigned short>(device.bars[1].address + 2);
    } else {
        dev.base = kPrimaryBase;
        dev.ctrl = kPrimaryCtrl;
    }
    dev.blk_index = -1;

    const arch::PciAddress pci_addr{device.bus_number, device.device_number,
                                    device.function_number};
    if (!arch::pci_enable_device(pci_addr, true, false, false)) {
        serial_puts_line("[ide] pci_enable_device failed");
        return false;
    }

    if (!probe_primary(&dev)) {
        return false; /* 主通道无盘：保持 SKIP，不占块层槽位 */
    }

    g_dev = dev;
    g_dev.in_use = true;
    g_dev_count = 1;

    /* M9.14：IDENTIFY 成功后再接中断（MSI-X → MSI → INTx → 轮询；
     * handler 读状态判 INTR，共享 GSI 线上不会误吞别人的中断）。
     * 成功后清 NIEN 打开设备中断，wait_not_busy 才能等 IRQ。 */
    g_dev.pci_addr = pci_addr;
    wenkernel::irq::irqwait_init(&g_dev.cmd_wait);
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
            rc = arch::pci_msix_enable(pci_addr, info, 1, ide_irq_handler,
                                       &g_dev, "ide", &g_dev.irq);
            if (rc < 1) {
                rc = arch::pci_msi_enable(pci_addr, ide_irq_handler, &g_dev,
                                          "ide", &g_dev.irq);
            }
            if (rc < 0 && info->irq_pin != 0) {
                rc = arch::pci_intx_enable(pci_addr, info, ide_irq_handler,
                                           &g_dev, "ide", &g_dev.irq);
            }
        }
        g_dev.irq_ready = rc > 0;
        if (g_dev.irq_ready) {
            io_outb(g_dev.ctrl, 0); /* 清 NIEN：打开设备中断 */
            g_dev.irq_unmasked = true;
            serial_write_str("[ide] irq=");
            serial_write_str(g_dev.irq.mode == arch::PciIrqMode::MsiX
                                 ? "msi-x"
                                 : (g_dev.irq.mode == arch::PciIrqMode::Msi
                                        ? "msi" : "intx"));
            serial_write_str("\r\n");
        } else {
            serial_puts_line("[ide] irq unavailable; polling fallback");
        }
    }

    g_dev.blk_index =
        blk::blk_register("hda", g_dev.capacity, blk::kSectorSize, blk_io, &g_dev);
    if (g_dev.blk_index < 0) {
        serial_puts_line("[ide] blk_register failed");
        if (g_dev.irq_ready || g_dev.irq.mode != arch::PciIrqMode::None) {
            arch::pci_irq_disable(pci_addr, &g_dev.irq);
        }
        g_dev.irq_ready = false;
        g_dev.irq_unmasked = false;
        g_dev.in_use = false;
        g_dev_count = 0;
        return false;
    }
    device.driver_data = &g_dev;
    serial_write_str("[ide] primary: capacity=");
    serial_write_dec(g_dev.capacity);
    serial_write_str(" sectors (");
    serial_write_dec(g_dev.capacity / 2048);
    serial_puts_line(" MiB, LBA28)");
    return true;
}

void remove(wenkernel::device::Device& device) {
    IdeDevice* dev = static_cast<IdeDevice*>(device.driver_data);
    if (dev == nullptr || dev != &g_dev) {
        return;
    }
    /* M9.14：先屏蔽设备中断再释放向量，避免 handler 指向已注销的 dev。 */
    if (dev->irq_unmasked) {
        io_outb(dev->ctrl, kCtrlNien);
        dev->irq_unmasked = false;
    }
    if (dev->irq_ready || dev->irq.mode != arch::PciIrqMode::None) {
        arch::pci_irq_disable(dev->pci_addr, &dev->irq);
        dev->irq_ready = false;
    }
    if (dev->blk_index >= 0) {
        blk::blk_unregister(static_cast<unsigned>(dev->blk_index));
        dev->blk_index = -1;
    }
    dev->in_use = false;
    g_dev_count = 0;
    device.driver_data = nullptr;
}

/* 末尾 true = absent_ok：PIIX 控制器永远存在，但主通道后面可能没有盘
 * （QEMU 没挂 -drive 就是这种情况），那是"设备不在"而不是驱动故障。 */
const wenkernel::device::Driver kDriver{"ide", match, probe, remove, nullptr,
                                    nullptr, reset, nullptr, true};

} // namespace

void register_driver() {
    (void)device::driver_register(&kDriver);
}

unsigned device_count() {
    return g_dev_count;
}

#if WENKERNEL_SELFTEST
int selftest() {
    if (!g_dev.in_use || g_dev.blk_index < 0) {
        return -1;
    }
    /* 无损写读校验（blk 层共享实现：读原内容 → 写 pattern → 比对 →
     * 写回原内容 → 比对），对真机盘开启也安全，不毁 GPT 备份头。 */
    return blk::blk_selftest_rw(static_cast<unsigned>(g_dev.blk_index));
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::ide

