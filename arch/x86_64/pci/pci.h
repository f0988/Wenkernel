/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_PCI_PCI_H
#define WENKERNEL_ARCH_X86_64_PCI_PCI_H

#include <stdint.h>

namespace wenkernel::arch {

struct PciAddress {
    uint8_t bus;
    uint8_t device;
    uint8_t function;
};

/* M9.2：供设备模型使用的 BAR 资源。 */
struct PciBarInfo {
    uint64_t address;
    uint64_t size;
    bool is_io;
    bool is_64bit;
};

struct PciDeviceInfo {
    PciAddress address;
    uint16_t vendor_id;
    uint16_t device_id;
    uint8_t revision;
    uint8_t prog_if;
    uint8_t subclass;
    uint8_t class_code;
    uint8_t header_type;
    uint8_t irq_line;
    uint8_t irq_pin;
    PciBarInfo bars[6];
    uint8_t bar_count;
};

/* M9.1：枚举 PCI/PCIe 配置空间。有 MCFG 时走 ECAM，否则走 CF8/CFC。
 * 设备不存在或配置空间不可读时返回 false，但不 panic。 */
bool pci_init(void);

unsigned pci_device_count(void);

/* 供后续驱动使用：按 vendor/device 查找已枚举设备。 */
bool pci_find_device(uint16_t vendor, uint16_t device, PciAddress* out);

uint32_t pci_read32(PciAddress address, uint8_t offset);
void pci_write32(PciAddress address, uint8_t offset, uint32_t value);

/* 已成功记录（最多 64 个）的设备详细信息。 */
unsigned pci_device_info_count(void);
const PciDeviceInfo* pci_device_info(unsigned index);

/* 设置 PCI Command 的 I/O、MMIO、bus-master 位。 */
bool pci_enable_device(PciAddress address, bool io, bool mmio, bool bus_master);

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_PCI_PCI_H */

