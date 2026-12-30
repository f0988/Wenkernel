/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/pci/pci.h"
#include "arch/x86_64/acpi/acpi.h"
#include "arch/x86_64/mm/pagetable.h"
#include "kernel/lib/io.h"
#include "config/serial.h"

namespace wenkernel::arch {

namespace {

constexpr uint16_t PCI_CONFIG_ADDRESS = 0xCF8;
constexpr uint16_t PCI_CONFIG_DATA = 0xCFC;
constexpr unsigned kMaxLoggedDevices = 32;
constexpr unsigned kMaxStoredDevices = 64;

bool s_use_ecam = false;
uint64_t s_ecam_base = 0;
uint8_t s_ecam_start_bus = 0;
uint8_t s_ecam_end_bus = 0;
uint64_t s_ecam_va[256] = {};
bool s_bus_scanned[256] = {};

PciAddress s_devices[kMaxStoredDevices] = {};
PciDeviceInfo s_infos[kMaxStoredDevices] = {};
unsigned s_device_count = 0;
unsigned s_logged_devices = 0;
unsigned s_total_devices = 0;
bool s_have_first = false;
PciAddress s_first = {};
uint32_t s_first_id = 0;

void log_hex(uint64_t value, unsigned digits) {
    static const char kHex[] = "0123456789abcdef";
    char buffer[17];
    if (digits > 16) {
        digits = 16;
    }
    for (unsigned i = 0; i < digits; i++) {
        buffer[digits - 1 - i] = kHex[(value >> (i * 4)) & 0xF];
    }
    buffer[digits] = '\0';
    serial_write_str("0x");
    serial_write_str(buffer);
}

uint32_t legacy_read32(PciAddress address, uint8_t offset) {
    const uint32_t value =
        0x80000000u |
        (static_cast<uint32_t>(address.bus) << 16) |
        (static_cast<uint32_t>(address.device) << 11) |
        (static_cast<uint32_t>(address.function) << 8) |
        static_cast<uint32_t>(offset & 0xFC);
    io_outl(PCI_CONFIG_ADDRESS, value);
    return io_inl(PCI_CONFIG_DATA);
}

void legacy_write32(PciAddress address, uint8_t offset, uint32_t data) {
    const uint32_t value =
        0x80000000u |
        (static_cast<uint32_t>(address.bus) << 16) |
        (static_cast<uint32_t>(address.device) << 11) |
        (static_cast<uint32_t>(address.function) << 8) |
        static_cast<uint32_t>(offset & 0xFC);
    io_outl(PCI_CONFIG_ADDRESS, value);
    io_outl(PCI_CONFIG_DATA, data);
}

/* 读取 BAR 地址与大小。size 探测会临时把 BAR 写成全 1 再恢复；
 * 调用发生在中断开启前，且每个 BAR 都保存/恢复原值。 */
void probe_bars(PciAddress address, PciDeviceInfo* info) {
    for (uint8_t i = 0; i < 6; i++) {
        const uint8_t offset = static_cast<uint8_t>(0x10 + i * 4);
        const uint32_t raw = pci_read32(address, offset);
        if (raw == 0 || raw == 0xFFFFFFFFu) {
            continue;
        }
        if (raw & 1u) {
            const uint64_t base = raw & ~3ULL;
            pci_write32(address, offset, 0xFFFFFFFFu);
            const uint32_t mask = pci_read32(address, offset);
            pci_write32(address, offset, raw);
            const uint32_t size32 = (~(mask & ~3u)) + 1u;
            if (size32 != 0 && size32 <= 0x10000u) {
                PciBarInfo& bar = info->bars[info->bar_count++];
                bar.address = base;
                bar.size = size32;
                bar.is_io = true;
                bar.is_64bit = false;
            }
            continue;
        }

        const uint32_t type = (raw >> 1) & 3u;
        const bool is64 = (type == 2u && i < 5);
        const uint32_t raw_hi = is64 ? pci_read32(address, static_cast<uint8_t>(offset + 4)) : 0;
        uint64_t base = raw & ~0xFULL;
        if (is64) {
            base |= static_cast<uint64_t>(raw_hi) << 32;
        }

        pci_write32(address, offset, 0xFFFFFFFFu);
        if (is64) {
            pci_write32(address, static_cast<uint8_t>(offset + 4), 0xFFFFFFFFu);
        }
        const uint32_t mask = pci_read32(address, offset);
        const uint32_t mask_hi =
            is64 ? pci_read32(address, static_cast<uint8_t>(offset + 4)) : 0;
        pci_write32(address, offset, raw);
        if (is64) {
            pci_write32(address, static_cast<uint8_t>(offset + 4), raw_hi);
        }

        uint64_t size = 0;
        if (is64) {
            uint64_t mask64 = mask & ~0xFULL;
            mask64 |= static_cast<uint64_t>(mask_hi) << 32;
            size = (~mask64) + 1ULL;
        } else {
            size = static_cast<uint64_t>((~(mask & ~0xFu)) + 1u);
        }
        if (size != 0 && size <= 0x100000000ULL) {
            PciBarInfo& bar = info->bars[info->bar_count++];
            bar.address = base;
            bar.size = size;
            bar.is_io = false;
            bar.is_64bit = is64;
        }
        if (is64) {
            i++; /* 高 32 位 BAR 已一起处理 */
        }
    }
}

uint64_t ecam_bus(uint8_t bus) {
    if (!s_use_ecam || bus < s_ecam_start_bus || bus > s_ecam_end_bus) {
        return 0;
    }
    if (s_ecam_va[bus] != 0) {
        return s_ecam_va[bus];
    }
    const uint64_t va = mmio_map(
        s_ecam_base + (static_cast<uint64_t>(bus) << 20),
        1ULL << 20);
    if (va != 0) {
        s_ecam_va[bus] = va;
    }
    return va;
}

uint32_t pci_read8(PciAddress address, uint8_t offset) {
    const uint32_t value = pci_read32(address, static_cast<uint8_t>(offset & 0xFC));
    return (value >> ((offset & 3) * 8)) & 0xFFu;
}

void log_device(PciAddress address, uint16_t vendor, uint16_t device,
                uint32_t class_revision, uint8_t header_type, uint32_t bar0) {
    serial_write_str("[pci] ");
    log_hex(address.bus, 2);
    serial_write_str(":");
    log_hex(address.device, 2);
    serial_write_str(".");
    log_hex(address.function, 1);
    serial_write_str(" ");
    log_hex(vendor, 4);
    serial_write_str(":");
    log_hex(device, 4);
    serial_write_str(" class=");
    log_hex(class_revision >> 8, 6);
    serial_write_str(" hdr=");
    log_hex(header_type, 2);
    if (bar0 != 0) {
        serial_write_str(" bar0=");
        log_hex(bar0, 8);
    }
    serial_write_str("\r\n");
}

void scan_bus(uint8_t bus, unsigned depth) {
    if (depth > 4 || s_bus_scanned[bus]) {
        return;
    }
    s_bus_scanned[bus] = true;

    for (uint8_t dev = 0; dev < 32; dev++) {
        const PciAddress function0 = {bus, dev, 0};
        const uint32_t id0 = pci_read32(function0, 0);
        if ((id0 & 0xFFFFu) == 0xFFFFu) {
            continue;
        }

        const uint8_t header_type =
            static_cast<uint8_t>(pci_read8(function0, 0x0E));
        const unsigned functions = (header_type & 0x80u) ? 8u : 1u;
        for (uint8_t fn = 0; fn < functions; fn++) {
            const PciAddress address = {bus, dev, fn};
            const uint32_t id = pci_read32(address, 0);
            const uint16_t vendor = static_cast<uint16_t>(id & 0xFFFFu);
            if (vendor == 0xFFFFu) {
                continue;
            }
            const uint16_t device = static_cast<uint16_t>(id >> 16);
            const uint32_t class_revision = pci_read32(address, 0x08);
            const uint8_t function_header =
                static_cast<uint8_t>(pci_read8(address, 0x0E));
            const uint32_t bar0 = pci_read32(address, 0x10);

            s_total_devices++;
            if (s_device_count < kMaxStoredDevices) {
                PciDeviceInfo info = {};
                info.address = address;
                info.vendor_id = vendor;
                info.device_id = device;
                info.revision = static_cast<uint8_t>(class_revision);
                info.prog_if = static_cast<uint8_t>(class_revision >> 8);
                info.subclass = static_cast<uint8_t>(class_revision >> 16);
                info.class_code = static_cast<uint8_t>(class_revision >> 24);
                info.header_type = function_header;
                info.irq_line = static_cast<uint8_t>(pci_read8(address, 0x3C));
                info.irq_pin = static_cast<uint8_t>(pci_read8(address, 0x3D));
                probe_bars(address, &info);
                s_devices[s_device_count] = address;
                s_infos[s_device_count] = info;
                s_device_count++;
            }
            if (s_logged_devices < kMaxLoggedDevices) {
                log_device(address, vendor, device, class_revision,
                           function_header, bar0);
                s_logged_devices++;
            }
            if (!s_have_first) {
                s_have_first = true;
                s_first = address;
                s_first_id = id;
            }

            const uint8_t base_class = static_cast<uint8_t>(class_revision >> 24);
            const uint8_t sub_class = static_cast<uint8_t>(class_revision >> 16);
            if (base_class == 0x06 && sub_class == 0x04) {
                const uint8_t secondary =
                    static_cast<uint8_t>(pci_read8(address, 0x19));
                if (secondary != 0 && secondary != bus) {
                    scan_bus(secondary, depth + 1);
                }
            }
        }
    }
}

} // namespace

uint32_t pci_read32(PciAddress address, uint8_t offset) {
    const uint8_t aligned = static_cast<uint8_t>(offset & 0xFC);
    if (s_use_ecam) {
        const uint64_t bus_base = ecam_bus(address.bus);
        if (bus_base != 0) {
            const uint64_t va = bus_base +
                (static_cast<uint64_t>(address.device) << 15) +
                (static_cast<uint64_t>(address.function) << 12) +
                aligned;
            return *reinterpret_cast<volatile uint32_t*>(va);
        }
    }
    return legacy_read32(address, aligned);
}

void pci_write32(PciAddress address, uint8_t offset, uint32_t value) {
    const uint8_t aligned = static_cast<uint8_t>(offset & 0xFC);
    if (s_use_ecam) {
        const uint64_t bus_base = ecam_bus(address.bus);
        if (bus_base != 0) {
            const uint64_t va = bus_base +
                (static_cast<uint64_t>(address.device) << 15) +
                (static_cast<uint64_t>(address.function) << 12) +
                aligned;
            *reinterpret_cast<volatile uint32_t*>(va) = value;
            return;
        }
    }
    legacy_write32(address, aligned, value);
}

unsigned pci_device_info_count(void) {
    return s_device_count;
}

const PciDeviceInfo* pci_device_info(unsigned index) {
    if (index >= s_device_count) {
        return nullptr;
    }
    return &s_infos[index];
}

bool pci_enable_device(PciAddress address, bool io, bool mmio, bool bus_master) {
    const uint32_t id = pci_read32(address, 0);
    if ((id & 0xFFFFu) == 0xFFFFu) {
        return false;
    }
    /* 只改 Command 的低 16 位，避免把只读/写 1 清除的 Status 位写回。 */
    uint32_t command = pci_read32(address, 0x04) & 0xFFFFu;
    if (io) {
        command |= 1u;
    }
    if (mmio) {
        command |= 2u;
    }
    if (bus_master) {
        command |= 4u;
    }
    pci_write32(address, 0x04, command & 0xFFFFu);
    return true;
}

bool pci_init(void) {
    for (unsigned i = 0; i < 256; i++) {
        s_ecam_va[i] = 0;
        s_bus_scanned[i] = false;
    }
    s_device_count = 0;
    s_logged_devices = 0;
    s_total_devices = 0;
    s_have_first = false;
    s_use_ecam = false;

    const AcpiInfo& info = acpi_info();
    if (info.has_mcfg && info.ecam_base != 0 &&
        info.ecam_end_bus >= info.ecam_start_bus) {
        s_use_ecam = true;
        s_ecam_base = info.ecam_base;
        s_ecam_start_bus = info.ecam_start_bus;
        s_ecam_end_bus = info.ecam_end_bus;
        serial_write_str("[pci] transport=ECAM base=");
        serial_write_hex(s_ecam_base);
        serial_write_str(" buses=");
        serial_write_dec(s_ecam_start_bus);
        serial_write_str("-");
        serial_write_dec(s_ecam_end_bus);
        serial_write_str("\r\n");
        if (ecam_bus(0) == 0) {
            serial_puts_line("[pci] ECAM mapping failed; falling back to CF8/CFC");
            s_use_ecam = false;
        }
    } else {
        serial_puts_line("[pci] transport=CF8/CFC (no usable MCFG/ECAM)");
    }

    scan_bus(0, 0);

    serial_write_str("[pci] devices=");
    serial_write_dec(s_total_devices);
    serial_write_str("\r\n");

    if (s_total_devices == 0) {
        serial_puts_line("[pci] no devices found");
        return false;
    }
    if (s_use_ecam && s_have_first && s_first.bus == 0) {
        const uint32_t legacy_id = legacy_read32(s_first, 0);
        if (legacy_id == 0xFFFFFFFFu) {
            serial_puts_line("[pci] legacy config unavailable; ECAM-only device");
        } else if (legacy_id != s_first_id) {
            serial_write_str("[pci] ECAM/legacy mismatch at ");
            log_hex(s_first.bus, 2);
            serial_write_str(":");
            log_hex(s_first.device, 2);
            serial_write_str(".");
            log_hex(s_first.function, 1);
            serial_write_str("\r\n");
            return false;
        }
    }
    return true;
}

unsigned pci_device_count(void) {
    return s_total_devices;
}

bool pci_find_device(uint16_t vendor, uint16_t device, PciAddress* out) {
    for (unsigned i = 0; i < s_device_count; i++) {
        const uint32_t id = pci_read32(s_devices[i], 0);
        if ((id & 0xFFFFu) == vendor && (id >> 16) == device) {
            if (out != nullptr) {
                *out = s_devices[i];
            }
            return true;
        }
    }
    return false;
}

} // namespace wenkernel::arch

