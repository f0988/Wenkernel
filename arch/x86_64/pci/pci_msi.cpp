/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/pci/pci_msi.h"

#include <stdint.h>

#include "arch/x86_64/apic/lapic.h"
#include "arch/x86_64/irq/irq.h"
#include "arch/x86_64/mm/pagetable.h"

namespace wenkernel::arch {

namespace {

constexpr uint8_t kCapIdMsi = 0x05;
constexpr uint8_t kCapIdMsix = 0x11;

constexpr uint8_t kRegCommand = 0x04;
constexpr uint8_t kRegStatus = 0x06;
constexpr uint8_t kRegCapPtr = 0x34;
constexpr uint8_t kRegBar0 = 0x10;

constexpr uint32_t kCmdMemorySpace = 1u << 1;
constexpr uint32_t kCmdBusMaster = 1u << 2;
constexpr uint32_t kCmdInterruptDisable = 1u << 10;

constexpr uint16_t kStatusCapList = 1u << 4;

constexpr uint16_t kMsiCtrlEnable = 1u << 0;
constexpr uint16_t kMsiCtrl64Capable = 1u << 7;

constexpr uint16_t kMsixCtrlTableSizeMask = 0x7FFu;
constexpr uint16_t kMsixCtrlFunctionMask = 1u << 14;
constexpr uint16_t kMsixCtrlEnable = 1u << 15;

constexpr uint32_t kMsiAddressBase = 0xFEE00000u;

uint16_t pci_read16(PciAddress address, uint8_t offset) {
    const uint32_t dword = pci_read32(address, (uint8_t)(offset & 0xFCu));
    return (uint16_t)(dword >> ((offset & 2u) * 8u));
}

void pci_write16(PciAddress address, uint8_t offset, uint16_t value) {
    const uint8_t base = (uint8_t)(offset & 0xFCu);
    const unsigned shift = (offset & 2u) * 8u;
    const uint32_t dword = pci_read32(address, base);
    const uint32_t mask = ~(0xFFFFu << shift);
    pci_write32(address, base,
                (dword & mask) | ((uint32_t)value << shift));
}

void clear_state(PciMsiState* out) {
    out->mode = PciIrqMode::None;
    out->vector = -1;
    out->count = 0;
    for (unsigned i = 0; i < kPciMsixMaxVectors; ++i) {
        out->vectors[i] = -1;
    }
    out->cap_off = 0;
    out->msix_bir = 0;
    out->msix_table_off = 0;
    out->table_virt = 0;
    out->gsi = 0;
}

void set_command_irq_bits(PciAddress address, bool disable_intx) {
    uint32_t cmd = pci_read32(address, kRegCommand);
    cmd |= kCmdMemorySpace | kCmdBusMaster;
    if (disable_intx) {
        cmd |= kCmdInterruptDisable;
    } else {
        cmd &= ~kCmdInterruptDisable;
    }
    pci_write32(address, kRegCommand, cmd);
}

} /* namespace */

int pci_find_cap(PciAddress address, uint8_t cap_id) {
    if ((pci_read16(address, kRegStatus) & kStatusCapList) == 0) {
        return -1;
    }
    uint8_t ptr = (uint8_t)(pci_read32(address, kRegCapPtr) & 0xFCu);
    /* 能力链表在配置空间 0x40..0xFF 内，环路保护用迭代上限 + 前进检查。 */
    for (int guard = 0; guard < 48 && ptr >= 0x40; ++guard) {
        const uint32_t entry = pci_read32(address, ptr);
        if ((entry & 0xFFu) == cap_id) {
            return (int)ptr;
        }
        const uint8_t next = (uint8_t)((entry >> 8) & 0xFCu);
        if (next == ptr || next < 0x40) {
            break;
        }
        ptr = next;
    }
    return -1;
}

uint32_t pci_msi_message_address() {
    return kMsiAddressBase | ((uint32_t)lapic_id() << 12);
}

int pci_msi_enable(PciAddress address, MsiHandler handler, void* ctx,
                   const char* name, PciMsiState* out) {
    if (out == nullptr || handler == nullptr) {
        return -1;
    }
    clear_state(out);

    const int cap = pci_find_cap(address, kCapIdMsi);
    if (cap < 0) {
        return -1;
    }
    const int vector = msi_request(handler, ctx, name);
    if (vector < 0) {
        return -1;
    }

    const uint16_t ctrl = pci_read16(address, (uint8_t)(cap + 2));
    /* 先关使能并清零 Multiple Message Enable，再编程地址/数据。 */
    pci_write16(address, (uint8_t)(cap + 2),
                (uint16_t)(ctrl & ~(kMsiCtrlEnable | 0x0Eu)));
    pci_write32(address, (uint8_t)(cap + 4), pci_msi_message_address());
    if ((ctrl & kMsiCtrl64Capable) != 0) {
        pci_write32(address, (uint8_t)(cap + 8), 0u);
        pci_write32(address, (uint8_t)(cap + 0xC), (uint32_t)vector);
    } else {
        pci_write32(address, (uint8_t)(cap + 8), (uint32_t)vector);
    }
    /* 单消息（MME=0）、固定投递、边沿、物理目标；最后置 Enable。 */
    pci_write16(address, (uint8_t)(cap + 2),
                (uint16_t)((ctrl & ~0x0Eu) | kMsiCtrlEnable));
    set_command_irq_bits(address, true);

    out->mode = PciIrqMode::Msi;
    out->vector = vector;
    out->count = 1;
    out->cap_off = (uint8_t)cap;
    return vector;
}

int pci_msix_enable(PciAddress address, const PciDeviceInfo* info,
                    unsigned wanted, MsiHandler handler, void* ctx,
                    const char* name, PciMsiState* out) {
    if (out == nullptr || handler == nullptr || wanted == 0) {
        return -1;
    }
    clear_state(out);

    const int cap = pci_find_cap(address, kCapIdMsix);
    if (cap < 0) {
        return -1;
    }
    const uint16_t ctrl = pci_read16(address, (uint8_t)(cap + 2));
    const unsigned table_size = (unsigned)(ctrl & kMsixCtrlTableSizeMask) + 1u;

    const uint32_t table_dw = pci_read32(address, (uint8_t)(cap + 4));
    const unsigned bir = table_dw & 7u;
    const uint32_t table_off = table_dw & 0xFFFFFFF8u;
    if (bir >= 6u) {
        return -1;
    }

    /* MSI-X 的 Table BIR 是 PCI BAR 编号（0..5），而 PciDeviceInfo::bars[]
     * 是「只收非空 BAR」的压缩表（下标是 bar_count 而不是 BAR 号），
     * 不能用 bars[bir] 取；直接读配置空间的 BAR（含 64 位 BAR）。 */
    (void)info;
    uint64_t bar_phys = 0;
    {
        const uint32_t b0 =
            pci_read32(address, (uint8_t)(kRegBar0 + bir * 4u));
        if ((b0 & 1u) != 0) {
            return -1; /* IO BAR：MSI-X 表只认内存空间 */
        }
        if ((b0 & 6u) == 4u) {
            const uint32_t b1 =
                pci_read32(address, (uint8_t)(kRegBar0 + bir * 4u + 4u));
            bar_phys = (uint64_t)(b0 & 0xFFFFFFF0u) | ((uint64_t)b1 << 32);
        } else {
            bar_phys = b0 & 0xFFFFFFF0u;
        }
    }
    if (bar_phys == 0) {
        return -1;
    }

    unsigned n = wanted;
    if (n > table_size) {
        n = table_size;
    }
    if (n > kPciMsixMaxVectors) {
        n = kPciMsixMaxVectors;
    }

    /* 表可能不在页边界上：按页对齐映射，再补页内偏移。 */
    const uint64_t table_phys = bar_phys + table_off;
    const uint64_t page = table_phys & ~0xFFFull;
    const uint64_t in_page = table_phys - page;
    const uint64_t span =
        (in_page + (uint64_t)n * 16u + 0xFFFull) & ~0xFFFull;
    const uint64_t vbase = mmio_map(page, span);
    if (vbase == 0) {
        return -1;
    }
    volatile uint32_t* table =
        reinterpret_cast<volatile uint32_t*>(vbase + in_page);

    /* 编程期间：关 Enable、置 Function Mask，避免半程投递。 */
    pci_write16(address, (uint8_t)(cap + 2),
                (uint16_t)((ctrl & ~kMsixCtrlEnable) | kMsixCtrlFunctionMask));

    const uint32_t msg_addr = pci_msi_message_address();
    unsigned enabled = 0;
    for (unsigned i = 0; i < n; ++i) {
        const int vector = msi_request(handler, ctx, name);
        if (vector < 0) {
            break;
        }
        volatile uint32_t* entry = table + i * 4u;
        entry[3] = 1u; /* mask */
        entry[0] = msg_addr;
        entry[1] = 0u;
        entry[2] = (uint32_t)vector;
        entry[3] = 0u; /* unmask */
        out->vectors[i] = vector;
        ++enabled;
    }
    if (enabled == 0) {
        pci_write16(address, (uint8_t)(cap + 2),
                    (uint16_t)(ctrl & ~kMsixCtrlFunctionMask));
        return -1;
    }

    /* 开 MSI-X、清 Function Mask，并关 INTx。 */
    pci_write16(address, (uint8_t)(cap + 2),
                (uint16_t)((ctrl & ~kMsixCtrlFunctionMask) | kMsixCtrlEnable));
    set_command_irq_bits(address, true);

    out->mode = PciIrqMode::MsiX;
    out->count = enabled;
    out->vector = out->vectors[0];
    out->cap_off = (uint8_t)cap;
    out->msix_bir = (uint8_t)bir;
    out->msix_table_off = table_off;
    out->table_virt = vbase + in_page;
    return (int)enabled;
}

int pci_intx_enable(PciAddress address, const PciDeviceInfo* info,
                    IrqHandler handler, void* ctx, const char* name,
                    PciMsiState* out) {
    if (out == nullptr || handler == nullptr || info == nullptr) {
        return -1;
    }
    clear_state(out);
    if (info->irq_pin == 0) {
        return -1; /* 设备不接 INTx */
    }
    /* QEMU/固件把 INTx 路由后的 GSI 写在 Interrupt Line；PCI 传统
     * INTx 是电平、低有效。irq_line 为 0/2/越界时无法使用。 */
    const unsigned gsi = info->irq_line;
    if (gsi == 0 || gsi == 2 || gsi >= IRQ_MAX_GSI) {
        return -1;
    }
    if (!irq_request(gsi, IRQ_FLAG_LEVEL | IRQ_FLAG_ACTIVE_LOW, handler, ctx,
                     name)) {
        return -1;
    }
    if (!irq_enable(gsi)) {
        (void)irq_free(gsi);
        return -1;
    }
    set_command_irq_bits(address, false);

    out->mode = PciIrqMode::Intx;
    out->gsi = gsi;
    return (int)gsi;
}

void pci_irq_disable(PciAddress address, PciMsiState* state) {
    if (state == nullptr || state->mode == PciIrqMode::None) {
        return;
    }
    if (state->mode == PciIrqMode::MsiX && state->cap_off != 0) {
        const uint16_t ctrl =
            pci_read16(address, (uint8_t)(state->cap_off + 2));
        pci_write16(address, (uint8_t)(state->cap_off + 2),
                    (uint16_t)(ctrl & ~kMsixCtrlEnable));
        if (state->table_virt != 0) {
            volatile uint32_t* table =
                reinterpret_cast<volatile uint32_t*>(state->table_virt);
            for (unsigned i = 0; i < state->count; ++i) {
                table[i * 4u + 3u] = 1u; /* mask */
            }
        }
        for (unsigned i = 0; i < kPciMsixMaxVectors; ++i) {
            if (state->vectors[i] >= 0) {
                (void)msi_free((unsigned)state->vectors[i]);
                state->vectors[i] = -1;
            }
        }
    } else if (state->mode == PciIrqMode::Msi && state->cap_off != 0) {
        const uint16_t ctrl =
            pci_read16(address, (uint8_t)(state->cap_off + 2));
        pci_write16(address, (uint8_t)(state->cap_off + 2),
                    (uint16_t)(ctrl & ~kMsiCtrlEnable));
        if (state->vector >= 0) {
            (void)msi_free((unsigned)state->vector);
            state->vector = -1;
        }
    } else if (state->mode == PciIrqMode::Intx && state->gsi != 0) {
        (void)irq_disable(state->gsi);
        (void)irq_free(state->gsi);
    }
    set_command_irq_bits(address, false);

    state->mode = PciIrqMode::None;
    state->count = 0;
    state->gsi = 0;
}

unsigned pci_msi_capable_count() {
    unsigned n = 0;
    const unsigned count = pci_device_info_count();
    for (unsigned i = 0; i < count; ++i) {
        const PciDeviceInfo* info = pci_device_info(i);
        if (info == nullptr) {
            continue;
        }
        if (pci_find_cap(info->address, kCapIdMsi) >= 0) {
            ++n;
        }
    }
    return n;
}

unsigned pci_msix_capable_count() {
    unsigned n = 0;
    const unsigned count = pci_device_info_count();
    for (unsigned i = 0; i < count; ++i) {
        const PciDeviceInfo* info = pci_device_info(i);
        if (info == nullptr) {
            continue;
        }
        if (pci_find_cap(info->address, kCapIdMsix) >= 0) {
            ++n;
        }
    }
    return n;
}

} /* namespace wenkernel::arch */

