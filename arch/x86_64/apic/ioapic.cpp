/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/apic/ioapic.h"
#include "arch/x86_64/acpi/acpi.h"
#include "arch/x86_64/apic/lapic.h"
#include "arch/x86_64/mm/pagetable.h"
#include "config/serial.h"

namespace wenkernel::arch {

namespace {

constexpr uint32_t REG_ID      = 0x00;
constexpr uint32_t REG_VERSION = 0x01;
constexpr uint32_t REG_REDTBL  = 0x10;
constexpr uint32_t REG_EOI     = 0x40;

constexpr uint32_t REDIR_MASK       = 1u << 16;
constexpr uint32_t REDIR_LEVEL      = 1u << 15;
constexpr uint32_t REDIR_ACTIVE_LOW = 1u << 13;

volatile uint32_t* s_regs = nullptr;
uint8_t s_id = 0;
uint32_t s_version = 0;
uint32_t s_gsi_base = 0;
unsigned s_gsi_count = 0;

inline uint32_t reg_read(uint32_t reg) {
    s_regs[0] = reg; /* IOREGSEL */
    return s_regs[4]; /* IOWIN: 0x10 / 4 */
}

inline void reg_write(uint32_t reg, uint32_t value) {
    s_regs[0] = reg;
    s_regs[4] = value;
}

inline uint32_t redir_low(unsigned gsi) {
    return reg_read(REG_REDTBL + gsi * 2);
}

inline void redir_write(unsigned gsi, uint32_t low, uint32_t high) {
    reg_write(REG_REDTBL + gsi * 2, low);
    reg_write(REG_REDTBL + gsi * 2 + 1, high);
}

void log_hex(uint32_t value) {
    static const char kHex[] = "0123456789abcdef";
    char out[11];
    out[0] = '0';
    out[1] = 'x';
    for (unsigned i = 0; i < 8; i++) {
        out[2 + i] = kHex[(value >> ((7 - i) * 4)) & 0xF];
    }
    out[10] = '\0';
    serial_write_str(out);
}

} // namespace

bool ioapic_init() {
    s_regs = nullptr;
    s_id = 0;
    s_version = 0;
    s_gsi_base = 0;
    s_gsi_count = 0;

    const AcpiInfo& info = acpi_info();
    if (!info.has_madt || info.ioapic_detail_count == 0) {
        serial_puts_line("[irq] IOAPIC: no usable MADT I/O APIC; PIC fallback");
        return false;
    }
    if (!lapic_available()) {
        serial_puts_line("[irq] IOAPIC: Local APIC unavailable; PIC fallback");
        return false;
    }

    const AcpiIoApic& io = info.ioapics[0];
    if (io.gsi_base != 0) {
        serial_write_str("[irq] IOAPIC: unsupported GSI base ");
        serial_write_dec(io.gsi_base);
        serial_puts_line("; PIC fallback");
        return false;
    }

    const uint64_t va = mmio_map(io.address, 0x1000);
    if (va == 0) {
        serial_puts_line("[irq] IOAPIC: MMIO mapping failed; PIC fallback");
        return false;
    }
    s_regs = reinterpret_cast<volatile uint32_t*>(va);
    s_id = static_cast<uint8_t>(reg_read(REG_ID) >> 24);
    s_version = reg_read(REG_VERSION);
    s_gsi_base = io.gsi_base;

    const unsigned max_redir = (s_version >> 16) & 0xFFu;
    s_gsi_count = max_redir + 1;
    if (s_gsi_count > IOAPIC_MAX_GSI) {
        s_gsi_count = IOAPIC_MAX_GSI;
    }

    /* 上电默认全部屏蔽；IRQ 核心按需解除单条线路。 */
    for (unsigned gsi = 0; gsi < s_gsi_count; gsi++) {
        redir_write(gsi, REDIR_MASK, 0);
    }

    serial_write_str("[irq] IOAPIC id=");
    serial_write_dec(s_id);
    serial_write_str(" version=");
    log_hex(s_version);
    serial_write_str(" gsis=");
    serial_write_dec(s_gsi_count);
    serial_write_str("\r\n");
    return true;
}

bool ioapic_available() {
    return s_regs != nullptr && s_gsi_count != 0;
}

uint8_t ioapic_id() {
    return s_id;
}

uint32_t ioapic_version() {
    return s_version;
}

uint32_t ioapic_gsi_base() {
    return s_gsi_base;
}

unsigned ioapic_gsi_count() {
    return s_gsi_count;
}

bool ioapic_program(uint32_t gsi, uint8_t vector, bool level,
                    bool active_low, bool masked) {
    if (!ioapic_available() || gsi >= s_gsi_count) {
        return false;
    }
    const unsigned index = static_cast<unsigned>(gsi - s_gsi_base);
    if (index >= s_gsi_count) {
        return false;
    }

    uint32_t low = static_cast<uint32_t>(vector);
    if (level) {
        low |= REDIR_LEVEL;
    }
    if (active_low) {
        low |= REDIR_ACTIVE_LOW;
    }
    if (masked) {
        low |= REDIR_MASK;
    }
    const uint32_t high = (lapic_id() & 0xFFu) << 24;
    redir_write(index, low, high);
    __asm__ volatile("mfence" ::: "memory");
    return true;
}

bool ioapic_mask(uint32_t gsi, bool masked) {
    if (!ioapic_available() || gsi >= s_gsi_count) {
        return false;
    }
    const unsigned index = static_cast<unsigned>(gsi - s_gsi_base);
    uint32_t low = redir_low(index);
    if (masked) {
        low |= REDIR_MASK;
    } else {
        low &= ~REDIR_MASK;
    }
    redir_write(index, low, reg_read(REG_REDTBL + index * 2 + 1));
    __asm__ volatile("mfence" ::: "memory");
    return true;
}

bool ioapic_is_level(uint32_t gsi) {
    if (!ioapic_available() || gsi >= s_gsi_count) {
        return false;
    }
    return (redir_low(static_cast<unsigned>(gsi - s_gsi_base)) & REDIR_LEVEL) != 0;
}

void ioapic_eoi(uint32_t gsi) {
    if (!ioapic_available() || gsi >= s_gsi_count) {
        return;
    }
    s_regs[REG_EOI / 4] = 0;
    __asm__ volatile("mfence" ::: "memory");
}

} // namespace wenkernel::arch

