/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/irq/pit.h"
#include "kernel/lib/io.h"

namespace wenkernel::arch {
namespace {

constexpr uint16_t PIT_CHANNEL0 = 0x40;
constexpr uint16_t PIT_COMMAND  = 0x43;

} // namespace

void pit_init(uint32_t hz) {
    if (hz == 0) {
        hz = 100;
    }

    uint32_t divisor = PIT_BASE_FREQUENCY / hz;
    if (divisor == 0) {
        divisor = 1;
    }
    if (divisor > 0xFFFF) {
        divisor = 0xFFFF;
    }

    /* 通道 0，先低后高字节，模式 3（方波），二进制计数 */
    io_outb(PIT_COMMAND, 0x36);
    io_outb(PIT_CHANNEL0, (uint8_t)(divisor & 0xFF));
    io_outb(PIT_CHANNEL0, (uint8_t)((divisor >> 8) & 0xFF));
}

void pit_wait_ms(uint32_t ms) {
    constexpr uint16_t PORT_CH2   = 0x42;
    constexpr uint16_t PORT_SPKR  = 0x61;

    uint32_t count = (PIT_BASE_FREQUENCY * ms) / 1000;
    if (count == 0) {
        count = 1;
    }
    if (count > 0xFFFF) {
        count = 0xFFFF;
    }

    uint8_t p61 = io_inb(PORT_SPKR);
    /* 门控拉低、关闭喇叭；通道 2、模式 0（单次）、二进制 */
    io_outb(PORT_SPKR, (uint8_t)((p61 & 0xFC) | 0x00));
    io_outb(PIT_COMMAND, 0xB0);
    io_outb(PORT_CH2, (uint8_t)(count & 0xFF));
    io_outb(PORT_CH2, (uint8_t)((count >> 8) & 0xFF));
    /* 门控拉高以启动计数 */
    io_outb(PORT_SPKR, (uint8_t)((p61 & 0xFC) | 0x01));

    /* 等待通道 2 输出变高（计数结束） */
    while ((io_inb(PORT_SPKR) & 0x20) == 0) {
    }
}

} // namespace wenkernel::arch

