/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/irq/pic.h"
#include "kernel/lib/io.h"

namespace wenkernel::arch {
namespace {

constexpr uint16_t PIC1_CMD  = 0x20;
constexpr uint16_t PIC1_DATA = 0x21;
constexpr uint16_t PIC2_CMD  = 0xA0;
constexpr uint16_t PIC2_DATA = 0xA1;
constexpr uint8_t  PIC_EOI   = 0x20;

uint8_t s_mask1 = 0xFF;
uint8_t s_mask2 = 0xFF;

void write_masks() {
    io_outb(PIC1_DATA, s_mask1);
    io_outb(PIC2_DATA, s_mask2);
}

void set_mask(uint8_t irq, bool masked) {
    if (irq < 8) {
        if (masked) s_mask1 |= (uint8_t)(1u << irq);
        else        s_mask1 &= (uint8_t)~(1u << irq);
    } else {
        uint8_t bit = (uint8_t)(irq - 8);
        if (masked) s_mask2 |= (uint8_t)(1u << bit);
        else        s_mask2 &= (uint8_t)~(1u << bit);
    }
    write_masks();
}

} // namespace

void pic_init() {
    /* ICW1：开始初始化，需要 ICW4 */
    io_outb(PIC1_CMD, 0x11); io_wait();
    io_outb(PIC2_CMD, 0x11); io_wait();

    /* ICW2：中断向量偏移 */
    io_outb(PIC1_DATA, 0x20); io_wait();
    io_outb(PIC2_DATA, 0x28); io_wait();

    /* ICW3：级联配置（主片 IRQ2 接从片） */
    io_outb(PIC1_DATA, 0x04); io_wait();
    io_outb(PIC2_DATA, 0x02); io_wait();

    /* ICW4：8086/88 模式 */
    io_outb(PIC1_DATA, 0x01); io_wait();
    io_outb(PIC2_DATA, 0x01); io_wait();

    /* 屏蔽全部中断 */
    s_mask1 = 0xFF;
    s_mask2 = 0xFF;
    write_masks();
}

void pic_mask(uint8_t irq) {
    set_mask(irq, true);
}

void pic_unmask(uint8_t irq) {
    set_mask(irq, false);
    if (irq >= 8) {
        /* 从片中断需经主片 IRQ2 级联 */
        set_mask(2, false);
    }
}

void pic_eoi(uint8_t irq) {
    if (irq >= 8) {
        io_outb(PIC2_CMD, PIC_EOI);
    }
    io_outb(PIC1_CMD, PIC_EOI);
}

bool pic_is_spurious(uint8_t irq) {
    if (irq == 7) {
        return (io_inb(PIC1_CMD) & 0x80) == 0;
    }
    if (irq == 15) {
        return (io_inb(PIC2_CMD) & 0x80) == 0;
    }
    return false;
}

} // namespace wenkernel::arch

