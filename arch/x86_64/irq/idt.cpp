/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/irq/idt.h"
#include <stdint.h>

namespace wenkernel::arch {
namespace {

struct __attribute__((packed)) IdtEntry {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  type_attr;
    uint16_t offset_mid;
    uint32_t offset_high;
    uint32_t zero;
};

struct __attribute__((packed)) IdtPointer {
    uint16_t limit;
    uint64_t base;
};

alignas(16) IdtEntry g_idt[256];

void set_gate(int vec, void (*handler)(), uint8_t ist) {
    uint64_t addr = (uint64_t)handler;
    g_idt[vec].offset_low  = (uint16_t)(addr & 0xFFFF);
    g_idt[vec].selector    = 0x08;
    g_idt[vec].ist         = (uint8_t)(ist & 0x7);
    g_idt[vec].type_attr   = 0x8E; /* present, DPL0, 64 位中断门 */
    g_idt[vec].offset_mid  = (uint16_t)((addr >> 16) & 0xFFFF);
    g_idt[vec].offset_high = (uint32_t)((addr >> 32) & 0xFFFFFFFF);
    g_idt[vec].zero        = 0;
}

} // namespace
} // namespace wenkernel::arch

extern "C" {
void isr0(void);  void isr1(void);  void isr2(void);  void isr3(void);
void isr4(void);  void isr5(void);  void isr6(void);  void isr7(void);
void isr8(void);  void isr9(void);  void isr10(void); void isr11(void);
void isr12(void); void isr13(void); void isr14(void); void isr15(void);
void isr16(void); void isr17(void); void isr18(void); void isr19(void);
void isr20(void); void isr21(void); void isr22(void); void isr23(void);
void isr24(void); void isr25(void); void isr26(void); void isr27(void);
void isr28(void); void isr29(void); void isr30(void); void isr31(void);
void isr32(void); void isr33(void); void isr34(void); void isr35(void);
void isr36(void); void isr37(void); void isr38(void); void isr39(void);
void isr40(void); void isr41(void); void isr42(void); void isr43(void);
void isr44(void); void isr45(void); void isr46(void); void isr47(void);
void isr48(void); void isr49(void); void isr50(void); void isr51(void);
void isr52(void); void isr53(void); void isr54(void); void isr55(void);
void isr64(void);
void isr65(void); /* M11.1：LAPIC resched IPI（0x41） */
void isr_default(void);
/* M9.14：isr.asm 里按向量 0x50+i 生成的 175 个 MSI 桩。 */
extern void (*const msi_isr_table[175])(void);
}

namespace wenkernel::arch {

void idt_init() {
    for (int i = 0; i < 256; ++i) {
        set_gate(i, isr_default, 0);
    }

    void (*handlers[32])(void) = {
        isr0, isr1, isr2, isr3, isr4, isr5, isr6, isr7,
        isr8, isr9, isr10, isr11, isr12, isr13, isr14, isr15,
        isr16, isr17, isr18, isr19, isr20, isr21, isr22, isr23,
        isr24, isr25, isr26, isr27, isr28, isr29, isr30, isr31,
    };
    for (int v = 0; v < 32; ++v) {
        uint8_t ist = (v == 8) ? 1 : 0; /* #DF -> IST1 */
        set_gate(v, handlers[v], ist);
    }

    /* 硬件 IRQ：0x20..0x2F 对应 IRQ0..IRQ15（PIC 重映射后） */
    void (*irq_handlers[16])(void) = {
        isr32, isr33, isr34, isr35, isr36, isr37, isr38, isr39,
        isr40, isr41, isr42, isr43, isr44, isr45, isr46, isr47,
    };
    for (int i = 0; i < 16; ++i) {
        set_gate(32 + i, irq_handlers[i], 0);
    }

    /* M9.2：I/O APIC GSI 16..23 对应的 0x30..0x37。 */
    void (*irq_handlers_high[8])(void) = {
        isr48, isr49, isr50, isr51, isr52, isr53, isr54, isr55,
    };
    for (int i = 0; i < 8; ++i) {
        set_gate(48 + i, irq_handlers_high[i], 0);
    }

    /* 本地 APIC 定时器向量 0x40 */
    set_gate(0x40, isr64, 0);
    /* M11.1：跨 CPU resched IPI 向量 0x41 */
    set_gate(0x41, isr65, 0);

    /* M9.14：MSI/MSI-X 向量池 0x50..0xFE（表在 isr.asm .data）。 */
    for (unsigned i = 0; i < 175; ++i) {
        set_gate(0x50 + i, msi_isr_table[i], 0);
    }

    idt_load();
}

void idt_load() {
    IdtPointer ptr;
    ptr.limit = (uint16_t)(sizeof(g_idt) - 1);
    ptr.base = (uint64_t)g_idt;
    __asm__ volatile("lidt %0" :: "m"(ptr) : "memory");
}

} // namespace wenkernel::arch

