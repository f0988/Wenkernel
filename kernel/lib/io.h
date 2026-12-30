/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_LIB_IO_H
#define WENKERNEL_KERNEL_LIB_IO_H

/* x86 端口 I/O 原语（内联汇编） */

static inline void io_outb(unsigned short port, unsigned char value) {
    __asm__ volatile("outb %0, %1" : : "a"(value), "Nd"(port));
}

static inline unsigned char io_inb(unsigned short port) {
    unsigned char value;
    __asm__ volatile("inb %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static inline void io_outw(unsigned short port, unsigned short value) {
    __asm__ volatile("outw %0, %1" : : "a"(value), "Nd"(port));
}

static inline unsigned short io_inw(unsigned short port) {
    unsigned short value;
    __asm__ volatile("inw %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static inline void io_outl(unsigned short port, unsigned int value) {
    __asm__ volatile("outl %0, %1" : : "a"(value), "Nd"(port));
}

static inline unsigned int io_inl(unsigned short port) {
    unsigned int value;
    __asm__ volatile("inl %1, %0" : "=a"(value) : "Nd"(port));
    return value;
}

static inline void io_wait(void) {
    __asm__ volatile("outb %%al, $0x80" : : "a"(0));
}

/* M9.8：端口串读/串写（IDE 数据端口按 16 位字批量传输）。 */
static inline void io_insw(unsigned short port, unsigned short* buffer, unsigned words) {
    __asm__ volatile("rep insw"
                     : "+D"(buffer), "+c"(words)
                     : "d"(port)
                     : "memory");
}

static inline void io_outsw(unsigned short port, const unsigned short* buffer, unsigned words) {
    __asm__ volatile("rep outsw"
                     : "+S"(buffer), "+c"(words)
                     : "d"(port)
                     : "memory");
}

#endif /* WENKERNEL_KERNEL_LIB_IO_H */
