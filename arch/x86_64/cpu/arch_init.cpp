/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "config/serial.h"
#include "arch/x86_64/cpu/version.h"

extern "C" void arch_init(void) {
    serial_write_str("[arch] ");
    serial_puts_line(wenkernel::arch::version_str());
}

