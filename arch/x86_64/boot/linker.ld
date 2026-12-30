/* SPDX-License-Identifier: GPL-3.0-or-later */
OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(startup_32)

SECTIONS
{
    . = 0x100000;
    kernel_start = .;

    /* 引导入口必须位于镜像最前：startup_32@0x100000, startup_64@0x100200,
       EFI handover entry@0x100400（由 boot.asm 内的 times 填充保证偏移）。 */
    .head : {
        KEEP(*(.head))
    }

    .text : ALIGN(16) {
        *(.text .text.*)
    }

    .rodata : ALIGN(16) {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(16) {
        *(.data .data.*)
    }

    .bss : ALIGN(16) {
        __bss_start = .;
        *(COMMON)
        *(.bss .bss.*)
        __bss_end = .;
    }

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame.*)
    }

    kernel_end = .;
}
