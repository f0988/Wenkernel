/* SPDX-License-Identifier: GPL-3.0-or-later */
/* WenKernel user program linker script (M7)
 * Single user address space, base at PML4 slot 2 (1 TiB), avoiding kernel identity/direct maps. */
ENTRY(_start)

SECTIONS
{
    . = 0x0000010000000000;

    .text : {
        *(.text.start)
        *(.text .text.*)
    }
    . = ALIGN(16);

    /* WenKernel native ELF identifier note (PT_NOTE, name="WenKernel", type=1).
     * Must be collected before /DISCARD, else .note.* wildcard drops it. */
    .note.wenkernel : {
        *(.note.wenkernel)
    }
    . = ALIGN(4);

    .rodata : {
        *(.rodata .rodata.*)
    }
    . = ALIGN(16);

    .tdata : {
        *(.tdata .tdata.*)
    }

    .tbss : {
        *(.tbss .tbss.*)
    }
    . = ALIGN(16);

    .data : {
        *(.data .data.*)
    }
    . = ALIGN(16);

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    }

    . = ALIGN(16);
    _end = .;

    /DISCARD/ : {
        *(.comment)
        *(.note .note.*)
        *(.eh_frame .eh_frame.*)
    }
}
