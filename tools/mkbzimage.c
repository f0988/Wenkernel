/* SPDX-License-Identifier: GPL-3.0-or-later */


#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

#define SETUP_SECTS       15  /* 8192 bytes total; stub lives at 0xE00 above e820 table */
#define SETUP_SIZE        ((SETUP_SECTS + 1) * 512)   /* 2560 */
#define KERNEL_LOAD       0x100000u
#define HANDOVER_OFFSET   0x400u   /* 64-bit EFI handover entry = kernel start + 0x400 */
#define XLOADFLAGS        0x0009u  /* XLF_KERNEL_64 | XLF_EFI_HANDOVER_64 */
#define PROTOCOL_VERSION  0x020Fu

/*
 * Minimal real-mode setup stub at setup+0x200 (entered by SeaBIOS/QEMU
 * linuxboot at 0x9020:0). It switches to protected mode and jumps to the
 * 32-bit kernel entry (startup_32 at code32_start=0x100000), preserving ESI
 * (boot_params pointer). The bytes in 0x202..0x26F are header placeholders
 * and are overwritten by the header fields below.
 */
static const uint8_t setup_stub[] = {
    0xFA, 0xFC, 0x66, 0x31, 0xC0, 0x8C, 0xD8, 0x83, 0xE0, 0xE0, 0x66, 0xC1,
    0xE0, 0x04, 0x66, 0x89, 0xC3, 0x0E, 0x1F, 0x66, 0x31, 0xC0, 0x8C, 0xD8,
    0x66, 0xC1, 0xE0, 0x04, 0x66, 0x05, 0x58, 0x0C, 0x00, 0x00, 0x66, 0xA3,
    0x72, 0x0C, 0x0F, 0x01, 0x16, 0x70, 0x0C, 0x0F, 0x20, 0xC0, 0x0C, 0x01,
    0x0F, 0x22, 0xC0, 0x66, 0xEA, 0x3B, 0x0C, 0x00, 0x00, 0x08, 0x00, 0x66,
    0xB8, 0x10, 0x00, 0x8E, 0xD8, 0x8E, 0xC0, 0x8E, 0xD0, 0x8E, 0xE0, 0x8E,
    0xE8, 0xBC, 0x00, 0x00, 0x09, 0x00, 0x89, 0xDE, 0xEA, 0x00, 0x00, 0x10,
    0x00, 0x08, 0x00, 0x90, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0x00, 0x00, 0x00, 0x9A, 0xCF, 0x00, 0xFF, 0xFF, 0x00, 0x00,
    0x00, 0x92, 0xCF, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00,
};

static void put8(uint8_t *b, unsigned o, uint8_t v) {
    b[o] = v;
}

static void put16(uint8_t *b, unsigned o, uint16_t v) {
    b[o] = (uint8_t)(v & 0xFF);
    b[o + 1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *b, unsigned o, uint32_t v) {
    for (int i = 0; i < 4; i++) {
        b[o + i] = (uint8_t)((v >> (8 * i)) & 0xFF);
    }
}

static void put64(uint8_t *b, unsigned o, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        b[o + i] = (uint8_t)((v >> (8 * i)) & 0xFF);
    }
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <vmlinux.bin> <out.bzImage>\n", argv[0]);
        return 2;
    }

    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror("mkbzimage: open vmlinux.bin");
        return 1;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        perror("mkbzimage: seek");
        fclose(f);
        return 1;
    }
    long ksz = ftell(f);
    if (ksz <= 0) {
        fprintf(stderr, "mkbzimage: empty kernel image\n");
        fclose(f);
        return 1;
    }
    rewind(f);
    uint8_t *kern = malloc((size_t)ksz);
    if (!kern || fread(kern, 1, (size_t)ksz, f) != (size_t)ksz) {
        perror("mkbzimage: read kernel");
        fclose(f);
        return 1;
    }
    fclose(f);

    uint8_t *setup = calloc(1, SETUP_SIZE);
    if (!setup) {
        fprintf(stderr, "mkbzimage: out of memory\n");
        return 1;
    }

    /* Real-mode setup entry (executed by SeaBIOS/QEMU linuxboot).
     * QEMU loads setup at 0x10000 and jumps to 0x1020:0 (linear 0x10200 = setup+0x200).
     * It overwrites some header fields (e.g. 0x260-0x26B) and the e820 table (0x2D0+),
     * so the stub must avoid those ranges.
     * Layout (offsets within setup image / CS base is setup+0x200):
     *  setup+0x200 (CS:0x00): short jmp to setup+0x270 (CS:0x70)
     *  setup+0x270 (CS:0x70): near  jmp to setup+0xE00 (CS:0xC00)
     *  setup+0xE00 (CS:0xC00): 16->32 stub -> code32_start (0x100000), preserves ESI */
    put8(setup, 0x200, 0xEB);
    put8(setup, 0x201, 0x6E);  /* jmp short to 0x270 (CS:0x70) */
    /* near jmp at setup+0x270 (CS:0x70) to setup+0xE00 (CS:0xC00)
     * disp = 0xC00 - (0x70 + 3) = 0xB8D */
    put8(setup, 0x270, 0xE9);
    put8(setup, 0x271, 0x8D);
    put8(setup, 0x272, 0x0B);
    memcpy(setup + 0xE00, setup_stub, sizeof(setup_stub));

    put8 (setup, 0x1F1, SETUP_SECTS);                    /* setup_sects */
    put16(setup, 0x1F2, 0x0000);                         /* root_flags */
    put32(setup, 0x1F4, (uint32_t)((ksz + 15) / 16));    /* syssize (16B 段) */
    put16(setup, 0x1F8, 0x0000);                         /* ram_size */
    put16(setup, 0x1FA, 0xFFFF);                         /* vid_mode = normal */
    put16(setup, 0x1FC, 0x0000);                         /* root_dev */
    put16(setup, 0x1FE, 0xAA55);                         /* boot_flag */
    put32(setup, 0x202, 0x53726448u);                    /* 'HdrS' */
    put16(setup, 0x206, PROTOCOL_VERSION);               /* version 2.15 */
    put32(setup, 0x208, 0x00000000);                     /* realmode_swtch */
    put16(setup, 0x20C, 0x1000);                         /* start_sys_seg */
    put16(setup, 0x20E, 0x0000);                         /* kernel_version */
    put8 (setup, 0x210, 0x00);                           /* type_of_loader (由引导器填) */
    put8 (setup, 0x211, 0x01);                           /* loadflags = LOADED_HIGH */
    put16(setup, 0x212, 0x0000);                         /* setup_move_size */
    put32(setup, 0x214, KERNEL_LOAD);                    /* code32_start */
    put32(setup, 0x218, 0x00000000);                     /* ramdisk_image */
    put32(setup, 0x21C, 0x00000000);                     /* ramdisk_size */
    put32(setup, 0x220, 0x00000000);                     /* bootsect_kludge */
    put16(setup, 0x224, 0x0000);                         /* heap_end_ptr */
    put8 (setup, 0x226, 0x00);                           /* ext_loader_ver */
    put8 (setup, 0x227, 0x00);                           /* ext_loader_type */
    put32(setup, 0x228, 0x00000000);                     /* cmd_line_ptr */
    put32(setup, 0x22C, 0x37FFFFFFu);                    /* initrd_addr_max */
    put32(setup, 0x230, 0x00200000u);                    /* kernel_alignment = 2 MiB */
    put8 (setup, 0x234, 0x00);                           /* relocatable_kernel = 0 */
    put8 (setup, 0x235, 0x00);                           /* min_alignment */
    put16(setup, 0x236, XLOADFLAGS);                     /* xloadflags */
    put32(setup, 0x238, 0x00001000);                     /* cmdline_size */
    put32(setup, 0x23C, 0x00000000);                     /* hardware_subarch */
    put64(setup, 0x240, 0x0000000000000000ull);          /* hardware_subarch_data */
    put32(setup, 0x248, 0x00000000);                     /* payload_offset */
    put32(setup, 0x24C, 0x00000000);                     /* payload_length */
    put64(setup, 0x250, 0x0000000000000000ull);          /* setup_data */
    put64(setup, 0x258, (uint64_t)KERNEL_LOAD);          /* pref_address */
    /* init_size 必须 >= 受保护模式部分大小，并覆盖 .bss；留 4 MiB 余量 */
    uint32_t init = ((uint32_t)ksz + 0x400000u + 0x1FFFFFu) & ~0x1FFFFFu;
    put32(setup, 0x260, init);                           /* init_size */
    put32(setup, 0x264, HANDOVER_OFFSET);                /* handover_offset */
    put32(setup, 0x268, 0x00000000);                     /* kernel_info_offset */

    FILE *o = fopen(argv[2], "wb");
    if (!o) {
        perror("mkbzimage: open output");
        return 1;
    }
    if (fwrite(setup, 1, SETUP_SIZE, o) != SETUP_SIZE ||
        fwrite(kern, 1, (size_t)ksz, o) != (size_t)ksz) {
        perror("mkbzimage: write");
        fclose(o);
        return 1;
    }
    fclose(o);

    fprintf(stderr,
            "[mkbzimage] setup=%u sect, kernel=%ld B, init_size=0x%x, "
            "handover_offset=0x%x -> %s\n",
            SETUP_SECTS, ksz, init, HANDOVER_OFFSET, argv[2]);
    return 0;
}
