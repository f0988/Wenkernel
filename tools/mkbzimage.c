/* SPDX-License-Identifier: GPL-3.0-or-later */


#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#define SETUP_SECTS       4
#define SETUP_SIZE        ((SETUP_SECTS + 1) * 512)   /* 2560 */
#define KERNEL_LOAD       0x100000u
#define HANDOVER_OFFSET   0x200u   /* 64 位 EFI handover 入口 = 镜像起始 + 0x400 */
#define XLOADFLAGS        0x0009u  /* XLF_KERNEL_64 | XLF_EFI_HANDOVER_64 */
#define PROTOCOL_VERSION  0x020Fu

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

    /* 引导扇区跳转（不会被 GRUB 执行，仅占位） */
    put8(setup, 0x200, 0xEB);
    put8(setup, 0x201, 0x4E);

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
