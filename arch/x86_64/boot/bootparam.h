/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_BOOT_BOOTPARAM_H
#define WENKERNEL_ARCH_X86_64_BOOT_BOOTPARAM_H

/* Linux x86 boot_params（zero page）子集。
 * 依据 Documentation/x86/boot.rst：setup_header 位于 boot_params 偏移 0x1F1。
 * 仅覆盖 WenKernel 早期阶段需要读取的字段。 */

struct setup_header {
    unsigned char      setup_sects;        /* 0x1F1 */
    unsigned short     root_flags;         /* 0x1F2 */
    unsigned int       syssize;            /* 0x1F4 */
    unsigned short     ram_size;           /* 0x1F8 */
    unsigned short     vid_mode;           /* 0x1FA */
    unsigned short     root_dev;           /* 0x1FC */
    unsigned short     boot_flag;          /* 0x1FE */
    unsigned short     jump;               /* 0x200 */
    unsigned int       header;             /* 0x202 = 'HdrS' */
    unsigned short     version;            /* 0x206 */
    unsigned int       realmode_swtch;     /* 0x208 */
    unsigned short     start_sys_seg;      /* 0x20C */
    unsigned short     kernel_version;     /* 0x20E */
    unsigned char      type_of_loader;     /* 0x210 */
    unsigned char      loadflags;          /* 0x211 */
    unsigned short     setup_move_size;    /* 0x212 */
    unsigned int       code32_start;       /* 0x214 */
    unsigned int       ramdisk_image;      /* 0x218 */
    unsigned int       ramdisk_size;       /* 0x21C */
    unsigned int       bootsect_kludge;    /* 0x220 */
    unsigned short     heap_end_ptr;       /* 0x224 */
    unsigned char      ext_loader_ver;     /* 0x226 */
    unsigned char      ext_loader_type;    /* 0x227 */
    unsigned int       cmd_line_ptr;       /* 0x228 */
    unsigned int       initrd_addr_max;    /* 0x22C */
    unsigned int       kernel_alignment;   /* 0x230 */
    unsigned char      relocatable_kernel; /* 0x234 */
    unsigned char      min_alignment;      /* 0x235 */
    unsigned short     xloadflags;         /* 0x236 */
    unsigned int       cmdline_size;       /* 0x238 */
    unsigned int       hardware_subarch;   /* 0x23C */
    unsigned long long hardware_subarch_data; /* 0x240 */
    unsigned int       payload_offset;     /* 0x248 */
    unsigned int       payload_length;     /* 0x24C */
    unsigned long long setup_data;         /* 0x250 */
    unsigned long long pref_address;       /* 0x258 */
    unsigned int       init_size;          /* 0x260 */
    unsigned int       handover_offset;    /* 0x264 */
    unsigned int       kernel_info_offset; /* 0x268 */
} __attribute__((packed));

/* Linux `struct screen_info`（include/uapi/linux/screen_info.h），位于 boot_params
 * 偏移 0x00、共 64 字节。线性帧缓冲信息由引导程序填写：GRUB 在 `gfxpayload=keep`
 * 下从自己的视频后端（UEFI 上是 GOP）取，自研 EFI stub 则直接从
 * EFI_GRAPHICS_OUTPUT_PROTOCOL 的 Mode->FrameBufferBase 填。
 * 帧缓冲物理地址是 64 位的：低 32 位在 lfb_base，高 32 位在 ext_lfb_base。 */
struct screen_info {
    unsigned char      orig_x;              /* 0x00 */
    unsigned char      orig_y;              /* 0x01 */
    unsigned short     ext_mem_k;           /* 0x02 */
    unsigned short     orig_video_page;     /* 0x04 */
    unsigned char      orig_video_mode;     /* 0x06 */
    unsigned char      orig_video_cols;     /* 0x07 */
    unsigned char      flags;               /* 0x08 */
    unsigned char      unused2;             /* 0x09 */
    unsigned short     orig_video_ega_bx;   /* 0x0A */
    unsigned short     unused3;             /* 0x0C */
    unsigned char      orig_video_lines;    /* 0x0E */
    unsigned char      orig_video_isVGA;    /* 0x0F */
    unsigned short     orig_video_points;   /* 0x10 */

    /* VESA/EFI 图形模式 —— 线性帧缓冲 */
    unsigned short     lfb_width;           /* 0x12 */
    unsigned short     lfb_height;          /* 0x14 */
    unsigned short     lfb_depth;           /* 0x16 */
    unsigned int       lfb_base;            /* 0x18 */
    unsigned int       lfb_size;            /* 0x1C */
    unsigned short     cl_magic;            /* 0x20 */
    unsigned short     cl_offset;           /* 0x22 */
    unsigned short     lfb_linelength;      /* 0x24 */
    unsigned char      red_size;            /* 0x26 */
    unsigned char      red_pos;             /* 0x27 */
    unsigned char      green_size;          /* 0x28 */
    unsigned char      green_pos;           /* 0x29 */
    unsigned char      blue_size;           /* 0x2A */
    unsigned char      blue_pos;            /* 0x2B */
    unsigned char      rsvd_size;           /* 0x2C */
    unsigned char      rsvd_pos;            /* 0x2D */
    unsigned short     vesapm_seg;          /* 0x2E */
    unsigned short     vesapm_off;          /* 0x30 */
    unsigned short     pages;               /* 0x32 */
    unsigned short     vesa_attributes;     /* 0x34 */
    unsigned int       capabilities;        /* 0x36 */
    unsigned int       ext_lfb_base;        /* 0x3A */
    unsigned char      _reserved[2];        /* 0x3E */
} __attribute__((packed));

/* orig_video_isVGA 的约定值；0x23 表示 VESA/EFI 线性帧缓冲。内核不据此门控，
 * 只看 lfb_width/height/depth/base 是否自洽，避免绑定某个引导程序的填法。 */
#define WENKERNEL_VIDEO_TYPE_VLFB 0x23u

/* E820 内存条目（boot.rst）：addr@0, size@8, type@16，共 20 字节 */
struct e820_entry {
    unsigned long long addr;                /* 0x00 */
    unsigned long long size;                /* 0x08 */
    unsigned int       type;                /* 0x10 */
} __attribute__((packed));

#define WENKERNEL_E820_MAX_ENTRIES 128

struct boot_params {
    struct screen_info si;                  /* 0x00 */
    unsigned char      _pad0[0x1E8 - sizeof(struct screen_info)];
    unsigned char      e820_entries;        /* 0x1E8 */
    unsigned char      eddbuf_entries;      /* 0x1E9 */
    unsigned char      edd_mbr_sig_buf_entries; /* 0x1EA */
    unsigned char      kbd_status;          /* 0x1EB */
    unsigned char      _pad1[0x1F1 - 0x1EC];
    struct setup_header hdr;                /* 偏移 0x1F1 */
    unsigned char      _pad2[0x2D0 - 0x1F1 - sizeof(struct setup_header)];
    struct e820_entry  e820_table[WENKERNEL_E820_MAX_ENTRIES]; /* 0x2D0 */
} __attribute__((packed));

#define WENKERNEL_BOOT_FLAG_AA55 0xAA55u
#define WENKERNEL_HDR_SIGNATURE  0x53726448u /* 'HdrS' */

#endif /* WENKERNEL_ARCH_X86_64_BOOT_BOOTPARAM_H */
