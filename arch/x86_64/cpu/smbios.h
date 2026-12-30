/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_ARCH_X86_64_CPU_SMBIOS_H
#define WENKERNEL_ARCH_X86_64_CPU_SMBIOS_H

#include <stdint.h>

namespace wenkernel::arch {

/* SMBIOS 平台识别结果。字段为复制进来的缓冲，不保留指向
 * MMIO 临时映射的裸指针；缓冲空串表示该字符串缺失。 */
struct SmbiosInfo {
    bool present;      /* 找到 "_SM_" / "_SM3_" 入口点 */
    bool surface;      /* 机型名以 Surface 开头（SMBIOS Type 1 或 FADT OEM） */
    bool dirty_anchor; /* 入口点校验和算错，按脏锚放行 */
    bool from_memmap;  /* 锚来自固件内存图扫描而非 E/F 段/EBDA */
    char vendor[64];
    char product[64];
    char version[64];
};

/* 按顺序扫描 SMBIOS 入口点锚：E/F 段（0xE0000..0xFFFFF）→ EBDA（段址
 * 取自 BDA 0x40E）→ 固件内存图（AcpiReclaim/NVS 与 reserved，纯 UEFI
 * 固件把锚放在这里）。校验和算错的「脏锚」仍放行并记 dirty_anchor。
 * 解析 Type 1（系统信息）的厂商/机型/版本字符串。找不到锚时各项保持
 * 默认，不阻塞启动。 */
void smbios_init(void);

const SmbiosInfo& smbios_info(void);

/* 平台识别综合结果：SMBIOS 机型名命中 Surface，或 FADT/DSDT OEM
 * 表标识含 Surface（UEFI-only 固件无 legacy 锚时的退化路径）。 */
bool platform_surface(void);

} // namespace wenkernel::arch

#endif /* WENKERNEL_ARCH_X86_64_CPU_SMBIOS_H */

