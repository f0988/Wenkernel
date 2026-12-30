/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WENKERNEL_KERNEL_MM_MEMMAP_H
#define WENKERNEL_KERNEL_MM_MEMMAP_H

/* 统一物理内存映射：屏蔽 BIOS(e820) 与 UEFI(EFI memory map) 差异。 */

#include <stdint.h>
#include "arch/x86_64/boot/bootparam.h"

namespace wenkernel::mm {

enum class MemType : uint32_t {
    Usable      = 1,
    Reserved    = 2,
    AcpiReclaim = 3,
    AcpiNvs     = 4,
    Unusable    = 5,
    Bootloader  = 6,
};

struct MemRegion {
    uint64_t base;
    uint64_t size;
    MemType  type;
};

#define WENKERNEL_MEMMAP_MAX_REGIONS 256

/* 探测并规整内存映射，并打印结果。bp 可为 e820 来源，efi_systab 为 EFI 来源。 */
void memmap_init(struct boot_params* bp, void* efi_systab);

unsigned        memmap_count(void);
const MemRegion* memmap_region(unsigned index);
uint64_t        memmap_total_usable_bytes(void);
const char*     memtype_name(MemType type);

} // namespace wenkernel::mm

#endif /* WENKERNEL_KERNEL_MM_MEMMAP_H */

