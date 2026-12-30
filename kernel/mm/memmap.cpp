/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "kernel/mm/memmap.h"
#include "kernel/mm/efi.h"
#include "config/serial.h"

namespace wenkernel::mm {

namespace {

MemRegion s_regions[WENKERNEL_MEMMAP_MAX_REGIONS];
unsigned  s_count = 0;

void add_region(uint64_t base, uint64_t size, MemType type) {
    if (size == 0) {
        return;
    }
    /* 合并相邻同类型可回收区域 */
    if (s_count > 0) {
        MemRegion& last = s_regions[s_count - 1];
        if (last.type == type && last.base + last.size == base) {
            last.size += size;
            return;
        }
    }
    if (s_count >= WENKERNEL_MEMMAP_MAX_REGIONS) {
        return;
    }
    s_regions[s_count].base = base;
    s_regions[s_count].size = size;
    s_regions[s_count].type = type;
    s_count++;
}

void init_from_e820(struct boot_params* bp) {
    unsigned count = bp->e820_entries;
    if (count > WENKERNEL_E820_MAX_ENTRIES) {
        count = WENKERNEL_E820_MAX_ENTRIES;
    }
    for (unsigned i = 0; i < count; i++) {
        const struct e820_entry& e = bp->e820_table[i];
        MemType t;
        switch (e.type) {
            case 1:  t = MemType::Usable;      break;
            case 3:  t = MemType::AcpiReclaim; break;
            case 4:  t = MemType::AcpiNvs;     break;
            case 5:  t = MemType::Unusable;    break;
            default: t = MemType::Reserved;    break;
        }
        add_region(e.addr, e.size, t);
    }
}

/* M10.9：把 bootloader 传入的外部 initrd 区间（hdr.ramdisk_image/size）从
 * Usable 内存中划出，等价 Linux 的 memblock reserve。若不 reserve，PMM
 * 会把 initrd 所在页当空闲页分配——解包期间 Rust 堆经 PMM 分配 tmpfs
 * 节点时可能恰好踩到归档数据。区间按 4 KiB 向外对齐扩展；重叠的
 * Usable 区收缩为前后残余段（保持地址序），完全被覆盖的区直接移除。
 * initrd 原始内存此后不再回收（解包时内容已拷进 tmpfs，代价几 MiB）。 */
void reserve_bootloader_initrd(struct boot_params* bp) {
    if (bp == nullptr) {
        return;
    }
    const uint64_t ird = static_cast<uint64_t>(bp->hdr.ramdisk_image);
    const uint64_t len = static_cast<uint64_t>(bp->hdr.ramdisk_size);
    if (ird == 0 || len == 0) {
        return;
    }
    const uint64_t start = ird & ~0xFFFULL;
    const uint64_t end = (ird + len + 0xFFFULL) & ~0xFFFULL;

    static MemRegion out[WENKERNEL_MEMMAP_MAX_REGIONS];
    unsigned n = 0;
    for (unsigned i = 0; i < s_count; i++) {
        const MemRegion r = s_regions[i];
        const uint64_t r_end = r.base + r.size;
        if (r.type != MemType::Usable || r_end <= start || r.base >= end) {
            if (n < WENKERNEL_MEMMAP_MAX_REGIONS) {
                out[n++] = r;
            }
            continue;
        }
        if (r.base < start && n < WENKERNEL_MEMMAP_MAX_REGIONS) {
            out[n].base = r.base;
            out[n].size = start - r.base;
            out[n].type = MemType::Usable;
            n++;
        }
        if (r_end > end && n < WENKERNEL_MEMMAP_MAX_REGIONS) {
            out[n].base = end;
            out[n].size = r_end - end;
            out[n].type = MemType::Usable;
            n++;
        }
    }
    for (unsigned i = 0; i < n; i++) {
        s_regions[i] = out[i];
    }
    s_count = n;
    serial_write_str("[mm] external initrd reserved: base=");
    serial_write_hex(ird);
    serial_write_str(" size=");
    serial_write_hex(len);
    serial_write_str("\r\n");
}

void init_from_efi(void* systab_ptr) {
    auto* st = static_cast<efi::SystemTable*>(systab_ptr);
    if (st->hdr.signature != EFI_SYSTEM_TABLE_SIGNATURE) {
        serial_puts_line("[mm] warning: bad EFI system table signature");
    }
    efi::BootServices* bs = st->boot_services;
    if (bs == nullptr || bs->get_memory_map == nullptr) {
        serial_puts_line("[mm] EFI boot services unavailable");
        return;
    }

    static uint8_t buffer[65536];
    unsigned long long size = sizeof(buffer);
    unsigned long long map_key = 0;
    unsigned long long desc_size = 0;
    uint32_t desc_ver = 0;
    efi::EfiStatus status = bs->get_memory_map(
        &size, reinterpret_cast<efi::MemoryDescriptor*>(buffer),
        &map_key, &desc_size, &desc_ver);
    if (status != 0) {
        serial_puts_line("[mm] EFI GetMemoryMap failed");
        return;
    }
    if (desc_size == 0) {
        desc_size = sizeof(efi::MemoryDescriptor);
    }
    unsigned n = static_cast<unsigned>(size / desc_size);
    for (unsigned i = 0; i < n; i++) {
        auto* d = reinterpret_cast<efi::MemoryDescriptor*>(
            buffer + static_cast<uint64_t>(i) * desc_size);
        switch (d->type) {
            case efi::ConventionalMemory:
                add_region(d->physical_start, d->number_of_pages * 4096ULL, MemType::Usable);
                break;
            case efi::AcpiReclaimMemory:
                add_region(d->physical_start, d->number_of_pages * 4096ULL, MemType::AcpiReclaim);
                break;
            case efi::AcpiMemoryNvs:
                add_region(d->physical_start, d->number_of_pages * 4096ULL, MemType::AcpiNvs);
                break;
            default:
                add_region(d->physical_start, d->number_of_pages * 4096ULL, MemType::Reserved);
                break;
        }
    }
}

} // namespace

const char* memtype_name(MemType type) {
    switch (type) {
        case MemType::Usable:      return "usable";
        case MemType::Reserved:    return "reserved";
        case MemType::AcpiReclaim: return "acpi-reclaim";
        case MemType::AcpiNvs:     return "acpi-nvs";
        case MemType::Unusable:    return "unusable";
        case MemType::Bootloader:  return "bootloader";
    }
    return "?";
}

unsigned memmap_count(void) {
    return s_count;
}

const MemRegion* memmap_region(unsigned index) {
    return index < s_count ? &s_regions[index] : nullptr;
}

uint64_t memmap_total_usable_bytes(void) {
    uint64_t total = 0;
    for (unsigned i = 0; i < s_count; i++) {
        if (s_regions[i].type == MemType::Usable) {
            total += s_regions[i].size;
        }
    }
    return total;
}

void memmap_init(struct boot_params* bp, void* efi_systab) {
    s_count = 0;

    if (bp != nullptr && bp->e820_entries > 0) {
        serial_puts_line("[mm] memory map source: e820");
        init_from_e820(bp);
    } else if (efi_systab != nullptr) {
        serial_puts_line("[mm] memory map source: EFI");
        init_from_efi(efi_systab);
    } else {
        serial_puts_line("[mm] no memory map available");
    }

    /* M10.9：源加载后先把外部 initrd 区间 reserve 掉再打印，
     * 后续 pmm_init 只见收缩后的 Usable 集。 */
    reserve_bootloader_initrd(bp);

    for (unsigned i = 0; i < s_count; i++) {
        serial_write_str("[mm]   base=");
        serial_write_hex(s_regions[i].base);
        serial_write_str(" size=");
        serial_write_hex(s_regions[i].size);
        serial_write_str(" type=");
        serial_write_str(memtype_name(s_regions[i].type));
        serial_write_str("\r\n");
    }

    serial_write_str("[mm] regions=");
    serial_write_dec(s_count);
    serial_write_str(" usable=");
    serial_write_dec(memmap_total_usable_bytes() / (1024ULL * 1024ULL));
    serial_write_str(" MiB\r\n");
}

} // namespace wenkernel::mm

