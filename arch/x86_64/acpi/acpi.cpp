/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/acpi/acpi.h"
#include "arch/x86_64/mm/pagetable.h"
#include "kernel/mm/efi.h"
#include "kernel/mm/memmap.h"
#include "kernel/mm/pmm.h"
#include "config/serial.h"

namespace wenkernel::arch {

namespace efi = wenkernel::mm::efi;

namespace {

constexpr uint32_t kMaxTableLength = 1u << 20; /* 1 MiB；防止损坏长度导致无限映射 */

constexpr uint64_t kMaxRsdpScanBytes = 16ull << 20;

struct SdtHeader {
    char     signature[4];
    uint32_t length;
    uint8_t  revision;
    uint8_t  checksum;
    char     oem_id[6];
    char     oem_table_id[8];
    uint32_t oem_revision;
    uint32_t creator_id;
    uint32_t creator_revision;
} __attribute__((packed));

struct Rsdp {
    char     signature[8];
    uint8_t  checksum;
    char     oem_id[6];
    uint8_t  revision;
    uint32_t rsdt_address;
    uint32_t length;
    uint64_t xsdt_address;
    uint8_t  extended_checksum;
    uint8_t  reserved[3];
} __attribute__((packed));

struct MadtEntry {
    uint8_t type;
    uint8_t length;
} __attribute__((packed));

/* MADT type 0：Processor Local APIC。 */
struct MadtLocalApic {
    uint8_t  type;
    uint8_t  length;
    uint8_t  processor_id;
    uint8_t  apic_id;
    uint32_t flags;
} __attribute__((packed));

/* MADT type 9：Processor Local x2APIC。 */
struct MadtX2Apic {
    uint8_t  type;
    uint8_t  length;
    uint8_t  reserved[2];
    uint32_t processor_uid;
    uint32_t apic_id;
    uint32_t flags;
} __attribute__((packed));

/* MADT type 1：I/O APIC。 */
struct MadtIoApic {
    uint8_t  type;
    uint8_t  length;
    uint8_t  id;
    uint8_t  reserved;
    uint32_t address;
    uint32_t gsi_base;
} __attribute__((packed));

/* MADT type 2：Interrupt Source Override。 */
struct MadtIrqOverride {
    uint8_t  type;
    uint8_t  length;
    uint8_t  bus;
    uint8_t  source;
    uint32_t gsi;
    uint16_t flags;
} __attribute__((packed));

struct McfgEntry {
    uint64_t base_address;
    uint16_t pci_segment;
    uint8_t  start_bus;
    uint8_t  end_bus;
    uint32_t reserved;
} __attribute__((packed));

static_assert(sizeof(SdtHeader) == 36, "ACPI SDT header layout");
static_assert(sizeof(Rsdp) == 36, "ACPI RSDP layout");
static_assert(sizeof(MadtIoApic) == 12, "ACPI MADT I/O APIC layout");
static_assert(sizeof(MadtIrqOverride) == 10, "ACPI MADT IRQ override layout");
static_assert(sizeof(MadtLocalApic) == 8, "ACPI MADT local APIC layout");
static_assert(sizeof(MadtX2Apic) == 16, "ACPI MADT x2APIC layout");
static_assert(sizeof(McfgEntry) == 16, "ACPI MCFG entry layout");

const efi::Guid kAcpi20Guid = {
    0x8868e871u, 0xe4f1u, 0x11d3u,
    {0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81}
};
const efi::Guid kAcpi10Guid = {
    0xeb9d2d30u, 0x2d88u, 0x11d3u,
    {0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d}
};

AcpiInfo s_info;

uint8_t sum8(const void* data, uint32_t length) {
    const uint8_t* p = static_cast<const uint8_t*>(data);
    uint8_t sum = 0;
    for (uint32_t i = 0; i < length; i++) {
        sum = static_cast<uint8_t>(sum + p[i]);
    }
    return sum;
}

bool sig_eq(const char* value, const char* wanted) {
    for (unsigned i = 0; i < 4; i++) {
        if (value[i] != wanted[i]) {
            return false;
        }
    }
    return true;
}

bool guid_eq(const efi::Guid& a, const efi::Guid& b) {
    if (a.data1 != b.data1 || a.data2 != b.data2 || a.data3 != b.data3) {
        return false;
    }
    for (unsigned i = 0; i < 8; i++) {
        if (a.data4[i] != b.data4[i]) {
            return false;
        }
    }
    return true;
}

/*
 * 校验 RSDP。真实固件的「脏 RSDP」并不少见：基础 20 字节校验和正确，
 * 但 rev>=2 的扩展字段异常（length 填 0/乱值，或扩展校验和算错）。
 * dirty 非 null 时这类情况按 20 字节 legacy 头接受并置 *dirty=true，
 * 交调用方打日志；XSDT 地址随后仍经 read_sdt 的签名/长度/映射校验把关。
 */
bool rsdp_valid_span(const Rsdp* r, uint64_t available, bool* dirty) {
    if (r == nullptr || available < sizeof(Rsdp) ||
        !sig_eq(r->signature, "RSD PTR ")) {
        return false;
    }
    if (sum8(r, 20) != 0) {
        return false;
    }
    if (r->revision >= 2) {
        if (r->length < sizeof(Rsdp) || r->length > 4096 ||
            r->length > available) {
            if (dirty != nullptr) {
                *dirty = true;
            }
            return true; /* 脏长度：退化为 20 字节校验 */
        }
        if (sum8(r, r->length) != 0) {
            if (dirty != nullptr) {
                *dirty = true; /* 脏扩展校验和：基础头仍可信 */
            }
        }
    }
    return true;
}

/* 在受管物理内存范围内校验 RSDP；同时限制扩展 RSDP 的读取范围。 */
bool rsdp_valid_at(uint64_t phys, uint64_t limit, bool* dirty) {
    if (phys > limit || limit - phys < sizeof(Rsdp)) {
        return false;
    }
    const auto* r = reinterpret_cast<const Rsdp*>(direct_map(phys));
    return rsdp_valid_span(r, limit - phys, dirty);
}

const efi::ConfigurationTable* find_efi_acpi_table(void* systab) {
    if (systab == nullptr) {
        return nullptr;
    }
    const auto* st = static_cast<const efi::SystemTable*>(systab);
    if (st->hdr.signature != EFI_SYSTEM_TABLE_SIGNATURE ||
        st->configuration_table == nullptr ||
        st->number_of_table_entries == 0 ||
        st->number_of_table_entries > 256) {
        return nullptr;
    }
    for (uint64_t i = 0; i < st->number_of_table_entries; i++) {
        const efi::ConfigurationTable& entry = st->configuration_table[i];
        if (guid_eq(entry.vendor_guid, kAcpi20Guid) ||
            guid_eq(entry.vendor_guid, kAcpi10Guid)) {
            return &entry;
        }
    }
    return nullptr;
}

/* BIOS 路径：先扫 EBDA，再扫 0xE0000..0xFFFFF。返回 RSDP 物理地址。 */
uint64_t find_rsdp_bios(bool* dirty) {
    const uint64_t limit = wenkernel::mm::pmm_total_bytes();
    if (limit < 0x100000) {
        return 0;
    }

    const uint16_t ebda_segment =
        *reinterpret_cast<volatile const uint16_t*>(direct_map(0x40E));
    const uint64_t ebda = static_cast<uint64_t>(ebda_segment) << 4;
    if (ebda >= 0x400 && ebda + 1024 <= limit) {
        for (uint64_t off = 0; off < 1024; off += 16) {
            if (rsdp_valid_at(ebda + off, limit, dirty)) {
                return ebda + off;
            }
        }
    }
    for (uint64_t phys = 0xE0000; phys < 0x100000; phys += 16) {
        if (rsdp_valid_at(phys, limit, dirty)) {
            return phys;
        }
    }
    return 0;
}

/*
 * UEFI 退化路径：GRUB 的 `linux` 命令没有走 EFI handover 时，efi_systab 为 0，
 * RSDP 也不在 EBDA/F-segment。按固件内存图扫描 ACPI reclaim/NVS，再扫
 * reserved/usable，限制总扫描量；找到后仍走标准 XSDT/RSDT 解析。
 */
uint64_t find_rsdp_memory_map(bool* dirty) {
    const unsigned count = wenkernel::mm::memmap_count();
    if (count == 0) {
        return 0;
    }

    /* 每轮 mmio 映射的字节数：只映射要校验的范围并先拷入栈缓冲，校验器在
     * RAM 上跑比在 PTE_PCD 未缓存映射上快一个量级。 */
    constexpr uint64_t kScanChunkBytes = 32ull * 1024;

    /* 用可重指向的 MMIO 窗口代替逐块 mmio_map：mmio_map 的 bump 分配器
     * 单调递增且永不回收，逐块映射会把「扫过的字节数」变成永久占用的 MMIO
     * 虚拟地址（3 轮 × 16 MiB 就是 48 MiB 页表项）。窗口只分配一次虚拟地址，
     * 之后把同一组页表项重指向新物理页。窗口大小 = 最大映射跨度
     * （kScanChunkBytes + 页内偏移的对齐余量）。 */
    const uint64_t window = wenkernel::arch::mmio_window(kScanChunkBytes + PAGE_SIZE);
    const uint64_t window_bytes = wenkernel::arch::mmio_window_size(window);
    if (window == 0 || window_bytes < kScanChunkBytes + PAGE_SIZE) {
        return 0;
    }

    /* 顺序：ACPI reclaim/NVS → reserved → usable。UEFI 的 ACPI 表常在
     * 可用内存上方的 reserved 尾部，优先扫 reserved 可避免被低端 usable 耗尽上限。
     * 每轮单独享有完整扫描预算：共享预算时一个巨大的 AcpiNVS/reserved
     * 区间会在轮次切换前就把预算花光，后续轮次形同虚设；ACPI
     * reclaim/NVS 区间本身很小，按轮重置不会显著放慢启动。 */
    for (unsigned pass = 0; pass < 3; pass++) {
        uint64_t scanned = 0;
        for (unsigned i = 0; i < count && scanned < kMaxRsdpScanBytes; i++) {
            const wenkernel::mm::MemRegion* region = wenkernel::mm::memmap_region(i);
            if (region == nullptr || region->size == 0) {
                continue;
            }
            const bool selected =
                (pass == 0 && (region->type == wenkernel::mm::MemType::AcpiReclaim ||
                               region->type == wenkernel::mm::MemType::AcpiNvs)) ||
                (pass == 1 && region->type == wenkernel::mm::MemType::Reserved) ||
                (pass == 2 && region->type == wenkernel::mm::MemType::Usable);
            if (!selected) {
                continue;
            }

            const uint64_t region_end = region->base + region->size;
            if (region_end < region->base) {
                continue;
            }
            uint64_t phys = region->base;
            /* 诊断：真实 ACPI 表都在 1 MiB 以上；usable 轮从 0 起扫只会
             * 把低端 BIOS 区拖进预算是纯浪费，跳过低端 MB。 */
            if (pass == 2 && phys < 0x100000) {
                phys = 0x100000;
            }
            /* RSDP 规范要求 16 字节边界；起点对齐后，块大小都是 32 KiB
             * 的整数倍，块内每一步都不会偏离对齐格。 */
            phys = (phys + 15) & ~static_cast<uint64_t>(15);
            for (; phys + sizeof(Rsdp) <= region_end && scanned < kMaxRsdpScanBytes;
                 phys += kScanChunkBytes) {
                uint64_t take = region_end - phys;
                if (take > kScanChunkBytes) {
                    take = kScanChunkBytes;
                }
                if (scanned + take > kMaxRsdpScanBytes) {
                    take = kMaxRsdpScanBytes - scanned;
                }
                take &= ~static_cast<uint64_t>(15);
                if (take < sizeof(Rsdp)) {
                    break; /* 预算耗尽 */
                }

                /* 只映射需要的大小：从页对齐基址起 take + 页内偏移。 */
                const uint64_t read_off = phys & (PAGE_SIZE - 1);
                const uint64_t phys_page = phys & ~(PAGE_SIZE - 1);
                if (read_off + take > window_bytes) {
                    break;
                }
                if (!wenkernel::arch::mmio_window_point(window, phys_page,
                                                    read_off + take)) {
                    break;
                }
                const auto* raw = reinterpret_cast<const uint8_t*>(window + read_off);
                uint8_t buf[kScanChunkBytes];
                for (uint64_t i = 0; i < take; i++) {
                    buf[i] = raw[i];
                }
                for (uint64_t off = 0; off + sizeof(Rsdp) <= take;
                     off += 16, scanned += 16) {
                    if (!sig_eq(reinterpret_cast<const char*>(buf + off),
                                "RSD PTR ")) {
                        continue; /* 签名先行，避免对全内存做两遍求和 */
                    }
                    if (rsdp_valid_span(reinterpret_cast<const Rsdp*>(buf + off),
                                        take - off, dirty)) {
                        return phys + off;
                    }
                }
            }
        }
    }
    return 0;
}

/*
 * 读取一张 ACPI 表；返回 MMIO 临时映射指针，失败返回 nullptr。
 * checksum_ok 非 null 时回填整表校验结果：真实固件常带校验和算错的
 * 「脏表」（MADT/FADT/MCFG 尤其多），签名与长度均已过关的脏表交由
 * 调用方决定是否接受（调用方按已知签名放行并打日志）。
 */
const SdtHeader* read_sdt(uint64_t phys, bool* checksum_ok) {
    if (phys == 0) {
        return nullptr;
    }
    const auto* head = reinterpret_cast<const SdtHeader*>(
        mmio_map(phys, sizeof(SdtHeader)));
    if (head == nullptr || head->length < sizeof(SdtHeader) ||
        head->length > kMaxTableLength) {
        return nullptr;
    }

    const uint64_t off = phys & (PAGE_SIZE - 1);
    const SdtHeader* table = head;
    if (off + head->length > PAGE_SIZE) {
        table = reinterpret_cast<const SdtHeader*>(mmio_map(phys, head->length));
        if (table == nullptr) {
            return nullptr;
        }
    }
    if (checksum_ok != nullptr) {
        *checksum_ok = sum8(table, table->length) == 0;
    }
    return table;
}

void parse_madt(const SdtHeader* table) {
    const uint8_t* base = reinterpret_cast<const uint8_t*>(table);
    uint32_t off = 44; /* SDT 头 36 + local APIC address/flags 8 */
    while (off + sizeof(MadtEntry) <= table->length) {
        const auto* entry = reinterpret_cast<const MadtEntry*>(base + off);
        if (entry->length < 2 || off + entry->length > table->length) {
            break;
        }
        if (entry->type == 0 && entry->length >= sizeof(MadtLocalApic)) {
            const auto* cpu = reinterpret_cast<const MadtLocalApic*>(entry);
            s_info.cpu_count++;
            if (s_info.cpu_detail_count < ACPI_MAX_CPUS) {
                s_info.cpu_apic_ids[s_info.cpu_detail_count] = cpu->apic_id;
                /* ACPI：flags bit0 = Processor Enabled。 */
                s_info.cpu_enabled[s_info.cpu_detail_count++] =
                    (cpu->flags & 1u) != 0;
            }
        } else if (entry->type == 1 && entry->length >= sizeof(MadtIoApic)) {
            const auto* ioapic = reinterpret_cast<const MadtIoApic*>(entry);
            s_info.ioapic_count++;
            if (s_info.ioapic_detail_count < ACPI_MAX_IOAPICS) {
                AcpiIoApic& record =
                    s_info.ioapics[s_info.ioapic_detail_count++];
                record.id = ioapic->id;
                record.address = ioapic->address;
                record.gsi_base = ioapic->gsi_base;
            }
        } else if (entry->type == 2 && entry->length >= sizeof(MadtIrqOverride)) {
            const auto* override_entry =
                reinterpret_cast<const MadtIrqOverride*>(entry);
            if (s_info.irq_override_count < ACPI_MAX_IRQ_OVERRIDES) {
                AcpiIrqOverride& record =
                    s_info.irq_overrides[s_info.irq_override_count++];
                record.bus = override_entry->bus;
                record.source = override_entry->source;
                record.gsi = override_entry->gsi;
                record.flags = override_entry->flags;
            }
        } else if (entry->type == 9 && entry->length >= sizeof(MadtX2Apic)) {
            const auto* cpu = reinterpret_cast<const MadtX2Apic*>(entry);
            s_info.x2apic_count++;
            s_info.cpu_count++;
            if (s_info.cpu_detail_count < ACPI_MAX_CPUS) {
                s_info.cpu_apic_ids[s_info.cpu_detail_count] = cpu->apic_id;
                s_info.cpu_enabled[s_info.cpu_detail_count++] =
                    (cpu->flags & 1u) != 0;
            }
        }
        off += entry->length;
    }
    s_info.has_madt = true;
}

void parse_mcfg(const SdtHeader* table) {
    s_info.has_mcfg = true;
    const uint8_t* base = reinterpret_cast<const uint8_t*>(table);
    uint32_t off = 44; /* SDT 头 + 8 字节保留 */
    while (off + sizeof(McfgEntry) <= table->length) {
        const auto* entry = reinterpret_cast<const McfgEntry*>(base + off);
        if (entry->base_address != 0 && entry->end_bus >= entry->start_bus) {
            s_info.ecam_base = entry->base_address;
            s_info.ecam_start_bus = entry->start_bus;
            s_info.ecam_end_bus = entry->end_bus;
            return;
        }
        off += sizeof(McfgEntry);
    }
}

/* M9.8：HPET 表。36 字节 SDT 头后依次为 block id(u32@36)、16 字节通用地址
 * 结构（@40 起的属性 4 字节 + 地址 u64@44）、HPET 序号(u8@52)、保留(u8@53)、
 * 最小时钟滴答(u16@54)。长度不足按坏表丢弃，不 panic。 */
void parse_hpet(const SdtHeader* table) {
    if (table->length < 56) {
        serial_puts_line("[acpi] HPET table too short; ignoring");
        return;
    }
    const uint8_t* base = reinterpret_cast<const uint8_t*>(table);
    const uint8_t addr_space = base[40];
    if (addr_space != 0) {
        serial_puts_line("[acpi] HPET base not in system memory space; ignoring");
        return;
    }
    uint64_t address = 0;
    for (uint32_t i = 0; i < 8; i++) {
        address |= static_cast<uint64_t>(base[44 + i]) << (i * 8);
    }
    if (address == 0) {
        serial_puts_line("[acpi] HPET base address 0; ignoring");
        return;
    }
    s_info.has_hpet = true;
    s_info.hpet_base_address = address;
    s_info.hpet_min_tick = static_cast<uint16_t>(base[54] |
                                                (base[55] << 8));
}

/* M9.9：OEM 标识定长复制（不带 NUL 的固定宽字段，超长截断）。 */
void copy_oem(char* dst, uint32_t cap, const char* src, uint32_t n) {
    uint32_t i = 0;
    for (; i + 1 < cap && i < n; i++) {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

/* FADT 里的 DSDT 物理地址：rev>=3 优先 X_DSDT（u64@140），否则 DSDT
 * （u32@40）。映射 DSDT 头取 OEM ID/OEM Table ID；UEFI-only 平台无
 * legacy SMBIOS 锚时这是唯一能携带机型线索的位置。偏移读取以 FADT
 * 自身长度为门（脏 FADT 长度不足时不读，避免越表访问）。 */
void read_dsdt_oem(const SdtHeader* fadt) {
    const auto* base = reinterpret_cast<const uint8_t*>(fadt);
    uint64_t dsdt_phys = 0;
    if (fadt->revision >= 3 && fadt->length >= 148) {
        for (unsigned i = 0; i < 8; i++) {
            dsdt_phys |= static_cast<uint64_t>(base[140 + i]) << (i * 8);
        }
    }
    if (dsdt_phys == 0 && fadt->length >= 44) {
        for (unsigned i = 0; i < 4; i++) {
            dsdt_phys |= static_cast<uint64_t>(base[40 + i]) << (i * 8);
        }
    }
    if (dsdt_phys == 0) {
        return;
    }
    bool dsdt_ok = true;
    const SdtHeader* dsdt = read_sdt(dsdt_phys, &dsdt_ok);
    if (dsdt == nullptr || !sig_eq(dsdt->signature, "DSDT")) {
        return;
    }
    if (!dsdt_ok) {
        serial_puts_line("[acpi] DSDT dirty table (checksum mismatch); "
                         "reading OEM fields anyway");
    }
    copy_oem(s_info.dsdt_oem_id, sizeof(s_info.dsdt_oem_id), dsdt->oem_id, 6);
    copy_oem(s_info.dsdt_oem_table_id, sizeof(s_info.dsdt_oem_table_id),
             dsdt->oem_table_id, 8);
    serial_write_str("[acpi] DSDT oem=");
    serial_write_str(s_info.dsdt_oem_id);
    serial_write_str(" table=");
    serial_write_str(s_info.dsdt_oem_table_id);
    serial_write_str("\r\n");
}

} // namespace

bool acpi_init(void* efi_systab) {
    s_info = AcpiInfo{};

    const Rsdp* rsdp = nullptr;
    bool from_efi = false;
    bool rsdp_dirty = false;

    const efi::ConfigurationTable* ef = find_efi_acpi_table(efi_systab);
    if (ef != nullptr) {
        rsdp = static_cast<const Rsdp*>(ef->vendor_table);
        from_efi = rsdp_valid_span(rsdp, ~static_cast<uint64_t>(0),
                                   &rsdp_dirty);
        if (!from_efi) {
            rsdp = nullptr;
        }
    }

    bool from_memmap = false;
    if (rsdp == nullptr) {
        uint64_t phys = find_rsdp_bios(&rsdp_dirty);
        if (phys == 0) {
            serial_puts_line("[acpi] RSDP not in EBDA/F-segment; scanning firmware memory map ...");
            phys = find_rsdp_memory_map(&rsdp_dirty);
            from_memmap = phys != 0;
        }
        if (phys != 0) {
            s_info.rsdp_phys = phys;
            rsdp = reinterpret_cast<const Rsdp*>(mmio_map(phys, sizeof(Rsdp)));
        }
    }

    if (!rsdp_valid_span(rsdp, ~static_cast<uint64_t>(0), nullptr)) {
        serial_puts_line("[acpi] RSDP not found or invalid; continuing without ACPI");
        return false;
    }
    if (rsdp_dirty) {
        serial_puts_line("[acpi] RSDP dirty header (bad length or extended "
                         "checksum); using 20-byte legacy validation");
    }

    s_info.present = true;
    s_info.rsdp_revision = rsdp->revision;
    serial_write_str("[acpi] RSDP ");
    if (from_efi) {
        serial_write_str("via EFI");
    } else {
        serial_write_str("phys=");
        serial_write_hex(s_info.rsdp_phys);
        if (from_memmap) {
            serial_write_str(" (memory map)");
        }
    }
    serial_write_str(" rev=");
    serial_write_dec(rsdp->revision);
    serial_write_str("\r\n");

    uint64_t root_phys = 0;
    bool want_xsdt = false;
    if (rsdp->revision >= 2 && rsdp->xsdt_address != 0) {
        root_phys = rsdp->xsdt_address;
        want_xsdt = true;
        s_info.xsdt_phys = root_phys;
    } else {
        root_phys = rsdp->rsdt_address;
        s_info.rsdt_phys = root_phys;
    }

    bool root_ok = true;
    const SdtHeader* root = read_sdt(root_phys, &root_ok);
    if (root == nullptr ||
        (want_xsdt && !sig_eq(root->signature, "XSDT")) ||
        (!want_xsdt && !sig_eq(root->signature, "RSDT"))) {
        /* 脏 RSDP 常带垃圾/错位 XSDT 地址（或是把 RSDT 地址填进 XSDT
         * 字段）。rev>=2 的 RSDP 一定同时带合法 RSDT 地址，回退再试
         * 一次，避免整条 ACPI 链因一个坏指针作废。 */
        if (want_xsdt && rsdp->rsdt_address != 0 &&
            rsdp->rsdt_address != root_phys) {
            serial_puts_line("[acpi] XSDT unusable; falling back to RSDT");
            root_phys = rsdp->rsdt_address;
            want_xsdt = false;
            s_info.xsdt_phys = 0;
            s_info.rsdt_phys = root_phys;
            root_ok = true;
            root = read_sdt(root_phys, &root_ok);
        }
    }
    if (root == nullptr ||
        (want_xsdt && !sig_eq(root->signature, "XSDT")) ||
        (!want_xsdt && !sig_eq(root->signature, "RSDT"))) {
        serial_puts_line("[acpi] root SDT invalid");
        return false;
    }
    if (!root_ok) {
        serial_puts_line("[acpi] root SDT dirty table (checksum mismatch); "
                         "accepting with bounded walk");
    }

    const uint32_t entry_size = want_xsdt ? 8u : 4u;
    s_info.table_count = (root->length - sizeof(SdtHeader)) / entry_size;
    serial_write_str("[acpi] ");
    serial_write_str(want_xsdt ? "XSDT" : "RSDT");
    serial_write_str(" entries=");
    serial_write_dec(s_info.table_count);
    serial_write_str("\r\n");

    const uint8_t* entries = reinterpret_cast<const uint8_t*>(root) + sizeof(SdtHeader);
    for (uint32_t i = 0; i < s_info.table_count; i++) {
        uint64_t table_phys = 0;
        if (want_xsdt) {
            for (unsigned j = 0; j < 8; j++) {
                table_phys |= static_cast<uint64_t>(entries[i * 8 + j]) << (j * 8);
            }
        } else {
            for (unsigned j = 0; j < 4; j++) {
                table_phys |= static_cast<uint64_t>(entries[i * 4 + j]) << (j * 8);
            }
        }
        bool table_ok = true;
        const SdtHeader* table = read_sdt(table_phys, &table_ok);
        if (table == nullptr) {
            continue;
        }
        if (!table_ok) {
            /* 脏表容忍：签名与长度（及映射）已过关的已知表，校验和
             * 失败仍解析——真实固件 MADT/FADT/MCFG 带错校验和并不罕见，
             * 拒绝会直接丢掉整个中断/PCI 枚举依据。 */
            serial_write_str("[acpi] dirty table (checksum mismatch): ");
            serial_write(table->signature, 4);
            serial_puts_line("; accepting");
        }
        if (sig_eq(table->signature, "FACP")) {
            s_info.has_fadt = true;
            s_info.fadt_revision = table->revision;
            copy_oem(s_info.fadt_oem_id, sizeof(s_info.fadt_oem_id),
                     table->oem_id, 6);
            copy_oem(s_info.fadt_oem_table_id, sizeof(s_info.fadt_oem_table_id),
                     table->oem_table_id, 8);
            read_dsdt_oem(table);
            serial_write_str("[acpi] FADT rev=");
            serial_write_dec(table->revision);
            serial_write_str("\r\n");
        } else if (sig_eq(table->signature, "APIC")) {
            parse_madt(table);
            serial_write_str("[acpi] MADT cpus=");
            serial_write_dec(s_info.cpu_count);
            serial_write_str(" x2apic=");
            serial_write_dec(s_info.x2apic_count);
            serial_write_str(" ioapics=");
            serial_write_dec(s_info.ioapic_count);
            serial_write_str(" overrides=");
            serial_write_dec(s_info.irq_override_count);
            serial_write_str("\r\n");
            for (uint32_t i = 0; i < s_info.ioapic_detail_count; i++) {
                serial_write_str("[acpi] IOAPIC[");
                serial_write_dec(i);
                serial_write_str("] id=");
                serial_write_dec(s_info.ioapics[i].id);
                serial_write_str(" addr=");
                serial_write_hex(s_info.ioapics[i].address);
                serial_write_str(" gsi_base=");
                serial_write_dec(s_info.ioapics[i].gsi_base);
                serial_write_str("\r\n");
            }
        } else if (sig_eq(table->signature, "MCFG")) {
            parse_mcfg(table);
            if (s_info.ecam_base != 0) {
                serial_write_str("[acpi] MCFG ecam=");
                serial_write_hex(s_info.ecam_base);
                serial_write_str(" bus=");
                serial_write_dec(s_info.ecam_start_bus);
                serial_write_str("-");
                serial_write_dec(s_info.ecam_end_bus);
                serial_write_str("\r\n");
            }
        } else if (sig_eq(table->signature, "HPET")) {
            parse_hpet(table);
            if (s_info.has_hpet) {
                serial_write_str("[acpi] HPET base=");
                serial_write_hex(s_info.hpet_base_address);
                serial_write_str(" min_tick=");
                serial_write_dec(s_info.hpet_min_tick);
                serial_write_str("\r\n");
            }
        }
    }

    if (!s_info.has_mcfg) {
        serial_puts_line("[acpi] MCFG absent; PCI will use legacy CF8/CFC");
    }
    return s_info.has_fadt && s_info.has_madt;
}

const AcpiInfo& acpi_info(void) {
    return s_info;
}

} // namespace wenkernel::arch


