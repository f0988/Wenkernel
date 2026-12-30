/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "arch/x86_64/cpu/smbios.h"

#include "arch/x86_64/acpi/acpi.h"
#include "arch/x86_64/mm/pagetable.h"
#include "kernel/lib/memory.h"
#include "kernel/mm/memmap.h"
#include "config/serial.h"

/*
 * SMBIOS 入口点与 Type 1（系统信息）解析，按 DMTF DSP0134 公开规范的
 * 基于 DMTF DSP0134（SMBIOS）公开规范的字段偏移/语义实现。
 *
 * 32 位入口点（"_SM_"，0x1F 字节）：表长 u16@0x16、表地址 u32@0x18。
 * 64 位入口点（"_SM3_"，0x18 字节）：表最大尺寸 u32@0x0C、表地址 u64@0x10。
 * 两者校验和均为「全部字节 8 位求和为 0」。UEFI 机器的 3.x 指针在
 * EFI 配置表里，当前启动链拿不到（GRUB linux 命令不传），因此按规范
 * 允许的位置依次扫描锚：F/E 段（0xE0000..0xFFFFF）与 EBDA
 * （段址取自 BDA 0x40E 的 16 位字，上界 0xA0000）——BIOS 与多数仍
 * 保留 legacy 结构的 UEFI 固件可命中；仍缺席时按固件内存图退化扫描
 * AcpiReclaim/NVS 与 reserved 区间（纯 UEFI 固件把 SMBIOS 入口点放
 * 在 reclaim/reserved 而非 ROM 镜像里），并对校验和算错的「脏锚」
 * 做带日志容忍，提高真机命中率。
 */

namespace wenkernel::arch {
namespace {

constexpr uint64_t kScanPhys = 0xE0000; /* E/F 段 BIOS ROM 区 */
constexpr uint64_t kScanSize = 0x20000;
constexpr uint64_t kEbdaPhysMin = 0x80000; /* 合法 EBDA 下界（防 BDA 乱填） */
constexpr uint64_t kEbdaPhysMax = 0xA0000; /* EBDA 上界 = 显存帧缓冲起点 */
constexpr uint32_t kTableMaxScan = 512u * 1024u; /* 表扫描上限，防固件乱填 */
/*
 * 内存图退化扫描上限。扫描走可重指向的 MMIO 窗口（mmio_window），映射
 * 占用与扫描深度无关；这里的上限只为限制「按未缓存 MMIO 读字节」的耗时
 * ——读路径会先拷入 32 KiB 栈缓冲，16 MiB 在这台机器上是可接受的启动
 * 开销，且 SMBIOS 锚通常在 reclaim/NVS 或 reserved 的低地址侧。
 */
constexpr uint64_t kMaxAnchorScanBytes = 16ull << 20;
constexpr uint64_t kScanBufferMax = 32ull * 1024ull; /* 每块拷入栈缓冲的字节数 */

SmbiosInfo g_info;

uint8_t sum8(const uint8_t* p, uint32_t n) {
    uint8_t s = 0;
    for (uint32_t i = 0; i < n; i++) {
        s = static_cast<uint8_t>(s + p[i]);
    }
    return s;
}

void copy_cstr(char* dst, uint32_t cap, const char* src, const char* limit) {
    if (cap == 0) {
        return;
    }
    uint32_t i = 0;
    for (; i + 1 < cap && &src[i] < limit && src[i] != '\0'; i++) {
        dst[i] = src[i];
    }
    dst[i] = '\0';
}

char lower_ascii(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool ci_prefix(const char* text, const char* prefix) {
    for (uint32_t i = 0; prefix[i] != '\0'; i++) {
        if (lower_ascii(text[i]) != lower_ascii(prefix[i]) || text[i] == '\0') {
            return false;
        }
    }
    return true;
}

/* 取字符串表里第 index（1 起）个以 NUL 结尾的字符串，越界返回空串。 */
const char* string_at(const uint8_t* strings, const uint8_t* limit, uint8_t index) {
    if (index == 0) {
        return "";
    }
    const uint8_t* p = strings;
    for (uint8_t i = 1; i < index; i++) {
        while (p < limit && *p != '\0') {
            p++;
        }
        if (p >= limit) {
            return "";
        }
        p++; /* 跳过当前串的 NUL */
    }
    if (p >= limit) {
        return "";
    }
    return reinterpret_cast<const char*>(p);
}

/*
 * 返回 2 = 64 位入口点，1 = 32 位入口点，0 = 非 SMBIOS 锚。
 * strict 非 null 时回填校验状态：签名与长度匹配但校验和算错的「脏锚」
 * 仍返回 kind（真机固件算错入口点校验和并不罕见），由调用方决定放行。
 */
int probe_anchor(const uint8_t* p, bool* strict) {
    /* "_SM3_"（5F 53 4D 33 5F）。 */
    if (p[0] == 0x5F && p[1] == 0x53 && p[2] == 0x4D && p[3] == 0x33 &&
        p[4] == 0x5F) {
        const uint32_t len = p[6];
        if (len != 0x18) {
            return 0;
        }
        if (strict != nullptr) {
            *strict = sum8(p, len) == 0;
        }
        return 2;
    }
    /* "_SM_"（5F 53 4D 5F）。 */
    if (p[0] == 0x5F && p[1] == 0x53 && p[2] == 0x4D && p[3] == 0x5F) {
        const uint32_t len = p[5];
        if (len != 0x1F) {
            return 0;
        }
        if (strict != nullptr) {
            *strict = sum8(p, len) == 0;
        }
        return 1;
    }
    return 0;
}

uint64_t le(const uint8_t* p, unsigned n) {
    uint64_t v = 0;
    for (unsigned i = 0; i < n; i++) {
        v |= static_cast<uint64_t>(p[i]) << (i * 8);
    }
    return v;
}

/*
 * 在已映射区域内按 16 字节对齐找入口点锚；命中回填表地址与表尺寸。
 * 优先取校验通过的干净锚；区域内只有脏锚时返回第一个脏锚并置
 * *strict=false（调用方打日志放行），提高真机命中率。
 */
bool find_anchor_in(const uint8_t* scan, uint64_t size, uint64_t* table_phys,
                    uint32_t* table_max, bool* strict) {
    bool have_dirty = false;
    uint64_t dirty_phys = 0;
    uint32_t dirty_max = 0;
    for (uint64_t off = 0; off + 0x1F <= size; off += 16) {
        bool ok = true;
        const int kind = probe_anchor(scan + off, &ok);
        if (kind == 0) {
            continue;
        }
        if (ok) {
            if (kind == 2) {
                *table_phys = le(scan + off + 0x10, 8);
                *table_max = static_cast<uint32_t>(le(scan + off + 0x0C, 4));
            } else {
                *table_phys = le(scan + off + 0x18, 4);
                *table_max = static_cast<uint32_t>(le(scan + off + 0x16, 2));
            }
            *strict = true;
            return true;
        }
        if (!have_dirty) {
            have_dirty = true;
            dirty_max = (kind == 2)
                ? static_cast<uint32_t>(le(scan + off + 0x0C, 4))
                : static_cast<uint32_t>(le(scan + off + 0x16, 2));
            dirty_phys = (kind == 2) ? le(scan + off + 0x10, 8)
                                     : le(scan + off + 0x18, 4);
        }
    }
    if (have_dirty) {
        *table_phys = dirty_phys;
        *table_max = dirty_max;
        *strict = false;
        return true;
    }
    return false;
}

/*
 * 内存图退化扫描（纯 UEFI 固件）：锚不在 E/F 段与 EBDA 时，按固件
 * 内存图扫 AcpiReclaim/NVS → reserved。顺序与 RSDP 退化扫描一致：
 * SMBIOS 表常与 ACPI 表同居 reclaim/NVS；reserved 兜底。总量设上限
 * 防大内存拖慢启动。
 */
bool find_anchor_memmap(uint64_t* table_phys, uint32_t* table_max,
                        bool* strict) {
    const unsigned count = wenkernel::mm::memmap_count();
    if (count == 0) {
        return false;
    }
    /* 可重指向 MMIO 窗口：mmio_map 的 bump 分配永不回收，逐块映射会把扫过的
     * 字节变成永久 MMIO 虚拟占用。窗口按最大映射跨度（kScanBufferMax +
     * 页内偏移余量）分配一次，之后重指向同一组页表项。 */
    const uint64_t window =
        wenkernel::arch::mmio_window(kScanBufferMax + PAGE_SIZE);
    const uint64_t window_bytes = wenkernel::arch::mmio_window_size(window);
    if (window == 0 || window_bytes < kScanBufferMax + PAGE_SIZE) {
        return false;
    }
    for (unsigned pass = 0; pass < 2; pass++) {
        uint64_t scanned = 0;
        for (unsigned i = 0; i < count && scanned < kMaxAnchorScanBytes; i++) {
            const wenkernel::mm::MemRegion* region = wenkernel::mm::memmap_region(i);
            if (region == nullptr || region->size == 0) {
                continue;
            }
            const bool selected =
                (pass == 0 && (region->type == wenkernel::mm::MemType::AcpiReclaim ||
                               region->type == wenkernel::mm::MemType::AcpiNvs)) ||
                (pass == 1 && region->type == wenkernel::mm::MemType::Reserved);
            if (!selected) {
                continue;
            }
            const uint64_t region_end = region->base + region->size;
            if (region_end < region->base) {
                continue;
            }
            uint64_t cursor = region->base;
            /* 锚基址按 16 字节对齐（规范要求入口点在 0x10 对齐处），
             * 从非对齐基址起扫会漏掉首个对齐锚。 */
            cursor = (cursor + 15) & ~static_cast<uint64_t>(15);
            for (; cursor + 0x1F <= region_end && scanned < kMaxAnchorScanBytes;) {
                uint64_t take = region_end - cursor;
                if (take > kScanBufferMax) {
                    take = kScanBufferMax;
                }
                if (scanned + take > kMaxAnchorScanBytes) {
                    take = kMaxAnchorScanBytes - scanned;
                }
                /* 对齐到 16 字节步长，避免块尾留下半截锚。 */
                take &= ~static_cast<uint64_t>(15);
                if (take < 0x1F) {
                    break; /* 预算耗尽，或本段剩余不足一个锚 */
                }
                const uint64_t read_off = cursor & (PAGE_SIZE - 1);
                const uint64_t phys_page = cursor & ~(PAGE_SIZE - 1);
                if (read_off + take > window_bytes) {
                    break;
                }
                if (!wenkernel::arch::mmio_window_point(window, phys_page,
                                                    read_off + take)) {
                    break; /* 该区间不可映射（超出 mmio_map 上限或页表失败） */
                }
                /* 拷入栈缓冲后立即在缓冲内查锚：窗口会被下一个块重指向，
                 * 必须先把字节搬走。 */
                uint8_t buf[kScanBufferMax];
                const auto* src = reinterpret_cast<const uint8_t*>(window + read_off);
                for (uint64_t i = 0; i < take; i++) {
                    buf[i] = src[i];
                }
                /* 快速预筛：buf 里没有 '_'（两类锚首字节）就不可能命中。 */
                bool maybe = false;
                for (uint64_t i = 0; i < take; i++) {
                    if (buf[i] == 0x5F) {
                        maybe = true;
                        break;
                    }
                }
                scanned += take;
                if (maybe && find_anchor_in(buf, take, table_phys, table_max,
                                            strict)) {
                    /* find_anchor_in 回填的是「表物理地址 = 命中偏移 + 锚自报的
                     * 结构表地址」；命中帧在 buf 内，与 VA 无关。 */
                    return true;
                }
                cursor += take;
            }
        }
    }
    return false;
}

bool is_surface_product(const char* product) {
    return ci_prefix(product, "surface");
}

/* 从 FADT/DSDT 的 OEM 表标识做退化识别（纯 UEFI 无 legacy SMBIOS 时）。 */
bool acpi_oem_is_surface(void) {
    const AcpiInfo& acpi = acpi_info();
    return ci_prefix(acpi.dsdt_oem_table_id, "surface") ||
           ci_prefix(acpi.fadt_oem_table_id, "surface");
}

} // namespace

void smbios_init(void) {
    uint64_t table_phys = 0;
    uint32_t table_max = 0;
    bool strict = false;
    bool found = false;

    /* 先扫 E/F 段 BIOS ROM 区。 */
    const auto* seg = reinterpret_cast<const uint8_t*>(mmio_map(kScanPhys, kScanSize));
    if (seg != nullptr) {
        if (find_anchor_in(seg, kScanSize, &table_phys, &table_max, &strict)) {
            found = true;
        }
    }

    /* 再扫 EBDA：BDA 0x40E 的 16 位字是段址（段 << 4 = 物理地址）。
     * 若前一段只找到脏锚，仍记下候选，并继续找干净锚——按规范优先级，
     * E/F 段的锚永远比 EBDA 的先被主机看到，所以脏候选只在「尚无干净锚」
     * 时回填一次（见 else if 条件），不被后续段覆盖。 */
    bool dirty_candidate = found && !strict;
    uint64_t dirty_phys = found && !strict ? table_phys : 0;
    uint32_t dirty_max = found && !strict ? table_max : 0;
    if (!found || dirty_candidate) {
        table_phys = 0;
        const auto* bda = reinterpret_cast<const uint8_t*>(mmio_map(0x40E, 2));
        if (bda != nullptr) {
            const uint64_t ebda_phys = le(bda, 2) << 4;
            if (ebda_phys >= kEbdaPhysMin && ebda_phys < kEbdaPhysMax) {
                const uint64_t len = kEbdaPhysMax - ebda_phys;
                const auto* ebda = reinterpret_cast<const uint8_t*>(
                    mmio_map(ebda_phys, len));
                if (ebda != nullptr) {
                    bool ebda_strict = false;
                    uint64_t ebda_phys_out = 0;
                    uint32_t ebda_max_out = 0;
                    const bool hit = find_anchor_in(ebda, len, &ebda_phys_out,
                                                    &ebda_max_out, &ebda_strict);
                    if (hit && ebda_strict) {
                        table_phys = ebda_phys_out;
                        table_max = ebda_max_out;
                        strict = true;
                        found = true;
                        dirty_candidate = false;
                    } else if (hit && !dirty_candidate) {
                        dirty_phys = ebda_phys_out;
                        dirty_max = ebda_max_out;
                        dirty_candidate = true;
                        found = true; /* 有脏锚也算「已找到表」，不必再扫内存图 */
                    }
                }
            }
        }
    }

    /* 纯 UEFI 固件：legacy 位置均无干净锚时按固件内存图退化扫描
     * （内存图命中脏锚同样记作候选）。 */
    bool from_memmap = false;
    if (!found && !dirty_candidate) {
        table_phys = 0;
        from_memmap = find_anchor_memmap(&table_phys, &table_max, &strict);
        found = table_phys != 0;
        if (found && !strict) {
            dirty_candidate = true;
            dirty_phys = table_phys;
            dirty_max = table_max;
        }
    }

    if (!found) {
        return;
    }
    if (!strict) {
        /* 只找到脏锚：回到最早记下的那个候选。 */
        table_phys = dirty_phys;
        table_max = dirty_max;
        if (table_phys == 0) {
            return;
        }
    }
    g_info.dirty_anchor = !strict;
    g_info.from_memmap = from_memmap;
    if (from_memmap) {
        serial_puts_line("[platform] smbios anchor via firmware memory map");
    }
    if (!strict) {
        serial_puts_line("[platform] smbios dirty anchor (checksum mismatch); "
                         "accepting entry point");
    }
    if (table_phys == 0) {
        return;
    }
    /* 脏锚的「表尺寸」字段与锚同处一段已算错校验和的字节里，不可信；
     * 按上限扫，由结构遍历的 type==127/双 NUL 终止条件约束实际用量。 */
    if (!strict) {
        table_max = kTableMaxScan;
    }
    if (table_max == 0 || table_max > kTableMaxScan) {
        table_max = kTableMaxScan;
    }

    /* 表身也可能落在 E/F 段与 EBDA 之外（内存图命中时），且固件常把表
     * 放在 64 KiB 边界而不一定是页边界；用扫描窗口而不是 mmio_map，
     * 避免再吃掉一段永不回收的映射。 */
    const uint64_t span = (table_max & (PAGE_SIZE - 1)) != 0
        ? table_max + PAGE_SIZE
        : table_max;
    const uint64_t table_window = wenkernel::arch::mmio_window(span);
    if (table_window == 0) {
        return;
    }
    const uint64_t page_off = table_phys & (PAGE_SIZE - 1);
    if (!wenkernel::arch::mmio_window_point(table_window,
                                        table_phys & ~(PAGE_SIZE - 1),
                                        page_off + table_max)) {
        return;
    }
    const auto* table = reinterpret_cast<const uint8_t*>(table_window + page_off);

    g_info.present = true;
    uint32_t off = 0;
    while (off + 4 <= table_max) {
        const uint8_t type = table[off];
        const uint8_t len = table[off + 1];
        if (len < 4 || type == 127) {
            break;
        }
        if (type == 1 && len >= 27) {
            const uint8_t* strings = table + off + len;
            const char* limit = reinterpret_cast<const char*>(table + table_max);
            copy_cstr(g_info.vendor, sizeof(g_info.vendor),
                      string_at(strings, table + table_max, table[off + 4]), limit);
            copy_cstr(g_info.product, sizeof(g_info.product),
                      string_at(strings, table + table_max, table[off + 5]), limit);
            copy_cstr(g_info.version, sizeof(g_info.version),
                      string_at(strings, table + table_max, table[off + 6]), limit);
            g_info.surface = is_surface_product(g_info.product);
            break; /* Type 1 每表唯一，命中即止。 */
        }
        /* 字符串区以双 NUL 结束；无字符串时也占 2 字节。 */
        uint32_t s = off + len;
        if (s >= table_max) {
            break;
        }
        if (table[s] == 0) {
            s += 2;
        } else {
            while (s + 1 < table_max && !(table[s] == 0 && table[s + 1] == 0)) {
                s++;
            }
            if (s + 1 >= table_max) {
                break;
            }
            s += 2;
        }
        off = s;
    }
}

const SmbiosInfo& smbios_info(void) {
    return g_info;
}

bool platform_surface(void) {
    return g_info.surface || acpi_oem_is_surface();
}

} // namespace wenkernel::arch


