/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M14.1：MBR/GPT 分区表解析与分区块设备。
 *
 * 背景：M9.4 起块设备层按「整盘裸设备」工作——驱动把整块盘注册成一个设备，
 * 文件系统后端拿到的是 LBA 0 起的全盘视图。真机（以及带 ESP 的 U 盘）上文件
 * 系统在分区里，没有分区表解析就无法 `root=/dev/vda2` 或 `mount /dev/sda1`。
 *
 * 本文件把分区做成「父设备的 LBA 窗口」：PartCtx{parent, start, sectors} 加上
 * 一个把窗口内 LBA 翻译成父设备字节偏移的 BlkIoFn，再按普通块设备注册进
 * blk 层。于是 devfs/sysfs/uevent/mount/root=/swap= 全部不需要改：分区就是一个
 * 名字不同、容量更小的块设备。
 *
 * 支持：
 *   - MBR：4 个主分区；扩展分区（0x05/0x0F/0x85）链式遍历，逻辑分区从 5 号
 *     开始编号（Linux 编号习惯）。
 *   - GPT：校验头 CRC32 与分区项数组 CRC32，分区项按索引 +1 命名；只读主头
 *     （LBA 1），主头损坏时不回退到备份头（记偏差）。
 *   - 身份（M14.5）：GPT 分区项的唯一 GUID 与分区名（UTF-16LE）、MBR 的磁盘
 *     签名+分区号登记进 blkid 表，供 `root=PARTUUID/PARTLABEL` 匹配。分区名
 *     只用于身份解析，devfs/sysfs 的命名仍按「父设备名+序号」。
 *   - 命名：名字末位是数字时补 'p'（nvme0n1 → nvme0n1p1），否则直接接数字
 *     （vda → vda1、sda → sda1）。
 *
 * 有意不做（记入 docs/refactor_plan.md §5 M14.1 偏差）：
 *   - 混合 MBR（0xEE + 真实分区项）只认 GPT 侧，不重复暴露 MBR 项；
 *   - 不解析 BSD/Sun 磁盘标签等次级分区表；
 *   - 分区表变化不触发重扫（无 ioctl BLKRRPART），父设备注销时子分区一并注销。
 */

#include "config/build.h"
#include "kernel/blk/blkdev.h"

#include "config/serial.h"
#include "kernel/blk/blkid.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/lib/memory.h"

#if WENKERNEL_SELFTEST
/* 自测会故意喂入坏 GPT 触发拒绝路径：预期内的 KERR/KINFO 不进正常启动
 * 日志，结果由 part_selftest() 的 PASS/FAIL 汇总行报告。 */
static bool s_part_selftest_quiet = false;
#endif
#undef KERR
#undef KINFO
#if WENKERNEL_SELFTEST
#define KERR(mod, ...)                                                       \
    do {                                                                     \
        if (!s_part_selftest_quiet) {                                        \
            klog_printf(KLOG_ERROR, mod, __VA_ARGS__);                       \
        }                                                                    \
    } while (0)
#define KINFO(mod, ...)                                                      \
    do {                                                                     \
        if (!s_part_selftest_quiet) {                                        \
            klog_printf(KLOG_INFO, mod, __VA_ARGS__);                        \
        }                                                                    \
    } while (0)
#else
#define KERR(mod, ...) klog_printf(KLOG_ERROR, mod, __VA_ARGS__)
#define KINFO(mod, ...) klog_printf(KLOG_INFO, mod, __VA_ARGS__)
#endif

namespace wenkernel::blk {
namespace {

/* ---- 分区设备上下文池 ---- */
/* 与块设备槽位一一对应即可：一个槽位最多被一个分区占用。 */
struct PartCtx {
    unsigned parent;
    uint64_t start;
    uint64_t sectors;
    bool used;
};

PartCtx s_part_ctx[kMaxBlockDevices];

/* 判断某个后端 ctx 是否来自本文件的分区池（用于避免对分区再扫分区表）。 */
bool is_part_ctx(const void* ctx) {
    const PartCtx* p = static_cast<const PartCtx*>(ctx);
    return p >= &s_part_ctx[0] && p < &s_part_ctx[kMaxBlockDevices];
}

/* 只有 part_scan_all() 做去重（记录已扫描过的设备 ctx）；selftest 需要重扫。
 *
 * 契约：`s_scanned_valid[i]` 为真且 `s_scanned_ctx[i] == dev->ctx` 才算「这台已扫
 * 过」。早期只比较 ctx（数组零初始化），而整盘的 ctx 本来就是 nullptr，于是
 * 任何还没解析过的整盘都会被判成「已扫描」而跳过，part_scan_all() 恒报
 * `0 disk(s)`（QEMU 带盘的启动也扫不出分区）。设备注销时两处一并清掉，槽位复
 * 用不会继承上一台设备的扫描标记。 */
void* s_scanned_ctx[kMaxBlockDevices];
bool s_scanned_valid[kMaxBlockDevices];

PartCtx* alloc_part_ctx() {
    for (PartCtx& c : s_part_ctx) {
        if (!c.used) {
            c.used = true;
            return &c;
        }
    }
    return nullptr;
}

void free_part_ctx(PartCtx* c) {
    if (c != nullptr) {
        c->used = false;
        c->parent = 0;
        c->start = 0;
        c->sectors = 0;
    }
}

/* 分区后端：把窗口 LBA 翻译成父设备字节偏移，再走 blk_read/blk_write。
 * 父设备可能已被注销（返回负 errno），此时分区 I/O 自然失败。 */
long part_io(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write) {
    PartCtx* p = static_cast<PartCtx*>(ctx);
    if (p == nullptr || !p->used) {
        return -WENKERNEL_EINVAL;
    }
    if (lba >= p->sectors || sectors == 0 || lba + sectors > p->sectors) {
        return -WENKERNEL_EIO;
    }
    const uint64_t off = (p->start + lba) * kSectorSize;
    const unsigned long len = static_cast<unsigned long>(sectors) * kSectorSize;
    const long r = write ? blk_write(p->parent, off, buf, len)
                         : blk_read(p->parent, off, buf, len);
    if (r == static_cast<long>(len)) {
        return 0;
    }
    return -WENKERNEL_EIO;
}

/* ---- 小工具 ---- */
unsigned name_len(const char* s) {
    unsigned n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

uint16_t rd16(const unsigned char* b, unsigned off) {
    return static_cast<uint16_t>(b[off] | (b[off + 1] << 8));
}

uint32_t rd32(const unsigned char* b, unsigned off) {
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
}

uint64_t rd64(const unsigned char* b, unsigned off) {
    uint64_t v = 0;
    for (unsigned i = 0; i < 8; i++) {
        v |= static_cast<uint64_t>(b[off + i]) << (8 * i);
    }
    return v;
}

void wr16(unsigned char* b, unsigned off, uint16_t v) {
    b[off] = static_cast<unsigned char>(v & 0xFF);
    b[off + 1] = static_cast<unsigned char>((v >> 8) & 0xFF);
}

void wr32(unsigned char* b, unsigned off, uint32_t v) {
    for (unsigned i = 0; i < 4; i++) {
        b[off + i] = static_cast<unsigned char>((v >> (8 * i)) & 0xFF);
    }
}

void wr64(unsigned char* b, unsigned off, uint64_t v) {
    for (unsigned i = 0; i < 8; i++) {
        b[off + i] = static_cast<unsigned char>((v >> (8 * i)) & 0xFF);
    }
}

/* 标准 IEEE 802.3 CRC-32（反射多项式 0xEDB88320），GPT 头/分区项用它。
 * 初值 0xFFFFFFFF、结果再取反——与 zlib crc32() 一致。 */
uint32_t crc32_ieee(const unsigned char* data, unsigned long len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (unsigned long i = 0; i < len; i++) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; bit++) {
            const uint32_t mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

bool read_sectors(unsigned disk, uint64_t lba, void* buf, unsigned sectors) {
    const long r = blk_read(disk, lba * kSectorSize, buf,
                            static_cast<unsigned long>(sectors) * kSectorSize);
    return r == static_cast<long>(static_cast<unsigned long>(sectors) * kSectorSize);
}

/* 构造分区名：vda→vda1、nvme0n1→nvme0n1p1。true 表示写成功。 */
bool make_part_name(const char* disk, unsigned index, char* out, unsigned cap) {
    unsigned n = 0;
    while (disk[n] != '\0' && n + 1 < cap) {
        out[n] = disk[n];
        n++;
    }
    if (disk[n] != '\0') {
        return false; /* 名字太长，放不下序号 */
    }
    const char last = n > 0 ? disk[n - 1] : '\0';
    if (last >= '0' && last <= '9') {
        if (n + 1 >= cap) {
            return false;
        }
        out[n++] = 'p';
    }
    /* 十进制序号（倒着填）。 */
    char digits[8];
    unsigned nd = 0;
    unsigned v = index;
    do {
        digits[nd++] = static_cast<char>('0' + (v % 10));
        v /= 10;
    } while (v != 0);
    if (n + nd >= cap) {
        return false;
    }
    while (nd > 0) {
        out[n++] = digits[--nd];
    }
    out[n] = '\0';
    return true;
}

/* 注册一个分区窗口，成功返回设备槽位（≥0），失败 -1。
 * partuuid/partlabel 是该分区的身份文本（GPT GUID/名字或 MBR 签名-分区号），
 * 注册成功后交给 blkid 表；可为空（无身份）。 */
int register_partition(unsigned disk, uint64_t start, uint64_t sectors, unsigned number,
                       const char* partuuid, const char* partlabel) {
    const BlockDevice* dev = blk_at(disk);
    if (dev == nullptr || sectors == 0) {
        return -1;
    }
    if (start >= dev->sector_count) {
        KERR("blk", "partition %u starts past end of %s (lba %llu >= %llu)", number,
             dev->name, static_cast<unsigned long long>(start),
             static_cast<unsigned long long>(dev->sector_count));
        return -1;
    }
    /* 分区表写的长度可能超出盘尾（镜像比盘大），夹取并告警而不是拒绝。 */
    if (sectors > dev->sector_count - start) {
        KERR("blk", "partition %u of %s exceeds disk; clamping %llu -> %llu sectors",
             number, dev->name, static_cast<unsigned long long>(sectors),
             static_cast<unsigned long long>(dev->sector_count - start));
        sectors = dev->sector_count - start;
    }
    char name[24];
    if (!make_part_name(dev->name, number, name, sizeof(name))) {
        return -1;
    }
    PartCtx* c = alloc_part_ctx();
    if (c == nullptr) {
        KERR("blk", "partition context pool exhausted (%s)", name);
        return -1;
    }
    c->parent = disk;
    c->start = start;
    c->sectors = sectors;
    const int slot = blk_register(name, sectors, kSectorSize, part_io, c);
    if (slot < 0) {
        free_part_ctx(c);
        KERR("blk", "blk_register(%s) failed (device table full?)", name);
        return -1;
    }
    part_identity_set(static_cast<unsigned>(slot), partuuid, partlabel);
    KINFO("blk", "  %s lba %llu..%llu (%llu MiB)", name,
          static_cast<unsigned long long>(start),
          static_cast<unsigned long long>(start + sectors - 1),
          static_cast<unsigned long long>(sectors * kSectorSize / (1024 * 1024)));
    return slot;
}

/* 注销 parent 的所有分区并回收上下文（父设备注销/自测清理用）。 */
void release_children(unsigned parent) {
    for (unsigned i = 0; i < kMaxBlockDevices; i++) {
        const BlockDevice* dev = blk_at(i);
        if (dev == nullptr || !is_part_ctx(dev->ctx)) {
            continue;
        }
        PartCtx* c = static_cast<PartCtx*>(dev->ctx);
        if (c->parent != parent) {
            continue;
        }
        blk_unregister(i); /* 递归进入 part_on_unregister → free_part_ctx */
    }
}

/* ---- MBR ---- */
bool is_extended_type(unsigned char type) {
    return type == 0x05 || type == 0x0F || type == 0x85;
}

struct MbrEntry {
    unsigned char type;
    uint64_t start;
    uint64_t sectors;
};

MbrEntry read_mbr_entry(const unsigned char* base, unsigned index) {
    const unsigned char* e = base + 446 + index * 16;
    MbrEntry m;
    m.type = e[4];
    m.start = rd32(e, 8);
    m.sectors = rd32(e, 12);
    return m;
}

void write_mbr_entry(unsigned char* base, unsigned index, unsigned char type, uint64_t start,
                     uint64_t sectors) {
    unsigned char* e = base + 446 + index * 16;
    memset(e, 0, 16);
    e[4] = type;
    wr32(e, 8, static_cast<uint32_t>(start));
    wr32(e, 12, static_cast<uint32_t>(sectors));
}

/* 遍历扩展分区链。base 是扩展分区自身起点（EBR 的 next 指针相对它）。
 * Linux 编号：逻辑分区从 5 开始（first_index 由调用方续接）。返回注册个数。
 * MBR 的 PARTUUID 统一用主引导扇区的磁盘签名 + 分区号（逻辑分区也一样），
 * 与 Linux blkid 的 `%08x-%02x` 约定一致。 */
unsigned scan_extended(unsigned disk, uint64_t base, unsigned first_index,
                       unsigned disk_signature) {
    unsigned char ebr[kSectorSize];
    unsigned found = 0;
    uint64_t ebr_lba = base;
    const uint64_t disk_sectors = blk_at(disk)->sector_count;
    for (unsigned step = 0; step < 16; step++) {
        if (ebr_lba == 0 || ebr_lba >= disk_sectors) {
            break;
        }
        if (!read_sectors(disk, ebr_lba, ebr, 1)) {
            KERR("blk", "EBR read failed at lba %llu", static_cast<unsigned long long>(ebr_lba));
            break;
        }
        if (rd16(ebr, 510) != 0xAA55) {
            KERR("blk", "EBR signature missing at lba %llu",
                 static_cast<unsigned long long>(ebr_lba));
            break;
        }
        const MbrEntry logical = read_mbr_entry(ebr, 0);
        if (logical.type != 0 && !is_extended_type(logical.type) && logical.sectors != 0) {
            char partuuid[40];
            format_mbr_partuuid(disk_signature, first_index + found, partuuid,
                                sizeof(partuuid));
            if (register_partition(disk, ebr_lba + logical.start, logical.sectors,
                                   first_index + found, partuuid, nullptr) >= 0) {
                found++;
            }
        }
        const MbrEntry next = read_mbr_entry(ebr, 1);
        if (!is_extended_type(next.type) || next.sectors == 0) {
            break;
        }
        const uint64_t next_lba = base + next.start;
        /* 环/倒退保护：链必须严格向后走。 */
        if (next_lba <= ebr_lba) {
            KERR("blk", "extended chain loops at lba %llu",
                 static_cast<unsigned long long>(next_lba));
            break;
        }
        ebr_lba = next_lba;
    }
    return found;
}

/* ---- GPT ---- */
constexpr unsigned kGptMaxEntries = 256;

bool scan_gpt(unsigned disk, const BlockDevice* dev, unsigned* out_found) {
    *out_found = 0;
    unsigned char hdr[kSectorSize];
    if (!read_sectors(disk, 1, hdr, 1)) {
        KERR("blk", "%s: GPT header read failed", dev->name);
        return false;
    }
    /* "EFI PART" */
    static const unsigned char sig[8] = {'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T'};
    for (unsigned i = 0; i < 8; i++) {
        if (hdr[i] != sig[i]) {
            KERR("blk", "%s: protective MBR but no GPT header", dev->name);
            return false;
        }
    }
    const unsigned header_size = rd32(hdr, 12);
    if (header_size < 92 || header_size > kSectorSize) {
        KERR("blk", "%s: GPT header size %u unsupported", dev->name, header_size);
        return false;
    }
    const uint32_t saved_crc = rd32(hdr, 16);
    /* 校验和计算时把 CRC 字段本身当 0。 */
    wr32(hdr, 16, 0);
    const uint32_t calc_crc = crc32_ieee(hdr, header_size);
    wr32(hdr, 16, saved_crc);
    if (saved_crc != calc_crc) {
        KERR("blk", "%s: GPT header crc mismatch (%08x != %08x)", dev->name, saved_crc,
             calc_crc);
        return false;
    }
    const uint64_t entry_lba = rd64(hdr, 72);
    const uint32_t entry_count = rd32(hdr, 80);
    const uint32_t entry_size = rd32(hdr, 84);
    const uint32_t entry_crc = rd32(hdr, 88);
    if (entry_count == 0 || entry_count > kGptMaxEntries || entry_size < 128 ||
        entry_size > 512 || (entry_size % 8) != 0) {
        KERR("blk", "%s: GPT entry table %ux%u unsupported", dev->name, entry_count,
             entry_size);
        return false;
    }
    const uint64_t table_bytes = static_cast<uint64_t>(entry_count) * entry_size;
    if (entry_lba == 0 || entry_lba * kSectorSize + table_bytes >
                             dev->sector_count * static_cast<uint64_t>(kSectorSize)) {
        KERR("blk", "%s: GPT entry table outside disk", dev->name);
        return false;
    }

    /* 分区项数组 CRC：分块读，避免为 16 KiB 表占静态缓冲。 */
    {
        unsigned char chunk[4096];
        uint32_t crc = 0xFFFFFFFFu;
        uint64_t left = table_bytes;
        uint64_t off = entry_lba * kSectorSize;
        while (left > 0) {
            unsigned long n = left < sizeof(chunk) ? static_cast<unsigned long>(left)
                                                  : sizeof(chunk);
            const long got = blk_read(disk, off, chunk, n);
            if (got != static_cast<long>(n)) {
                KERR("blk", "%s: GPT entry table read failed", dev->name);
                return false;
            }
            for (unsigned long i = 0; i < n; i++) {
                crc ^= chunk[i];
                for (unsigned bit = 0; bit < 8; bit++) {
                    const uint32_t mask = 0u - (crc & 1u);
                    crc = (crc >> 1) ^ (0xEDB88320u & mask);
                }
            }
            off += n;
            left -= n;
        }
        if (~crc != entry_crc) {
            KERR("blk", "%s: GPT entry crc mismatch (%08x != %08x)", dev->name, ~crc,
                 entry_crc);
            return false;
        }
    }

    unsigned found = 0;
    unsigned char entry[512];
    const uint64_t disk_sectors = dev->sector_count;
    for (unsigned i = 0; i < entry_count; i++) {
        const uint64_t off = entry_lba * kSectorSize + static_cast<uint64_t>(i) * entry_size;
        if (blk_read(disk, off, entry, entry_size) != static_cast<long>(entry_size)) {
            KERR("blk", "%s: GPT entry %u read failed", dev->name, i);
            break;
        }
        bool used = false;
        for (unsigned b = 0; b < 16 && !used; b++) {
            used = entry[b] != 0;
        }
        if (!used) {
            continue;
        }
        const uint64_t first = rd64(entry, 32);
        const uint64_t last = rd64(entry, 40);
        if (last < first || first >= disk_sectors) {
            KERR("blk", "%s: GPT entry %u has invalid range %llu..%llu", dev->name, i,
                 static_cast<unsigned long long>(first),
                 static_cast<unsigned long long>(last));
            continue;
        }
        uint64_t sectors = last - first + 1;
        /* M14.5：分区项唯一 GUID（EFI mixed-endian）与分区名（UTF-16LE）
         * 登记给 blkid；名字只服务 root=PARTLABEL，不改设备命名。 */
        char partuuid[40];
        char partlabel[160];
        format_gpt_guid(entry + 16, partuuid, sizeof(partuuid));
        utf16le_to_utf8(entry + 56, 72, partlabel, sizeof(partlabel));
        if (register_partition(disk, first, sectors, i + 1, partuuid, partlabel) >= 0) {
            found++;
        }
    }
    KINFO("blk", "%s: gpt, %u partition entries used", dev->name, found);
    *out_found = found;
    return true;
}

} // namespace

unsigned part_scan(unsigned disk) {
    /* 返回本次真正注册成功（或已存在而跳过）的分区设备数；GPT 走的是同一
     * 返回值约定——早先保护性 MBR 分支写死 `return 1`，盘上有几个分区都报 1，
     * 与头文件「返回注册出的分区设备数」以及自测的 `n == 2` 直接冲突。 */
    const BlockDevice* dev = blk_at(disk);
    if (dev == nullptr || dev->sector_count < 2) {
        return 0;
    }
    /* 分区里再扫分区表没有意义（且伪造的引导扇区会被误认）。 */
    if (is_part_ctx(dev->ctx)) {
        return 0;
    }
    unsigned char mbr[kSectorSize];
    if (!read_sectors(disk, 0, mbr, 1)) {
        return 0;
    }
    if (rd16(mbr, 510) != 0xAA55) {
        return 0; /* 没有分区表：整盘裸用（既有行为） */
    }
    bool protective = false;
    for (unsigned i = 0; i < 4; i++) {
        if (read_mbr_entry(mbr, i).type == 0xEE) {
            protective = true;
        }
    }
    if (protective) {
        /* 混合 MBR 的其他项刻意忽略：GPT 才是权威（记偏差）。 */
        unsigned n = 0;
        if (!scan_gpt(disk, dev, &n)) {
            return 0;
        }
        return n;
    }
    KINFO("blk", "%s: mbr", dev->name);
    /* MBR PARTUUID 的磁盘签名在 LBA0 偏移 440（4 字节小端）。 */
    const unsigned disk_signature = rd32(mbr, 440);
    unsigned found = 0;
    unsigned logical_next = 5;
    for (unsigned i = 0; i < 4; i++) {
        const MbrEntry e = read_mbr_entry(mbr, i);
        if (e.type == 0 || e.sectors == 0) {
            continue;
        }
        if (is_extended_type(e.type)) {
            /* 扩展项只有一个时是常态；多个也逐个扫，逻辑号接着往下编。 */
            const unsigned n = scan_extended(disk, e.start, logical_next, disk_signature);
            logical_next += n;
            found += n;
            continue;
        }
        char partuuid[40];
        format_mbr_partuuid(disk_signature, i + 1, partuuid, sizeof(partuuid));
        if (register_partition(disk, e.start, e.sectors, i + 1, partuuid, nullptr) >= 0) {
            found++;
        }
    }
    return found;
}

unsigned part_scan_all() {
    unsigned found = 0;
    unsigned scanned = 0;
    /* 上界用槽位数而不是 blk_count()：槽位在 unregister 之后会出现空洞，按下标
     * 遍历才不会漏掉空洞之后仍然存在的磁盘。 */
    for (unsigned i = 0; i < kMaxBlockDevices; i++) {
        const BlockDevice* dev = blk_at(i);
        if (dev == nullptr) {
            continue;
        }
        if (s_scanned_valid[i] && dev->ctx == s_scanned_ctx[i]) {
            continue;
        }
        s_scanned_ctx[i] = dev->ctx;
        s_scanned_valid[i] = true;
        scanned++;
        found += part_scan(i);
    }
    KINFO("blk", "partition scan: %u disk(s), %u partition device(s)", scanned, found);
    return found;
}

#if WENKERNEL_SELFTEST
bool part_selftest() {
    constexpr unsigned kTestSectors = 2048; /* 1 MiB，够放 MBR+EBR+GPT 表 */
    constexpr unsigned kTestBytes = kTestSectors * kSectorSize;
    static unsigned char disk_mem[kTestBytes];
    const bool prev_quiet = s_part_selftest_quiet;
    s_part_selftest_quiet = true;

    bool ok = true;
    /* 自测跑在设备探测之后，真实磁盘可能已在表里；所有计数都相对 base。 */
    const unsigned base = blk_count();
    auto setup_disk = [&](const char* name) -> int {
        memset(disk_mem, 0, sizeof(disk_mem));
        return blk_register(name, kTestSectors, kSectorSize,
                            [](void*, uint64_t lba, void* buf, unsigned sectors, bool write) -> long {
                                if (lba + sectors > kTestSectors) {
                                    return -WENKERNEL_EIO;
                                }
                                const unsigned long off = static_cast<unsigned long>(
                                    lba * kSectorSize);
                                const unsigned long len = sectors * kSectorSize;
                                if (write) {
                                    memcpy(disk_mem + off, buf, len);
                                } else {
                                    memcpy(buf, disk_mem + off, len);
                                }
                                return 0;
                            },
                            nullptr);
    };

    /* ---- 用例 1：MBR（2 主分区 + 扩展链 2 逻辑分区） ---- */
    const int disk0 = setup_disk("ptdisk0");
    ok = ok && disk0 >= 0;
    if (disk0 >= 0) {
        unsigned char* mbr = disk_mem;
        write_mbr_entry(mbr, 0, 0x83, 64, 64);      /* p1: 64..127 */
        write_mbr_entry(mbr, 1, 0x05, 512, 1024);   /* 扩展：512..1535 */
        wr32(mbr, 440, 0xDEADBEEFu);                /* M14.5：磁盘签名 → PARTUUID */
        wr16(mbr, 510, 0xAA55);
        /* EBR@512：逻辑 p5 = 512+8 .. +255；next EBR = 512+512 */
        unsigned char* ebr1 = disk_mem + 512 * kSectorSize;
        write_mbr_entry(ebr1, 0, 0x83, 8, 256);
        write_mbr_entry(ebr1, 1, 0x05, 512, 512);
        wr16(ebr1, 510, 0xAA55);
        /* EBR@1024：逻辑 p6 = 1024+8 .. +255 */
        unsigned char* ebr2 = disk_mem + 1024 * kSectorSize;
        write_mbr_entry(ebr2, 0, 0x83, 8, 256);
        wr16(ebr2, 510, 0xAA55);

        const unsigned n = part_scan(static_cast<unsigned>(disk0));
        /* 契约：part_scan() 返回本次注册成功的分区设备数（MBR 与 GPT 两条路径
         * 一致），0 表示没有分区表或表被拒。 */
        ok = ok && n == 3;
        ok = ok && blk_count() == base + 4;
        /* 名字与容量：p1、p5、p6。按槽位上界遍历（中间可能有空洞）。 */
        auto find = [](const char* want) -> int {
            for (unsigned i = 0; i < kMaxBlockDevices; i++) {
                const BlockDevice* d = blk_at(i);
                if (d == nullptr) {
                    continue;
                }
                unsigned k = 0;
                while (d->name[k] != '\0' && want[k] != '\0' && d->name[k] == want[k]) {
                    k++;
                }
                if (d->name[k] == '\0' && want[k] == '\0') {
                    return static_cast<int>(i);
                }
            }
            return -1;
        };
        const int p1 = find("ptdisk0p1");
        const int p5 = find("ptdisk0p5");
        const int p6 = find("ptdisk0p6");
        ok = ok && p1 >= 0 && p5 >= 0 && p6 >= 0;
        /* M14.5：MBR PARTUUID = 磁盘签名-分区号（逻辑分区同签名）。 */
        char root_name[24] = {0};
        ok = ok && root_resolve("PARTUUID=deadbeef-01", root_name, sizeof(root_name),
                                nullptr) == p1;
        ok = ok && root_resolve("PARTUUID=DEADBEEF-05", root_name, sizeof(root_name),
                                nullptr) == p5;
        ok = ok && root_resolve("PARTUUID=deadbeef-06", root_name, sizeof(root_name),
                                nullptr) == p6;
        if (p1 >= 0) {
            ok = ok && blk_at(static_cast<unsigned>(p1))->sector_count == 64;
        }
        if (p5 >= 0) {
            ok = ok && blk_at(static_cast<unsigned>(p5))->sector_count == 256;
        }
        if (p6 >= 0) {
            ok = ok && blk_at(static_cast<unsigned>(p6))->sector_count == 256;
        }
        /* 窗口翻译：父盘 64 号扇区写入，从 p1 偏移 0 读出同一内容。 */
        if (p1 >= 0) {
            unsigned char pat[kSectorSize];
            unsigned char back[kSectorSize];
            for (unsigned i = 0; i < sizeof(pat); i++) {
                pat[i] = static_cast<unsigned char>(i * 13 + 7);
            }
            memcpy(disk_mem + 64 * kSectorSize, pat, kSectorSize);
            memset(back, 0, sizeof(back));
            ok = ok && blk_read(static_cast<unsigned>(p1), 0, back, kSectorSize) ==
                           static_cast<long>(kSectorSize);
            for (unsigned i = 0; i < sizeof(back) && ok; i++) {
                ok = back[i] == pat[i];
            }
            /* 越界写被 blk 层夹取（返回 0，不落盘），不能静静落到相邻分区。 */
            ok = ok && blk_write(static_cast<unsigned>(p1), 64 * kSectorSize, pat,
                                 kSectorSize) == 0;
        }
        /* 父设备注销要把分区一起带走。 */
        blk_unregister(static_cast<unsigned>(disk0));
        ok = ok && blk_count() == base;
    }

    /* ---- 用例 2：GPT（2 个分区，CRC 正确） ---- */
    const int disk1 = setup_disk("ptdisk1");
    ok = ok && disk1 >= 0;
    if (disk1 >= 0) {
        auto build_gpt = [&](uint32_t* out_hdr_crc, uint32_t* out_ent_crc) {
            memset(disk_mem, 0, sizeof(disk_mem));
            /* 保护性 MBR 是 GPT 盘的一部分：LBA0 的 0 号项填类型 0xEE、起始 1、
             * 长度 = 盘尾之前的全部扇区，并写 0xAA55 引导签名。
             * 没有它，part_scan() 在 rd16(mbr,510) != 0xAA55 处把整盘当「无分区
             * 表」直接返回 0，GPT 头根本不会被读到——早先本用例只写 GPT 头与分区
             * 项，所以 n == 2 必失败，日志里也一条 ptdisk1 都没有。 */
            write_mbr_entry(disk_mem, 0, 0xEE, 1, kTestSectors - 1);
            wr16(disk_mem, 510, 0xAA55);
            unsigned char* hdr = disk_mem + kSectorSize;
            const unsigned char* sig = reinterpret_cast<const unsigned char*>("EFI PART");
            for (unsigned i = 0; i < 8; i++) {
                hdr[i] = sig[i];
            }
            wr32(hdr, 8, 0x00010000);       /* revision */
            wr32(hdr, 12, 92);              /* header size */
            wr64(hdr, 24, 1);               /* my_lba */
            wr64(hdr, 32, kTestSectors - 1);/* alternate_lba */
            wr64(hdr, 40, 40);              /* first_usable */
            wr64(hdr, 48, kTestSectors - 34); /* last_usable */
            wr64(hdr, 72, 2);               /* entry lba */
            wr32(hdr, 80, 128);             /* entry count */
            wr32(hdr, 84, 128);             /* entry size */
            unsigned char* ent = disk_mem + 2 * kSectorSize;
            /* 类型 GUID 用固定非零值即可（只判非零）；唯一 GUID（偏移 16）
             * 与分区名（偏移 56，UTF-16LE）供 M14.5 的 PARTUUID/PARTLABEL
             * 断言使用。 */
            for (unsigned b = 0; b < 16; b++) {
                ent[b] = static_cast<unsigned char>(0xA0 + b);
                ent[16 + b] = static_cast<unsigned char>(0xC0 + b);
                ent[128 + b] = static_cast<unsigned char>(0xB0 + b);
                ent[128 + 16 + b] = static_cast<unsigned char>(0xD0 + b);
            }
            static const char kName0[] = "rootfs";
            static const char kName1[] = "data";
            for (unsigned i = 0; kName0[i] != '\0'; i++) {
                ent[56 + i * 2] = static_cast<unsigned char>(kName0[i]);
            }
            for (unsigned i = 0; kName1[i] != '\0'; i++) {
                ent[128 + 56 + i * 2] = static_cast<unsigned char>(kName1[i]);
            }
            wr64(ent, 32, 64);
            wr64(ent, 40, 191);
            wr64(ent + 128, 32, 512);
            wr64(ent + 128, 40, 1023);
            *out_ent_crc = crc32_ieee(ent, 128 * 128);
            wr32(hdr, 88, *out_ent_crc);
            wr32(hdr, 16, 0);
            *out_hdr_crc = crc32_ieee(hdr, 92);
            wr32(hdr, 16, *out_hdr_crc);
        };
        uint32_t hdr_crc = 0;
        uint32_t ent_crc = 0;
        build_gpt(&hdr_crc, &ent_crc);
        const unsigned n = part_scan(static_cast<unsigned>(disk1));
        ok = ok && n == 2;
        auto find_g = [](const char* want) -> int {
            for (unsigned i = 0; i < kMaxBlockDevices; i++) {
                const BlockDevice* d = blk_at(i);
                if (d == nullptr) {
                    continue;
                }
                unsigned k = 0;
                while (d->name[k] != '\0' && want[k] != '\0' && d->name[k] == want[k]) {
                    k++;
                }
                if (d->name[k] == '\0' && want[k] == '\0') {
                    return static_cast<int>(i);
                }
            }
            return -1;
        };
        const int g1 = find_g("ptdisk1p1");
        const int g2 = find_g("ptdisk1p2");
        ok = ok && g1 >= 0 && g2 >= 0;
        if (g1 >= 0) {
            ok = ok && blk_at(static_cast<unsigned>(g1))->sector_count == 128;
        }
        if (g2 >= 0) {
            ok = ok && blk_at(static_cast<unsigned>(g2))->sector_count == 512;
        }
        /* M14.5：GPT 唯一 GUID（EFI mixed-endian → 文本）与分区名登记后，
         * root=PARTUUID/PARTLABEL 必须解析到对应分区设备。 */
        char root_name[24] = {0};
        ok = ok && root_resolve("PARTUUID=c3c2c1c0-c5c4-c7c6-c8c9-cacbcccdcecf",
                                root_name, sizeof(root_name), nullptr) == g1;
        ok = ok && root_resolve("PARTLABEL=rootfs", root_name, sizeof(root_name),
                                nullptr) == g1;
        ok = ok && root_resolve("PARTUUID=d3d2d1d0-d5d4-d7d6-d8d9-dadbdcdddedf",
                                root_name, sizeof(root_name), nullptr) == g2;
        ok = ok && root_resolve("PARTLABEL=data", root_name, sizeof(root_name),
                                nullptr) == g2;

        /* 篡改分区项（不更新 CRC）→ 整张表必须被拒。 */
        blk_unregister(static_cast<unsigned>(disk1));
        /* 重新注册同名设备（释放分区上下文）。 */
        const int disk2 = setup_disk("ptdisk1");
        ok = ok && disk2 >= 0;
        build_gpt(&hdr_crc, &ent_crc);
        disk_mem[2 * kSectorSize + 40] ^= 0x01; /* 破坏分区项内容 */
        const unsigned bad = part_scan(static_cast<unsigned>(disk2));
        ok = ok && bad == 0;
        blk_unregister(static_cast<unsigned>(disk2));
    }
    ok = ok && blk_count() == base;
    s_part_selftest_quiet = prev_quiet;
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

/* M14.1：块设备注销钩子（blkdev.cpp 在清槽位之前调用）。分区随父设备消失，
 * 分区自身的上下文回收到池里。 */
void part_on_unregister(unsigned index) {
    if (index < kMaxBlockDevices) {
        /* M14.5：分区身份与扫描标记一样按槽位保存，注销时必须一起清掉，
         * 否则复用该槽位的新设备会继承上一台设备的 PARTUUID。 */
        part_identity_clear(index);
        /* 槽位即将被别的设备复用：扫描标记必须一起清掉，否则新设备（ctx 同为
         * nullptr 的整盘）会被当成「已扫描」而漏扫。 */
        s_scanned_ctx[index] = nullptr;
        s_scanned_valid[index] = false;
    }
    const BlockDevice* dev = blk_at(index);
    if (dev == nullptr) {
        return;
    }
    if (is_part_ctx(dev->ctx)) {
        free_part_ctx(static_cast<PartCtx*>(dev->ctx));
        return;
    }
    release_children(index);
}

} // namespace wenkernel::blk

