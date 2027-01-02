/* SPDX-License-Identifier: GPL-3.0-or-later */
/* M14.5：块设备身份解析（blkid）。
 *
 * 目标：`root=UUID=...` / `root=LABEL=...` / `root=PARTUUID=...` /
 * `root=PARTLABEL=...` 与旧的 `root=/dev/<name>` 一样能定位根设备。
 *
 * 数据来源分两层：
 *   1. 文件系统身份：ext2/3/4 超级块（偏移 1024，magic 0xEF53，s_uuid
 *      @0x68、s_volume_name @0x78）与 FAT 引导扇区（扩展 BPB 0x29 后的
 *      卷序列号/卷标）。只读前 2 KiB，不依赖挂载后端。
 *   2. 分区身份：part.cpp 在注册分区时把 GPT 分区项唯一 GUID / 分区名
 *      （UTF-16LE）或 MBR 磁盘签名+分区号登记进来。GPT 分区项在扫描时
 *      已通过 CRC 校验，这里不再重读分区表。
 *
 * 有意不做：不生成 `/dev/disk/by-*` 节点（只解析这些路径形态的 root=
 * 值）；不认 exFAT/NTFS 的卷标（它们本来也不是可挂载的根后端）；不缓存
 * 探测结果（每次启动只解析一次 root=）。
 */

#include "config/build.h"
#include "kernel/blk/blkid.h"

#include "kernel/blk/blkdev.h"
#include "kernel/fs/vfs.h"
#include "kernel/lib/klog.h"
#include "kernel/lib/memory.h"

namespace wenkernel::blk {
namespace {

/* GPT 分区名最长 36 个 UTF-16 码元，UTF-8 最坏 4 字节/码元。 */
constexpr unsigned kMaxUuidText = 40;   /* 36 + NUL */
constexpr unsigned kMaxLabelText = 160; /* 144 + NUL，留余量 */

struct PartIdentity {
    bool used;
    char uuid[kMaxUuidText];
    char label[kMaxLabelText];
};

PartIdentity s_part_ids[kMaxBlockDevices];

/* ---- 字符串小工具（内核无 libc） ---- */
bool str_eq(const char* a, const char* b) {
    if (a == nullptr || b == nullptr) {
        return false;
    }
    unsigned i = 0;
    while (a[i] != '\0' && a[i] == b[i]) {
        i++;
    }
    return a[i] == b[i];
}

char lower_ascii(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

bool starts_with(const char* s, const char* prefix) {
    if (s == nullptr || prefix == nullptr) {
        return false;
    }
    unsigned i = 0;
    while (prefix[i] != '\0') {
        if (s[i] != prefix[i]) {
            return false;
        }
        i++;
    }
    return true;
}

bool starts_with_ci(const char* s, const char* prefix) {
    if (s == nullptr || prefix == nullptr) {
        return false;
    }
    unsigned i = 0;
    while (prefix[i] != '\0') {
        if (lower_ascii(s[i]) != lower_ascii(prefix[i])) {
            return false;
        }
        i++;
    }
    return true;
}

void copy_text(char* dst, unsigned cap, const char* src) {
    if (dst == nullptr || cap == 0) {
        return;
    }
    unsigned i = 0;
    while (src != nullptr && src[i] != '\0' && i + 1 < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

/* 定长字段（ext2 卷标 16B / FAT 卷标 11B）→ C 字符串：遇到 NUL 停止，
 * 再去掉尾部空格填充。 */
void copy_fixed_trimmed(char* dst, unsigned cap, const unsigned char* src,
                        unsigned len) {
    if (dst == nullptr || cap == 0) {
        return;
    }
    unsigned n = 0;
    while (n < len && src[n] != 0) {
        n++;
    }
    while (n > 0 && src[n - 1] == ' ') {
        n--;
    }
    if (n >= cap) {
        n = cap - 1;
    }
    for (unsigned i = 0; i < n; i++) {
        dst[i] = static_cast<char>(src[i]);
    }
    dst[n] = '\0';
}

/* UUID 归一化：只保留十六进制位（忽略连字符），大写转小写。
 * 其他字符视为非法，返回 0。返回有效十六进制位数。 */
unsigned normalize_uuid(const char* in, char* out, unsigned cap) {
    if (in == nullptr || out == nullptr || cap == 0) {
        return 0;
    }
    unsigned n = 0;
    for (const char* p = in; *p != '\0'; ++p) {
        char c = *p;
        if (c == '-') {
            continue;
        }
        c = lower_ascii(c);
        const bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!hex || n + 1 >= cap) {
            out[0] = '\0';
            return 0;
        }
        out[n++] = c;
    }
    out[n] = '\0';
    return n;
}

bool uuid_equal(const char* a, const char* b) {
    char na[64];
    char nb[64];
    const unsigned la = normalize_uuid(a, na, sizeof(na));
    const unsigned lb = normalize_uuid(b, nb, sizeof(nb));
    return la != 0 && la == lb && str_eq(na, nb);
}

/* ---- 小端读写 ---- */
uint16_t rd16(const unsigned char* b, unsigned off) {
    return static_cast<uint16_t>(b[off] | (b[off + 1] << 8));
}

uint32_t rd32(const unsigned char* b, unsigned off) {
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) |
           (static_cast<uint32_t>(b[off + 3]) << 24);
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

/* ---- 身份文本构造 ---- */
void format_fs_uuid(const unsigned char* u, char* out, unsigned cap) {
    static const char kHex[] = "0123456789abcdef";
    if (out == nullptr || cap == 0) {
        return;
    }
    unsigned n = 0;
    auto put = [&](char c) {
        if (n + 1 < cap) {
            out[n++] = c;
        }
    };
    for (unsigned i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            put('-');
        }
        put(kHex[(u[i] >> 4) & 0xF]);
        put(kHex[u[i] & 0xF]);
    }
    out[n] = '\0';
}

/* ---- 文件系统身份探测 ---- */
struct FsIdentity {
    char uuid[kMaxUuidText];
    char label[kMaxLabelText];
};

bool probe_ext2(unsigned slot, FsIdentity* id) {
    unsigned char sb[1024];
    if (blk_read(slot, 1024, sb, sizeof(sb)) != static_cast<long>(sizeof(sb))) {
        return false;
    }
    /* 与 ext2.rs::probe 同一组最低限度判据：magic、inode 计数非零、块大小
     * 与 inode 大小在支持范围内。s_blocks_count 不查：64bit 卷的低 32 位
     * 可能为 0，真正的大容量卷不该在这里被误拒。 */
    if (rd16(sb, 56) != 0xEF53) {
        return false;
    }
    if (rd32(sb, 0) == 0) {
        return false;
    }
    if (rd32(sb, 24) > 2) {
        return false;
    }
    const uint32_t inode_size = rd32(sb, 88);
    if (inode_size < 128 || inode_size > 256) {
        return false;
    }
    format_fs_uuid(sb + 0x68, id->uuid, sizeof(id->uuid));
    copy_fixed_trimmed(id->label, sizeof(id->label), sb + 0x78, 16);
    return true;
}

bool probe_fat(unsigned slot, FsIdentity* id) {
    unsigned char bs[512];
    if (blk_read(slot, 0, bs, sizeof(bs)) != static_cast<long>(sizeof(bs))) {
        return false;
    }
    if (bs[510] != 0x55 || bs[511] != 0xAA) {
        return false;
    }
    const unsigned bps = rd16(bs, 11);
    if (bps != 512 && bps != 1024 && bps != 2048 && bps != 4096) {
        return false;
    }
    const unsigned spc = bs[13];
    if (spc == 0 || (spc & (spc - 1)) != 0) {
        return false;
    }
    const unsigned reserved = rd16(bs, 14);
    const unsigned fats = bs[16];
    const unsigned root_entries = rd16(bs, 17);
    const unsigned total16 = rd16(bs, 19);
    const unsigned fat16 = rd16(bs, 22);
    const unsigned total = total16 != 0 ? total16 : rd32(bs, 32);
    unsigned fat_size = fat16;
    bool fat32 = false;
    if (fat16 == 0) {
        fat32 = true;
        fat_size = rd32(bs, 36);
    }
    if (reserved == 0 || fats == 0 || fats > 4 || fat_size == 0 || total == 0) {
        return false;
    }
    if (!fat32 && root_entries == 0) {
        return false;
    }
    const unsigned root_dir_sectors = (root_entries * 32 + bps - 1) / bps;
    /* 64 位算，避免损坏的 FAT32 BPB（fat_size 接近 2^32）在 32 位里回绕
     * 成一个「看起来合法」的小值。 */
    const uint64_t first_data = static_cast<uint64_t>(reserved) +
                                static_cast<uint64_t>(fats) * fat_size +
                                root_dir_sectors;
    if (first_data >= total) {
        return false;
    }
    /* 卷序列号/卷标只在扩展 BPB（0x29）存在时可信；没有它时对应字段是
     * 引导代码，不能拿来匹配（与 libblkid 的判据一致）。 */
    const unsigned ext_sig_off = fat32 ? 66 : 38;
    if (bs[ext_sig_off] != 0x29) {
        return false;
    }
    const unsigned serial_off = fat32 ? 67 : 39;
    const unsigned label_off = fat32 ? 71 : 43;
    const uint32_t serial = rd32(bs, serial_off);
    /* Linux vfat UUID 文本：`%04X-%04X`（大写十六进制）。 */
    static const char kHex[] = "0123456789ABCDEF";
    id->uuid[0] = kHex[(serial >> 28) & 0xF];
    id->uuid[1] = kHex[(serial >> 24) & 0xF];
    id->uuid[2] = kHex[(serial >> 20) & 0xF];
    id->uuid[3] = kHex[(serial >> 16) & 0xF];
    id->uuid[4] = '-';
    id->uuid[5] = kHex[(serial >> 12) & 0xF];
    id->uuid[6] = kHex[(serial >> 8) & 0xF];
    id->uuid[7] = kHex[(serial >> 4) & 0xF];
    id->uuid[8] = kHex[serial & 0xF];
    id->uuid[9] = '\0';
    copy_fixed_trimmed(id->label, sizeof(id->label), bs + label_off, 11);
    return true;
}

bool probe_fs_identity(unsigned slot, FsIdentity* id) {
    if (id == nullptr) {
        return false;
    }
    id->uuid[0] = '\0';
    id->label[0] = '\0';
    if (probe_ext2(slot, id)) {
        return true;
    }
    return probe_fat(slot, id);
}

PartIdentity* part_identity(unsigned slot) {
    if (slot >= kMaxBlockDevices || !s_part_ids[slot].used) {
        return nullptr;
    }
    return &s_part_ids[slot];
}

enum class RootKind {
    kName,
    kUuid,
    kLabel,
    kPartUuid,
    kPartLabel,
};

} // namespace

void format_gpt_guid(const unsigned char guid[16], char* out, unsigned cap) {
    static const char kHex[] = "0123456789abcdef";
    if (out == nullptr || cap == 0) {
        return;
    }
    unsigned n = 0;
    auto put = [&](char c) {
        if (n + 1 < cap) {
            out[n++] = c;
        }
    };
    auto byte = [&](unsigned v) {
        put(kHex[(v >> 4) & 0xF]);
        put(kHex[v & 0xF]);
    };
    /* EFI GUID 的前三个字段按小端存储，文本形态要按 4-2-2 反序。 */
    byte(guid[3]);
    byte(guid[2]);
    byte(guid[1]);
    byte(guid[0]);
    put('-');
    byte(guid[5]);
    byte(guid[4]);
    put('-');
    byte(guid[7]);
    byte(guid[6]);
    put('-');
    byte(guid[8]);
    byte(guid[9]);
    put('-');
    for (unsigned i = 10; i < 16; i++) {
        byte(guid[i]);
    }
    out[n] = '\0';
}

void format_mbr_partuuid(unsigned disk_signature, unsigned number, char* out,
                         unsigned cap) {
    static const char kHex[] = "0123456789abcdef";
    if (out == nullptr || cap == 0) {
        return;
    }
    unsigned n = 0;
    auto put = [&](char c) {
        if (n + 1 < cap) {
            out[n++] = c;
        }
    };
    for (int shift = 28; shift >= 0; shift -= 4) {
        put(kHex[(disk_signature >> shift) & 0xF]);
    }
    put('-');
    put(kHex[(number >> 4) & 0xF]);
    put(kHex[number & 0xF]);
    out[n] = '\0';
}

void utf16le_to_utf8(const unsigned char* in, unsigned bytes, char* out,
                     unsigned cap) {
    if (out == nullptr || cap == 0) {
        return;
    }
    out[0] = '\0';
    if (in == nullptr) {
        return;
    }
    unsigned n = 0;
    auto put = [&](unsigned char c) {
        if (n + 1 < cap) {
            out[n++] = static_cast<char>(c);
        }
    };
    unsigned i = 0;
    while (i + 1 < bytes) {
        unsigned cp = static_cast<unsigned>(in[i]) | (static_cast<unsigned>(in[i + 1]) << 8);
        i += 2;
        if (cp == 0) {
            break;
        }
        if (cp >= 0xD800 && cp <= 0xDBFF) {
            if (i + 1 < bytes) {
                const unsigned lo =
                    static_cast<unsigned>(in[i]) | (static_cast<unsigned>(in[i + 1]) << 8);
                if (lo >= 0xDC00 && lo <= 0xDFFF) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                    i += 2;
                } else {
                    cp = '?';
                }
            } else {
                cp = '?'; /* 落单的高代理项 */
            }
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
            cp = '?'; /* 落单的低代理项 */
        }
        if (cp < 0x80) {
            put(static_cast<unsigned char>(cp));
        } else if (cp < 0x800) {
            put(static_cast<unsigned char>(0xC0 | (cp >> 6)));
            put(static_cast<unsigned char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            put(static_cast<unsigned char>(0xE0 | (cp >> 12)));
            put(static_cast<unsigned char>(0x80 | ((cp >> 6) & 0x3F)));
            put(static_cast<unsigned char>(0x80 | (cp & 0x3F)));
        } else {
            put(static_cast<unsigned char>(0xF0 | (cp >> 18)));
            put(static_cast<unsigned char>(0x80 | ((cp >> 12) & 0x3F)));
            put(static_cast<unsigned char>(0x80 | ((cp >> 6) & 0x3F)));
            put(static_cast<unsigned char>(0x80 | (cp & 0x3F)));
        }
    }
    out[n] = '\0';
    /* GPT 分区名允许空格填充，尾部空格不属于名字。 */
    while (n > 0 && out[n - 1] == ' ') {
        out[--n] = '\0';
    }
}

void part_identity_set(unsigned slot, const char* partuuid, const char* partlabel) {
    if (slot >= kMaxBlockDevices) {
        return;
    }
    PartIdentity& p = s_part_ids[slot];
    p.used = true;
    copy_text(p.uuid, sizeof(p.uuid), partuuid);
    copy_text(p.label, sizeof(p.label), partlabel);
}

void part_identity_clear(unsigned slot) {
    if (slot >= kMaxBlockDevices) {
        return;
    }
    s_part_ids[slot] = PartIdentity{};
}

int root_resolve(const char* spec, char* out_name, unsigned name_cap,
                 bool* out_identity) {
    if (out_identity != nullptr) {
        *out_identity = false;
    }
    if (out_name != nullptr && name_cap != 0) {
        out_name[0] = '\0';
    }
    if (spec == nullptr || spec[0] == '\0') {
        return -1;
    }
    const char* v = spec;
    if (starts_with(v, "/dev/")) {
        v += 5;
    }
    RootKind kind = RootKind::kName;
    /* 先认 PARTUUID/PARTLABEL，再认 UUID/LABEL：前缀不重叠，顺序只为可读。 */
    if (starts_with(v, "disk/by-partuuid/")) {
        kind = RootKind::kPartUuid;
        v += 17;
    } else if (starts_with(v, "disk/by-partlabel/")) {
        kind = RootKind::kPartLabel;
        v += 18;
    } else if (starts_with(v, "disk/by-uuid/")) {
        kind = RootKind::kUuid;
        v += 13;
    } else if (starts_with(v, "disk/by-label/")) {
        kind = RootKind::kLabel;
        v += 14;
    } else if (starts_with_ci(v, "PARTUUID=")) {
        kind = RootKind::kPartUuid;
        v += 9;
    } else if (starts_with_ci(v, "PARTLABEL=")) {
        kind = RootKind::kPartLabel;
        v += 10;
    } else if (starts_with_ci(v, "UUID=")) {
        kind = RootKind::kUuid;
        v += 5;
    } else if (starts_with_ci(v, "LABEL=")) {
        kind = RootKind::kLabel;
        v += 6;
    }
    if (v[0] == '\0') {
        if (out_identity != nullptr) {
            *out_identity = kind != RootKind::kName;
        }
        return -1;
    }

    int found = -1;
    unsigned matches = 0;
    char chosen[24] = {0};
    for (unsigned i = 0; i < kMaxBlockDevices; i++) {
        const BlockDevice* dev = blk_at(i);
        if (dev == nullptr) {
            continue;
        }
        bool match = false;
        if (kind == RootKind::kName) {
            match = str_eq(dev->name, v);
        } else if (kind == RootKind::kUuid || kind == RootKind::kLabel) {
            FsIdentity id;
            if (probe_fs_identity(i, &id)) {
                match = kind == RootKind::kUuid ? uuid_equal(id.uuid, v)
                                                : str_eq(id.label, v);
            }
        } else {
            const PartIdentity* p = part_identity(i);
            if (p != nullptr) {
                match = kind == RootKind::kPartUuid ? uuid_equal(p->uuid, v)
                                                    : str_eq(p->label, v);
            }
        }
        if (!match) {
            continue;
        }
        matches++;
        if (found < 0) {
            found = static_cast<int>(i);
            copy_text(chosen, sizeof(chosen), dev->name);
        }
    }
    if (matches > 1) {
        KWARN("blk", "root=%s matches %u block devices; using /dev/%s", spec,
              matches, chosen);
    }
    if (found >= 0 && out_name != nullptr && name_cap != 0) {
        copy_text(out_name, name_cap, chosen);
    }
    if (out_identity != nullptr) {
        *out_identity = kind != RootKind::kName;
    }
    return found;
}

void blkid_log_devices() {
    unsigned seen = 0;
    for (unsigned i = 0; i < kMaxBlockDevices; i++) {
        const BlockDevice* dev = blk_at(i);
        if (dev == nullptr) {
            continue;
        }
        FsIdentity id;
        const bool has_fs = probe_fs_identity(i, &id);
        const PartIdentity* p = part_identity(i);
        KINFO("blk", "  %s: fs=%s uuid=%s label=%s partuuid=%s partlabel=%s",
              dev->name, has_fs ? "yes" : "no", has_fs ? id.uuid : "-",
              (has_fs && id.label[0] != '\0') ? id.label : "-",
              (p != nullptr && p->uuid[0] != '\0') ? p->uuid : "-",
              (p != nullptr && p->label[0] != '\0') ? p->label : "-");
        seen++;
    }
    if (seen == 0) {
        KINFO("blk", "  no block devices");
    }
}

/* ---- 自测 ---- */
namespace {

constexpr unsigned kTestDiskSectors = 64; /* 32 KiB，够放超级块/引导扇区 */
unsigned char s_test_disk0[kTestDiskSectors * kSectorSize];
unsigned char s_test_disk1[kTestDiskSectors * kSectorSize];

struct MemDisk {
    unsigned char* data;
};

MemDisk s_test_ctx0 = {s_test_disk0};
MemDisk s_test_ctx1 = {s_test_disk1};

#if WENKERNEL_SELFTEST
long test_disk_io(void* ctx, uint64_t lba, void* buf, unsigned sectors, bool write) {
    MemDisk* d = static_cast<MemDisk*>(ctx);
    if (d == nullptr || d->data == nullptr || sectors == 0) {
        return -WENKERNEL_EINVAL;
    }
    if (lba >= kTestDiskSectors || lba + sectors > kTestDiskSectors) {
        return -WENKERNEL_EIO;
    }
    const unsigned long off = static_cast<unsigned long>(lba * kSectorSize);
    const unsigned long len = static_cast<unsigned long>(sectors) * kSectorSize;
    if (write) {
        memcpy(d->data + off, buf, len);
    } else {
        memcpy(buf, d->data + off, len);
    }
    return 0;
}
#endif /* WENKERNEL_SELFTEST */

/* ext2 身份盘：magic/UUID/卷标齐全。UUID 文本（原始字节序）：
 * 12345678-9abc-def0-1122-334455667788。 */
#if WENKERNEL_SELFTEST
void build_ext2_disk() {
    memset(s_test_disk0, 0, sizeof(s_test_disk0));
    unsigned char* sb = s_test_disk0 + 1024;
    wr32(sb, 0, 64);  /* s_inodes_count */
    wr32(sb, 4, 128); /* s_blocks_count */
    wr32(sb, 24, 0);  /* s_log_block_size：1 KiB */
    wr16(sb, 56, 0xEF53);
    wr32(sb, 88, 128); /* s_inode_size */
    static const unsigned char kUuid[16] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc,
                                            0xde, 0xf0, 0x11, 0x22, 0x33, 0x44,
                                            0x55, 0x66, 0x77, 0x88};
    for (unsigned i = 0; i < 16; i++) {
        sb[0x68 + i] = kUuid[i];
    }
    static const char kLabel[] = "WNROOT";
    for (unsigned i = 0; i < sizeof(kLabel) - 1; i++) {
        sb[0x78 + i] = static_cast<unsigned char>(kLabel[i]);
    }
}
#endif /* WENKERNEL_SELFTEST */

/* FAT16 身份盘：扩展 BPB 0x29 + 序列号 0xABCD1234 + 卷标 WNFAT。 */
#if WENKERNEL_SELFTEST
void build_fat_disk() {
    memset(s_test_disk1, 0, sizeof(s_test_disk1));
    unsigned char* bs = s_test_disk1;
    wr16(bs, 11, 512);              /* bytes/sector */
    bs[13] = 1;                     /* sectors/cluster */
    wr16(bs, 14, 1);                /* reserved sectors */
    bs[16] = 1;                     /* FATs */
    wr16(bs, 17, 16);               /* root entries */
    wr16(bs, 19, kTestDiskSectors); /* total sectors 16 */
    wr16(bs, 22, 1);                /* FAT size 16 */
    bs[38] = 0x29;                  /* extended boot signature */
    wr32(bs, 39, 0xABCD1234u);      /* volume serial */
    static const char kLabel[] = "WNFAT";
    for (unsigned i = 0; i < sizeof(kLabel) - 1; i++) {
        bs[43 + i] = static_cast<unsigned char>(kLabel[i]);
    }
    bs[510] = 0x55;
    bs[511] = 0xAA;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace

#if WENKERNEL_SELFTEST
bool blkid_selftest() {
    build_ext2_disk();
    build_fat_disk();

    bool ok = true;
    const unsigned base = blk_count();
    const int d0 = blk_register("wnblkid0", kTestDiskSectors, kSectorSize,
                                test_disk_io, &s_test_ctx0);
    const int d1 = blk_register("wnblkid1", kTestDiskSectors, kSectorSize,
                                test_disk_io, &s_test_ctx1);
    ok = ok && d0 >= 0 && d1 >= 0;
    if (d0 < 0 || d1 < 0) {
        if (d0 >= 0) {
            blk_unregister(static_cast<unsigned>(d0));
        }
        if (d1 >= 0) {
            blk_unregister(static_cast<unsigned>(d1));
        }
        return false;
    }

    auto expect = [&](const char* spec, int want, bool want_identity) {
        char name[24] = {0};
        bool identity = false;
        const int got = root_resolve(spec, name, sizeof(name), &identity);
        if (got != want || identity != want_identity) {
            KERR("blk", "blkid selftest: %s -> slot %d identity=%u (want %d/%u)",
                 spec, got, identity ? 1u : 0u, want, want_identity ? 1u : 0u);
            return false;
        }
        if (got >= 0) {
            const BlockDevice* dev = blk_at(static_cast<unsigned>(got));
            if (dev == nullptr || !str_eq(name, dev->name)) {
                KERR("blk", "blkid selftest: %s -> wrong name '%s'", spec, name);
                return false;
            }
        }
        return true;
    };

    /* 名字形态（旧行为）。 */
    ok = ok && expect("/dev/wnblkid0", d0, false);
    ok = ok && expect("wnblkid1", d1, false);
    /* ext2 UUID：带连字符/紧凑/大小写混合都应命中。 */
    ok = ok && expect("UUID=12345678-9abc-def0-1122-334455667788", d0, true);
    ok = ok && expect("UUID=123456789ABCDEF01122334455667788", d0, true);
    ok = ok && expect("uuid=12345678-9ABC-DEF0-1122-334455667788", d0, true);
    /* ext2 卷标：精确匹配（Linux blkid 语义），大小写不同不命中。 */
    ok = ok && expect("LABEL=WNROOT", d0, true);
    ok = ok && expect("LABEL=wnroot", -1, true);
    /* FAT 序列号/卷标。 */
    ok = ok && expect("UUID=ABCD-1234", d1, true);
    ok = ok && expect("UUID=abcd1234", d1, true);
    ok = ok && expect("LABEL=WNFAT", d1, true);
    /* 路径别名。 */
    ok = ok && expect("/dev/disk/by-uuid/12345678-9abc-def0-1122-334455667788", d0,
                      true);
    ok = ok && expect("/dev/disk/by-label/WNFAT", d1, true);
    /* 未命中。 */
    ok = ok && expect("UUID=deadbeef-dead-beef-dead-beefdeadbeef", -1, true);
    ok = ok && expect("LABEL=NOPE", -1, true);

    /* 分区身份文本构造（GPT 数据分区 GUID / MBR 签名）。
     * 下面的 16 字节是 GPT 分区项里的磁盘形态（前三个字段小端），
     * 文本形态即 Linux 文件系统数据分区 GUID：
     * 0fc63daf-8484-4772-8e79-3d69d8477de4。 */
    static const unsigned char kGptGuid[16] = {0xaf, 0x3d, 0xc6, 0x0f, 0x84, 0x84,
                                               0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69,
                                               0xd8, 0x47, 0x7d, 0xe4};
    char guid_text[kMaxUuidText];
    format_gpt_guid(kGptGuid, guid_text, sizeof(guid_text));
    ok = ok && str_eq(guid_text, "0fc63daf-8484-4772-8e79-3d69d8477de4");

    char mbr_text[kMaxUuidText];
    format_mbr_partuuid(0xC0FFEE00u, 5, mbr_text, sizeof(mbr_text));
    ok = ok && str_eq(mbr_text, "c0ffee00-05");

    /* UTF-16LE "root fs" → UTF-8。 */
    static const unsigned char kName16[16] = {'r', 0, 'o', 0, 'o', 0, 't', 0,
                                              ' ', 0, 'f', 0, 's', 0, 0,   0};
    char label_utf8[kMaxLabelText];
    utf16le_to_utf8(kName16, sizeof(kName16), label_utf8, sizeof(label_utf8));
    ok = ok && str_eq(label_utf8, "root fs");

    /* PARTUUID / PARTLABEL：身份由 part.cpp 登记，这里直接注入。 */
    part_identity_set(static_cast<unsigned>(d0), guid_text, label_utf8);
    ok = ok && expect("PARTUUID=0FC63DAF-8484-4772-8E79-3D69D8477DE4", d0, true);
    ok = ok && expect("PARTUUID=0fc63daf848447728e793d69d8477de4", d0, true);
    ok = ok && expect("PARTLABEL=root fs", d0, true);
    ok = ok && expect("/dev/disk/by-partuuid/0fc63daf-8484-4772-8e79-3d69d8477de4",
                      d0, true);
    ok = ok && expect("/dev/disk/by-partlabel/root fs", d0, true);
    ok = ok && expect("PARTUUID=c0ffee00-05", -1, true);

    /* 注销后身份必须随槽位清空，不能残留给复用该槽位的设备。 */
    blk_unregister(static_cast<unsigned>(d0));
    blk_unregister(static_cast<unsigned>(d1));
    ok = ok && blk_count() == base;
    ok = ok && root_resolve("PARTUUID=0fc63daf-8484-4772-8e79-3d69d8477de4",
                            nullptr, 0, nullptr) == -1;
    ok = ok && root_resolve("UUID=12345678-9abc-def0-1122-334455667788", nullptr,
                            0, nullptr) == -1;
    return ok;
}
#endif /* WENKERNEL_SELFTEST */

} // namespace wenkernel::blk
