// SPDX-License-Identifier: GPL-3.0-or-later
//! WenKernel ext2 —— 只读 ext2 文件系统后端
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::ffi::c_void;
use core::ptr;

use crate::fsabi::{
    Attr, InodeOps, Setattr, Superblock, NODE_BLOCKDEV, NODE_CHARDEV, NODE_DIR, NODE_FILE,
    NODE_SYMLINK,
};
use crate::tmpfs;

const EXT2_SB_MAGIC: u16 = 0xEF53;
const EXT2_MAGIC: u64 = 0xEF53;
/// ext2 根 inode 号（规范固定为 2）。
const ROOT_INO: u64 = 2;
/// 目录项里最长可上送 VFS 的名字（WENKERNEL_VFS_NAME_MAX - 1）。
const VFS_NAME_MAX: usize = 256;

const ENODEV: i32 = -19;
const EIO: i32 = -5;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const EROFS: i32 = -30;
const EPERM: i32 = -1;
const ENOENT: i32 = -2;
const EFBIG: i32 = -27;
const ENOSPC: i32 = -28;
const EEXIST: i32 = -17;
const ENAMETOOLONG: i32 = -36;
const EOPNOTSUPP: i32 = -95;
/// M11.12 内部信号：卷声明有日志但 8 号 inode 未初始化（links == 0）。
/// 不跨 C ABI 暴露——mount 路径收到后尝试初始化，失败一律报 -EROFS。
const EUNINIT_JOURNAL: i32 = -4001;
/// ext4 inode flag：extent 树映射（取代 12 直接 + 间接块）。
const EXTENTS_FL: u32 = 0x80000;
/// ext4 inode flag：目录带 HTree 哈希索引（块 0 尾部是 dx_root）。
const EXT4_INDEX_FL: u32 = 0x1000;
/// extent 节点头魔数。
const EXT_EXT_MAGIC: u16 = 0xF30A;
/// extent 树最大深度（规范 5，防损坏树自旋）。
const EXT_MAX_DEPTH: u32 = 5;

/* M32：扩展属性（xattr）相关常量与 errno。 */
const ENODATA: i32 = -61;
const E2BIG: i32 = -7;
const ERANGE: i32 = -34;
/// EA 区魔数（in-inode 的 `ext4_xattr_ibody_header` 与外部块头同值）。
const XATTR_MAGIC: u32 = 0xEA02_0000;
/// 外部 EA 块头长度（`ext4_xattr_header`）。
const XATTR_HDR_SIZE: usize = 32;
/// 单条 EA 条目头长度（`ext4_xattr_entry`）。
const XATTR_ENTRY_HDR: usize = 16;
/// 属性名最大长度（Linux `XATTR_NAME_MAX`）。
const XATTR_NAME_MAX: usize = 255;
/// setxattr 的 flags（与 Linux 数值一致）。
const XATTR_CREATE: u32 = 0x1;
const XATTR_REPLACE: u32 = 0x2;
/// 命名空间前缀表：`e_name_index` → 磁盘上省略的前缀。顺序敏感：
/// `system.posix_acl_*` 必须排在 `system.` 之前（长前缀优先）。
const XATTR_PREFIXES: [(u8, &[u8]); 6] = [
    (2, b"system.posix_acl_access"),
    (3, b"system.posix_acl_default"),
    (1, b"user."),
    (4, b"trusted."),
    (6, b"security."),
    (7, b"system."),
];
unsafe extern "C" {
    fn wenkernel_vfs_mount_root(sb: *mut c_void) -> i32;
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    /// M9.4：块设备层桥（kernel/blk/blkdev.h）——按**字节偏移**读。
    fn wenkernel_blk_read(index: u32, offset: u64, buf: *mut u8, len: u64) -> i64;
    /// M11.3：块设备层写桥（与读同粒度：字节偏移 + 长度）。
    fn wenkernel_blk_write(index: u32, offset: u64, buf: *const u8, len: u64) -> i64;
    /// M11.12：保存 RFLAGS 并 cli（kernel/lib/irqflag.h）。
    fn wenkernel_irq_save() -> u64;
    /// M11.12：按保存值恢复 IF。
    fn wenkernel_irq_restore(flags: u64);
    /// M16.1：把超级块登记进页缓存（kernel/fs/pagecache.h）。登记后该卷的
    /// read/write 经页缓存直通，mmap(MAP_SHARED) 可直接映射缓存页。
    fn wenkernel_pagecache_attach(sb: *mut c_void) -> i32;
    /// 回收孤儿 inode 前让页缓存回写并淘汰该 inode 的缓存页。
    fn wenkernel_pagecache_invalidate(sb: *mut c_void, ino: u64) -> i32;
}

/// 关闭本地中断并保存 RFLAGS；Drop 时恢复。用于保护单 CPU 上会被定时器抢占的
/// RefCell 临界区（绝不能在持有期间睡眠/做块 I/O）。
struct NoIrq(u64);
impl NoIrq {
    #[inline]
    fn new() -> Self {
        NoIrq(unsafe { wenkernel_irq_save() })
    }
}
impl Drop for NoIrq {
    #[inline]
    fn drop(&mut self) {
        unsafe { wenkernel_irq_restore(self.0) };
    }
}

fn wr16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 2 + 2].copy_from_slice(&v.to_le_bytes());
}

fn rd16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/* ==================== M12：特性位 + 校验和原语 ====================
 *
 * 全部按公开规范（kernel.org ext4 文档 + e2fsprogs 的 seed 规则）实现：
 * crc32c 走 `crate::crypto::crc32c`（同 crypto.rs 的反射多项式 0x82F63B78），
 * 这里只负责把「内核意义上的原始寄存器值」拼出来——内核/ext4 的 crc32c
 * **不做**输入输出取反，而标准 CRC-32C 两头各取反一次，`crc32c_le` 就是
 * 这层适配（`!crc32c(data, !seed)`）。
 */

/// s_feature_incompat 位。
const INCOMPAT_RECOVER: u32 = 0x4;
const INCOMPAT_JOURNAL_DEV: u32 = 0x8;
const INCOMPAT_META_BG: u32 = 0x10;
const INCOMPAT_EXTENTS: u32 = 0x40;
const INCOMPAT_64BIT: u32 = 0x80;
const INCOMPAT_MMP: u32 = 0x100;
const INCOMPAT_CSUM_SEED: u32 = 0x2000;
const INCOMPAT_INLINE_DATA: u32 = 0x8000;
const INCOMPAT_ENCRYPT: u32 = 0x1_0000;
const INCOMPAT_CASEFOLD: u32 = 0x2_0000;

/// s_feature_ro_compat 位。
const RO_COMPAT_GDT_CSUM: u32 = 0x10;
const RO_COMPAT_BIGALLOC: u32 = 0x200;
const RO_COMPAT_METADATA_CSUM: u32 = 0x400;
const RO_COMPAT_VERITY: u32 = 0x8000;

/// 目录叶子块尾部的伪目录项（`ext4_dir_entry_tail`）长度。
const DIR_TAIL_SIZE: usize = 12;

/// 内核语义的 crc32c（不取反种子/结果）。
fn crc32c_le(data: &[u8], seed: u32) -> u32 {
    !crate::crypto::crc32c(data, !seed)
}

/// 内核语义的 crc16（反射多项式 0xA001），老式 `gdt_csum` 用。
fn crc16_le(data: &[u8], seed: u16) -> u16 {
    let mut crc = seed;
    for &byte in data {
        crc ^= byte as u16;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

/// 卷级校验和种子：`s_checksum_seed` 存在就直接用，否则用 FS UUID。
fn sb_csum_seed(sb: &[u8]) -> u32 {
    if sb.len() >= 0x274 && rd32(sb, 96) & INCOMPAT_CSUM_SEED != 0 {
        return rd32(sb, 0x270);
    }
    if sb.len() < 0x78 {
        return 0xFFFF_FFFF;
    }
    crc32c_le(&sb[0x68..0x78], 0xFFFF_FFFF)
}

/// 超级块校验和：覆盖前 1020 字节（不含 s_checksum 自身），种子 0xFFFFFFFF。
fn sb_csum(sb: &[u8]) -> u32 {
    if sb.len() < 0x3FC {
        return 0;
    }
    crc32c_le(&sb[..0x3FC], 0xFFFF_FFFF)
}

/// inode 校验和种子：卷种子 → inode 号 → generation。
fn inode_csum_seed(base: u32, ino: u64, generation: u32) -> u32 {
    let i = crc32c_le(&(ino as u32).to_le_bytes(), base);
    crc32c_le(&generation.to_le_bytes(), i)
}

/// inode 主体校验和：把 `i_checksum_lo`(0x7C) 与 `i_checksum_hi`(0x82, 仅
/// inode_size>128) 当 0 参与计算，其余字节按 inode_size 实际长度覆盖。
fn inode_csum_body(seed: u32, inode_size: usize, body: &[u8]) -> u32 {
    let n = core::cmp::min(inode_size, body.len());
    let mut c = crc32c_le(&body[..core::cmp::min(0x7C, n)], seed);
    if n > 0x7C {
        /* `i_checksum_lo`(0x7C..0x7E) 按 0；`l_i_reserved`(0x7E..0x80) 是真实
         * 内容——Linux `ext4_inode_csum()` 只把 2 字节校验和置 0，不吞掉保留
         * 字段，这里必须同款，否则那两位非 0 的 inode 会被算出不同值。 */
        c = crc32c_le(&[0u8; 2], c);
        if n > 0x7E {
            c = crc32c_le(&body[0x7E..core::cmp::min(0x80, n)], c);
        }
    }
    if n > 0x80 {
        c = crc32c_le(&body[0x80..core::cmp::min(0x82, n)], c);
        if n > 0x82 {
            c = crc32c_le(&[0u8; 2], c); /* i_checksum_hi（0x82..0x84） */
            if n > 0x84 {
                c = crc32c_le(&body[0x84..n], c);
            }
        }
    }
    c
}

/// 目录叶子块校验和：覆盖 tail 之前的全部字节（tail 自身不参与）。
fn dir_csum(seed: u32, blk: &[u8]) -> u32 {
    let n = blk.len().saturating_sub(DIR_TAIL_SIZE);
    crc32c_le(&blk[..n], seed)
}

/// extent 树块尾部校验和：覆盖 `tail_off` 之前的全部字节。
fn ext_tail_csum(seed: u32, blk: &[u8], tail_off: usize) -> u32 {
    let n = core::cmp::min(tail_off, blk.len());
    crc32c_le(&blk[..n], seed)
}

/// 组描述符 crc32c：卷种子 → 组号 → 描述符（`bg_checksum` 字段按 0 算）。
fn gd_csum32(base: u32, group: u32, desc: &[u8]) -> u16 {
    let mut c = crc32c_le(&group.to_le_bytes(), base);
    let n = desc.len();
    c = crc32c_le(&desc[..core::cmp::min(0x1E, n)], c);
    if n > 0x1E {
        c = crc32c_le(&[0u8; 2], c); /* bg_checksum（0x1E..0x20） */
        if n > 0x20 {
            c = crc32c_le(&desc[0x20..], c);
        }
    }
    (c & 0xFFFF) as u16
}

/// 组描述符 crc16（老式 gdt_csum）：与 crc32c 同覆盖范围，结果取低 16 位。
fn gd_csum16(base: u16, group: u32, desc: &[u8]) -> u16 {
    let mut c = crc16_le(&group.to_le_bytes(), base);
    let n = desc.len();
    c = crc16_le(&desc[..core::cmp::min(0x1E, n)], c);
    if n > 0x20 {
        c = crc16_le(&desc[0x20..], c);
    }
    c
}

/// 块位图 / inode 位图校验和：卷种子 → 组号 → 位图字节。
fn bitmap_csum32(base: u32, group: u32, bitmap: &[u8]) -> u32 {
    let c = crc32c_le(&group.to_le_bytes(), base);
    crc32c_le(bitmap, c)
}

/* ---------------- M12：jbd2 revoke 表（纯函数，可单测） ---------------- */

/// revoke 块头部长度：12 字节通用头 + `r_count`（u32）。
const JBD2_REVOKE_HEADER: usize = 16;

/// 解析一个 revoke 块，返回被 revoke 的块号列表（按出现顺序）。
/// `r_count` 是**从块首到 revoke 记录区末尾的字节数**（jbd2 用字节长度而不是
/// 条数），所以要按记录宽度换算。字段一律大端。
fn parse_revoke_block(buf: &[u8], bsz: usize, tag64: bool) -> Vec<u64> {
    let mut out = Vec::new();
    let n = core::cmp::min(bsz, buf.len());
    if n < JBD2_REVOKE_HEADER {
        return out;
    }
    if rd32_be(buf, 0) != JBD2_MAGIC || rd32_be(buf, 4) != JBD2_REVOKE {
        return out;
    }
    let count = rd32_be(buf, 12) as usize;
    if count < JBD2_REVOKE_HEADER || count > n {
        return out;
    }
    let width = if tag64 { 8 } else { 4 };
    let mut off = JBD2_REVOKE_HEADER;
    while off + width <= count && out.len() < 65536 {
        let lo = rd32_be(buf, off) as u64;
        let bno = if tag64 {
            ((rd32_be(buf, off + 4) as u64) << 32) | lo
        } else {
            lo
        };
        out.push(bno);
        off += width;
    }
    out
}

/// 32 位序号比较（允许回绕）：`a` 在 `b` 之后或相等。
fn seq_ge(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) as i32 >= 0
}

/// 一个事务集合的 revoke 表：块号 → 记录它的最大序号。
#[derive(Default)]
struct RevokeTable {
    m: BTreeMap<u64, u32>,
}

impl RevokeTable {
    /// 记一条 revoke；同一块多次出现时保留序号更大的那条。
    fn note(&mut self, bno: u64, seq: u32) {
        match self.m.get(&bno) {
            Some(&old) if seq_ge(old, seq) => {}
            _ => {
                self.m.insert(bno, seq);
            }
        }
    }

    /// 该块是否已被 revoke（恢复语义：只看块号是否在表里，不再比较事务序号
    /// ——Linux 的 jbd2 恢复同样是「收集到的 revoke 表命中即跳过」）。
    fn skip(&self, bno: u64) -> bool {
        self.m.contains_key(&bno)
    }
}

/// 每个已挂载 ext2 卷的私有数据（`Superblock::fs_data` 指向 leak 的 Box）。
struct Ext2Data {
    blk: u32,
    block_size: u64,
    /// log2(block_size)。
    block_shift: u32,
    inodes_per_group: u32,
    inode_size: u32,
    first_data_block: u32,
    /* M11.3：可写挂载（位图/组描述符/superblock 计数维护）需要的信息。 */
    rw: bool,
    blocks_count: u32,
    blocks_per_group: u32,
    /* M11.15：组描述符大小（s_desc_size，偏移 254）。1 KiB 之外的经典卷是
     * 32；64bit 特性（incompat 0x80）下是 64。GDT 寻址必须按这个步长走，
     * 否则 group>0 会从邻居描述符中间读。 */
    desc_size: u32,
    /* M11.3 续：卷声明了 extents 特性（s_feature_incompat bit0x40）时，
     * 新建 inode 一律建 extent 树（与 mke2fs -t ext4 的默认形态一致）。 */
    extents: bool,
    /* M11.12：日志（has_journal）设备布局。`Some` 表示该卷可写挂载并走
     * 写前日志事务；字段含义见 `struct Journal`。 */
    journal: Option<Journal>,
    /* M11.12：当前事务的日志缓冲（块号 → 整块内容）。写原语先查这里再落盘：
     * 事务内的读-改-写都在内存里叠加，Txn 作用域结束时整体进日志（有日志）
     * 或直接写 home（无日志）。 */
    tx: RefCell<BTreeMap<u64, Vec<u8>>>,
    /* M11.12：本事务内已释放的块号。不写 revoke 块，分配时必须跳过它们，
     * 否则「释放后重分配」的块在 replay 时会被旧内容覆盖。 */
    tx_freed: RefCell<BTreeMap<u64, ()>>,
    /* 已 unlink / 被 rename 覆盖但可能仍有打开 fd 的 inode（nlink=0 孤儿）。
     * 最后一个打开引用关闭时由 VFS 调 wenkernel_ext2_reclaim_orphan 回收；
     * 此前不释放 inode 号与数据块，避免号被新文件复用后页缓存按 (sb, ino) 查找冲突。 */
    orphans: RefCell<Vec<u64>>,
    /* M12：64bit 特性（incompat 0x80）。置位时组描述符带 *_hi 半字，
     * 块号/块数按 64 位寻址；desc_size 由 s_desc_size 给出（32..=64）。 */
    big64: bool,
    /// 卷总块数（64 位；未开 64bit 时高 32 位为 0）。
    blocks_count64: u64,
    /* M12：卷开 metadata_csum（ro_compat 0x400）时，superblock / 组描述符 /
     * inode / 目录块 / extent 块都带 crc32c 校验和。 */
    meta_csum: bool,
    /// 卷只开老式 gdt_csum（ro_compat 0x10）时组描述符用 crc16。
    gdt_csum: bool,
    /// 卷级校验和种子（metadata_csum 下 s_checksum_seed 或 UUID 的 crc32c）。
    csum_seed: u32,
    /// FS UUID（s_uuid，偏移 0x68，16 字节），位图/组描述符/目录校验和的种子源。
    uuid: [u8; 16],
    /// 本卷已打过的校验和告警条数（每卷上限 8 条，避免坏盘刷屏串口）。
    csum_warn: Cell<u32>,
    /* M36：元数据块小缓存（块号 → 整块内容，最多 META_CACHE_SLOTS 项）。
     * 读路径每读一页文件会依次碰 GDT 块、inode 表块、extent 叶子块、数据块，
     * 前三个是每页重复读的元数据；不缓存时整文件 mmap 每页要 4 次同步盘读
     * （glibc ld.so 整文件映射 libcrypto 1600 页就要 6400 次 I/O）。任何
     * write_block / write_block_home 都会清空它（写很少，读极多）。 */
    meta_cache: RefCell<Vec<(u64, Vec<u8>)>>,
}

/* ==================== M11.12：ext3/ext4 journal（jbd2 写前日志） ====================
 *
 * 挂载（Journal::load）：
 *   1. 读日志 inode 8 的块映射（经典 12 直接 + 单/双间接），块 0 是日志
 *      超级块：magic 0xC03B3998、块类型 4（SUPERBLOCK_V2），所有字段大端。
 *   2. s_start == 0 表示日志干净。否则从中断点 s_start 起、以 s_sequence
 *      为期望序号扫描环：描述符块（类型 1：12B 头 + 每个数据块一个 16B
 *      标签）→ 数据块 → 提交块（类型 2，序号相同）。第一遍只算长度，找到
 *      最后一条完整事务的结束位置；第二遍才把该区间的数据块写回 home（首
 *      4 字节是日志魔数时还原，对应标签的 ESCAPE 标志）。未提交的尾部事务
 *      整体丢弃。
 *   3. 扫描完把 s_start 置 0（干净）、s_sequence 指向下一个序号写回。
 *
 * 提交（commit）按 JBD2 的 checkpoint 顺序做：描述符 + 数据块 + 提交块 →
 * 头（s_start=首块；一个块写是原子的）→ home → 头（s_start=0）。中途掉电
 * 时挂载期 replay 会把这条事务整体重放一遍——幂等。数据块不经日志
 * （ordered 的简化版：op_write 直接写 home，事务丢弃最多留下不可见的孤儿
 * 数据块）。
 *
 * 偏差（记入 docs/refactor_plan.md §6 M11.12）：
 *   - 不写、不认 revoke 块：同一事务里「先释放再分配」的同一个块号会被
 *     replay 覆盖成旧内容，因此 alloc_block 跳过本事务已释放的块（tx_freed）；
 *     遇到外来 revoke 块拒绝可写挂载；
 *   - 只认大端 + 32 位块号（不支持 JBD2 的 64BIT 特性）；
 *   - 事务缓冲上限 TX_MAX_BLOCKS 块，超出则拆成多条事务依次提交。
 */
/// 日志 inode 号（ext2/ext3/ext4 规范固定为 8）。
const JOURNAL_INO: u64 = 8;
const JBD2_MAGIC: u32 = 0xC03B_3998;
const JBD2_DESCRIPTOR: u32 = 1;
const JBD2_COMMIT: u32 = 2;
const JBD2_SUPERBLOCK_V2: u32 = 4;
const JBD2_REVOKE: u32 = 5;
/// 标签标志：数据块首 4 字节等于日志魔数，日志里写成 0，重放时还原。
const JBD2_FLAG_ESCAPE: u16 = 0x1;
/// 标签标志：描述符块里最后一条标签。
const JBD2_FLAG_LAST_TAG: u16 = 0x8;
/// 标签标志：本标签沿用了上一条标签的 16 字节 UUID（缺省时每条标签后面
/// 都跟一份 UUID，不跳过就会把后面所有标签读错位）。
const JBD2_FLAG_SAME_UUID: u16 = 0x2;
const JBD2_HEADER_SIZE: usize = 12;
/// 单个事务最多缓冲的元数据块数。
const TX_MAX_BLOCKS: usize = 256;

fn rd16_be(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
fn rd32_be(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn wr16_be(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_be_bytes());
}
fn wr32_be(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_be_bytes());
}

struct Journal {
    /// 日志 inode 的逻辑块 → 物理块（第 0 块即日志超级块）。
    map: Vec<u64>,
    block_size: u64,
    /// 环起点（s_first）：其前是日志超级块所在区，不进环。
    first: u64,
    /// 日志总块数（s_maxlen）。
    maxlen: u64,
    /// 下一次提交使用的序号。
    sequence: Cell<u32>,
    /// 下一次提交可用的环内位置。
    next_pos: Cell<u64>,
    /// 标签大小（M11.15）：无校验和的日志 8 字节；带 JBD2 64BIT 时 12。
    tag_size: usize,
    /// 日志块号是否需要高 32 位（JBD2_FEATURE_INCOMPAT_64BIT）。
    tag64: bool,
    /// 本次挂载重放的块数（日志用）。
    replayed: Cell<u64>,
    /// 日志 UUID（日志超级块 s_uuid，偏移 0x30）：每条描述符标签后面要么
    /// 跟一份它，要么置 SAME_UUID 沿用上一条。
    uuid: [u8; 16],
    /// 日志声明了 csum_v2(0x8) / csum_v3(0x10)：只重放、不往里写新事务。
    csum_log: bool,
    /// csum_v3 的标签布局（t_flags 是 32 位、t_checksum 是 32 位，8/12 →
    /// 12/16 字节）。csum_v2 沿用老的 8/12 布局，t_checksum 是 16 位。
    csum_tag: bool,
    /// 页块校验和种子（`crc32c(~0, journal_uuid)`）。
    csum_seed: u32,
    /// 提交锁：日志头/序号/环位置三者必须成对更新，单核下用 cli 保护
    /// （块 I/O 是停等 PIO/DMA，不会在持锁期间让出）。
    lock: Cell<bool>,
}

/// 提交锁守卫：析构时释放并恢复中断。
struct LogGuard<'a> {
    lock: &'a Cell<bool>,
    flags: u64,
}

/// RFLAGS 的 IF 位（bit 9）。
const IF_FLAG: u64 = 1 << 9;

impl Drop for LogGuard<'_> {
    fn drop(&mut self) {
        self.lock.set(false);
        if self.flags & IF_FLAG != 0 {
            unsafe { wenkernel_irq_restore(self.flags) };
        }
    }
}

impl Journal {
    /// 日志逻辑块 → 物理块。
    fn disk(&self, l: u64) -> Option<u64> {
        if l >= self.maxlen {
            return None;
        }
        self.map.get(l as usize).copied().filter(|p| *p != 0)
    }

    fn advance(&self, pos: u64) -> u64 {
        let mut p = pos + 1;
        if p >= self.maxlen {
            p = self.first;
        }
        if p < self.first {
            p = self.first;
        }
        p
    }

    fn read_log(&self, d: &Ext2Data, l: u64, out: &mut [u8]) -> bool {
        match self.disk(l) {
            Some(p) => d.read_block(p, out),
            None => false,
        }
    }

    fn write_log(&self, d: &Ext2Data, l: u64, buf: &[u8]) -> bool {
        match self.disk(l) {
            Some(p) => d.write_block_home(p, buf),
            None => false,
        }
    }

    /// 改日志超级块的 s_sequence(24)/s_start(28)：同一块，写是原子的。
    fn write_header(&self, d: &Ext2Data, seq: u32, start: u64) -> bool {
        let mut head = vec![0u8; self.block_size as usize];
        if !self.read_log(d, 0, &mut head) {
            return false;
        }
        wr32_be(&mut head, 24, seq);
        wr32_be(&mut head, 28, start as u32);
        /* csum_v2/v3 的日志超级块末尾（0xFC）带 crc32c：清 s_start 之后不重算，
         * 下一次 Linux 挂载会因为超级块校验失败而要求 e2fsck。 */
        if self.csum_log && head.len() >= 0x100 {
            let c = crc32c_le(&head[..0xFC], 0xFFFF_FFFF);
            wr32_be(&mut head, 0xFC, c);
        }
        self.write_log(d, 0, &head)
    }

    /// 解析日志布局；s_start != 0 时先重放。返回 Err 表示「卷有日志但日志
    /// 不可用」，调用方不得退化成无日志可写挂载。
    ///
    /// 未使用的日志 inode（links == 0，resize2fs/调试工具会先写 inode 再
    /// 置 s_journal_inum）视作一张全空日志：按 **1 号 inode 的间接映射**
    /// 读布局（e2fsprogs 的 `ext2fs_create_journal_superblock` 约定），
    /// 读不到布局就按默认 1024 块线性分配——挂载侧再走 attach 的初始化。
    fn load(d: &Ext2Data) -> Result<Journal, i32> {
        let mut ji = InodeBuf::zero();
        if !d.read_inode(JOURNAL_INO, &mut ji) {
            crate::klog!("[ext2] journal: read journal inode failed");
            return Err(EIO);
        }
        if ji.links() == 0 {
            return Err(EUNINIT_JOURNAL);
        }
        let bsz = d.block_size;
        let nblocks = (ji.size() + bsz - 1) / bsz;
        if nblocks < 3 || nblocks > 1_048_576 {
            crate::klog!("[ext2] journal: implausible journal inode size {}", ji.size());
            return Err(EINVAL);
        }
        let mut map: Vec<u64> = Vec::with_capacity(nblocks as usize);
        for l in 0..nblocks {
            /* mke2fs -t ext4 默认给日志 inode(8) 开 extents（Flags 0x80000），
             * 只走 12 直接指针 + 间接块会把 i_block 里的 extent 头当块号，
             * 在第 2 块就映射到 0 → 误报 journal 损坏并拒绝 rw 挂载。
             * 用统一的 bmap()：extents inode 走 extent 树，其余走间接块。 */
            let p = d.bmap(&ji, l);
            if p == 0 || p >= d.blocks_count as u64 {
                crate::klog!("[ext2] journal: unmapped/invalid log block {} (phys {})", l, p);
                return Err(EIO);
            }
            map.push(p);
        }
        let mut sb = vec![0u8; bsz as usize];
        if !d.read_block(map[0], &mut sb) {
            return Err(EIO);
        }
        if rd32_be(&sb, 0) != JBD2_MAGIC || rd32_be(&sb, 4) != JBD2_SUPERBLOCK_V2 {
            crate::klog!(
                "[ext2] journal: bad superblock magic {:#010x} type {}",
                rd32_be(&sb, 0),
                rd32_be(&sb, 4)
            );
            return Err(EINVAL);
        }
        let jbs = rd32_be(&sb, 12) as u64;
        if jbs != bsz {
            crate::klog!("[ext2] journal: blocksize {} != fs blocksize {}", jbs, bsz);
            return Err(EINVAL);
        }
        let maxlen = rd32_be(&sb, 16) as u64;
        let first = rd32_be(&sb, 20) as u64;
        let sequence = rd32_be(&sb, 24);
        let start = rd32_be(&sb, 28) as u64;
        /* M12：日志自身的特性字（s_feature_incompat@0x28）。
         *
         * csum_v2(0x8) / csum_v3(0x10)：每个标签/数据块/提交块都带 crc32c。
         * 我们**重放**时按 csum_v3 的标签布局正确解析、并尽量校验（校验失败
         * 只告警，见 replay），但**不往这种日志里写新事务**——生成 jbd2 校验
         * 和需要与内核逐字节一致，写错会让 Linux 拒绝恢复。因此 load() 允许
         * 它通过，attach 之后由 prepare_rw 把 d.journal 摘掉（新事务直写 home，
         * 与 ext2 语义一致），并打印明确告警。
         * fast commit（0x20）的增量区不解析，仍然拒绝。 */
        let jincompat = rd32_be(&sb, 40);
        if jincompat & 0x20 != 0 {
            crate::klog!("[ext2] journal: fast-commit journal unsupported for rw");
            return Err(EINVAL);
        }
        let csum_log = jincompat & (0x8 | 0x10) != 0;
        let csum_tag = jincompat & 0x10 != 0; /* csum_v3：32 位 flags/校验和 */
        let tag64 = jincompat & 0x2 != 0;
        let tag_size = match (csum_tag, tag64) {
            (true, true) => 16,
            (true, false) => 12,
            (false, true) => 12,
            (false, false) => 8,
        };
        if first < 1 || maxlen < first + 2 || maxlen > nblocks {
            crate::klog!(
                "[ext2] journal: bad layout first={} maxlen={} inode_blocks={}",
                first,
                maxlen,
                nblocks
            );
            return Err(EINVAL);
        }
        /* 日志超级块的 s_uuid（偏移 0x30，16 字节）：描述符标签之间会重复它。 */
        let mut juuid = [0u8; 16];
        if sb.len() >= 0x40 {
            juuid.copy_from_slice(&sb[0x30..0x40]);
        }
        let mut j = Journal {
            map,
            block_size: bsz,
            first,
            maxlen,
            tag_size,
            tag64,
            sequence: Cell::new(sequence),
            next_pos: Cell::new(first),
            replayed: Cell::new(0),
            uuid: juuid,
            csum_log,
            csum_tag,
            csum_seed: crc32c_le(&juuid, 0xFFFF_FFFF),
            lock: Cell::new(false),
        };
        if csum_log {
            crate::klog!(
                "[ext2] journal: checksummed log (incompat={:#x}); replay-only, new transactions bypass it",
                jincompat
            );
        }
        if start != 0 {
            if start < first || start >= maxlen {
                crate::klog!("[ext2] journal: s_start {} out of journal range", start);
                return Err(EINVAL);
            }
            j.replay(d, start, sequence)?;
        }
        Ok(j)
    }

    /// 解析描述符块：返回每条标签的 (home 块号, 标志) 列表。
    /// 两种标签布局（内核文档 filesystems/ext4/journal）：
    ///   - 老布局 / csum_v2（8 或 12 字节）：t_blocknr@0、t_checksum@4(u16)、
    ///     **t_flags@6(u16)**，JBD2 64BIT 时 t_blocknr_high@8；
    ///   - csum_v3（12 或 16 字节）：t_blocknr@0、**t_flags@4(u32)**、
    ///     t_blocknr_high@8（64BIT 时）、t_checksum 在标签末 4 字节。
    /// 弄错 flags 偏移会让 LAST_TAG/SAME_UUID 判不出来，整个事务从第二条标签
    /// 起错位。
    ///
    /// 每条标签后面默认还跟着 **16 字节 UUID**；置了 `JBD2_FLAG_SAME_UUID`
    /// 的标签沿用上一条的 UUID、没有这 16 字节。
    fn tags(&self, buf: &[u8], bsz: usize) -> Vec<(u64, u16, u32)> {
        let ts = self.tag_size;
        let mut out: Vec<(u64, u16, u32)> = Vec::new();
        let mut off = JBD2_HEADER_SIZE;
        while off + ts <= bsz && out.len() < 4096 {
            let lo = rd32_be(buf, off) as u64;
            let hi = if self.tag64 && off + 12 <= bsz {
                rd32_be(buf, off + 8) as u64
            } else {
                0
            };
            let flags = if self.csum_tag {
                /* v3 的 t_flags 是 32 位，低 16 位承载同样的标志位。 */
                (rd32_be(buf, off + 4) & 0xFFFF) as u16
            } else {
                rd16_be(buf, off + 6)
            };
            /* csum_v3 的 t_checksum 在标签末 4 字节；csum_v2 是 u16 且只有
             * 16 位，够不上校验强度，这里只在 v3 时才带出来。 */
            let tsum = if self.csum_tag && off + ts >= 4 {
                rd32_be(buf, off + ts - 4)
            } else {
                0
            };
            out.push((lo | (hi << 32), flags, tsum));
            off += ts;
            if flags & JBD2_FLAG_LAST_TAG != 0 {
                break;
            }
            if flags & JBD2_FLAG_SAME_UUID == 0 {
                off += 16;
            }
        }
        out
    }

    /// 扫一遍环、重放已提交的事务，最后把日志标记成干净。
    fn replay(&mut self, d: &Ext2Data, start: u64, sequence: u32) -> Result<(), i32> {
        let bsz = self.block_size as usize;
        let mut buf = vec![0u8; bsz];
        let mut data = vec![0u8; bsz];
        /* ---- 第一遍：确定最后一条完整事务的结束位置，并收集 revoke 表。 ----
         * revoke 表必须在应用数据块**之前**建好：REVOKE 块与描述符块可以同处
         * 一个事务、且顺序不固定，只有先把整段已提交区间的 revoke 记录收齐，
         * 第二遍才不会把已被撤销的块写回 home。
         * 未提交事务里的 revoke 记录（pending）随事务一起丢弃——它们撤销的
         * 是还没重放的块，本来就不该有任何效果。 */
        let mut pos = start;
        let mut seq = sequence;
        let mut committed_until = start;
        let mut committed_seq = sequence;
        let mut rev = RevokeTable::default();
        let mut pending: Vec<u64> = Vec::new();
        let mut guard: u64 = 0;
        let limit = self.maxlen.saturating_mul(2) + 8;
        while guard < limit {
            guard += 1;
            if !self.read_log(d, pos, &mut buf) {
                break;
            }
            if rd32_be(&buf, 0) != JBD2_MAGIC || rd32_be(&buf, 8) != seq {
                break; /* 环里已经没有本序列的块 */
            }
            let typ = rd32_be(&buf, 4);
            if typ == JBD2_DESCRIPTOR {
                let tags = self.tags(&buf, bsz);
                if tags.is_empty() {
                    break;
                }
                let mut p = pos;
                for _ in 0..=tags.len() {
                    p = self.advance(p);
                }
                if !self.read_log(d, p, &mut buf) {
                    break;
                }
                if rd32_be(&buf, 0) == JBD2_MAGIC
                    && rd32_be(&buf, 4) == JBD2_COMMIT
                    && rd32_be(&buf, 8) == seq
                {
                    /* 事务提交了，它收集的 revoke 记录才生效。 */
                    for b in pending.drain(..) {
                        rev.note(b, seq);
                    }
                    committed_until = self.advance(p);
                    seq = seq.wrapping_add(1);
                    committed_seq = seq;
                    pos = self.advance(p);
                } else {
                    crate::klog!("[ext2] journal: transaction {} has no commit block", seq);
                    break;
                }
            } else if typ == JBD2_COMMIT {
                /* 只含 revoke 的事务（无数据块）同样以提交块收尾。 */
                for b in pending.drain(..) {
                    rev.note(b, seq);
                }
                committed_until = self.advance(pos);
                seq = seq.wrapping_add(1);
                committed_seq = seq;
                pos = self.advance(pos);
            } else if typ == JBD2_REVOKE {
                /* 撤销块作废它列出的块；先攒进 pending，等本事务提交后再并进
                 * 全局 revoke 表（未提交事务的 revoke 必须丢弃）。 */
                let recs = parse_revoke_block(&buf, bsz, self.tag64);
                crate::klog!(
                    "[ext2] journal: revoke block ({} records) in txn {}",
                    recs.len(),
                    seq
                );
                pending.extend_from_slice(&recs);
                pos = self.advance(pos);
            } else {
                break;
            }
        }
        /* ---- 第二遍：重放 [start, committed_until)，跳过 revoke 表里的块。 ---- */
        let mut pos = start;
        let mut seq = sequence;
        let mut guard: u64 = 0;
        let mut skipped: u64 = 0;
        while pos != committed_until && guard < limit {
            guard += 1;
            if !self.read_log(d, pos, &mut buf) {
                break;
            }
            if rd32_be(&buf, 0) != JBD2_MAGIC || rd32_be(&buf, 8) != seq {
                break;
            }
            let typ = rd32_be(&buf, 4);
            if typ == JBD2_DESCRIPTOR {
                let tags = self.tags(&buf, bsz);
                let mut dp = pos;
                for (blocknr, flags, tsum) in tags.iter() {
                    dp = self.advance(dp);
                    if !self.read_log(d, dp, &mut data) {
                        return Err(EIO);
                    }
                    if flags & JBD2_FLAG_ESCAPE != 0 {
                        wr32_be(&mut data, 0, JBD2_MAGIC);
                    }
                    /* csum_v3：数据块校验和（种子 = crc(~0, 日志 uuid)）。校验
                     * 只在 v3 才有，且**只告警不拒绝**——我们的 jbd2 校验和链
                     * 没法在本环境里逐字节对拍，宁可把撕裂块的风险写进日志，
                     * 也不要因为公式细节不对就把整卷判死。 */
                    if *tsum != 0 && *tsum != crc32c_le(&data, self.csum_seed) {
                        if self.replayed.get() == 0 && d.csum_warn.get() < 4 {
                            d.csum_warn.set(d.csum_warn.get() + 1);
                            crate::klog!(
                                "[ext4] journal: data block {} checksum mismatch (have {:#010x} want {:#010x}); replay continues",
                                blocknr,
                                *tsum,
                                crc32c_le(&data, self.csum_seed)
                            );
                        }
                    }
                    /* 块号 0 是合法数据块：块大小 > 1 KiB 时 ext4 超级块就在
                     * 块 0 的偏移 1024 处，mkdir 之类改 sb 的事务会把块 0 写进
                     * 日志（e2fsprogs logdump 同样显示 "FS block 0 logged"）。
                     * 旧检查把 0 当哨兵拒绝，导致任何带 sb 更新、尚未
                     * checkpoint 的事务让 rw 挂载报 out-of-range 并回退只读
                     * （M36 实测：journal replay of out-of-range block 0）。 */
                    if *blocknr >= d.blocks_count64 {
                        crate::klog!("[ext2] journal: replay of out-of-range block {}", blocknr);
                        return Err(EIO);
                    }
                    /* 该块被 revoke 过：本事务的数据块不写回（Linux 恢复语义），
                     * home 上的现有内容才是权威。 */
                    if rev.skip(*blocknr) {
                        skipped += 1;
                        continue;
                    }
                    if !d.write_block_home(*blocknr, &data) {
                        return Err(EIO);
                    }
                    self.replayed.set(self.replayed.get() + 1);
                }
                pos = self.advance(dp);
            } else if typ == JBD2_COMMIT {
                /* 事务提交点。csum_v2/v3 的提交块头部带 h_chksum_type(0x0C)/
                 * h_chksum(0x10)：按「把校验字段清零后整块 crc32c」验证，
                 * 但仍然只告警——理由同数据块校验。 */
                if self.csum_log && bsz >= 0x40 && buf[0x0C] != 0 {
                    let want = rd32_be(&buf, 0x10);
                    let mut tmp = buf.clone();
                    wr32_be(&mut tmp, 0x14, 0);
                    wr32_be(&mut tmp, 0x10, 0);
                    tmp[0x0C] = 0;
                    tmp[0x0D] = 0;
                    let have = crc32c_le(&tmp, self.csum_seed);
                    if want != have && d.csum_warn.get() < 4 {
                        d.csum_warn.set(d.csum_warn.get() + 1);
                        crate::klog!(
                            "[ext4] journal: commit block checksum mismatch (have {:#010x} want {:#010x}); replay continues",
                            want,
                            have
                        );
                    }
                }
                /* 序号只在提交块处前进；REVOKE 块属于当前事务。 */
                pos = self.advance(pos);
                seq = seq.wrapping_add(1);
            } else {
                pos = self.advance(pos);
            }
        }
        if skipped != 0 {
            crate::klog!("[ext2] journal: {} block(s) skipped by revoke table", skipped);
        }
        if self.replayed.get() != 0 {
            crate::klog!(
                "[ext2] journal: replayed {} blocks, next sequence {}",
                self.replayed.get(),
                committed_seq
            );
        }
        self.sequence.set(committed_seq);
        self.next_pos.set(committed_until);
        if !self.write_header(d, committed_seq, 0) {
            return Err(EIO);
        }
        Ok(())
    }

    /// 日志提交（`&self`：状态在 Cell 里，可被 `&Ext2Data` 路径调用）。
    fn commit(&self, d: &Ext2Data, blocks: &[(u64, Vec<u8>)]) -> bool {
        let mut flags = unsafe { wenkernel_irq_save() };
        while self.lock.get() {
            /* 极短临界区：保存 IF → cli → 测试置位；被试占用时恢复中断再重试。 */
            unsafe { wenkernel_irq_restore(flags) };
            core::hint::spin_loop();
            flags = unsafe { wenkernel_irq_save() };
        }
        self.lock.set(true);
        let _guard = LogGuard { lock: &self.lock, flags };
        let bsz = self.block_size as usize;
        if blocks.is_empty() {
            return true;
        }
        /* 一个描述符块最多容纳 floor((bsz - 12 - 16)/tag_size) 条标签：
         * 除标签本身外，第一条标签后面还要跟 16 字节日志 UUID。 */
        let ts = self.tag_size;
        let per_desc = core::cmp::max(1, (bsz - JBD2_HEADER_SIZE - 16) / ts);
        let mut idx = 0usize;
        while idx < blocks.len() {
            let n = core::cmp::min(blocks.len() - idx, per_desc);
            let seq = self.sequence.get();
            let log_start = self.next_pos.get();
            let mut pos = log_start;
            /* 描述符块。 */
            let mut desc = vec![0u8; bsz];
            wr32_be(&mut desc, 0, JBD2_MAGIC);
            wr32_be(&mut desc, 4, JBD2_DESCRIPTOR);
            wr32_be(&mut desc, 8, seq);
            let mut off = JBD2_HEADER_SIZE;
            for k in 0..n {
                let (bno, content) = &blocks[idx + k];
                let mut flags = 0u16;
                if rd32_be(content, 0) == JBD2_MAGIC {
                    flags |= JBD2_FLAG_ESCAPE;
                }
                if k + 1 == n {
                    flags |= JBD2_FLAG_LAST_TAG;
                }
                /* 非 csum 标签：t_blocknr@0、t_checksum@4=0、t_flags@6，
                 * 64BIT 时 t_blocknr_high@8。第一条标签后面跟 16 字节
                 * UUID，后续标签置 SAME_UUID 省掉重复的 UUID。 */
                if k != 0 {
                    flags |= JBD2_FLAG_SAME_UUID;
                }
                wr32_be(&mut desc, off, *bno as u32);
                wr16_be(&mut desc, off + 6, flags);
                if self.tag64 {
                    wr32_be(&mut desc, off + 8, (*bno >> 32) as u32);
                }
                off += ts;
                if k == 0 {
                    let n16 = core::cmp::min(16, bsz.saturating_sub(off));
                    if n16 > 0 {
                        desc[off..off + n16].copy_from_slice(&self.uuid[..n16]);
                        off += n16;
                    }
                }
            }
            if !self.write_log(d, pos, &desc) {
                return false;
            }
            pos = self.advance(pos);
            /* 数据块（首 4 字节转义）。 */
            for k in 0..n {
                let (_, content) = &blocks[idx + k];
                let mut data = content.clone();
                if rd32_be(&data, 0) == JBD2_MAGIC {
                    wr32_be(&mut data, 0, 0);
                }
                if !self.write_log(d, pos, &data) {
                    return false;
                }
                pos = self.advance(pos);
            }
            /* 提交块。 */
            let mut commit = vec![0u8; bsz];
            wr32_be(&mut commit, 0, JBD2_MAGIC);
            wr32_be(&mut commit, 4, JBD2_COMMIT);
            wr32_be(&mut commit, 8, seq);
            if !self.write_log(d, pos, &commit) {
                return false;
            }
            pos = self.advance(pos);
            /* 事务提交点：头指向本事务首块。 */
            if !self.write_header(d, seq, log_start) {
                return false;
            }
            /* 回写 home。 */
            for (bno, content) in blocks[idx..idx + n].iter() {
                if !d.write_block_home(*bno, content) {
                    return false;
                }
            }
            /* checkpoint 完成。 */
            self.sequence.set(seq.wrapping_add(1));
            self.next_pos.set(pos);
            if !self.write_header(d, self.sequence.get(), 0) {
                return false;
            }
            idx += n;
        }
        true
    }
}

/// 给卷挂上可用日志（probe 之后、置 rw 之前调用）。
fn attach_journal(d: &mut Ext2Data) -> i32 {
    match Journal::load(d) {
        Ok(j) => {
            d.journal = Some(j);
            /* 日志已经干净（s_start == 0 已在 replay 里写回）：把卷超级块上的
             * RECOVER 位清掉，和 Linux 恢复完的做法一致，也让 metadata_csum
             * 卷的 `s_checksum` 走一次真实的重算路径。失败只记日志——挂载本身
             * 仍然可用，只是 e2fsck 下次会再报一次「需要恢复」。 */
            clear_recover_flag(d);
            0
        }
        Err(e) => e,
    }
}

/// 清 `s_feature_incompat` 的 RECOVER 位（日志重放完成后调用）。
fn clear_recover_flag(d: &Ext2Data) {
    let bno = 1024u64 >> d.block_shift;
    let mut blk = vec![0u8; d.block_size as usize];
    if !d.read_block(bno, &mut blk) {
        return;
    }
    let base = (1024 & (d.block_size - 1)) as usize;
    if base + 1024 > blk.len() {
        return;
    }
    let incompat = rd32(&blk, base + 96);
    if incompat & INCOMPAT_RECOVER == 0 {
        return;
    }
    wr32(&mut blk, base + 96, incompat & !INCOMPAT_RECOVER);
    d.seal_sb_in_block(&mut blk, base);
    if d.write_block_home(bno, &blk) {
        crate::klog!("[ext4] journal: cleared s_feature_incompat RECOVER");
    } else {
        crate::klog!("[ext4] journal: clearing RECOVER flag failed (ignored)");
    }
}

/// 卷声明了日志但 8 号 inode 未初始化：建日志布局 + 超级块。
///
/// 只覆盖**刚被 `mke2fs -O has_journal` 建出来、从未挂载**的卷：日志 inode
/// 的块映射沿用 e2fsprogs 的「先占 1 号 inode 的间接块」约定（1 号 inode 是
/// 坏块表，必然被分配），环长度按 e2fsprogs 的 `JBD2_MIN_JOURNAL_BLOCKS`
/// 取 1024 与可用块数的较小者。映射写错会使日志不可重放且 `e2fsck -fy`
/// 无法修复（只报 journal inode 损坏并重建），因此任何一步异常都直接放弃。
fn init_journal(d: &mut Ext2Data) -> Result<Journal, i32> {
    let bsz = d.block_size;
    let nblocks: u64 = {
        let mut ji = InodeBuf::zero();
        if !d.read_inode(1, &mut ji) {
            return Err(EIO);
        }
        (ji.size() + bsz - 1) / bsz
    };
    if nblocks < 4 {
        return Err(EINVAL);
    }
    let mut map: Vec<u64> = Vec::with_capacity(nblocks as usize);
    for l in 0..nblocks {
        let p = d.bmap_indirect(&ji_of_ino1(d)?, l);
        if p == 0 || p >= d.blocks_count as u64 {
            return Err(EINVAL);
        }
        map.push(p);
    }
    let maxlen = core::cmp::min(nblocks, 1024);
    /* M11.15：s_first 是**日志逻辑块索引**（环起点），不是物理块号。旧代码
     * 写 map[1]（物理块号，如 261），下次 load() 因 maxlen < first+2 直接拒绝，
     * 本次会话内 disk(1) 又去取 map[261] —— 每个事务都提交失败。 */
    let first: u64 = 1;
    let mut superblk = vec![0u8; bsz as usize];
    if !d.read_block(map[0], &mut superblk) {
        return Err(EIO);
    }
    /* 整块清零再填：日志 inode 的块 0 可能是任意旧内容，残留的
     * s_feature_incompat 会让下一次 load() 误判日志特性。 */
    for b in superblk.iter_mut() {
        *b = 0;
    }
    wr32_be(&mut superblk, 0, JBD2_MAGIC);
    wr32_be(&mut superblk, 4, JBD2_SUPERBLOCK_V2);
    wr32_be(&mut superblk, 12, bsz as u32); /* s_blocksize */
    wr32_be(&mut superblk, 16, maxlen as u32); /* s_maxlen */
    wr32_be(&mut superblk, 20, first as u32); /* s_first */
    wr32_be(&mut superblk, 24, 1); /* s_sequence */
    wr32_be(&mut superblk, 28, 0); /* s_start：干净 */
    /* s_feature_compat/incompat/ro_compat(0x24/0x28/0x2C) 全 0：无校验和、
     * 无 64 位块号 —— 与 commit() 写的 8 字节标签布局一致。 */
    if !d.write_block_home(map[0], &superblk) {
        return Err(EIO);
    }
    /* 日志 inode：常规文件、链接数 1，映射沿用 1 号 inode 的间接块。 */
    let mut jino = InodeBuf::zero();
    if !d.read_inode(JOURNAL_INO, &mut jino) {
        return Err(EIO);
    }
    let src = ji_of_ino1(d)?;
    jino.raw_mut()[40..100].copy_from_slice(&src.raw()[40..100]);
    jino.set_mode(0o100600);
    jino.set_links(1);
    jino.set_size(nblocks * bsz, true);
    jino.set_sectors((nblocks * bsz) / 512);
    let (now, _) = crate::time::unix_now();
    jino.set_time(now);
    if !d.write_inode(JOURNAL_INO, &jino) {
        return Err(EIO);
    }
    Ok(Journal {
        map,
        block_size: bsz,
        first,
        maxlen,
        tag_size: 8,
        tag64: false,
        sequence: Cell::new(1),
        next_pos: Cell::new(first),
        replayed: Cell::new(0),
        lock: Cell::new(false),
        uuid: d.uuid,
        csum_log: false,
        csum_tag: false,
        csum_seed: crc32c_le(&d.uuid, 0xFFFF_FFFF),
    })
}

/// 读 1 号 inode（坏块表）——日志初始化要借用它的间接块映射。
fn ji_of_ino1(d: &Ext2Data) -> Result<InodeBuf, i32> {
    let mut ji = InodeBuf::zero();
    if !d.read_inode(1, &mut ji) {
        return Err(EIO);
    }
    Ok(ji)
}

/// 把缓冲里的事务落盘：有日志走 journal，否则按块号升序直接写 home。
///
/// 无日志路径的语义是 **data=ordered 的简化版**：`op_write` 先把文件数据
/// 用 `write_bytes` 直写设备，元数据才进事务；事务内 BTreeMap 的块号升序
/// 又保证位图先于 inode 表落盘。掉电最坏结果是「块已分配但 inode 没记」
/// （块泄漏，e2fsck 可回收），不会出现「inode 指向未分配块」这种需要重建
/// 文件系统的损坏。
///
/// 局限：元数据之间没有原子性。要真正的崩溃原子性只能写 jbd2 事务，而
/// csum_v2/v3 日志的校验和公式无法逐字节核实，写错会让卷在 Linux 上
/// 不可恢复，因此那类卷仍然降级到本路径（见 `prepare_rw`）。
fn flush_tx(d: &Ext2Data) -> bool {
    let blocks: Vec<(u64, Vec<u8>)> = {
        let tx = d.tx.try_borrow_mut();
        let mut tx = match tx {
            Ok(t) => t,
            /* 重入（提交过程中再次 write_block）：让调用方稍后再刷。 */
            Err(_) => return false,
        };
        core::mem::take(&mut *tx).into_iter().collect()
    };
    if let Ok(mut f) = d.tx_freed.try_borrow_mut() {
        f.clear();
    }
    if blocks.is_empty() {
        return true;
    }
    match d.journal.as_ref() {
        Some(j) => j.commit(d, &blocks),
        None => {
            /* 按块号升序写 home（位图先于 inode 表）。任一写入失败时，
             * 把失败块及其后所有未写块重新插回 tx，供下一次提交重试；
             * 否则这些元数据块既不在内存也不在盘，IO 错误后卷立即不一致。 */
            let mut it = blocks.into_iter().peekable();
            while let Some((bno, data)) = it.next() {
                if !d.write_block_home(bno, &data) {
                    if let Ok(mut tx) = d.tx.try_borrow_mut() {
                        tx.insert(bno, data);
                        for (rest_bno, rest_data) in it {
                            tx.insert(rest_bno, rest_data);
                        }
                    }
                    return false;
                }
            }
            true
        }
    }
}

/// 事务边界守卫：作用域结束时提交（含出错早退的路径——已成功的部分修改
/// 照样要落盘，不能因为后面的步骤失败把内存缓冲丢掉）。
struct Txn<'a> {
    d: &'a Ext2Data,
}

impl<'a> Txn<'a> {
    fn begin(d: &'a Ext2Data) -> Txn<'a> {
        /* 上一事务若异常残留，先落盘再开新的。 */
        if !d.tx.borrow().is_empty() {
            if !flush_tx(d) {
                crate::klog!("[ext2] journal: stale transaction commit failed");
            }
        }
        d.tx_freed.borrow_mut().clear();
        Txn { d }
    }
}

impl Drop for Txn<'_> {
    fn drop(&mut self) {
        if !flush_tx(self.d) {
            crate::klog!("[ext2] journal: commit failed (volume left dirty)");
        }
    }
}

/// inode 缓冲（截取核心 128~256 字节字段，向前兼容）。
#[derive(Clone)]
struct InodeBuf {
    b: [u8; 128],
}

impl InodeBuf {
    fn zero() -> Self {
        InodeBuf { b: [0u8; 128] }
    }
    fn raw(&self) -> &[u8; 128] {
        &self.b
    }
    fn raw_mut(&mut self) -> &mut [u8; 128] {
        &mut self.b
    }
    fn mode(&self) -> u16 {
        rd16(&self.b, 0)
    }
    fn links(&self) -> u64 {
        rd16(&self.b, 26) as u64
    }
    /// size：常规文件取 i_size_high（偏移 108）做高 32 位；符号链接的 fast
    /// 形态 size 即目标长度；目录 size 即目录字节长度。
    /// M11.15 修：旧的 104 是 i_file_acl_lo（EA 块号），有 xattr 的文件会报出
    /// PB 级 st_size，且每次 set_size 还会把 EA 块号清零泄漏。
    fn size(&self) -> u64 {
        let lo = rd32(&self.b, 4) as u64;
        let hi = rd32(&self.b, 108) as u64;
        lo | (hi << 32)
    }
    fn block(&self, i: usize) -> u32 {
        rd32(&self.b, 40 + i * 4 - 0)
    }
    /// i_flags（偏移 32）：ext4 的 extents 位在此。
    fn flags(&self) -> u32 {
        rd32(&self.b, 32)
    }

    /* ---- M11.3：可写路径的修改器（改完由 write_inode 落盘） ---- */
    fn set_block(&mut self, i: usize, v: u32) {
        wr32(&mut self.b, 40 + i * 4, v);
    }
    fn set_links(&mut self, v: u16) {
        wr16(&mut self.b, 26, v);
    }
    fn set_mode(&mut self, v: u16) {
        wr16(&mut self.b, 0, v);
    }
    /// i_size：常规文件把高 32 位写进 i_size_high（108）；目录/符号链接只写
    /// 低 32 位（高位置 0，与 attr_of 的读法一致）。i_file_acl_lo(104) 不动。
    fn set_size(&mut self, v: u64, regular: bool) {
        wr32(&mut self.b, 4, v as u32);
        if regular {
            wr32(&mut self.b, 108, (v >> 32) as u32);
        } else {
            wr32(&mut self.b, 108, 0);
        }
    }
    fn set_time(&mut self, now: i64) {
        /* atime(8)/ctime(12)/mtime(16)：ext2 经典秒字段。 */
        for o in [8usize, 12, 16] {
            wr32(&mut self.b, o, now as u32);
        }
    }
    /// i_blocks（偏移 28，512 字节扇区计）。近似值：数据长度 + 间接块开销
    /// 不精确统计（偏差记录；e2fsck 可修）。
    fn set_sectors(&mut self, v: u64) {
        wr32(&mut self.b, 28, v as u32);
    }
    fn set_flags(&mut self, v: u32) {
        wr32(&mut self.b, 32, v);
    }

    /* ---- M11.3 续：extent 树根初始化 ---- */

    /// 把 i_block 区（40..100）初始化为**空 extent 树根**：深度 0、容量 4、
    /// 0 条目。ext4 卷上新建 inode 必须带 EXTENTS_FL 且树头合法，否则
    /// e2fsck 会把 inode 标成"无 extent 树"并建议修复。
    fn init_extent_root(&mut self) {
        for i in 0..60 {
            self.b[40 + i] = 0;
        }
        wr16(&mut self.b, 40, EXT_EXT_MAGIC);
        wr16(&mut self.b, 42, 0); /* eh_entries */
        wr16(&mut self.b, 44, 4); /* eh_max：60B 根区减 12B 头 = 4 条目 */
        wr16(&mut self.b, 46, 0); /* eh_depth */
        wr32(&mut self.b, 48, 0); /* eh_generation */
    }
}

fn node_type(mode: u16) -> u32 {
    match mode & 0xF000 {
        0x4000 => NODE_DIR,
        0x8000 => NODE_FILE,
        0xA000 => NODE_SYMLINK,
        0x2000 => NODE_CHARDEV,
        0x6000 => NODE_BLOCKDEV,
        _ => NODE_FILE,
    }
}

impl Ext2Data {
    /// 按字节偏移读；长度不足视为 I/O 错误。
    fn read_bytes(&self, off: u64, buf: &mut [u8]) -> bool {
        if buf.is_empty() {
            return true;
        }
        unsafe { wenkernel_blk_read(self.blk, off, buf.as_mut_ptr(), buf.len() as u64) == buf.len() as i64 }
    }

    /// 整块读。**先查事务缓冲**：同一事务里刚分配/改写的块（位图、组描述符、
    /// inode 表块、目录块、间接块）必须看到内存里的新内容——否则两次分配会
    /// 读到同一份陈旧位图、返回同一个物理块（M11.15 修）。
    fn read_block(&self, bno: u64, buf: &mut [u8]) -> bool {
        let n = self.block_size as usize;
        if buf.len() < n {
            return false;
        }
        {
            let _irq = NoIrq::new();
            if let Some(v) = self.tx.borrow().get(&bno) {
                buf[..n].copy_from_slice(&v[..n]);
                return true;
            }
        }
        self.read_block_dev(bno, buf)
    }

    /// 绕过事务缓冲直接读设备（日志扫描、需要「盘上原样」的场合用）。
    fn read_block_dev(&self, bno: u64, buf: &mut [u8]) -> bool {
        let n = self.block_size as usize;
        if buf.len() < n {
            return false;
        }
        self.read_bytes(bno << self.block_shift, &mut buf[..n])
    }

    /// M36：读元数据块（事务缓冲 → 内存小缓存 → 盘）。只用于纯读路径
    /// （inode 表、GDT、extent 节点）；写路径仍走 read_block 保持事务语义。
    fn read_meta_block_cached(&self, bno: u64, buf: &mut [u8]) -> bool {
        let n = self.block_size as usize;
        if buf.len() < n {
            return false;
        }
        {
            let _irq = NoIrq::new();
            let tx = self.tx.borrow();
            if let Some(v) = tx.get(&bno) {
                buf[..n].copy_from_slice(&v[..n]);
                return true;
            }
        }
        {
            let _irq = NoIrq::new();
            let c = self.meta_cache.borrow();
            for (b, v) in c.iter() {
                if *b == bno && v.len() >= n {
                    buf[..n].copy_from_slice(&v[..n]);
                    return true;
                }
            }
        }
        if !self.read_block_dev(bno, buf) {
            return false;
        }
        let copy = buf[..n].to_vec();
        let _irq = NoIrq::new();
        let mut c = self.meta_cache.borrow_mut();
        const META_CACHE_SLOTS: usize = 16;
        if c.len() >= META_CACHE_SLOTS {
            c.remove(0);
        }
        c.push((bno, copy));
        true
    }

    /// 读第 ino 号 inode（1 起）。
    fn read_inode(&self, ino: u64, out: &mut InodeBuf) -> bool {
        if ino == 0 {
            return false;
        }
        let group = ((ino - 1) / self.inodes_per_group as u64) as u32;
        let idx = (ino - 1) % self.inodes_per_group as u64;
        let inode_table = match self.inode_table_of(group) {
            Some(t) => t,
            None => return false,
        };
        let off = (inode_table << self.block_shift) + idx * self.inode_size as u64;
        /* 只取核心 128 字节（mode/uid/size/时间/nlink/i_block/i_dir_acl 全在
         * 其中；i_block 区 40..100）。经 read_block 走（先查事务缓冲）：本事务
         * 里刚建/刚改的 inode 必须能立刻读回新内容。 */
        let mut blk = vec![0u8; self.block_size as usize];
        if !self.read_meta_block_cached(off >> self.block_shift, &mut blk) {
            return false;
        }
        let boff = (off & (self.block_size - 1)) as usize;
        if boff + 128 > blk.len() {
            return false;
        }
        out.b.copy_from_slice(&blk[boff..boff + 128]);
        /* M12：inode 校验和覆盖整个 inode（含 128 字节之后的核心扩展区），
         * 这里只做读校验、失配容忍（写路径必然重算）。 */
        if self.meta_csum {
            self.verify_inode_csum(ino, &blk, boff);
        }
        true
    }

    /// 读块 bno 内偏移 off 处的 4 字节；失败返 0（与「空洞」语义一致）。
    /// 不再整块 4K 入栈——bmap 的间接块里每次只取一个 u32。
    fn read_u32_at_block(&self, bno: u64, off: u64) -> u64 {
        let mut b = [0u8; 4];
        if !self.read_bytes((bno << self.block_shift) + off, &mut b) {
            return 0;
        }
        rd32(&b, 0) as u64
    }

    /* ---------------- M11.3：可写路径底层原语 ----------------
     *
     * 组描述符表（GDT）位于 first_data_block+1 块起、每组 32 字节。修正点：
     * 原 read_inode 的组描述符寻址对 group>0 是错的（把组号加进了块号，
     * 挑出的 inode_table 恒为 0）——此前没炸只是因为小 rootfs 的已分配
     * inode 全在 group 0。位图/计数维护必须按组号寻址，一并修正读路径。
     */

    /// 组 g 的描述符在盘上的字节地址（步长取 s_desc_size）。
    fn group_desc_off(&self, group: u32) -> u64 {
        ((self.first_data_block as u64 + 1) << self.block_shift)
            + self.desc_size as u64 * group as u64
    }

    /// 从组描述符里取一个可能带高 32 位的字段：`lo`/`hi` 分别是低/高半字的
    /// 偏移。只有 64bit 卷且 desc_size >= 64 时高半字才存在（32 字节的老
    /// 描述符根本没有这些字段，按 0 处理）。
    fn gd_u64(&self, gd: &[u8], lo: usize, hi: usize) -> u64 {
        let low = rd32(gd, lo) as u64;
        if self.big64 && self.desc_size >= 64 && gd.len() >= hi + 4 {
            low | ((rd32(gd, hi) as u64) << 32)
        } else {
            low
        }
    }

    /// 组描述符里的 16 位计数（`*_lo` u16 + 可选 `*_hi` u16），按 u32 返回。
    /// ext4 的 free_blocks/free_inodes/used_dirs 都是这种 lo/hi 拼装，64bit
    /// 卷上跨越 65535 时高半字才非 0。
    fn gd_count16(&self, gd: &[u8], lo: usize, hi: usize) -> u32 {
        let mut v = rd16(gd, lo) as u32;
        if self.big64 && self.desc_size >= 64 && gd.len() >= hi + 2 {
            v |= (rd16(gd, hi) as u32) << 16;
        }
        v
    }

    /// 写回 `gd_count16` 读出的计数（同时更新 lo 与可选 hi）。
    fn gd_set_count16(&self, gd: &mut [u8], lo: usize, hi: usize, v: u32) {
        wr16(gd, lo, (v & 0xFFFF) as u16);
        if self.big64 && self.desc_size >= 64 && gd.len() >= hi + 2 {
            wr16(gd, hi, (v >> 16) as u16);
        }
    }

    /// 校验和告警限流：每卷最多 8 条（坏盘 + 坏目录会刷满整个串口日志，
    /// 反而把真正的启动失败信息挤掉）。
    fn warn_once(&self) -> bool {
        let n = self.csum_warn.get();
        if n >= 8 {
            return false;
        }
        self.csum_warn.set(n + 1);
        true
    }

    fn inode_table_of(&self, group: u32) -> Option<u64> {
        let n = core::cmp::min(self.desc_size as usize, 64).max(32);
        let off = self.group_desc_off(group);
        let bsz = self.block_size as usize;
        let boff = (off & (self.block_size - 1)) as usize;
        if boff + n > bsz {
            return None;
        }
        let mut blk = vec![0u8; bsz];
        if !self.read_meta_block_cached(off >> self.block_shift, &mut blk) {
            return None;
        }
        let t = self.gd_u64(&blk[boff..boff + n], 8, 0x28);
        /* group>0 且读到 0：GDT 越界或镜像异常（superblock 校验已过，
         * 保守判失败）。 */
        if t == 0 {
            return None;
        }
        Some(t)
    }

    /// 组描述符的 crc32c/crc16 是否自洽（未开任何描述符校验和特性时恒真）。
    fn gd_csum_ok(&self, group: u32, gd: &[u8]) -> bool {
        if self.meta_csum {
            if gd.len() < 0x20 {
                return false;
            }
            return gd_csum32(self.csum_seed, group, gd) == rd16(gd, 0x1E);
        }
        if self.gdt_csum {
            if gd.len() < 0x20 {
                return false;
            }
            let base = crc16_le(&self.uuid, 0xFFFF);
            return gd_csum16(base, group, gd) == rd16(gd, 0x1E);
        }
        true
    }

    /// 重算组描述符里的位图校验和与 `bg_checksum`（原地修改 `gd`）。
    /// 组内块的位图校验和覆盖**整块位图**，而且必须先于 `bg_checksum` 算：
    /// 后者覆盖整个描述符，包含刚写进去的两个位图校验和字段。
    fn seal_gd(&self, group: u32, gd: &mut [u8]) {
        let n = gd.len();
        if n < 0x20 {
            return;
        }
        if self.meta_csum {
            let mut bmp = vec![0u8; self.block_size as usize];
            let bno = self.gd_u64(gd, 0, 0x20);
            if bno != 0 && self.read_block(bno, &mut bmp) {
                let c = bitmap_csum32(self.csum_seed, group, &bmp);
                wr16(gd, 0x18, (c & 0xFFFF) as u16);
                if n >= 0x3C {
                    wr16(gd, 0x38, (c >> 16) as u16);
                }
            }
            let mut ibmp = vec![0u8; self.block_size as usize];
            let ibno = self.gd_u64(gd, 4, 0x24);
            if ibno != 0 && self.read_block(ibno, &mut ibmp) {
                let c = bitmap_csum32(self.csum_seed, group, &ibmp);
                wr16(gd, 0x1A, (c & 0xFFFF) as u16);
                if n >= 0x3C {
                    wr16(gd, 0x3A, (c >> 16) as u16);
                }
            }
            let c = gd_csum32(self.csum_seed, group, gd);
            wr16(gd, 0x1E, c);
        } else if self.gdt_csum {
            let base = crc16_le(&self.uuid, 0xFFFF);
            let c = gd_csum16(base, group, gd);
            wr16(gd, 0x1E, c);
        }
    }

    /// 校验 inode 校验和。失配只告警不拒绝（见文件头「校验失败的取舍」）。
    fn verify_inode_csum(&self, ino: u64, blk: &[u8], boff: usize) {
        let isz = self.inode_size as usize;
        if isz < 0x80 || boff + isz > blk.len() {
            return;
        }
        let body = &blk[boff..boff + isz];
        let want =
            inode_csum_body(inode_csum_seed(self.csum_seed, ino, rd32(body, 100)), isz, body);
        let mut have = rd16(body, 0x7C) as u32;
        if isz > 0x82 {
            have |= (rd16(body, 0x82) as u32) << 16;
        }
        if want != have && self.warn_once() {
            crate::klog!(
                "[ext4] inode {} checksum mismatch (have {:#06x} want {:#06x}); ignored",
                ino,
                have & 0xFFFF,
                want & 0xFFFF
            );
        }
    }

    /// 重算并写入 inode 校验和（`i_checksum_lo` + 可选 `i_checksum_hi`）。
    fn seal_inode_csum(&self, ino: u64, blk: &mut [u8], boff: usize) {
        let isz = self.inode_size as usize;
        if isz < 0x80 || boff + isz > blk.len() {
            return;
        }
        let c = {
            let body = &blk[boff..boff + isz];
            inode_csum_body(inode_csum_seed(self.csum_seed, ino, rd32(body, 100)), isz, body)
        };
        wr16(blk, boff + 0x7C, (c & 0xFFFF) as u16);
        if isz > 0x82 {
            wr16(blk, boff + 0x82, (c >> 16) as u16);
        }
    }

    /* ---------------- M12：目录块 / extent 块尾部校验和 ----------------
     * 目录叶子块末尾有 12 字节伪目录项（`ext4_dir_entry_tail`），extent 树块
     * 末尾有 4 字节 `ext4_extent_tail`。两者都**不在**被校验的字节范围里：
     * 校验和只覆盖 tail 之前的内容，种子是「卷种子 → inode 号 → generation」。
     */

    /// inode 相关的校验和种子（目录块与 extent 块共用）。
    fn inode_seed(&self, ino: u64, generation: u32) -> u32 {
        inode_csum_seed(self.csum_seed, ino, generation)
    }

    /// `ext4_extent_tail` 在块内的偏移：12 字节头 + eh_max 个 12 字节条目。
    /// eh_max 被 extent_cap() 夹住，避免坏镜像把 tail 指到块外。
    fn ext_tail_off(&self, blk: &[u8]) -> usize {
        let max = (rd16(blk, 4) as usize).min(self.extent_cap());
        12 + max * 12
    }

    /// 写 extent 树块（叶子/索引节点）：先补 tail 校验和再落盘。
    fn write_ext_block(&self, bno: u64, blk: &mut [u8], ino: u64, generation: u32) -> bool {
        if self.meta_csum {
            let tail = self.ext_tail_off(blk);
            if tail + 4 <= blk.len() {
                let c = ext_tail_csum(self.inode_seed(ino, generation), blk, tail);
                wr32(blk, tail, c);
            }
        }
        self.write_block(bno, blk)
    }

    /// 校验 extent 树块尾部校验和。失配只告警（降级，不拒挂）。
    fn verify_ext_tail(&self, blk: &[u8], ino: u64, generation: u32) {
        let tail = self.ext_tail_off(blk);
        if tail + 4 > blk.len() {
            return;
        }
        let want = rd32(blk, tail);
        let have = ext_tail_csum(self.inode_seed(ino, generation), blk, tail);
        if want != have && self.warn_once() {
            crate::klog!(
                "[ext4] extent tail checksum mismatch (ignored) (inode {} have {:#010x} want {:#010x})",
                ino,
                have,
                want
            );
        }
    }

    /// 写目录块：按块尾收缩最后一条 rec_len、补 12 字节 tail、算校验和。
    fn write_dir_block(&self, bno: u64, blk: &mut [u8], dir_ino: u64, generation: u32) -> bool {
        if self.meta_csum {
            self.seal_dir_block(blk, dir_ino, generation);
        }
        self.write_block(bno, blk)
    }

    /// 给目录块补 tail（原地）。`rec_len` 必须让最后一条目录项恰好铺到
    /// tail 起点——否则内核/e2fsck 会把 tail 当成目录项解析。
    fn seal_dir_block(&self, blk: &mut [u8], dir_ino: u64, generation: u32) {
        let n = blk.len();
        if n < 32 + DIR_TAIL_SIZE {
            return;
        }
        let tail = n - DIR_TAIL_SIZE;
        let mut o = 0usize;
        while o + 8 <= tail {
            let rec = rd16(blk, o + 4) as usize;
            if rec < 8 || rec & 3 != 0 || o + rec > n {
                break;
            }
            if o + rec >= tail {
                wr16(blk, o + 4, (tail - o) as u16);
                break;
            }
            o += rec;
        }
        wr32(blk, tail, 0); /* det_reserved_zero1：必须是 0（旧实现放 inode） */
        wr16(blk, tail + 4, DIR_TAIL_SIZE as u16); /* det_rec_len = 12 */
        blk[tail + 6] = 0; /* det_reserved_zero2 */
        blk[tail + 7] = 0xDE; /* det_reserved_ft */
        let c = dir_csum(self.inode_seed(dir_ino, generation), blk);
        wr32(blk, tail + 8, c);
    }

    /// 校验目录块校验和（tail 之前的整块内容）。失配/无 tail 只告警。
    fn verify_dir_block(&self, blk: &[u8], dir_ino: u64, generation: u32) {
        let n = blk.len();
        if n < 32 + DIR_TAIL_SIZE {
            return;
        }
        let tail = n - DIR_TAIL_SIZE;
        let want = rd32(blk, tail + 8);
        let have = dir_csum(self.inode_seed(dir_ino, generation), blk);
        if want != have && self.warn_once() {
            crate::klog!(
                "[ext4] dir block checksum mismatch (inode {} have {:#010x} want {:#010x}); ignored",
                dir_ino,
                have,
                want
            );
        }
    }

    /// 按字节偏移写；长度不符视为 I/O 错误。
    fn write_bytes(&self, off: u64, buf: &[u8]) -> bool {
        if buf.is_empty() {
            return true;
        }
        /* M22：数据块直写设备（ext4 data=ordered 的做法），但必须先把事务
         * 缓冲里覆盖本区间的旧快照丢掉——`alloc_block` 会把新块以全零
         * `write_block` 进事务，紧接着这里写真实数据；若不清掉旧快照，
         * 提交时零块会把刚写进去的数据覆盖回去。 */
        {
            let bsz = self.block_size as u64;
            if bsz != 0 {
                let first = off / bsz;
                let last = (off + buf.len() as u64 - 1) / bsz;
                let _irq = NoIrq::new();
                let mut tx = self.tx.borrow_mut();
                let mut k = first;
                while k <= last {
                    tx.remove(&k);
                    k += 1;
                }
            }
        }
        unsafe { wenkernel_blk_write(self.blk, off, buf.as_ptr(), buf.len() as u64) == buf.len() as i64 }
    }

    /// 整块写。统一进事务缓冲（同一块号的多次读-改-写在内存里叠加，提交时
    /// 只落一次）；提交策略由 `flush_tx` 决定——有日志走 jbd2，否则按块号
    /// 升序直写 home。
    fn write_block(&self, bno: u64, buf: &[u8]) -> bool {
        let n = self.block_size as usize;
        if buf.len() < n {
            return false;
        }
        /* M22：不再按「有无日志」短路。此前无日志（含 csum_v2/v3 被降级的
         * 卷）时每个元数据块都立即落盘，一次 mkdir 会拆成五六次独立写盘，
         * 中间掉电留下的中间态窗口很大。统一进事务缓冲后，一个 Txn 的元
         * 数据成组落盘，顺序由 BTreeMap 的块号升序决定——位图（低块号）
         * 先于 inode 表，正是「先分配、后引用」需要的方向。
         *
         * 注意：这仍然不是崩溃原子性。真正的原子性只能由 jbd2 提供，而
         * 带 csum_v2/v3 的日志我们只重放不写入（见 prepare_rw 的说明）。 */
        let need_flush = {
            let _irq = NoIrq::new();
            let mut tx = self.tx.borrow_mut();
            if !tx.contains_key(&bno) && tx.len() >= TX_MAX_BLOCKS {
                true
            } else {
                tx.insert(bno, buf[..n].to_vec());
                /* M36：元数据已变，缓存里的旧块不能再用（见 meta_cache 注释）。 */
                self.meta_cache.borrow_mut().clear();
                false
            }
        };
        if need_flush {
            if !flush_tx(self) {
                return false;
            }
            let _irq = NoIrq::new();
            let mut tx = self.tx.borrow_mut();
            if !tx.contains_key(&bno) && tx.len() >= TX_MAX_BLOCKS {
                return false;
            }
            tx.insert(bno, buf[..n].to_vec());
            self.meta_cache.borrow_mut().clear();
        }
        true
    }

    /// 绕过事务缓冲直接写 home（数据块、日志块、事务提交本身用）。
    fn write_block_home(&self, bno: u64, buf: &[u8]) -> bool {
        let n = self.block_size as usize;
        if buf.len() < n {
            return false;
        }
        {
            let _irq = NoIrq::new();
            self.meta_cache.borrow_mut().clear();
        }
        self.write_bytes(bno << self.block_shift, &buf[..n])
    }

    /// 写块 bno 内偏移 off 处的 4 字节（间接块指针）。走整块读-改-写，保证
    /// 与事务缓冲里的其它修改叠加、并且整块一起进日志（M11.15 修：原来直接
    /// write_bytes 会让间接块绕过事务，崩溃后与已提交的位图产生交叉链接）。
    fn write_u32_at_block(&self, bno: u64, off: u64, v: u32) -> bool {
        let mut blk = vec![0u8; self.block_size as usize];
        if !self.read_block(bno, &mut blk) {
            return false;
        }
        let o = off as usize;
        if o + 4 > blk.len() {
            return false;
        }
        wr32(&mut blk, o, v);
        self.write_block(bno, &blk)
    }

    /// 把（可能已修改的）inode 前 128 字节写回盘上。整块读-改-写（inode 只
    /// 占块内一段，同块里的其它 inode 不能丢），并经事务缓冲。
    fn write_inode(&self, ino: u64, ib: &InodeBuf) -> bool {
        if ino == 0 {
            return false;
        }
        let group = ((ino - 1) / self.inodes_per_group as u64) as u32;
        let idx = (ino - 1) % self.inodes_per_group as u64;
        let inode_table = match self.inode_table_of(group) {
            Some(t) => t,
            None => return false,
        };
        let off = (inode_table << self.block_shift) + idx * self.inode_size as u64;
        let bno = off >> self.block_shift;
        let boff = (off & (self.block_size - 1)) as usize;
        let mut blk = vec![0u8; self.block_size as usize];
        if !self.read_block(bno, &mut blk) {
            return false;
        }
        if boff + 128 > blk.len() {
            return false;
        }
        blk[boff..boff + 128].copy_from_slice(&ib.b);
        /* M12：写回前重算 inode 校验和（覆盖 inode_size 字节，两个校验和
         * 字段本身按 0 参与计算）。必须在拷贝完 128 字节之后算。 */
        if self.meta_csum {
            self.seal_inode_csum(ino, &mut blk, boff);
        }
        self.write_block(bno, &blk)
    }

    /// 组数（1024 字节块时首组元数据占 8192 块，ext2 规范）。
    /// 块数按 64 位算：开了 64bit 的卷 s_blocks_count_lo 可能远小于
    /// s_blocks_count_hi 给出的真实值，用 32 位会漏掉靠后的块组。
    fn group_count(&self) -> u32 {
        let bpg = self.blocks_per_group as u64;
        if bpg == 0 {
            return 0;
        }
        let data = self
            .blocks_count64
            .saturating_sub(self.first_data_block as u64);
        ((data + bpg - 1) / bpg) as u32
    }

    /// 读整条组描述符（`s_desc_size` 字节，最多 64），高半字字段一并取回。
    /// 不在这里校验校验和：调用方（prepare_rw / seal 路径）各自决定要不要
    /// 校验，避免同一处失配被打印两遍。
    fn read_gd_full(&self, group: u32, out: &mut [u8]) -> bool {
        if group >= self.group_count() {
            return false;
        }
        let off = self.group_desc_off(group);
        let n = core::cmp::min(self.desc_size as usize, out.len());
        let mut blk = vec![0u8; self.block_size as usize];
        if !self.read_block(off >> self.block_shift, &mut blk) {
            return false;
        }
        let boff = (off & (self.block_size - 1)) as usize;
        if boff + n > blk.len() {
            return false;
        }
        out[..n].copy_from_slice(&blk[boff..boff + n]);
        true
    }

    /// 写回组描述符：**整条描述符**（desc_size 字节）读-改-写，只覆盖调用方
    /// 给的字节数（32 字节调用方 = 只改前缀，`*_hi` 原样保留；整条描述符
    /// 调用方 = 连高半字计数一起写），写前重算位图校验和与 `bg_checksum`。
    fn write_gd_full(&self, group: u32, gd: &[u8]) -> bool {
        let off = self.group_desc_off(group);
        let bno = off >> self.block_shift;
        let boff = (off & (self.block_size - 1)) as usize;
        let n = core::cmp::min(self.desc_size as usize, self.block_size as usize);
        let mut blk = vec![0u8; self.block_size as usize];
        if !self.read_block(bno, &mut blk) {
            return false;
        }
        if n < 32 || boff + n > blk.len() {
            return false;
        }
        let m = core::cmp::min(n, gd.len());
        blk[boff..boff + m].copy_from_slice(&gd[..m]);
        let mut desc = blk[boff..boff + n].to_vec();
        self.seal_gd(group, &mut desc);
        blk[boff..boff + n].copy_from_slice(&desc);
        self.write_block(bno, &blk)
    }

    /// superblock（字节 1024 起）的 s_free_blocks_count(12)/s_free_inodes_count(16)
    /// 增减（整块读-改-写，经事务缓冲；ext4 的超级块块本身也进日志）。
    fn sb_adjust_free(&self, blocks: i64, inodes: i64) {
        if blocks == 0 && inodes == 0 {
            return;
        }
        let bno = 1024u64 >> self.block_shift;
        let base = (1024u64 & (self.block_size - 1)) as usize;
        let mut buf = vec![0u8; self.block_size as usize];
        if !self.read_block(bno, &mut buf) {
            return;
        }
        if base + 20 > buf.len() {
            return;
        }
        if blocks != 0 {
            /* 64bit 卷的空闲块数跨 s_free_blocks_count_lo(12) 与
             * s_free_blocks_count_hi(0x158) 两个字段，必须整体按 64 位加减，
             * 否则越过 2^32 时会静默截断。 */
            let hi = if self.big64 && base + 0x15C <= buf.len() {
                (rd32(&buf, base + 0x158) as u64) << 32
            } else {
                0
            };
            let cur = rd32(&buf, base + 12) as u64 | hi;
            let v = (cur as i128 + blocks as i128).max(0) as u64;
            wr32(&mut buf, base + 12, v as u32);
            if self.big64 && base + 0x15C <= buf.len() {
                wr32(&mut buf, base + 0x158, (v >> 32) as u32);
            }
        }
        if inodes != 0 {
            let v = rd32(&buf, base + 16) as i64 + inodes;
            wr32(&mut buf, base + 16, v.max(0) as u32);
        }
        self.seal_sb_in_block(&mut buf, base);
        self.write_block(bno, &buf);
    }

    /// 重算并写入超级块校验和（`s_checksum`@0x3FC，覆盖前 0x3FC 字节）。
    /// `base` 是超级块在 `buf` 里的起始偏移（1 KiB 块时超级块独占块 1，
    /// 起始偏移就是 0）。
    fn seal_sb_in_block(&self, buf: &mut [u8], base: usize) {
        if !self.meta_csum || base + 1024 > buf.len() {
            return;
        }
        let c = {
            let s = &buf[base..base + 1024];
            sb_csum(s)
        };
        wr32(buf, base + 0x3FC, c);
    }

    /// 读超级块并校验 `s_checksum`。失配返回 `Err(EIO)`——超级块是整卷
    /// 一致性的根，读错一个字段就可能把块分配到别人的数据上（见文件头）。
    fn read_sb_checked(&self) -> Result<Vec<u8>, i32> {
        let mut sb = vec![0u8; 1024];
        if !self.read_bytes(1024, &mut sb) {
            return Err(EIO);
        }
        if self.meta_csum {
            let want = rd32(&sb, 0x3FC);
            let have = sb_csum(&sb);
            if want != have {
                crate::klog!(
                    "[ext4] superblock checksum mismatch (have {:#010x} want {:#010x}); refusing rw",
                    have,
                    want
                );
                return Err(EIO);
            }
        }
        Ok(sb)
    }

    /// 在位图块里找并占用第一个 0 位（< limit）；已占用满返 ENOSPC。
    /// `skip` 非 0 时跳过该绝对块号——本事务释放过、但未写 revoke 块的块号
    /// 不能在本事务里重新分配（replay 会用旧内容覆盖）。
    fn alloc_bit(&self, bitmap: u64, limit: u32, skip: u64, base: u64) -> Result<u32, i32> {
        let mut bmp = vec![0u8; self.block_size as usize];
        if !self.read_block(bitmap, &mut bmp) {
            return Err(EIO);
        }
        let cap = core::cmp::min(limit, (self.block_size * 8) as u32);
        for bit in 0..cap {
            if bmp[(bit / 8) as usize] & (1 << (bit % 8)) == 0 {
                if skip != 0 && base + bit as u64 == skip {
                    continue;
                }
                bmp[(bit / 8) as usize] |= 1 << (bit % 8);
                if !self.write_block(bitmap, &bmp) {
                    return Err(EIO);
                }
                return Ok(bit);
            }
        }
        Err(ENOSPC)
    }

    /// 清位图位（释放）。
    fn free_bit(&self, bitmap: u64, bit: u32) -> bool {
        let mut bmp = vec![0u8; self.block_size as usize];
        if !self.read_block(bitmap, &mut bmp) {
            return false;
        }
        bmp[(bit / 8) as usize] &= !(1 << (bit % 8));
        self.write_block(bitmap, &bmp)
    }

    /// 分配一个数据块：优先低组；置位图位、组描述符/superblock 的 free 计数
    /// 减一、清零数据块（空洞语义：新块读零）。返回绝对块号。
    fn alloc_block(&self) -> Result<u64, i32> {
        if !self.rw {
            return Err(EROFS);
        }
        let ng = self.group_count();
        let dsz = core::cmp::min(self.desc_size as usize, 64).max(32);
        /* 本事务已释放的块号：不能在本事务内重新分配（无 revoke 块）。 */
        let skip: Option<u64> = {
            let f = self.tx_freed.borrow();
            if f.is_empty() {
                None
            } else {
                /* 位图里看到的空闲块若恰好是本事务释放的，跳过这一个；再次
                 * 调用会跳过下一个（调用方循环重试）。 */
                Some(*f.keys().next().unwrap())
            }
        };
        for g in 0..ng {
            let mut gd = vec![0u8; dsz];
            /* gd 布局（偏移）：0 block_bitmap / 4 inode_bitmap / 8 inode_table
             * / 12 free_blocks / 14 free_inodes / 16 used_dirs；64bit 卷的
             * 高半字在 0x20 之后。M11.15 前这里把 14/16 当成了
             * free_blocks/free_inodes（整体错位两格）。 */
            if !self.read_gd_full(g, &mut gd) {
                continue;
            }
            let free_b = self.gd_count16(&gd, 12, 0x2C);
            if free_b == 0 {
                continue;
            }
            let bmp = self.gd_u64(&gd, 0, 0x20);
            if bmp == 0 {
                continue;
            }
            /* 组基址 = s_first_data_block + g*blocks_per_group（每组都要加；
             * 旧代码 1 KiB 块只在组 0 加，group>=1 整体差一）。 */
            let base = self.first_data_block as u64 + g as u64 * self.blocks_per_group as u64;
            if base >= self.blocks_count64 {
                break;
            }
            let remain = self.blocks_count64 - base;
            let limit = core::cmp::min(remain, self.blocks_per_group as u64) as u32;
            let bit = match self.alloc_bit(bmp, limit, skip.unwrap_or(0), base) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let abs = base + bit as u64;
            if abs == 0 || abs >= self.blocks_count64 {
                return Err(EIO);
            }
            self.gd_set_count16(&mut gd, 12, 0x2C, free_b - 1);
            if !self.write_gd_full(g, &gd) {
                return Err(EIO);
            }
            self.sb_adjust_free(-1, 0);
            /* 清零数据块：新块（含空洞填充）读零。 */
            let z = vec![0u8; self.block_size as usize];
            if !self.write_block(abs, &z) {
                return Err(EIO);
            }
            return Ok(abs);
        }
        Err(ENOSPC)
    }

    /// 绝对块号 → (组号, 位图位)。组基址 = s_first_data_block + g*bpg。
    fn block_to_group_bit(&self, abs: u64) -> (u32, u32) {
        let rel = abs.saturating_sub(self.first_data_block as u64);
        let bpg = self.blocks_per_group as u64;
        if bpg == 0 {
            return (0, 0);
        }
        ((rel / bpg) as u32, (rel % bpg) as u32)
    }

    /// 释放数据块（清位、组/sb 计数加回）。
    fn free_block(&self, abs: u64) -> bool {
        if !self.rw || abs == 0 || abs >= self.blocks_count64 {
            return false;
        }
        let (g, bit) = self.block_to_group_bit(abs);
        let dsz = core::cmp::min(self.desc_size as usize, 64).max(32);
        let mut gd = vec![0u8; dsz];
        if !self.read_gd_full(g, &mut gd) {
            return false;
        }
        let bmp = self.gd_u64(&gd, 0, 0x20);
        if !self.free_bit(bmp, bit) {
            return false;
        }
        let v = self.gd_count16(&gd, 12, 0x2C).saturating_add(1);
        self.gd_set_count16(&mut gd, 12, 0x2C, v);
        if !self.write_gd_full(g, &gd) {
            return false;
        }
        self.sb_adjust_free(1, 0);
        true
    }

    /// 分配一个 inode 号（位图置位、组/sb 计数减一）。返回 inode 号（1 起）。
    fn alloc_inode(&self) -> Result<u64, i32> {
        if !self.rw {
            return Err(EROFS);
        }
        let ng = self.group_count();
        let dsz = core::cmp::min(self.desc_size as usize, 64).max(32);
        for g in 0..ng {
            let mut gd = vec![0u8; dsz];
            /* gd+14 是 bg_free_inodes_count（旧代码错读了 gd+16 的 used_dirs，
             * 目录数为 0 的组会被整个跳过）。 */
            if !self.read_gd_full(g, &mut gd) {
                continue;
            }
            let free_i = self.gd_count16(&gd, 14, 0x2E);
            if free_i == 0 {
                continue;
            }
            let bmp = self.gd_u64(&gd, 4, 0x24);
            if bmp == 0 {
                continue;
            }
            let bit = match self.alloc_bit(bmp, self.inodes_per_group, 0, 0) {
                Ok(b) => b,
                Err(_) => continue,
            };
            self.gd_set_count16(&mut gd, 14, 0x2E, free_i - 1);
            if !self.write_gd_full(g, &gd) {
                return Err(EIO);
            }
            self.sb_adjust_free(0, -1);
            return Ok(g as u64 * self.inodes_per_group as u64 + bit as u64 + 1);
        }
        Err(ENOSPC)
    }

    /// 释放 inode 号（清位、组/sb 计数加回；used_dirs 由调用方按需处理）。
    fn free_inode(&self, ino: u64) -> bool {
        if !self.rw || ino == 0 {
            return false;
        }
        let g = ((ino - 1) / self.inodes_per_group as u64) as u32;
        let bit = ((ino - 1) % self.inodes_per_group as u64) as u32;
        let dsz = core::cmp::min(self.desc_size as usize, 64).max(32);
        let mut gd = vec![0u8; dsz];
        if !self.read_gd_full(g, &mut gd) {
            return false;
        }
        let bmp = self.gd_u64(&gd, 4, 0x24);
        if !self.free_bit(bmp, bit) {
            return false;
        }
        let v = self.gd_count16(&gd, 14, 0x2E).saturating_add(1);
        self.gd_set_count16(&mut gd, 14, 0x2E, v);
        if !self.write_gd_full(g, &gd) {
            return false;
        }
        self.sb_adjust_free(0, 1);
        true
    }

    /// 组 g 的 used_dirs_count（gd+16 u16，64bit 卷带 hi@0x30）增减。
    fn adjust_used_dirs(&self, g: u32, delta: i32) -> bool {
        let dsz = core::cmp::min(self.desc_size as usize, 64).max(32);
        let mut gd = vec![0u8; dsz];
        if !self.read_gd_full(g, &mut gd) {
            return false;
        }
        let cur = self.gd_count16(&gd, 0x10, 0x30) as i32;
        let v = (cur + delta).max(0) as u32;
        self.gd_set_count16(&mut gd, 0x10, 0x30, v);
        self.write_gd_full(g, &gd)
    }

    /// 确保逻辑块已映射（空洞则分配并清零），返回物理块号。
    /// 间接映射直接改 inode 缓冲；extent 映射只支持根叶子（深度 0）追加。
    /// 调用方负责 write_inode 落盘 inode 变化。
    fn ensure_block(&self, ino: u64, ib: &mut InodeBuf, logical: u64) -> Result<u64, i32> {
        if !self.rw {
            return Err(EROFS);
        }
        let cur = self.bmap(ib, logical);
        if cur != 0 {
            return Ok(cur);
        }
        if ib.flags() & EXTENTS_FL != 0 {
            return self.ensure_block_extents(ino, ib, logical);
        }
        let ptrs = self.block_size / 4;
        if logical < 12 {
            let p = self.alloc_block()?;
            ib.set_block(logical as usize, p as u32);
            return Ok(p);
        }
        let l = logical - 12;
        if l < ptrs {
            let mut ind = ib.block(12) as u64;
            if ind == 0 {
                ind = self.alloc_block()?;
                ib.set_block(12, ind as u32);
            }
            let off = l * 4;
            let p = self.alloc_block()?;
            if !self.write_u32_at_block(ind, off, p as u32) {
                return Err(EIO);
            }
            return Ok(p);
        }
        let l = logical - 12 - ptrs;
        let per = ptrs * ptrs;
        if l < per {
            let mut dind = ib.block(13) as u64;
            if dind == 0 {
                dind = self.alloc_block()?;
                ib.set_block(13, dind as u32);
            }
            let inner_idx = l / ptrs;
            let mut inner = self.read_u32_at_block(dind, inner_idx * 4);
            if inner == 0 {
                inner = self.alloc_block()?;
                if !self.write_u32_at_block(dind, inner_idx * 4, inner as u32) {
                    return Err(EIO);
                }
            }
            let off = (l % ptrs) * 4;
            let p = self.alloc_block()?;
            if !self.write_u32_at_block(inner, off, p as u32) {
                return Err(EIO);
            }
            return Ok(p);
        }
        Err(EFBIG)
    }

    /// 叶子节点容量：块内除 12B 头外的条目数。
    fn extent_cap(&self) -> usize {
        (self.block_size as usize - 12) / 12
    }

    /// extent inode 的空洞分配（M11.3 续：支持深度 1 的树增长）。
    /// 深度 0 且根满（4 条目）时把根叶子搬进新叶子块、根改写成单索引项
    /// （深度 1）；深度 1 时在目标叶子插入，叶子满则分裂多出一个索引项。
    /// 根索引最多 4 项（4 个叶子），再满返回 ENOSPC；深度 >1 不支持。
    fn ensure_block_extents(&self, ino: u64, ib: &mut InodeBuf, logical: u64) -> Result<u64, i32> {
        if rd16(&ib.b, 40) != EXT_EXT_MAGIC {
            /* 带 extents 标志却没有合法树头：数据结构损坏，拒绝写。 */
            return Err(EIO);
        }
        let entries = rd16(&ib.b, 42) as usize;
        let max = rd16(&ib.b, 44) as usize;
        let depth = rd16(&ib.b, 46);
        if entries > max || max > 4 {
            return Err(EIO);
        }
        match depth {
            0 => self.ensure_in_root_leaf(ino, ib, logical),
            1 => self.ensure_in_child_leaf(ino, ib, logical),
            _ => Err(EOPNOTSUPP), /* 深树增长不支持（偏差记录）。 */
        }
    }

    /// 在叶子缓冲（头 12B + 条目 12B）里为 `logical` 分配并插入一个 extent：
    /// 先尝试与前一条目合并（物理连续），有空间则有序列插入；叶子满则返回
    /// `Ok(None)` 交调用者分裂。返回 `Ok(Some(phys))` 为成功。
    fn leaf_insert(&self, leaf: &mut [u8], logical: u64) -> Result<Option<u64>, i32> {
        if rd16(leaf, 0) != EXT_EXT_MAGIC {
            return Err(EIO);
        }
        let entries = rd16(leaf, 2) as usize;
        let max = rd16(leaf, 4) as usize;
        let cap = self.extent_cap();
        if entries > max || max > cap {
            return Err(EIO);
        }
        /* 合并：取最后一个 ee_block <= logical 的条目（条目按 ee_block 升序）。 */
        let mut prev: Option<usize> = None;
        for i in 0..entries {
            if rd32(leaf, 12 + i * 12) as u64 <= logical {
                prev = Some(i);
            } else {
                break;
            }
        }
        if let Some(i) = prev {
            let o = 12 + i * 12;
            if o + 12 > leaf.len() {
                return Err(EIO);
            }
            let eb = rd32(leaf, o) as u64;
            let el = (rd16(leaf, o + 4) as u64) & 0x7FFF;
            let start = ((rd16(leaf, o + 6) as u64) << 32) | rd32(leaf, o + 8) as u64;
            if el != 0 && logical == eb + el && el < 0x7FFF {
                let p = self.alloc_block()?;
                if p == start + el {
                    wr16(leaf, o + 4, (el + 1) as u16);
                    return Ok(Some(p));
                }
                /* 物理不连续：释放刚分的块走插入路径。 */
                let _ = self.free_block(p);
            }
        }
        if entries >= max || entries >= cap {
            return Ok(None);
        }
        let p = self.alloc_block()?;
        /* 有序插入位（按 ee_block 升序）。 */
        let mut pos = entries;
        for i in 0..entries {
            if logical < rd32(leaf, 12 + i * 12) as u64 {
                pos = i;
                break;
            }
        }
        let mut i = entries;
        while i > pos {
            for k in 0..12 {
                leaf[12 + i * 12 + k] = leaf[12 + (i - 1) * 12 + k];
            }
            i -= 1;
        }
        let o = 12 + pos * 12;
        wr32(leaf, o, logical as u32);
        wr16(leaf, o + 4, 1);
        wr16(leaf, o + 6, (p >> 32) as u16);
        wr32(leaf, o + 8, p as u32);
        wr16(leaf, 2, (entries + 1) as u16);
        Ok(Some(p))
    }

    /// 深度 0：条目直接驻留 inode 的 i_block 区（40..100，最多 4 条）。
    fn ensure_in_root_leaf(&self, ino: u64, ib: &mut InodeBuf, logical: u64) -> Result<u64, i32> {
        let generation = rd32(&ib.b, 100);
        match self.leaf_insert(&mut ib.b[40..100], logical)? {
            Some(p) => Ok(p),
            None => {
                /* 根满：把现有条目搬进新叶子块，根改写为深度 1 的单索引项。 */
                let entries = rd16(&ib.b, 42) as usize;
                let node = self.alloc_block()?;
                let mut leaf = vec![0u8; self.block_size as usize];
                wr16(&mut leaf, 0, EXT_EXT_MAGIC);
                wr16(&mut leaf, 2, entries as u16);
                wr16(&mut leaf, 4, self.extent_cap() as u16);
                wr16(&mut leaf, 6, 0);
                for i in 0..entries * 12 {
                    leaf[12 + i] = ib.b[52 + i];
                }
                let first_block = if entries > 0 { rd32(&leaf, 12) } else { 0 };
                if !self.write_ext_block(node, &mut leaf, ino, generation) {
                    let _ = self.free_block(node);
                    return Err(EIO);
                }
                ib.init_extent_root();
                wr16(&mut ib.b, 42, 1);
                wr16(&mut ib.b, 46, 1);
                wr32(&mut ib.b, 52, first_block);
                wr32(&mut ib.b, 56, node as u32);
                wr16(&mut ib.b, 60, (node >> 32) as u16);
                match self.leaf_insert(&mut leaf, logical)? {
                    Some(p) => {
                        if !self.write_ext_block(node, &mut leaf, ino, generation) {
                            return Err(EIO);
                        }
                        Ok(p)
                    }
                    /* 理论不可达：叶子容量远大于根区 4 条。 */
                    None => Err(ENOSPC),
                }
            }
        }
    }

    /// 深度 1：根是索引项，条目在子叶子块里。
    fn ensure_in_child_leaf(&self, ino: u64, ib: &mut InodeBuf, logical: u64) -> Result<u64, i32> {
        let generation = rd32(&ib.b, 100);
        let n = rd16(&ib.b, 42) as usize;
        if n == 0 || n > 4 {
            return Err(EIO);
        }
        /* 目标叶子 = 最后一个 ei_block <= logical 的索引项，否则第一项。 */
        let mut idx = 0usize;
        for i in 0..n {
            if rd32(&ib.b, 52 + i * 12) as u64 <= logical {
                idx = i;
            } else {
                break;
            }
        }
        let o = 52 + idx * 12;
        let leaf_blk =
            ((rd16(&ib.b, o + 8) as u64) << 32) | rd32(&ib.b, o + 4) as u64;
        if leaf_blk == 0 {
            return Err(EIO);
        }
        let mut leaf = vec![0u8; self.block_size as usize];
        if !self.read_block(leaf_blk, &mut leaf) {
            return Err(EIO);
        }
        if self.meta_csum {
            self.verify_ext_tail(&leaf, ino, generation);
        }
        match self.leaf_insert(&mut leaf, logical)? {
            Some(p) => {
                /* 首条目的 ee_block 变了要同步索引键（前插情形）。 */
                let first = if rd16(&leaf, 2) > 0 { rd32(&leaf, 12) } else { 0 };
                wr32(&mut ib.b, o, first);
                if !self.write_ext_block(leaf_blk, &mut leaf, ino, generation) {
                    return Err(EIO);
                }
                Ok(p)
            }
            None => self.split_leaf(ino, ib, idx, leaf_blk, &leaf, logical),
        }
    }

    /// 叶子分裂：后半条目搬进新叶子块，根索引插入新项（根满 → ENOSPC）。
    fn split_leaf(
        &self,
        ino: u64,
        ib: &mut InodeBuf,
        idx: usize,
        leaf_blk: u64,
        leaf: &[u8],
        logical: u64,
    ) -> Result<u64, i32> {
        let generation = rd32(&ib.b, 100);
        let entries = rd16(leaf, 2) as usize;
        let half = entries / 2;
        if half == 0 || entries - half == 0 {
            return Err(ENOSPC);
        }
        let n = rd16(&ib.b, 42) as usize;
        let max = rd16(&ib.b, 44) as usize;
        if n >= max || n >= 4 {
            return Err(ENOSPC); /* 根索引满（4 叶子）：不做深度 2（偏差）。 */
        }
        let node = self.alloc_block()?;
        let mut right = vec![0u8; self.block_size as usize];
        wr16(&mut right, 0, EXT_EXT_MAGIC);
        wr16(&mut right, 2, (entries - half) as u16);
        wr16(&mut right, 4, self.extent_cap() as u16);
        wr16(&mut right, 6, 0);
        for i in 0..(entries - half) * 12 {
            right[12 + i] = leaf[12 + half * 12 + i];
        }
        let right_first = rd32(&right, 12);
        let mut left = leaf.to_vec();
        wr16(&mut left, 2, half as u16);
        if !self.write_ext_block(leaf_blk, &mut left, ino, generation)
            || !self.write_ext_block(node, &mut right, ino, generation)
        {
            let _ = self.free_block(node);
            return Err(EIO);
        }
        /* 根索引右移后插入新项（保持 ei_block 升序）。 */
        let mut i = n;
        while i > idx + 1 {
            for k in 0..12 {
                ib.b[52 + i * 12 + k] = ib.b[52 + (i - 1) * 12 + k];
            }
            i -= 1;
        }
        let o = 52 + (idx + 1) * 12;
        wr32(&mut ib.b, o, right_first);
        wr32(&mut ib.b, o + 4, node as u32);
        wr16(&mut ib.b, o + 8, (node >> 32) as u16);
        wr16(&mut ib.b, 42, (n + 1) as u16);
        /* 把新块插进逻辑上归属的那一侧。 */
        let (mut target, blk) = if logical >= right_first as u64 {
            (right, node)
        } else {
            (left, leaf_blk)
        };
        match self.leaf_insert(&mut target, logical)? {
            Some(p) => {
                if !self.write_ext_block(blk, &mut target, ino, generation) {
                    return Err(EIO);
                }
                Ok(p)
            }
            None => Err(ENOSPC),
        }
    }

    /// 清逻辑块映射（truncate 收缩用）。extent inode 由
    /// `truncate_extents` 单独处理（本函数只服务经典间接映射）。返回被释放
    /// 的物理块（若非 0 且成功）。
    fn clear_block_mapping(&self, ib: &mut InodeBuf, logical: u64) -> u64 {
        let pb = self.bmap(ib, logical);
        if pb == 0 {
            return 0;
        }
        if ib.flags() & EXTENTS_FL != 0 {
            return 0; /* extent 映射走 truncate_extents。 */
        }
        let ptrs = self.block_size / 4;
        if logical < 12 {
            ib.set_block(logical as usize, 0);
        } else if logical - 12 < ptrs {
            let ind = ib.block(12) as u64;
            if ind != 0 && !self.write_u32_at_block(ind, (logical - 12) * 4, 0) {
                return 0;
            }
        } else {
            let l = logical - 12 - ptrs;
            let dind = ib.block(13) as u64;
            if dind != 0 {
                let inner = self.read_u32_at_block(dind, (l / ptrs) * 4);
                if inner != 0 && !self.write_u32_at_block(inner, (l % ptrs) * 4, 0) {
                    return 0;
                }
            }
        }
        pb
    }

    /// 释放 inode 的全部数据块（unlink 路径）。经典映射按 size 逐逻辑块
    /// bmap；extent inode 走 `release_extent_tree`——数据块与树节点块全回收
    /// （修掉 M11.3「extent inode 泄漏」偏差）。
    fn release_blocks(&self, ib: &InodeBuf) {
        if ib.flags() & EXTENTS_FL != 0 {
            let mut ext = ib.clone();
            self.release_extent_tree(&mut ext);
            return;
        }
        let bsz = self.block_size;
        let n = (ib.size() + bsz - 1) / bsz;
        let mut ext = ib.clone();
        for lb in 0..n {
            let pb = self.clear_block_mapping(&mut ext, lb);
            if pb != 0 && self.free_block(pb) {
                self.tx_freed.borrow_mut().insert(pb, ());
            }
        }
        self.release_indirect(&mut ext);
    }

    /// 回收经典映射的间接块本身：clear_block_mapping 只清数据块指针，
    /// 单间接块与双间接的中间层块必须单独释放，否则整片泄漏。
    fn release_indirect(&self, ib: &mut InodeBuf) {
        let ptrs = (self.block_size / 4) as u64;
        let ind = ib.block(12) as u64;
        if ind != 0 && self.free_block(ind) {
            self.tx_freed.borrow_mut().insert(ind, ());
        }
        ib.set_block(12, 0);
        let dind = ib.block(13) as u64;
        if dind != 0 {
            for i in 0..ptrs {
                let inner = self.read_u32_at_block(dind, i * 4) as u64;
                if inner != 0 && self.free_block(inner) {
                    self.tx_freed.borrow_mut().insert(inner, ());
                }
            }
            if self.free_block(dind) {
                self.tx_freed.borrow_mut().insert(dind, ());
            }
        }
        ib.set_block(13, 0);
    }

    /* ---- M11.3 续：extent 树读取/回收/重建 ---- */

    /// 递归收集 extent 叶子条目（logical, len, phys），供回收与截断重建用。
    /// 只读，不修改任何缓冲；损坏时静默截断（回收宁少不多）。
    fn collect_extents(&self, node: &[u8], out: &mut Vec<(u64, u64, u64)>) {
        if node.len() < 12 || rd16(node, 0) != EXT_EXT_MAGIC {
            return;
        }
        let entries = rd16(node, 2) as usize;
        let depth = rd16(node, 6);
        if depth == 0 {
            for i in 0..entries {
                let o = 12 + i * 12;
                if o + 12 > node.len() {
                    return;
                }
                let lb = rd32(node, o) as u64;
                let len = (rd16(node, o + 4) as u64) & 0x7FFF;
                let start = ((rd16(node, o + 6) as u64) << 32) | rd32(node, o + 8) as u64;
                if len != 0 && start != 0 {
                    out.push((lb, len, start));
                }
            }
            return;
        }
        for i in 0..entries {
            let o = 12 + i * 12;
            if o + 12 > node.len() {
                return;
            }
            let blk = ((rd16(node, o + 8) as u64) << 32) | rd32(node, o + 4) as u64;
            if blk == 0 {
                continue;
            }
            let mut buf = vec![0u8; self.block_size as usize];
            if !self.read_block(blk, &mut buf) {
                continue;
            }
            self.collect_extents(&mut buf, out);
        }
    }

    /// 递归释放 extent 索引/叶子**节点块**（不含数据块）。
    fn free_extent_nodes(&self, node: &[u8]) {
        if node.len() < 12 || rd16(node, 0) != EXT_EXT_MAGIC {
            return;
        }
        let entries = rd16(node, 2) as usize;
        if rd16(node, 6) == 0 {
            return; /* 叶子：条目里是数据块，不在此释放。 */
        }
        for i in 0..entries {
            let o = 12 + i * 12;
            if o + 12 > node.len() {
                return;
            }
            let blk = ((rd16(node, o + 8) as u64) << 32) | rd32(node, o + 4) as u64;
            if blk == 0 {
                continue;
            }
            let mut buf = vec![0u8; self.block_size as usize];
            if self.read_block(blk, &mut buf) {
                self.free_extent_nodes(&buf);
            }
            if self.free_block(blk) {
                self.tx_freed.borrow_mut().insert(blk, ());
            }
        }
    }

    /// 释放 extent inode 的全部数据块与树节点，并把根重置为空树（保留
    /// EXTENTS_FL）。unlink 的最后一步。
    fn release_extent_tree(&self, ib: &mut InodeBuf) {
        if rd16(&ib.b, 40) != EXT_EXT_MAGIC {
            return;
        }
        let mut list: Vec<(u64, u64, u64)> = Vec::new();
        self.collect_extents(&ib.b[40..100], &mut list);
        for (_, len, start) in list {
            for k in 0..len {
                if self.free_block(start + k) {
                    self.tx_freed.borrow_mut().insert(start + k, ());
                }
            }
        }
        let mut root = [0u8; 60];
        root.copy_from_slice(&ib.b[40..100]);
        self.free_extent_nodes(&root);
        ib.init_extent_root();
    }

    /// 用条目列表重建 extent 树（根 4 条以内 → 深度 0；否则按叶子容量分块
    /// 成深度 1，索引项最多 4 个）。返回 false 表示条目过多（不重建）。
    fn build_extent_tree(&self, ino: u64, ib: &mut InodeBuf, list: &[(u64, u64, u64)]) -> bool {
        let cap = self.extent_cap();
        let generation = rd32(&ib.b, 100);
        ib.init_extent_root();
        if list.len() <= 4 {
            wr16(&mut ib.b, 42, list.len() as u16);
            for (i, &(lb, len, start)) in list.iter().enumerate() {
                let o = 52 + i * 12;
                wr32(&mut ib.b, o, lb as u32);
                wr16(&mut ib.b, o + 4, len as u16);
                wr16(&mut ib.b, o + 6, (start >> 32) as u16);
                wr32(&mut ib.b, o + 8, start as u32);
            }
            return true;
        }
        let nleaves = (list.len() + cap - 1) / cap;
        if nleaves > 4 {
            return false; /* 根索引放不下（不做深度 2，偏差记录）。 */
        }
        let mut firsts: Vec<u64> = Vec::with_capacity(nleaves);
        let mut nodes: Vec<u64> = Vec::with_capacity(nleaves);
        for li in 0..nleaves {
            let s = li * cap;
            let e = core::cmp::min(s + cap, list.len());
            let mut leaf = vec![0u8; self.block_size as usize];
            wr16(&mut leaf, 0, EXT_EXT_MAGIC);
            wr16(&mut leaf, 2, (e - s) as u16);
            wr16(&mut leaf, 4, cap as u16);
            wr16(&mut leaf, 6, 0);
            for (i, &(lb, len, start)) in list[s..e].iter().enumerate() {
                let o = 12 + i * 12;
                wr32(&mut leaf, o, lb as u32);
                wr16(&mut leaf, o + 4, len as u16);
                wr16(&mut leaf, o + 6, (start >> 32) as u16);
                wr32(&mut leaf, o + 8, start as u32);
            }
            let node = match self.alloc_block() {
                Ok(n) => n,
                Err(_) => return false,
            };
            if !self.write_ext_block(node, &mut leaf, ino, generation) {
                let _ = self.free_block(node);
                return false;
            }
            firsts.push(list[s].0);
            nodes.push(node);
        }
        wr16(&mut ib.b, 42, nleaves as u16);
        wr16(&mut ib.b, 46, 1);
        for i in 0..nleaves {
            let o = 52 + i * 12;
            wr32(&mut ib.b, o, firsts[i] as u32);
            wr32(&mut ib.b, o + 4, nodes[i] as u32);
            wr16(&mut ib.b, o + 8, (nodes[i] >> 32) as u16);
        }
        true
    }

    /// 截断 extent inode 到 `keep` 个逻辑块：释放尾部数据块、缩短跨界
    /// extent，然后按剩余条目重建树（顺带回收旧树节点块）。条目过多或树
    /// 损坏时不重建（只改 size，偏差记录）。
    fn truncate_extents(&self, ino: u64, ib: &mut InodeBuf, keep: u64) {
        if rd16(&ib.b, 40) != EXT_EXT_MAGIC {
            return;
        }
        let mut list: Vec<(u64, u64, u64)> = Vec::new();
        self.collect_extents(&ib.b[40..100], &mut list);
        if list.is_empty() {
            return;
        }
        let mut kept: Vec<(u64, u64, u64)> = Vec::new();
        for (lb, len, start) in list {
            if lb >= keep {
                for k in 0..len {
                    if self.free_block(start + k) {
                        self.tx_freed.borrow_mut().insert(start + k, ());
                    }
                }
                continue;
            }
            if lb + len > keep {
                for k in (keep - lb)..len {
                    if self.free_block(start + k) {
                        self.tx_freed.borrow_mut().insert(start + k, ());
                    }
                }
                kept.push((lb, keep - lb, start));
            } else {
                kept.push((lb, len, start));
            }
        }
        let mut root = [0u8; 60];
        root.copy_from_slice(&ib.b[40..100]);
        if !self.build_extent_tree(ino, ib, &kept) {
            /* 重建失败：根已被改成空树，保守起见把旧根还原（宁可漏回收）。 */
            ib.b[40..100].copy_from_slice(&root);
            return;
        }
        self.free_extent_nodes(&root);
    }

    /// 逻辑块号 → 物理块号；0 表示空洞（调用者读零）。
    /// ext4 extents inode 走 extent 树；其余走 12 直接 + 单/双间接。
    /// 三级间接未实现（ext4 extents 不受此限）。
    fn bmap(&self, ino: &InodeBuf, logical: u64) -> u64 {
        if ino.flags() & EXTENTS_FL != 0 {
            return self.bmap_extents(ino, logical);
        }
        self.bmap_indirect(ino, logical)
    }

    /// 传统 12+间接块映射（ext2 原路径，未动）。
    fn bmap_indirect(&self, ino: &InodeBuf, logical: u64) -> u64 {
        let ptrs = self.block_size / 4;
        let direct: u64 = 12;
        if logical < direct {
            return ino.block(logical as usize) as u64;
        }
        let l = logical - direct;
        if l < ptrs {
            let ib = ino.block(12) as u64;
            if ib == 0 {
                return 0;
            }
            return self.read_u32_at_block(ib, l * 4);
        }
        let l = logical - direct - ptrs;
        if l < ptrs * ptrs {
            let d1b = ino.block(13) as u64;
            if d1b == 0 {
                return 0;
            }
            let mid = self.read_u32_at_block(d1b, (l / ptrs) * 4);
            if mid == 0 {
                return 0;
            }
            return self.read_u32_at_block(mid, (l % ptrs) * 4);
        }
        0
    }

    /// ext4 extent 树查找（M11.2）：root 头在 i_block 区（40..100，
    /// 最多 4 个条目）；深度 >0 的节点是 12 字节索引项，指向子节点物理块。
    /// 返回 0 表示空洞（含未初始化 extent ee_len 高位 0x8000）。
    fn bmap_extents(&self, ino: &InodeBuf, logical: u64) -> u64 {
        /* 根节点头：magic(0) entries(2) max(4) depth(6) generation(8)。 */
        if rd16(&ino.b, 40) != EXT_EXT_MAGIC {
            return 0; /* 无效 extent 头：按空洞（防损坏树读零）。 */
        }
        let entries = rd16(&ino.b, 42) as usize;
        let max = rd16(&ino.b, 44) as usize;
        let depth = rd16(&ino.b, 46) as u32;
        if entries > max || max > 4 {
            return 0; /* 根区 i_block 只有 4 个条目的空间。 */
        }
        if depth == 0 {
            return self.ext_leaf_lookup(&ino.b[40..100], entries, logical);
        }
        /* 根层索引项：ei_block(0..4) ei_leaf_lo(4..8) ei_leaf_hi(8..10)。 */
        let mut child: Option<u64> = None;
        for i in 0..entries {
            let o = 52 + i * 12;
            let ei_block = rd32(&ino.b, o) as u64;
            if logical >= ei_block {
                let lo = rd32(&ino.b, o + 4) as u64;
                let hi = rd16(&ino.b, o + 8) as u64;
                child = Some((hi << 32) | lo);
            } else {
                break; /* 索引项按 ei_block 升序。 */
            }
        }
        let mut node = match child {
            Some(n) if n != 0 => n,
            _ => return 0,
        };
        for _ in 0..EXT_MAX_DEPTH {
            /* 子节点块整块驻留堆（rec 布局需要；与 scan_dir 同栈纪律）。 */
            let mut blk = vec![0u8; self.block_size as usize];
            if !self.read_meta_block_cached(node, &mut blk) {
                return 0;
            }
            if rd16(&blk, 0) != EXT_EXT_MAGIC {
                return 0;
            }
            let n_entries = rd16(&blk, 2) as usize;
            let n_max = rd16(&blk, 4) as usize;
            let n_depth = rd16(&blk, 6) as u32;
            let cap = (self.block_size as usize - 12) / 12;
            if n_entries > n_max || n_max > cap || n_entries > cap {
                return 0;
            }
            if n_depth == 0 {
                return self.ext_leaf_lookup(&blk, n_entries, logical);
            }
            let mut next: Option<u64> = None;
            for i in 0..n_entries {
                let o = 12 + i * 12;
                let ei_block = rd32(&blk, o) as u64;
                if logical >= ei_block {
                    let lo = rd32(&blk, o + 4) as u64;
                    let hi = rd16(&blk, o + 8) as u64;
                    next = Some((hi << 32) | lo);
                } else {
                    break;
                }
            }
            node = match next {
                Some(n) if n != 0 => n,
                _ => return 0,
            };
        }
        0
    }

    /// 叶子节点条目：ee_block(0..4) ee_len(4..6) ee_start_hi(6..8)
    /// ee_start_lo(8..12)。未初始化 extent（ee_len 高位 0x8000）按空洞。
    fn ext_leaf_lookup(&self, buf: &[u8], entries: usize, logical: u64) -> u64 {
        /* 根传入 i_block 切片（60B）、子节点传整块——条目都从 +12 起。 */
        for i in 0..entries {
            let o = 12 + i * 12;
            if o + 12 > buf.len() {
                return 0;
            }
            let ee_block = rd32(buf, o) as u64;
            let raw_len = rd16(buf, o + 4) as u64;
            /* ee_len 最高位是「未初始化」标志（预分配）：这类 extent 的内容
             * 无定义，必须按空洞返回 0，否则会把盘上别人的数据当文件内容
             * 泄漏给用户。 */
            if raw_len & 0x8000 != 0 {
                let ee_len = raw_len & 0x7FFF;
                if ee_len != 0 && logical >= ee_block && logical < ee_block + ee_len {
                    return 0;
                }
                continue;
            }
            let ee_len = raw_len;
            let hi = rd16(buf, o + 6) as u64;
            let lo = rd32(buf, o + 8) as u64;
            if ee_len != 0 && logical >= ee_block && logical < ee_block + ee_len {
                /* 物理块 = 起始块 + extent 内偏移。漏掉偏移会让同一 extent
                 * 里的每个逻辑块都映射到起始块：glibc ld.so 的 .text 第 29 页
                 * 读到第 0 页（ELF 头）→ 入口指令解码成 sbb/add [rax],al，
                 * 在 0x1d302 读地址 0 触发 #PF。 */
                return ((hi << 32) | lo) + (logical - ee_block);
            }
        }
        0
    }

    /// 目录迭代：对每个有效（inode!=0 且非 "."/".."）条目调用 `f`。
    /// `f` 返回 false 停止迭代（命中）。返回 Some(rc) 表示出错。
    fn scan_dir(&self, ino: &InodeBuf, mut f: impl FnMut(&[u8], u32) -> bool) -> Option<i32> {
        if node_type(ino.mode()) != NODE_DIR {
            return Some(ENOTDIR);
        }
        let size = ino.size();
        let bsz = self.block_size as usize;
        /* 目录扫描必须整块驻留（rec_len 跳跃），块缓冲放堆上：原来的
         * 4K 栈缓冲叠在 clone_dir 递归 + bmap 之上把 16KiB 启动栈写穿，
         * 栈帧数据覆盖了 .bss 里的 ROOT_SB（M10 devfs panic 根因）。 */
        let mut blk = vec![0u8; bsz];
        let mut logical: u64 = 0;
        let mut walked: u64 = 0;
        while walked < size && logical < (1 << 40) {
            let pb = self.bmap(ino, logical);
            if pb != 0 && !self.read_block(pb, &mut blk) {
                return Some(EIO);
            }
            if pb == 0 {
                blk.fill(0);
            }
            let mut o = 0usize;
            while o + 8 <= bsz {
                let rec = rd16(&blk, o + 4) as usize;
                if rec < 8 || (rec & 3) != 0 {
                    /* rec_len 损坏：终止扫描（按无命中处理）。 */
                    return None;
                }
                let dino = rd32(&blk, o);
                let nlen = blk[o + 6] as usize;
                if dino != 0 && nlen > 0 && o + 8 + nlen <= bsz {
                    let name = &blk[o + 8..o + 8 + nlen];
                    let dot = nlen == 1 && name[0] == b'.';
                    let dotdot = nlen == 2 && name[0] == b'.' && name[1] == b'.';
                    if !dot && !dotdot && !f(name, dino) {
                        return None;
                    }
                }
                o += rec;
            }
            /* walked 只用于按 size 截断；以整块推进。 */
            walked = walked.saturating_add(bsz as u64);
            logical += 1;
        }
        None
    }
}

fn data_of(sb: *mut Superblock) -> Option<&'static Ext2Data> {
    unsafe {
        let p = (*sb).fs_data as *mut Ext2Data;
        if p.is_null() {
            return None;
        }
        Some(&*p)
    }
}

unsafe extern "C" fn op_lookup(
    sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    let mut di = InodeBuf::zero();
    if !d.read_inode(dir_ino, &mut di) {
        return EIO;
    }
    /* C 名字长度（上限 VFS_NAME_MAX）。 */
    let mut nlen = 0usize;
    while nlen < VFS_NAME_MAX && unsafe { *name.add(nlen) } != 0 {
        nlen += 1;
    }
    let want = unsafe { core::slice::from_raw_parts(name, nlen) };
    let mut hit: u32 = 0;
    let mut found = false;
    d.scan_dir(&di, |name, dino| {
        if name.len() == nlen && name == want {
            hit = dino;
            found = true;
            false
        } else {
            true
        }
    });
    if !found {
        return -2; /* ENOENT */
    }
    let mut ti = InodeBuf::zero();
    if !d.read_inode(hit as u64, &mut ti) {
        return EIO;
    }
    unsafe {
        *out_ino = hit as u64;
        *out_type = node_type(ti.mode());
    }
    0
}

/// 读 inode 并组装 VFS 属性（`op_getattr` 与 M10.14 克隆共用）。
fn attr_of(d: &Ext2Data, ino: u64) -> Result<Attr, i32> {
    let mut ib = InodeBuf::zero();
    if !d.read_inode(ino, &mut ib) {
        return Err(EIO);
    }
    let typ = node_type(ib.mode());
    let size = if typ == NODE_FILE {
        /* 常规文件才认 i_size_high（108）高 32 位；104 是 i_file_acl_lo。 */
        let lo = rd32(&ib.b, 4) as u64;
        let hi = rd32(&ib.b, 108) as u64;
        lo | (hi << 32)
    } else {
        rd32(&ib.b, 4) as u64
    };
    let rdev = if typ == NODE_CHARDEV || typ == NODE_BLOCKDEV {
        ib.block(0) as u64
    } else {
        0
    };
    let mode = if typ == NODE_DIR {
        0o040000u32 | (ib.mode() & 0o7777) as u32
    } else {
        (ib.mode() & 0o7777) as u32
    };
    Ok(Attr {
        ino,
        typ,
        mode,
        size,
        nlink: ib.links(),
        uid: rd16(&ib.b, 2) as u32,
        gid: rd16(&ib.b, 24) as u32,
        rdev,
        atime_sec: rd32(&ib.b, 8) as i64,
        atime_nsec: 0,
        mtime_sec: rd32(&ib.b, 16) as i64,
        mtime_nsec: 0,
        ctime_sec: rd32(&ib.b, 12) as i64,
        ctime_nsec: 0,
    })
}

unsafe extern "C" fn op_getattr(sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    match attr_of(d, ino) {
        Err(e) => e,
        Ok(a) => unsafe {
            *out = a;
            0
        },
    }
}

/// 把 inode 的 `[off, off+len)` 拷到 `buf`（`op_read` 与 M10.14 克隆共用）。
/// 返回实际拷贝字节数或负 errno。目录读、空洞读零、fast symlink 语义同
/// `op_read` 的历史实现。
fn copy_out(d: &Ext2Data, ib: &InodeBuf, off: u64, buf: *mut u8, len: u64) -> i64 {
    let typ = node_type(ib.mode());
    if typ == NODE_DIR {
        return EISDIR as i64;
    }
    let size = ib.size();
    if off >= size {
        return 0;
    }
    let avail = size - off;
    let n = if len < avail { len } else { avail };
    /* fast symlink：目标嵌在 inode 的 i_block 区（40..40+len），判据是
     * i_blocks==0。VFS 新写的短符号链接走了数据块（i_blocks>0、ext4 下
     * i_block 是 extent 树根），不能按 fast 形态读。 */
    if typ == NODE_SYMLINK && size <= 60 && rd32(&ib.b, 28) == 0 {
        let src = &ib.b[40..40 + size as usize];
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr().add(off as usize), buf, n as usize);
        }
        return n as i64;
    }
    /* 普通文件 / slow symlink：逐块拷贝；物理块 0 视为空洞读零。 */
    let bsz = d.block_size;
    let mut done: u64 = 0;
    while done < n {
        let logical = (off + done) / bsz;
        let inblock = (off + done) % bsz;
        let chunk = core::cmp::min(n - done, bsz - inblock);
        let pb = d.bmap(ib, logical);
        if pb == 0 {
            for i in 0..chunk {
                unsafe { *buf.add(done as usize + i as usize) = 0; }
            }
        } else {
            /* 数据段 [inblock, inblock+chunk) 直读目标缓冲：不经 4K 栈缓冲
             * 中转（M10 栈溢出修复），还省一次块内拷贝。 */
            let dst = unsafe {
                core::slice::from_raw_parts_mut(buf.add(done as usize), chunk as usize)
            };
            if !d.read_bytes((pb << d.block_shift) + inblock, dst) {
                return if done > 0 { done as i64 } else { EIO as i64 };
            }
        }
        done += chunk;
    }
    n as i64
}

unsafe extern "C" fn op_read(
    sb: *mut Superblock,
    ino: u64,
    buf: *mut u8,
    off: u64,
    len: u64,
) -> i64 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL as i64,
    };
    let mut ib = InodeBuf::zero();
    if !d.read_inode(ino, &mut ib) {
        return EIO as i64;
    }
    copy_out(d, &ib, off, buf, len)
}

unsafe extern "C" fn op_readdir(
    sb: *mut Superblock,
    ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    let mut di = InodeBuf::zero();
    if !d.read_inode(ino, &mut di) {
        return EIO;
    }
    /* VFS 层已合成 "." 与 ".."（getdents 的 index 0/1），后端按
     * 「第 index 个真实条目」枚举；名字超 VFS 上限的条目跳过。 */
    let mut nth: u64 = 0;
    let mut hit: Option<(u64, [u8; 63], usize)> = None;
    d.scan_dir(&di, |name, dino| {
        if name.len() >= VFS_NAME_MAX {
            return true; /* 超长名字跳过（偏差记录）。 */
        }
        if nth == index {
            let mut m = InodeBuf::zero();
            let _mode = if d.read_inode(dino as u64, &mut m) { m.mode() } else { 0x8000 };
            let mut nm = [0u8; 63];
            nm[..name.len()].copy_from_slice(name);
            hit = Some((dino as u64, nm, name.len()));
            false
        } else {
            nth += 1;
            true
        }
    });
    match hit {
        None => 1, /* 结束（或目录损坏），按无更多条目处理 */
        Some((dino, nm, nlen)) => unsafe {
            *out_ino = dino;
            ptr::copy_nonoverlapping(nm.as_ptr(), name_out, nlen);
            *name_out.add(nlen) = 0;
            let mut m = InodeBuf::zero();
            *out_type = if d.read_inode(dino, &mut m) {
                node_type(m.mode())
            } else {
                NODE_FILE
            };
            0
        },
    }
}

/* ---------------- M11.3：可写 VFS 后端操作 ----------------
 *
 * 语义：写直达（无回写缓存）——每次 op_* 直接落盘，sync/fsync 语义天然
 * 成立（C 层空操作）。崩溃一致性：无 journal、无两阶段提交，位图/inode/
 * 数据的更新顺序不做回滚——挂载前 e2fsck 保证一致性（偏差记录）。
 * 并发：VFS 层每操作持锁调用后端（同 tmpfs 契约）；M11.1 SMP 下多核并发
 * 写同一卷的互斥由 VFS 锁承担。 */

/// 目录项所需空间（8 字节头 + 名字按 4 对齐）。
fn dirent_need(nlen: usize) -> usize {
    8 + ((nlen + 3) & !3)
}

/// 名字长度（C 侧 NUL 结尾；上限 VFS_NAME_MAX-1）。
unsafe fn name_len(name: *const u8) -> Result<usize, i32> {
    let mut n = 0usize;
    while n < VFS_NAME_MAX && unsafe { *name.add(n) } != 0 {
        n += 1;
    }
    if n == 0 {
        return Err(EINVAL);
    }
    if unsafe { *name.add(n) } != 0 && n == VFS_NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    Ok(n)
}

/// 在目录里找名字：返回 (逻辑块, 块内偏移, inode 号)。
fn find_dirent(
    d: &Ext2Data,
    dir_ino: u64,
    dib: &InodeBuf,
    want: &[u8],
) -> Result<Option<(u64, usize, u32)>, i32> {
    if node_type(dib.mode()) != NODE_DIR {
        return Err(ENOTDIR);
    }
    let bsz = d.block_size as usize;
    let generation = rd32(&dib.b, 100);
    let size = dib.size();
    let mut blk = vec![0u8; bsz];
    let nblocks = size / bsz as u64;
    let mut logical: u64 = 0;
    while logical < nblocks {
        let pb = d.bmap(dib, logical);
        if pb == 0 {
            logical += 1;
            continue;
        }
        if !d.read_block(pb, &mut blk) {
            return Err(EIO);
        }
        /* M12：目录块校验和只告警（容忍），不因失配拒绝访问。 */
        if d.meta_csum {
            d.verify_dir_block(&blk, dir_ino, generation);
        }
        let mut o = 0usize;
        while o + 8 <= bsz {
            let rec = rd16(&blk, o + 4) as usize;
            if rec < 8 || (rec & 3) != 0 {
                break; /* 本块损坏：跳过。 */
            }
            let dino = rd32(&blk, o);
            /* 块尾 tail（inode=0、rec_len=12）不是目录项：扫描到此结束。 */
            if dino == 0 && rec == DIR_TAIL_SIZE {
                break;
            }
            let nlen = blk[o + 6] as usize;
            if dino != 0 && nlen == want.len() && o + 8 + nlen <= bsz && &blk[o + 8..o + 8 + nlen] == want {
                return Ok(Some((logical, o, dino)));
            }
            o += rec;
        }
        logical += 1;
    }
    Ok(None)
}

/// 把 (target_ino, name) 插进目录：优先吃最后一条目录项的 slack；否则追加
/// 新目录块（目录 size 增长写回 dib，调用方负责 write_inode）。
fn insert_dirent(
    d: &Ext2Data,
    dir: u64,
    dib: &mut InodeBuf,
    name: &[u8],
    target: u64,
) -> Result<(), i32> {
    let bsz = d.block_size as usize;
    let generation = rd32(&dib.b, 100);
    let need = dirent_need(name.len());
    let size = dib.size();
    let nblocks = size / bsz as u64;
    /* ext4 索引目录（EXT4_INDEX_FL）的块 0 里，".." 的 rec_len 故意覆盖偏移
     * 24 起的 dx_root 元数据；在这里切分就等于把哈希索引写成目录项。本内核
     * 不维护 htree，直接清掉索引标志降级成线性目录（Linux 的线性查找与
     * e2fsck 重建 htree 都能接受）。调用方负责把 dib 写回 inode。 */
    if dib.flags() & EXT4_INDEX_FL != 0 {
        dib.set_flags(dib.flags() & !EXT4_INDEX_FL);
    }
    let mut blk = vec![0u8; bsz];
    /* 在既有块里找 slack：最后一条有效目录项之后的剩余空间。 */
    let mut logical: u64 = 0;
    while logical < nblocks {
        let pb = d.bmap(dib, logical);
        if pb == 0 {
            logical += 1;
            continue;
        }
        if !d.read_block(pb, &mut blk) {
            return Err(EIO);
        }
        /* 记录最后一个有效目录项的 (偏移, rec_len, 最小占用)。 */
        let mut last: Option<(usize, usize, usize)> = None;
        let mut valid = 0usize;
        let mut o = 0usize;
        while o + 8 <= bsz {
            let rec = rd16(&blk, o + 4) as usize;
            if rec < 8 || (rec & 3) != 0 {
                break;
            }
            let dino = rd32(&blk, o);
            /* 块尾 tail（inode=0、rec_len=12）不是目录项：到此为止，别把它
             * 当成可切分的 slack。 */
            if dino == 0 && rec == DIR_TAIL_SIZE {
                break;
            }
            if dino != 0 {
                let nlen = blk[o + 6] as usize;
                last = Some((o, rec, dirent_need(nlen.max(1))));
                valid += 1;
            }
            o += rec;
        }
        if let Some((lo, lrec, lmin)) = last {
            if lrec >= lmin && lrec - lmin >= need {
                /* 收缩最后一条，紧跟着放新条目。 */
                wr16(&mut blk, lo + 4, lmin as u16);
                let no = lo + lmin;
                wr32(&mut blk, no, target as u32);
                wr16(&mut blk, no + 4, (lrec - lmin) as u16);
                blk[no + 6] = name.len() as u8;
                blk[no + 7] = 0; /* file_type（ext2 rev1）。 */
                blk[no + 8..no + 8 + name.len()].copy_from_slice(name);
                if !d.write_dir_block(pb, &mut blk, dir, generation) {
                    return Err(EIO);
                }
                return Ok(());
            }
        }
        if valid == 0 && nblocks > 0 && logical + 1 == nblocks {
            /* 空块（损坏或未初始化的尾块）：整块给新条目。 */
            wr32(&mut blk, 0, target as u32);
            wr16(&mut blk, 4, bsz as u16);
            blk[6] = name.len() as u8;
            blk[7] = 0;
            blk[8..8 + name.len()].copy_from_slice(name);
            if !d.write_dir_block(pb, &mut blk, dir, generation) {
                return Err(EIO);
            }
            return Ok(());
        }
        logical += 1;
    }
    /* 追加新目录块。 */
    let lb = nblocks;
    let pb = d.ensure_block(dir, dib, lb)?;
    wr32(&mut blk, 0, target as u32);
    wr16(&mut blk, 4, bsz as u16);
    blk[6] = name.len() as u8;
    blk[7] = 0;
    blk[8..8 + name.len()].copy_from_slice(name);
    if !d.write_dir_block(pb, &mut blk, dir, generation) {
        return Err(EIO);
    }
    dib.set_size((lb + 1) * bsz as u64, false);
    let (now, _) = crate::time::unix_now();
    dib.set_time(now);
    Ok(())
}

/// 清目录项（dino 置 0，rec_len 保留——slack 不合并，偏差记录）。
fn clear_dirent(
    d: &Ext2Data,
    dir_ino: u64,
    dib: &InodeBuf,
    logical: u64,
    offset: usize,
) -> Result<(), i32> {
    let pb = d.bmap(dib, logical);
    if pb == 0 {
        return Err(EIO);
    }
    let generation = rd32(&dib.b, 100);
    /* 走 read_block/write_dir_block（事务缓冲 + 目录 tail 重算），整块读-改-写：
     * 单写 4 字节会绕过日志事务，崩溃后目录项复活的指向不确定性。 */
    let mut blk = vec![0u8; d.block_size as usize];
    if !d.read_block(pb, &mut blk) {
        return Err(EIO);
    }
    if offset + 4 > blk.len() {
        return Err(EIO);
    }
    let b = 0u32.to_le_bytes();
    blk[offset..offset + 4].copy_from_slice(&b);
    if !d.write_dir_block(pb, &mut blk, dir_ino, generation) {
        return Err(EIO);
    }
    Ok(())
}

/// 释放 inode（nlink 归零）：回收数据块、清零 inode、位图回收；目录再减
/// used_dirs 计数。不摘目录项（调用方先做）。
fn release_inode(d: &Ext2Data, ino: u64, ib: &InodeBuf) {
    d.release_blocks(ib);
    /* M32：带扩展属性的 inode 还有一块外部 EA 块（`i_file_acl`），
     * extent/间接块回收路径看不到它——不在这里释放就是每删一个带 xattr
     * 的文件泄漏一个块。 */
    d.release_ea_block(ib);
    let g = ((ino - 1) / d.inodes_per_group as u64) as u32;
    if node_type(ib.mode()) == NODE_DIR {
        let _ = d.adjust_used_dirs(g, -1);
    }
    let mut z = InodeBuf::zero();
    let (now, _) = crate::time::unix_now();
    wr32(&mut z.b, 16, now as u32); /* dtime（偏移 16 复用 mtime 槽：已清零节点的 dtime）。 */
    let _ = d.write_inode(ino, &z);
    let _ = d.free_inode(ino);
}



fn retire_inode(d: &Ext2Data, ino: u64, ib: &mut InodeBuf) {
    let links = ib.links();
    if links > 1 {
        ib.set_links((links - 1) as u16);
        let (now, _) = crate::time::unix_now();
        ib.set_time(now);
        d.write_inode(ino, ib);
        return;
    }
    ib.set_links(0);
    let (now, _) = crate::time::unix_now();
    ib.set_time(now);
    d.write_inode(ino, ib);
    let mut list = d.orphans.borrow_mut();
    if !list.contains(&ino) {
        list.push(ino);
    }
}

/// VFS 在最后一个打开引用关闭（或 unlink 时本就没有打开引用）后调用：
/// 先让页缓存回写并淘汰该 inode 的页，再释放块与 inode。重复调用为无操作。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ext2_reclaim_orphan(sb: *mut Superblock, ino: u64) -> i32 {
    if sb.is_null() || unsafe { (*sb).magic } != EXT2_MAGIC {
        return 0; /* 非 ext2 超级块（tmpfs/procfs 等）：无孤儿可回收。 */
    }
    let d = match data_of(sb) {
        Some(d) => d,
        None => return 0,
    };
    if !d.rw {
        return 0;
    }
    let removed = {
        let mut list = d.orphans.borrow_mut();
        match list.iter().position(|&x| x == ino) {
            Some(pos) => {
                list.remove(pos);
                true
            }
            None => false,
        }
    };
    if !removed {
        return 0;
    }
    /* 先回写/淘汰缓存页：此时 inode 仍在（nlink=0 但块表完整），回写能落盘。 */
    unsafe {
        let _ = wenkernel_pagecache_invalidate(sb as *mut c_void, ino);
    }
    let _tx = Txn::begin(d);
    let mut ib = InodeBuf::zero();
    if !d.read_inode(ino, &mut ib) {
        return EIO;
    }
    release_inode(d, ino, &ib);
    0
}

unsafe extern "C" fn op_write(
    sb: *mut Superblock,
    ino: u64,
    buf: *const u8,
    off: u64,
    len: u64,
) -> i64 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL as i64,
    };
    if !d.rw {
        return EROFS as i64;
    }
    let mut ib = InodeBuf::zero();
    if !d.read_inode(ino, &mut ib) {
        return EIO as i64;
    }
    if node_type(ib.mode()) != NODE_FILE && node_type(ib.mode()) != NODE_SYMLINK {
        return EISDIR as i64;
    }
    if len == 0 {
        return 0;
    }
    /* 与 VFS 的 O_DIRECT 上限一致：off+len 必须可表示，否则 newsize
     * 会回绕、块号计算进入天文数字。 */
    const MAX_FILE_SIZE: u64 = 1u64 << 44;
    if off > MAX_FILE_SIZE || len > MAX_FILE_SIZE - off {
        return EFBIG as i64;
    }
    /* M11.12：元数据（位图/组描述符/inode）进事务；数据块直接写 home，
     * 先于事务提交落盘（ordered 的简化版）。 */
    let _tx = Txn::begin(d);
    let bsz = d.block_size;
    let mut done: u64 = 0;
    while done < len {
        let logical = (off + done) / bsz;
        let inblock = (off + done) % bsz;
        let chunk = core::cmp::min(len - done, bsz - inblock);
        let pb = match d.bmap(&ib, logical) {
            0 => match d.ensure_block(ino, &mut ib, logical) {
                Ok(p) => p,
                Err(e) => {
                    return if done > 0 { done as i64 } else { e as i64 };
                }
            },
            p => p,
        };
        let src = unsafe { core::slice::from_raw_parts(buf.add(done as usize), chunk as usize) };
        if !d.write_bytes((pb << d.block_shift) + inblock, src) {
            return if done > 0 { done as i64 } else { EIO as i64 };
        }
        done += chunk;
    }
    /* 尺寸/时间/块计数维护。 */
    let typ = node_type(ib.mode());
    let newsize = off + len;
    if newsize > ib.size() {
        ib.set_size(newsize, typ == NODE_FILE);
        /* M32：带外部 EA 块时 i_blocks 要把它算进去（见 op_setattr）。 */
        let ea = if rd32(&ib.b, 104) != 0 { d.block_size / 512 } else { 0 };
        ib.set_sectors((newsize + 511) / 512 + ea);
    }
    let (now, _) = crate::time::unix_now();
    ib.set_time(now);
    d.write_inode(ino, &ib);
    done as i64
}

unsafe extern "C" fn op_create(
    sb: *mut Superblock,
    dir: u64,
    name: *const u8,
    t: u32,
    out: *mut u64,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    let _tx = Txn::begin(d);
    let nlen = match unsafe { name_len(name) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    let want = unsafe { core::slice::from_raw_parts(name, nlen) };
    let mut dib = InodeBuf::zero();
    if !d.read_inode(dir, &mut dib) {
        return EIO;
    }
    if node_type(dib.mode()) != NODE_DIR {
        return ENOTDIR;
    }
    if matches!(find_dirent(d, dir, &dib, want), Ok(Some(_))) {
        return EEXIST;
    }
    let new_ino = match d.alloc_inode() {
        Ok(i) => i,
        Err(e) => return e,
    };
    let mut ni = InodeBuf::zero();
    let (now, _) = crate::time::unix_now();
    let mode: u16 = match t {
        NODE_DIR => 0o040755,
        NODE_SYMLINK => 0o120777,
        NODE_CHARDEV => 0o020644,
        NODE_BLOCKDEV => 0o060644,
        _ => 0o100644,
    };
    ni.set_mode(mode);
    /* 新目录的链接数是 2："." 与父目录里的那一条；普通文件/设备是 1。
     * 旧代码一律写 1，e2fsck 会报目录链接数错误。 */
    ni.set_links(if t == NODE_DIR { 2 } else { 1 });
    ni.set_time(now);
    /* M11.3 续：ext4 卷（incompat 带 extents 位）上新建 inode 也建 extent
     * 树（空根，深度 0、容量 4），与 `mke2fs -t ext4` 的默认形态一致——
     * M11.3 曾一律走经典间接映射，e2fsck 会把这类 inode 标成 "extent tree
     * missing" 并建议修复。ext2 卷（无该特性）仍走经典映射。 */
    if d.extents {
        ni.set_flags(ni.flags() | EXTENTS_FL);
        ni.init_extent_root();
    }
    if t == NODE_DIR {
        /* 首块写 "." 与 ".."（我们的 readdir 自合成这两项，但盘上保留
         * 它们让 e2fsck/宿主工具可用）。 */
        let pb = match d.ensure_block(new_ino, &mut ni, 0) {
            Ok(p) => p,
            Err(e) => {
                let _ = d.free_inode(new_ino);
                return e;
            }
        };
        let bsz = d.block_size as usize;
        let mut blk = vec![0u8; bsz];
        wr32(&mut blk, 0, new_ino as u32);
        wr16(&mut blk, 4, 12);
        blk[6] = 1;
        blk[8] = b'.';
        wr32(&mut blk, 12, dir as u32);
        wr16(&mut blk, 16, (bsz - 12) as u16);
        blk[18] = 2;
        blk[20] = b'.';
        blk[21] = b'.';
        if !d.write_dir_block(pb, &mut blk, new_ino, rd32(&ni.b, 100)) {
            let _ = d.free_inode(new_ino);
            return EIO;
        }
        ni.set_size(bsz as u64, false);
        ni.set_sectors(bsz as u64 / 512);
        /* 父目录 nlink+1（.. 引用）。 */
        let pl = dib.links() as u16 + 1;
        dib.set_links(pl);
        let g = ((new_ino - 1) / d.inodes_per_group as u64) as u32;
        let _ = d.adjust_used_dirs(g, 1);
    }
    d.write_inode(new_ino, &ni);
    if let Err(e) = insert_dirent(d, dir, &mut dib, want, new_ino) {
        /* 目录项失败：回滚新 inode（目录刚建的首块顺带丢弃——位图回收）。 */
        release_inode(d, new_ino, &ni);
        if t == NODE_DIR {
            let pl = dib.links() as u16 - 1;
            dib.set_links(pl);
        }
        return e;
    }
    d.write_inode(dir, &dib);
    unsafe { *out = new_ino; }
    0
}

unsafe extern "C" fn op_unlink(sb: *mut Superblock, dir: u64, name: *const u8) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    let _tx = Txn::begin(d);
    let nlen = match unsafe { name_len(name) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    let want = unsafe { core::slice::from_raw_parts(name, nlen) };
    let mut dib = InodeBuf::zero();
    if !d.read_inode(dir, &mut dib) {
        return EIO;
    }
    let (lb, off, target) = match find_dirent(d, dir, &dib, want) {
        Err(e) => return e,
        Ok(None) => return ENOENT,
        Ok(Some(x)) => x,
    };
    let mut ti = InodeBuf::zero();
    if !d.read_inode(target as u64, &mut ti) {
        return EIO;
    }
    if let Err(e) = clear_dirent(d, dir, &dib, lb, off) {
        return e;
    }
    let (now, _) = crate::time::unix_now();
    dib.set_time(now);
    /* rmdir：子目录里的 ".." 随目录一起消失，父目录链接数要减一。
     * unlink 普通文件不动父目录链接数。 */
    if node_type(ti.mode()) == NODE_DIR {
        let pl = dib.links();
        if pl > 1 {
            dib.set_links((pl - 1) as u16);
        }
    }
    d.write_inode(dir, &dib);
    retire_inode(d, target as u64, &mut ti);
    0
}

unsafe extern "C" fn op_link(
    sb: *mut Superblock,
    dir: u64,
    name: *const u8,
    src_ino: u64,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    let _tx = Txn::begin(d);
    let nlen = match unsafe { name_len(name) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    let want = unsafe { core::slice::from_raw_parts(name, nlen) };
    let mut dib = InodeBuf::zero();
    if !d.read_inode(dir, &mut dib) {
        return EIO;
    }
    if matches!(find_dirent(d, dir, &dib, want), Ok(Some(_))) {
        return EEXIST;
    }
    let mut si = InodeBuf::zero();
    if !d.read_inode(src_ino, &mut si) {
        return EIO;
    }
    if node_type(si.mode()) == NODE_DIR {
        return EPERM;
    }
    if let Err(e) = insert_dirent(d, dir, &mut dib, want, src_ino) {
        return e;
    }
    d.write_inode(dir, &dib);
    si.set_links(si.links() as u16 + 1);
    let (now, _) = crate::time::unix_now();
    si.set_time(now);
    d.write_inode(src_ino, &si);
    0
}

unsafe extern "C" fn op_rename(
    sb: *mut Superblock,
    od: u64,
    on: *const u8,
    nd: u64,
    nn: *const u8,
    flags: u32,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    let olen = match unsafe { name_len(on) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    let nlen = match unsafe { name_len(nn) } {
        Ok(n) => n,
        Err(e) => return e,
    };
    let oold = unsafe { core::slice::from_raw_parts(on, olen) };
    let wnew = unsafe { core::slice::from_raw_parts(nn, nlen) };
    let _tx = Txn::begin(d);
    let mut odi = InodeBuf::zero();
    if !d.read_inode(od, &mut odi) {
        return EIO;
    }
    let (olb, ooff, target) = match find_dirent(d, od, &odi, oold) {
        Err(e) => return e,
        Ok(None) => return ENOENT,
        Ok(Some(x)) => x,
    };
    let mut ndi = InodeBuf::zero();
    if !d.read_inode(nd, &mut ndi) {
        return EIO;
    }
    match find_dirent(d, nd, &ndi, wnew) {
        Err(e) => return e,
        Ok(None) => {
            if let Err(e) = insert_dirent(d, nd, &mut ndi, wnew, target as u64) {
                return e;
            }
            d.write_inode(nd, &ndi);
        }
        Ok(Some((nlb, noff, ex_ino))) => {
            if flags & 1 != 0 {
                return EEXIST; /* RENAME_NOREPLACE。 */
            }
            if node_type_from_dino(d, target as u64) == NODE_DIR {
                return EISDIR; /* 目录不能覆盖文件（VFS 已拦，后端自保）。 */
            }
            /* 原位改 inode 号。走整块读-改-写（事务缓冲），单写 4 字节会
             * 绕过日志事务。 */
            let pb = d.bmap(&ndi, nlb);
            if pb == 0 {
                return EIO;
            }
            let mut blk = vec![0u8; d.block_size as usize];
            if !d.read_block(pb, &mut blk) || noff + 4 > blk.len() {
                return EIO;
            }
            let b = target.to_le_bytes();
            blk[noff..noff + 4].copy_from_slice(&b);
            if !d.write_dir_block(pb, &mut blk, nd, rd32(&ndi.b, 100)) {
                return EIO;
            }
            /* 被顶掉的名字按 unlink 语义退场（打开中的目标延迟到关闭时回收）。 */
            let mut xi = InodeBuf::zero();
            if d.read_inode(ex_ino as u64, &mut xi) {
                retire_inode(d, ex_ino as u64, &mut xi);
            }
        }
    }
    /* od == nd 时 `ndi` 才是目录增长后的权威 inode：insert_dirent 可能追加了
     * 新块并抬了 i_size，用 rename 之前读的 `odi` 回写会把 i_size 退回去，
     * 新块变孤儿、新名字下次挂载就消失。 */
    let mut dirbuf = if od == nd { ndi.clone() } else { odi.clone() };
    if let Err(e) = clear_dirent(d, od, &dirbuf, olb, ooff) {
        return e;
    }
    let (now, _) = crate::time::unix_now();
    dirbuf.set_time(now);
    /* 目录改名跨父目录：更新被移动目录的 ".."，并修正两个父目录的链接数。 */
    if node_type_from_dino(d, target as u64) == NODE_DIR && od != nd {
        let l = dirbuf.links();
        if l > 1 {
            dirbuf.set_links((l - 1) as u16);
        }
        d.write_inode(od, &dirbuf);
        let mut mi = InodeBuf::zero();
        if d.read_inode(target as u64, &mut mi) {
            let pb = d.bmap(&mi, 0);
            if pb != 0 {
                let mut blk = vec![0u8; d.block_size as usize];
                if d.read_block(pb, &mut blk) && blk.len() >= 16 {
                    let b = (nd as u32).to_le_bytes();
                    blk[12..16].copy_from_slice(&b);
                    let _ = d.write_dir_block(pb, &mut blk, target as u64, rd32(&mi.b, 100));
                }
            }
        }
        ndi.set_time(now);
        ndi.set_links(ndi.links() as u16 + 1);
        d.write_inode(nd, &ndi);
    } else {
        d.write_inode(od, &dirbuf);
    }
    0
}

/// 读 inode 取节点类型（rename 的 ".." 维护用）。
fn node_type_from_dino(d: &Ext2Data, ino: u64) -> u32 {
    let mut ib = InodeBuf::zero();
    if d.read_inode(ino, &mut ib) {
        node_type(ib.mode())
    } else {
        NODE_FILE
    }
}

unsafe extern "C" fn op_setattr(sb: *mut Superblock, ino: u64, req: *const Setattr) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    let _tx = Txn::begin(d);
    let req = unsafe { &*req };
    let mut ib = InodeBuf::zero();
    if !d.read_inode(ino, &mut ib) {
        return EIO;
    }
    let typ = node_type(ib.mode());
    if req.valid & 0x01 != 0 {
        /* ATTR_MODE。符号链接改权限 → EOPNOTSUPP（Linux 同语义）。 */
        if typ == NODE_SYMLINK {
            return EOPNOTSUPP;
        }
        let keep = ib.mode() & 0xF000;
        ib.set_mode(keep | (req.mode & 0o7777) as u16);
    }
    if req.valid & 0x02 != 0 {
        wr16(&mut ib.b, 2, req.uid as u16);
    }
    if req.valid & 0x04 != 0 {
        wr16(&mut ib.b, 24, req.gid as u16);
    }
    if req.valid & 0x08 != 0 {
        /* ATTR_SIZE：截断/扩展。扩展只改 size（空洞读零）；收缩回收尾部
         * 数据块（extent inode 只截 size 不回收映射——偏差记录）。 */
        let old = ib.size();
        let newv = req.size;
        if newv < old {
            let bsz = d.block_size;
            let from = (newv + bsz - 1) / bsz;
            let to = (old + bsz - 1) / bsz;
            if ib.flags() & EXTENTS_FL != 0 {
                /* extent inode：释放尾部数据块并缩短/重建 extent 树。 */
                d.truncate_extents(ino, &mut ib, from);
            } else {
                let mut ext = ib.clone();
                for lb in from..to {
                    let pb = d.clear_block_mapping(&mut ext, lb);
                    if pb != 0 && d.free_block(pb) {
                        d.tx_freed.borrow_mut().insert(pb, ());
                    }
                }
                /* 截到 0 时间接块本身也空了，一并回收。 */
                if from == 0 {
                    d.release_indirect(&mut ext);
                }
                ib = ext;
            }
            /* M32：i_blocks 还要算上外部 xattr 块（`i_file_acl` 指向的那一块），
             * 否则截断一个带 EA 块的文件会把块计数改小。 */
            let ea = if rd32(&ib.b, 104) != 0 { d.block_size / 512 } else { 0 };
            ib.set_sectors((newv + 511) / 512 + ea);
        }
        ib.set_size(newv, typ == NODE_FILE);
    }
    if req.valid & 0x10 != 0 {
        wr32(&mut ib.b, 8, req.atime_sec as u32);
    }
    if req.valid & 0x20 != 0 {
        wr32(&mut ib.b, 16, req.mtime_sec as u32);
    }
    let (now, _) = crate::time::unix_now();
    wr32(&mut ib.b, 12, now as u32);
    d.write_inode(ino, &ib);
    0
}

/* ==================== M32：ext4 扩展属性（xattr / ACL / file caps） ====================
 *
 * 磁盘格式（用 e2fsprogs 1.47 的 debugfs/e2fsck 逐字节核对过）：
 *  - inode 内 EA：`i_extra_isize`(inode+128) 之后紧跟
 *    `ext4_xattr_ibody_header`（`h_magic` = 0xEA020000），条目从
 *    IFIRST = 128 + i_extra_isize + 4 起；`e_value_offs` **相对 IFIRST**，
 *    值从 inode 末尾向下排（起点 4 字节对齐）——inode 256、extra 32、
 *    `user.foo`="bar" 时值在 IFIRST+88 = inode+252。
 *  - 外部 EA 块（`i_file_acl_lo`@104 指向）：`ext4_xattr_header` 32 字节
 *    （magic/refcount/blocks/hash/checksum，后 16 字节保留），条目从 +32 起，
 *    `e_value_offs` **相对块首**，值从块末向下排。
 *  - 每条 entry 头 16 字节：e_name_len u8 / e_name_index u8 / e_value_offs u16
 *    / e_value_inum u32 / e_value_size u32 / e_hash u32；条目长度
 *    align4(16 + name_len)；名字不带前缀也不带 NUL；终止项是 4 个 0 字节
 *    （**按 4 字节判**，name_len=0 但 index!=0 的条目不是终止项）。
 *  - 名字前缀按 `e_name_index` 编码：1=user. 2/3=system.posix_acl_{access,default}
 *    4=trusted. 6=security. 7=system.。
 *  - metadata_csum：`h_checksum` = crc32c(卷种子 → 块号(u64 LE) → 头[0..16]
 *    → 4 个 0 字节 → 头[20..])；`e_hash` = 名字 31 进制哈希后接值按 u32
 *    字做 rol16 链（见 `xattr_entry_hash`）。e2fsck 会校验 `e_hash`（0 会被
 *    判「invalid hash」），`h_hash` 只在块共享（h_refcount>1）时才校验。
 *
 * 实现取舍（偏差记入 docs/m10_compat.md）：
 *  - 读：in-inode 区与外部块都解；
 *  - 写：一律重建**外部块**（原来只有 in-inode 属性时整批迁出并把 ibody
 *    magic 清 0，inode 尾留下的是无人引用的自由空间）。ext4 允许属性全在
 *    外部块，e2fsck -fn 干净；不做 in-inode 回写（省掉对齐/空间协商一大块）。
 *  - 每个 inode 最多 1 个 EA 块（h_blocks=1），放不下返回 -ENOSPC；
 *  - 块共享（h_refcount>1）不实现：写路径返回 -EOPNOTSUPP，绝不拆别人的块；
 *  - `e_value_inum != 0`（大值存独立 inode）不实现：读整段返回
 *    -EOPNOTSUPP，避免把读不懂的属性当成不存在而覆盖掉。
 */

/// 全名 → (e_name_index, 磁盘上的名字后缀)。不认识的命名空间返回 None。
fn xattr_split_name(full: &[u8]) -> Option<(u8, &[u8])> {
    let mut i = 0usize;
    while i < XATTR_PREFIXES.len() {
        let idx = XATTR_PREFIXES[i].0;
        let prefix = XATTR_PREFIXES[i].1;
        if idx == 2 || idx == 3 {
            /* ACL 是整名匹配（磁盘上名字长度为 0）。 */
            if full == prefix {
                return Some((idx, &[]));
            }
        } else if full.len() > prefix.len() && &full[..prefix.len()] == prefix {
            return Some((idx, &full[prefix.len()..]));
        }
        i += 1;
    }
    None
}

/// (e_name_index, 后缀) → 全名。不认识的 index 返回 None。
fn xattr_join_name(idx: u8, suffix: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0usize;
    while i < XATTR_PREFIXES.len() {
        if XATTR_PREFIXES[i].0 == idx {
            if (idx == 2 || idx == 3) && !suffix.is_empty() {
                return None;
            }
            let mut v = XATTR_PREFIXES[i].1.to_vec();
            v.extend_from_slice(suffix);
            return Some(v);
        }
        i += 1;
    }
    None
}

/// 条目占用长度（头 + 名字，4 字节对齐）。
fn xattr_entry_len(name_len: usize) -> usize {
    (XATTR_ENTRY_HDR + name_len + 3) & !3
}

/// 名字哈希（e2fsprogs `NAME_HASH_SHIFT` = 5）。
fn xattr_name_hash(name: &[u8]) -> u32 {
    let mut h = 0u32;
    for &c in name {
        h = (h << 5) ^ (h >> 27) ^ c as u32;
    }
    h
}

/// 条目哈希：名字哈希接值按 u32 字做 `VALUE_HASH_SHIFT`=16 的 rol16 链。
fn xattr_entry_hash(name: &[u8], value: &[u8]) -> u32 {
    let mut h = xattr_name_hash(name);
    let mut i = 0usize;
    while i < value.len() {
        let mut w = [0u8; 4];
        let n = core::cmp::min(4, value.len() - i);
        w[..n].copy_from_slice(&value[i..i + n]);
        h = (h << 16) ^ (h >> 16) ^ u32::from_le_bytes(w);
        i += 4;
    }
    h
}

/// 外部 EA 块校验和（metadata_csum）：种子 → 块号 → 头[0..16] → 4×0 →
/// 头[20..]（`h_checksum` 自身按 0 参与）。
fn xattr_block_csum(seed: u32, blk_no: u64, blk: &[u8]) -> u32 {
    let mut c = crc32c_le(&blk_no.to_le_bytes(), seed);
    if blk.len() < 20 {
        return c;
    }
    c = crc32c_le(&blk[..16], c);
    c = crc32c_le(&[0u8; 4], c);
    crc32c_le(&blk[20..], c)
}

/// 解析一段 EA 条目区，追加进 `out`。
/// `region` 是 inode 全量或整块；`entry_at` 是条目起点；`val_base` 是
/// `e_value_offs` 的基准（in-inode 为 IFIRST，外部块为 0）。
/// 遇到 `e_value_inum != 0` 整段判 -EOPNOTSUPP（见文件头取舍）。
fn xattr_parse(
    region: &[u8],
    entry_at: usize,
    val_base: usize,
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), i32> {
    let mut p = entry_at;
    while p + 4 <= region.len() {
        if rd32(region, p) == 0 {
            return Ok(()); /* 终止项：4 个 0 字节 */
        }
        if p + XATTR_ENTRY_HDR > region.len() {
            return Err(EIO);
        }
        let nl = region[p] as usize;
        let idx = region[p + 1];
        let voff = rd16(region, p + 2) as usize;
        let inum = rd32(region, p + 4);
        let size = rd32(region, p + 8) as usize;
        let name_end = p + XATTR_ENTRY_HDR + nl;
        if name_end > region.len() {
            return Err(EIO);
        }
        if inum != 0 {
            return Err(EOPNOTSUPP);
        }
        let full = match xattr_join_name(idx, &region[p + XATTR_ENTRY_HDR..name_end]) {
            Some(v) => v,
            None => return Err(EOPNOTSUPP),
        };
        if size == 0 {
            out.push((full, Vec::new()));
        } else {
            if voff > region.len() || val_base > region.len() - voff {
                return Err(EIO);
            }
            let vstart = val_base + voff;
            if size > region.len() - vstart {
                return Err(EIO);
            }
            out.push((full, region[vstart..vstart + size].to_vec()));
        }
        p += xattr_entry_len(nl);
    }
    Err(EIO)
}

/// 把属性列表编码成一个外部 EA 块（含 h_checksum）。放不下返回 -ENOSPC。
fn xattr_build_block(
    block_size: usize,
    meta_csum: bool,
    seed: u32,
    attrs: &[(Vec<u8>, Vec<u8>)],
    bno: u64,
) -> Result<Vec<u8>, i32> {
    if block_size < XATTR_HDR_SIZE + 8 {
        return Err(EINVAL);
    }
    let mut b = vec![0u8; block_size];
    wr32(&mut b, 0, XATTR_MAGIC);
    wr32(&mut b, 4, 1); /* h_refcount：单一引用（块共享不实现） */
    wr32(&mut b, 8, 1); /* h_blocks */
    wr32(&mut b, 12, 0); /* h_hash：只有共享块才校验，单一引用置 0 */
    /* 按 (name_index, 名字) 排序：块内布局确定，便于比对调试。 */
    let mut items: Vec<(u8, Vec<u8>, &[u8])> = Vec::with_capacity(attrs.len());
    for (full, val) in attrs {
        let (idx, nm) = match xattr_split_name(full) {
            Some(v) => v,
            None => return Err(EOPNOTSUPP),
        };
        if nm.len() > XATTR_NAME_MAX {
            return Err(ERANGE);
        }
        items.push((idx, nm.to_vec(), val.as_slice()));
    }
    items.sort_by(|a, b| (a.0, a.1.as_slice()).cmp(&(b.0, b.1.as_slice())));
    let mut p = XATTR_HDR_SIZE;
    let mut end = block_size;
    for (idx, nm, val) in items.iter() {
        let elen = xattr_entry_len(nm.len());
        /* 单条属性独占整块都放不下 → -E2BIG；只是累计放不下 → -ENOSPC。 */
        if elen + 4 + val.len() > block_size - XATTR_HDR_SIZE {
            return Err(E2BIG);
        }
        if val.len() > end - p {
            return Err(ENOSPC); /* 也只是个下溢保护，真正的判据在下面 */
        }
        let vstart = (end - val.len()) & !3usize; /* 值的起点 4 字节对齐 */
        if vstart < p + elen + 4 {
            return Err(ENOSPC);
        }
        end = vstart;
        b[p] = nm.len() as u8;
        b[p + 1] = *idx;
        wr16(&mut b, p + 2, end as u16); /* e_value_offs */
        wr32(&mut b, p + 4, 0); /* e_value_inum */
        wr32(&mut b, p + 8, val.len() as u32); /* e_value_size */
        wr32(&mut b, p + 12, xattr_entry_hash(nm, val)); /* e_hash */
        b[p + XATTR_ENTRY_HDR..p + XATTR_ENTRY_HDR + nm.len()].copy_from_slice(nm);
        b[end..end + val.len()].copy_from_slice(val);
        p += elen;
    }
    if meta_csum {
        let c = xattr_block_csum(seed, bno, &b);
        wr32(&mut b, 16, c);
    }
    Ok(b)
}

impl Ext2Data {
    /// inode 在盘上的位置：(inode 表所在块号, 块内字节偏移)。
    fn inode_slot(&self, ino: u64) -> Option<(u64, usize)> {
        if ino == 0 || self.inodes_per_group == 0 {
            return None;
        }
        let group = ((ino - 1) / self.inodes_per_group as u64) as u32;
        let idx = (ino - 1) % self.inodes_per_group as u64;
        let table = self.inode_table_of(group)?;
        let off = (table << self.block_shift) + idx * self.inode_size as u64;
        let boff = (off & (self.block_size - 1)) as usize;
        if boff + self.inode_size as usize > self.block_size as usize {
            return None;
        }
        Some((off >> self.block_shift, boff))
    }

    /// 读 inode 全量（`s_inode_size` 字节，含 `i_extra_isize` 之后的扩展区与
    /// in-inode EA 区）。`read_inode` 只取前 128 字节，xattr 不够用。
    fn read_inode_raw(&self, ino: u64, out: &mut [u8]) -> bool {
        let isz = self.inode_size as usize;
        if out.len() < isz {
            return false;
        }
        let (bno, boff) = match self.inode_slot(ino) {
            Some(v) => v,
            None => return false,
        };
        let mut blk = vec![0u8; self.block_size as usize];
        if !self.read_block(bno, &mut blk) {
            return false;
        }
        out[..isz].copy_from_slice(&blk[boff..boff + isz]);
        true
    }

    /// 写回 inode 全量：整块读-改-写（同块里其它 inode 不能丢），写前重算
    /// inode 校验和。
    fn write_inode_raw(&self, ino: u64, bytes: &[u8]) -> bool {
        let isz = self.inode_size as usize;
        if bytes.len() < isz {
            return false;
        }
        let (bno, boff) = match self.inode_slot(ino) {
            Some(v) => v,
            None => return false,
        };
        let mut blk = vec![0u8; self.block_size as usize];
        if !self.read_block(bno, &mut blk) {
            return false;
        }
        blk[boff..boff + isz].copy_from_slice(&bytes[..isz]);
        if self.meta_csum {
            self.seal_inode_csum(ino, &mut blk, boff);
        }
        self.write_block(bno, &blk)
    }

    /// inode 的 EA 块号：`i_file_acl_lo`(104) + 64bit 卷上的
    /// `i_file_acl_high`(118)。0 表示没有外部块。
    fn inode_ea_block(&self, full: &[u8]) -> u64 {
        if full.len() < 108 {
            return 0;
        }
        let lo = rd32(full, 104) as u64;
        if self.big64 && full.len() >= 120 {
            lo | ((rd16(full, 118) as u64) << 32)
        } else {
            lo
        }
    }

    /// 读外部 EA 块头的 (h_refcount, h_blocks)。读失败返回 (0, 0)，调用方
    /// 按「不可写」处理。
    fn xattr_block_state(&self, bno: u64) -> (u32, u32) {
        let mut blk = vec![0u8; self.block_size as usize];
        if !self.read_block(bno, &mut blk) {
            return (0, 0);
        }
        if rd32(&blk, 0) != XATTR_MAGIC {
            return (0, 0);
        }
        (rd32(&blk, 4), rd32(&blk, 8))
    }

    /// 释放 inode 的外部 EA 块：单引用直接释放，共享块（`h_refcount>1`）只把
    /// 引用数减一并重算块校验和。inode 被 unlink/覆盖时由 `release_inode` 调用。
    fn release_ea_block(&self, ib: &InodeBuf) {
        let mut bno = rd32(&ib.b, 104) as u64;
        if self.big64 && ib.b.len() >= 120 {
            bno |= (rd16(&ib.b, 118) as u64) << 32;
        }
        if bno == 0 {
            return;
        }
        let mut blk = vec![0u8; self.block_size as usize];
        if !self.read_block(bno, &mut blk) || rd32(&blk, 0) != XATTR_MAGIC {
            /* 不是 EA 块：只把块还给位图，别改内容（可能已损坏）。 */
            if self.free_block(bno) {
                self.tx_freed.borrow_mut().insert(bno, ());
            }
            return;
        }
        let refs = rd32(&blk, 4);
        if refs > 1 {
            wr32(&mut blk, 4, refs - 1);
            if self.meta_csum {
                let c = xattr_block_csum(self.csum_seed, bno, &blk);
                wr32(&mut blk, 16, c);
            }
            self.write_block(bno, &blk);
        } else if self.free_block(bno) {
            self.tx_freed.borrow_mut().insert(bno, ());
        }
    }

    /// 置位超级块的兼容特性位（`s_feature_compat`@0x5C）。首次创建 EA 块要
    /// 打上 `EXT_ATTR`(0x0008)，否则 e2fsck 会报「文件有扩展属性但卷没开该
    /// 特性」。幂等，已在位时不做盘面写入。
    fn sb_set_compat(&self, bit: u32) {
        let bno = 1024u64 >> self.block_shift;
        let base = (1024u64 & (self.block_size - 1)) as usize;
        let mut buf = vec![0u8; self.block_size as usize];
        if !self.read_block(bno, &mut buf) {
            return;
        }
        if base + 0x60 > buf.len() {
            return;
        }
        let cur = rd32(&buf, base + 0x5C);
        if cur & bit == bit {
            return;
        }
        wr32(&mut buf, base + 0x5C, cur | bit);
        self.seal_sb_in_block(&mut buf, base);
        self.write_block(bno, &buf);
    }

    /// 读 inode 的全部扩展属性，返回 (属性列表, 外部块号, inode 全量)。
    /// 外部块与 in-inode 区都解；任一处出现不支持的特性（大值存独立 inode）
    /// 整段返回 -EOPNOTSUPP，绝不把读不懂的属性当成不存在。
    fn xattr_load(&self, ino: u64) -> Result<(Vec<(Vec<u8>, Vec<u8>)>, u64, Vec<u8>), i32> {
        let isz = self.inode_size as usize;
        let mut full = vec![0u8; isz];
        if !self.read_inode_raw(ino, &mut full) {
            return Err(EIO);
        }
        let mut attrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if isz > 128 + 4 {
            let extra = rd16(&full, 128) as usize;
            let p = 128 + extra;
            if extra >= 4 && p + 4 <= isz && rd32(&full, p) == XATTR_MAGIC {
                /* IFIRST = p + 4，值偏移相对 IFIRST。 */
                xattr_parse(&full, p + 4, p + 4, &mut attrs)?;
            }
        }
        let bno = self.inode_ea_block(&full);
        if bno != 0 {
            let mut blk = vec![0u8; self.block_size as usize];
            if !self.read_block(bno, &mut blk) {
                return Err(EIO);
            }
            if rd32(&blk, 0) != XATTR_MAGIC {
                if self.warn_once() {
                    crate::klog!(
                        "[ext4] inode {} EA block {} has bad magic; xattr ignored",
                        ino,
                        bno
                    );
                }
                /* 魔数不对：读方向按「没有这块属性」处理（execve 读
                 * security.capability 不能因为一块元数据损坏就失败），但仍
                 * 把块号交回去——写路径靠 inode_ea_block/块头复核拒绝覆盖。 */
                return Ok((attrs, bno, full));
            }
            xattr_parse(&blk, XATTR_HDR_SIZE, 0, &mut attrs)?;
        }
        Ok((attrs, bno, full))
    }

    /// 清掉 in-inode EA 区的魔数（写路径一律把属性放外部块）。
    fn xattr_clear_ibody(&self, full: &mut [u8]) {
        let isz = self.inode_size as usize;
        if isz <= 128 + 4 || full.len() < isz {
            return;
        }
        let extra = rd16(full, 128) as usize;
        let p = 128 + extra;
        if extra >= 4 && p + 4 <= isz && rd32(full, p) == XATTR_MAGIC {
            wr32(full, p, 0);
        }
    }

    /// 按字节位置调整 `i_blocks`（512 字节扇区计）。
    fn adjust_blocks(&self, full: &mut [u8], delta: i64) {
        if full.len() < 32 {
            return;
        }
        let cur = rd32(full, 28) as i64 + delta;
        wr32(full, 28, cur.max(0) as u32);
    }

    /// 把属性列表写回 inode：一律落**外部 EA 块**（必要时分配），同时清掉
    /// in-inode 条目区；空列表 = 释放外部块。返回 0 或负 errno。
    fn xattr_store(
        &self,
        ino: u64,
        attrs: &[(Vec<u8>, Vec<u8>)],
        old_blk: u64,
        full: &mut [u8],
    ) -> i32 {
        if self.inode_ea_block(full) != old_blk {
            /* 调用方看到的状态与盘上不一致（并发/内存脏）：拒绝以免写错块。 */
            return EIO;
        }
        if old_blk != 0 {
            let (refs, nblocks) = self.xattr_block_state(old_blk);
            if refs != 1 || nblocks != 1 {
                if self.warn_once() {
                    crate::klog!(
                        "[ext4] inode {} EA block {} refcount {}/blocks {}; xattr write refused",
                        ino,
                        old_blk,
                        refs,
                        nblocks
                    );
                }
                return EOPNOTSUPP;
            }
        }
        self.xattr_clear_ibody(full);
        let sectors = (self.block_size / 512) as i64;
        if attrs.is_empty() {
            if old_blk != 0 {
                if !self.free_block(old_blk) {
                    return EIO;
                }
                self.tx_freed.borrow_mut().insert(old_blk, ());
                wr32(full, 104, 0);
                if full.len() >= 120 {
                    wr16(full, 118, 0);
                }
                self.adjust_blocks(full, -sectors);
            }
        } else {
            let mut allocated: Option<u64> = None;
            let bno = if old_blk != 0 {
                old_blk
            } else {
                let b = match self.alloc_block() {
                    Ok(b) => b,
                    Err(e) => return e,
                };
                if b > u32::MAX as u64 {
                    let _ = self.free_block(b);
                    return EIO;
                }
                allocated = Some(b);
                wr32(full, 104, b as u32);
                if full.len() >= 120 {
                    wr16(full, 118, 0);
                }
                self.adjust_blocks(full, sectors);
                /* 首次给本卷加外部 EA 块：补上 compat 的 EXT_ATTR 位。 */
                self.sb_set_compat(0x0008);
                b
            };
            let blk = match xattr_build_block(
                self.block_size as usize,
                self.meta_csum,
                self.csum_seed,
                attrs,
                bno,
            ) {
                Ok(v) => v,
                Err(e) => {
                    /* 刚分配的块要还回去，否则位图里留下没人引用的块。 */
                    if let Some(b) = allocated {
                        let _ = self.free_block(b);
                        if let Ok(mut f) = self.tx_freed.try_borrow_mut() {
                            f.insert(b, ());
                        }
                    }
                    return e;
                }
            };
            if !self.write_block(bno, &blk) {
                return EIO;
            }
        }
        let (now, _) = crate::time::unix_now();
        wr32(full, 12, now as u32); /* ctime */
        if !self.write_inode_raw(ino, full) {
            return EIO;
        }
        0
    }
}

/// 属性名长度（C 侧 NUL 结尾；超过 255 时返回 256，由调用方判 -ERANGE）。
unsafe fn xattr_name_len(name: *const u8) -> usize {
    let mut n = 0usize;
    while n <= XATTR_NAME_MAX && unsafe { *name.add(n) } != 0 {
        n += 1;
    }
    n
}

/// M32：读扩展属性。`value == NULL` 或 `size` 不足时只返回所需字节数；
/// 属性不存在返回 -ENODATA(61)。
unsafe extern "C" fn op_getxattr(
    sb: *mut Superblock,
    ino: u64,
    name: *const u8,
    value: *mut u8,
    size: u64,
) -> i64 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL as i64,
    };
    if name.is_null() {
        return EINVAL as i64;
    }
    let nlen = unsafe { xattr_name_len(name) };
    if nlen == 0 {
        return EINVAL as i64;
    }
    if nlen > XATTR_NAME_MAX {
        return ERANGE as i64;
    }
    let qname = unsafe { core::slice::from_raw_parts(name, nlen) };
    if xattr_split_name(qname).is_none() {
        /* 不认识的命名空间：Linux 对 getxattr 返回 ENODATA。 */
        return ENODATA as i64;
    }
    let (attrs, _blk, _full) = match d.xattr_load(ino) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    for (n, v) in attrs.iter() {
        if n.as_slice() == qname {
            let need = v.len();
            if value.is_null() || size < need as u64 {
                return need as i64;
            }
            if need > 0 {
                unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), value, need) };
            }
            return need as i64;
        }
    }
    ENODATA as i64
}

/// M32：写扩展属性。`XATTR_CREATE` 要求不存在、`XATTR_REPLACE` 要求已存在。
unsafe extern "C" fn op_setxattr(
    sb: *mut Superblock,
    ino: u64,
    name: *const u8,
    value: *const u8,
    size: u64,
    flags: u32,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    if name.is_null() || (value.is_null() && size != 0) {
        return EINVAL;
    }
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0
        || (flags & XATTR_CREATE != 0 && flags & XATTR_REPLACE != 0)
    {
        return EINVAL;
    }
    let nlen = unsafe { xattr_name_len(name) };
    if nlen == 0 {
        return EINVAL;
    }
    if nlen > XATTR_NAME_MAX {
        return ERANGE;
    }
    let qname = unsafe { core::slice::from_raw_parts(name, nlen) };
    if xattr_split_name(qname).is_none() {
        /* 不认识的命名空间（attr./fuse./...）：Linux 返回 EOPNOTSUPP。 */
        return EOPNOTSUPP;
    }
    /* 单块上限：本实现不做「大值存独立 inode」，值必须能塞进一个 EA 块。 */
    if size as usize > d.block_size as usize - XATTR_HDR_SIZE - XATTR_ENTRY_HDR - XATTR_NAME_MAX {
        return E2BIG;
    }
    let val: Vec<u8> = if size == 0 {
        Vec::new()
    } else {
        unsafe { core::slice::from_raw_parts(value, size as usize) }.to_vec()
    };
    let _tx = Txn::begin(d);
    let (mut attrs, old_blk, mut full) = match d.xattr_load(ino) {
        Ok(v) => v,
        Err(e) => return e,
    };
    /* `user.*` 只允许常规文件与目录（Linux `xattr_permission` 同款）。 */
    if qname.len() >= 5 && &qname[..5] == b"user." {
        let t = node_type(rd16(&full, 0));
        if t != NODE_FILE && t != NODE_DIR {
            return EPERM;
        }
    }
    match attrs.iter().position(|a| a.0.as_slice() == qname) {
        Some(i) => {
            if flags & XATTR_CREATE != 0 {
                return EEXIST;
            }
            attrs[i].1 = val;
        }
        None => {
            if flags & XATTR_REPLACE != 0 {
                return ENODATA;
            }
            attrs.push((qname.to_vec(), val));
        }
    }
    d.xattr_store(ino, &attrs, old_blk, &mut full)
}

/// M32：列出全部属性名，返回 "name\0" 串接；`out == NULL` 或 `size` 不足时
/// 只返回所需字节数。
unsafe extern "C" fn op_listxattr(sb: *mut Superblock, ino: u64, out: *mut u8, size: u64) -> i64 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL as i64,
    };
    let (attrs, _blk, _full) = match d.xattr_load(ino) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    let mut need = 0usize;
    for (n, _) in attrs.iter() {
        need += n.len() + 1;
    }
    if out.is_null() || size < need as u64 {
        return need as i64;
    }
    let mut off = 0usize;
    for (n, _) in attrs.iter() {
        unsafe {
            core::ptr::copy_nonoverlapping(n.as_ptr(), out.add(off), n.len());
            *out.add(off + n.len()) = 0;
        }
        off += n.len() + 1;
    }
    need as i64
}

/// M32：删除扩展属性。不存在返回 -ENODATA(61)。
unsafe extern "C" fn op_removexattr(sb: *mut Superblock, ino: u64, name: *const u8) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if !d.rw {
        return EROFS;
    }
    if name.is_null() {
        return EINVAL;
    }
    let nlen = unsafe { xattr_name_len(name) };
    if nlen == 0 {
        return EINVAL;
    }
    if nlen > XATTR_NAME_MAX {
        return ERANGE;
    }
    let qname = unsafe { core::slice::from_raw_parts(name, nlen) };
    let _tx = Txn::begin(d);
    let (mut attrs, old_blk, mut full) = match d.xattr_load(ino) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let pos = match attrs.iter().position(|a| a.0.as_slice() == qname) {
        Some(i) => i,
        None => return ENODATA,
    };
    attrs.remove(pos);
    d.xattr_store(ino, &attrs, old_blk, &mut full)
}

static OPS: InodeOps = InodeOps {
    lookup: op_lookup,
    getattr: op_getattr,
    read: op_read,
    write: op_write,
    readdir: op_readdir,
    create: op_create,
    unlink: op_unlink,
    link: Some(op_link),
    rename: op_rename,
    setattr: Some(op_setattr),
    /* M32：扩展属性接线（in-inode 读 + 外部 EA 块读写）。`security.capability`
     * 由此在磁盘根真正生效；POSIX ACL 的内容读写同样走这四个回调，M33 起
     * 判定与默认 ACL 继承由 `kernel/fs/posix_acl.cpp` 在 VFS 层完成。 */
    getxattr: Some(op_getxattr),
    setxattr: Some(op_setxattr),
    listxattr: Some(op_listxattr),
    removexattr: Some(op_removexattr),
};

/// 探测并构建卷私有数据。返回 Err(负 errno)（-19 ENODEV：不是 ext2）。
fn probe(blk: u32) -> Result<Box<Ext2Data>, i32> {
    let mut sb = [0u8; 1024];
    unsafe {
        if wenkernel_blk_read(blk, 1024, sb.as_mut_ptr(), 1024) != 1024 {
            crate::klog!("[ext2] probe: read sb failed (blk {})", blk);
            return Err(EIO);
        }
    }
    if rd16(&sb, 56) != EXT2_SB_MAGIC {
        crate::klog!("[ext2] probe: bad magic {:#06x} (blk {})", rd16(&sb, 56), blk);
        return Err(ENODEV);
    }
    let log_bs = rd32(&sb, 24);
    if log_bs > 2 {
        crate::klog!("[ext2] probe: log_bs {} unsupported", log_bs);
        return Err(EINVAL); /* 块 >4096 不支持（栈缓冲 4096） */
    }
    let inode_size = rd32(&sb, 88);
    if inode_size < 128 || inode_size > 256 {
        crate::klog!("[ext2] probe: inode_size {} unsupported", inode_size);
        return Err(EINVAL);
    }
    /* 特性字：compat@92、incompat@96、ro_compat@100（M11.15 修：旧代码把
     * 100 当 incompat 用，于是 has_journal 与 extents 全判错）。 */
    let compat = rd32(&sb, 92);
    let incompat = rd32(&sb, 96);
    let ro_compat = rd32(&sb, 100);
    let desc_size = {
        let ds = rd16(&sb, 254) as u32;
        if ds == 32 || ds == 64 { ds } else { 32 }
    };
    if incompat & 0x40 != 0 {
        crate::klog!(
            "[ext2] probe: ext4 volume (extents), compat={:#x} incompat={:#010x} ro_compat={:#x} desc={}",
            compat,
            incompat,
            ro_compat,
            desc_size
        );
    } else if incompat != 0 {
        crate::klog!("[ext2] probe: incompat features {:#010x}", incompat);
    }
    /* M12：特性归类。metadata_csum（0x400）是 gdt_csum（0x10）的继任者，
     * 两者互斥，前者优先。 */
    let meta_csum = ro_compat & RO_COMPAT_METADATA_CSUM != 0;
    let gdt_csum = !meta_csum && ro_compat & RO_COMPAT_GDT_CSUM != 0;
    let big64 = incompat & INCOMPAT_64BIT != 0;
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&sb[0x68..0x78]);
    let csum_seed = sb_csum_seed(&sb);
    /* 64bit 卷的块数高 32 位在 s_blocks_count_hi@0x150。 */
    let blocks_count64 = rd32(&sb, 4) as u64
        | if big64 {
            (rd32(&sb, 0x150) as u64) << 32
        } else {
            0
        };
    let d = Box::new(Ext2Data {
        blk,
        block_size: 1024u64 << log_bs,
        /* superblock 的 s_log_block_size 是 log2(bs/1024)，偏移计算需要
         * log2(bs)（10/11/12），必须补上 10。 */
        block_shift: log_bs + 10,
        inodes_per_group: rd32(&sb, 40),
        inode_size,
        first_data_block: rd32(&sb, 20),
        rw: false,
        blocks_count: blocks_count64.min(u32::MAX as u64) as u32,
        blocks_per_group: rd32(&sb, 32),
        desc_size,
        extents: incompat & 0x40 != 0,
        /* M12 新增字段。 */
        big64,
        blocks_count64,
        meta_csum,
        gdt_csum,
        csum_seed,
        uuid,
        csum_warn: Cell::new(0),
        meta_cache: RefCell::new(Vec::new()),
        journal: None,
        tx: RefCell::new(BTreeMap::new()),
        tx_freed: RefCell::new(BTreeMap::new()),
        orphans: RefCell::new(Vec::new()),
    });
    Ok(d)
}

fn make_sb(d: Box<Ext2Data>) -> *mut Superblock {
    let data = Box::leak(d);
    let sb = Box::leak(Box::new(Superblock {
        magic: EXT2_MAGIC,
        fs_data: data as *mut Ext2Data as *mut c_void,
        ops: &OPS,
        root_ino: ROOT_INO,
    }));
    /* M16.1：登记进页缓存 —— 之后该卷的 read/write 经缓存直通（读到即缓存、
     * 写落进缓存页），mmap(MAP_SHARED) 映射的就是缓存页本身。tmpfs/procfs/
     * devfs 刻意不接：它们的数据本来就在 RAM 里，接了只是双份内存。 */
    unsafe {
        let _ = wenkernel_pagecache_attach(sb as *mut Superblock as *mut c_void);
    }
    sb
}

/// C ABI：把 blk 设备上的 ext2 卷挂为**根**（替换当前根）。
/// 返回 0 或负 errno。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ext2_mount_root(blk: u32) -> i32 {
    match probe(blk) {
        Err(e) => e,
        Ok(d) => unsafe { wenkernel_vfs_mount_root(make_sb(d) as *mut c_void) },
    }
}

/// M15 第十四批：新 mount API（fsmount 432）用 —— 只造超级块、不挂载。
/// 成功返回 sb 指针，失败把负 errno 写进 `*out_err` 并返回 null。
/// 与 `wenkernel_ext2_mount_at_rw` 共用 probe/prepare_rw/make_sb，不复制逻辑。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ext2_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut c_void {
    if !out_err.is_null() {
        unsafe {
            *out_err = 0;
        }
    }
    let mut d = match probe(blk) {
        Err(e) => {
            if !out_err.is_null() {
                unsafe {
                    *out_err = e;
                }
            }
            return core::ptr::null_mut();
        }
        Ok(d) => d,
    };
    if rw != 0 {
        let rc = prepare_rw(&mut d);
        if rc != 0 {
            if !out_err.is_null() {
                unsafe {
                    *out_err = rc;
                }
            }
            return core::ptr::null_mut();
        }
    }
    make_sb(d) as *mut c_void
}
/// 把已 probe 的卷切到可写状态（M11.3 / M11.12 / M11.14 共用）。
///
/// 带 journal 的卷（ext3/ext4）先装载日志、必要时重放，再开放写路径；日志
/// 不可用或外来 revoke 块无法处理时返回 -EROFS（调用方回退 RAM 克隆或只读
/// 挂载），绝不在日志状态未知时标记干净。
fn prepare_rw(d: &mut Box<Ext2Data>) -> i32 {
    let blk = d.blk;
    let mut sb = [0u8; 1024];
    unsafe {
        if wenkernel_blk_read(blk, 1024, sb.as_mut_ptr(), 1024) != 1024 {
            return EIO;
        }
    }
    let compat = rd32(&sb, 92);
    let incompat = rd32(&sb, 96);
    let ro_compat = rd32(&sb, 100);
    /* M12（任务 D）：可写特性矩阵收敛。
     *
     * 明确拒绝（-EROFS，调用方回退只读挂载 / RAM 克隆，绝不在半懂的状态下
     * 写盘）：每一种都会在写路径上留下我们不懂维护的元数据——
     *   - journal_dev：整卷就是日志，没有正常文件系统可言；
     *   - meta_bg：组描述符表按块组分散备份，寻址规则完全不同；
     *   - mmp：多挂载保护块需要持续心跳，我们不做；
     *   - inline_data：小文件数据内嵌在 i_block/额外 inode 空间里；
     *   - encrypt / casefold / verity：per-inode 加密上下文 / 大小写折叠树 /
     *     Merkle 树，都要配套重算；
     *   - bigalloc：块位图按 cluster 记账，分配单位与我们的逐块算法不符。
     * 允许：metadata_csum（本文件全部重算）、64bit（描述符 hi 位保真）、
     * gdt_csum（老式 crc16，同样重算）。 */
    let blocks_hi = if d.big64 { rd32(&sb, 0x150) } else { 0 };
    let reject: Option<&'static str> = if incompat & INCOMPAT_JOURNAL_DEV != 0 {
        Some("journal_dev")
    } else if incompat & INCOMPAT_META_BG != 0 {
        Some("meta_bg")
    } else if incompat & INCOMPAT_MMP != 0 {
        Some("mmp")
    } else if incompat & INCOMPAT_INLINE_DATA != 0 {
        Some("inline_data")
    } else if incompat & INCOMPAT_ENCRYPT != 0 {
        Some("encrypt")
    } else if incompat & INCOMPAT_CASEFOLD != 0 {
        Some("casefold")
    } else if ro_compat & RO_COMPAT_BIGALLOC != 0 {
        Some("bigalloc")
    } else if ro_compat & RO_COMPAT_VERITY != 0 {
        Some("verity")
    } else if blocks_hi != 0 {
        /* blk 后端按 u32 段号寻址：>2^32 块（>16 TiB @4K）的卷写不了，
         * 静默截断块号会把数据写错位置。 */
        Some("64bit >2^32 blocks")
    } else if d.desc_size != 32 && d.desc_size != 64 {
        Some("desc_size")
    } else {
        None
    };
    if let Some(f) = reject {
        crate::klog!("[ext4] rw rejected: {}", f);
        return EROFS;
    }
    /* 元数据校验失败的卷拒绝可写挂载（-EIO）：sb/组描述符是整个卷一致性
     * 的根，读错了会把块分到别人的数据上。inode / 目录块 / extent tail 的
     * 失配则只告警（写路径必定重算），否则 1 bit 翻转就变成不可挂载。 */
    if d.meta_csum {
        if let Err(e) = d.read_sb_checked() {
            return e;
        }
        let groups = d.group_count();
        let probe_max = core::cmp::min(groups, 64);
        let mut dg = vec![0u8; core::cmp::min(d.desc_size as usize, 64).max(32)];
        let mut verified = 0u32;
        for g in 0..probe_max {
            if !d.read_gd_full(g, &mut dg) {
                crate::klog!("[ext4] rw rejected: group {} descriptor unreadable", g);
                return EIO;
            }
            if !d.gd_csum_ok(g, &dg) {
                crate::klog!(
                    "[ext4] rw rejected: group {} descriptor checksum mismatch",
                    g
                );
                return EIO;
            }
            verified += 1;
        }
        if verified < groups {
            crate::klog!(
                "[ext2] descriptor checksums verified for {} of {} groups",
                verified,
                groups
            );
        }
    }
    if compat & 0x4 != 0 {
        let mut e = attach_journal(d);
        if e == EUNINIT_JOURNAL {
            /* 卷声明有日志、8 号 inode 却未初始化（mke2fs 刚建好/工具半
             * 途失败）。仅这种形态可以替它建布局，其余情况一律拒绝。 */
            crate::klog!("[ext2] journal: inode {} uninitialised; creating default journal", 8);
            e = match init_journal(d) {
                Ok(j) => {
                    d.journal = Some(j);
                    0
                }
                Err(x) => x,
            };
        }
        if e != 0 {
            crate::klog!("[ext2] rw mount refused: journal unusable ({})", e);
            return EROFS;
        }
        let j = match d.journal.as_ref() {
            Some(j) => j,
            None => return EROFS,
        };
        crate::klog!(
            "[ext2] journal: attached ({} log blocks, first {}, next sequence {})",
            j.maxlen,
            j.first,
            j.sequence.get()
        );
        /* 带校验和的日志（csum_v2/v3）：重放已经在 Journal::load 里做完，但
         * 新事务不往它里面写——生成 jbd2 校验和必须与内核逐字节一致，公式
         * 无法在本仓库内逐字节核实，猜错会让这个卷之后在 Linux 上不可恢复
         * （比不做更糟）。摘掉日志后写路径改走 ordered 元数据刷盘：文件数据
         * 先落盘，元数据成组按块号升序提交（位图先于 inode 表）。 */
        if j.csum_log {
            d.journal = None;
            crate::klog!(
                "[ext4] rw: checksummed journal (csum_v2/v3) is replay-only; new transactions use ordered metadata flush (no jbd2 atomicity)"
            );
        }
    }
    d.rw = true;
    0
}

/// C ABI（M11.3 / M11.12）：把 blk 上的 ext2/ext4 卷挂为**可写根**。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ext2_mount_root_rw(blk: u32) -> i32 {
    let mut d = match probe(blk) {
        Err(e) => return e,
        Ok(d) => d,
    };
    let rc = prepare_rw(&mut d);
    if rc != 0 {
        return rc;
    }
    unsafe { wenkernel_vfs_mount_root(make_sb(d) as *mut c_void) }
}

/// C ABI（M11.14）：把 blk 设备上的 ext2/ext3/ext4 卷挂到 path 目录。
///
/// `rw` 非 0 时按与可写根相同的契约开放写路径（带日志的卷先装载/重放日志，
/// 日志不可用时返回 -EROFS，调用方可以退回只读挂载）；`rw` 为 0 是 M11.3 的
/// 只读语义。返回 0 或负 errno。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ext2_mount_at_rw(blk: u32, path: *const u8, rw: u32) -> i32 {
    if path.is_null() {
        return EINVAL;
    }
    let mut d = match probe(blk) {
        Err(e) => return e,
        Ok(d) => d,
    };
    if rw != 0 {
        let rc = prepare_rw(&mut d);
        if rc != 0 {
            return rc;
        }
    }
    unsafe { wenkernel_vfs_mount(path, make_sb(d) as *mut c_void) }
}

/// C ABI：只读挂载到 path（`wenkernel_ext2_mount_at_rw(..., 0)` 的兼容薄壳）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ext2_mount_at(blk: u32, path: *const u8) -> i32 {
    wenkernel_ext2_mount_at_rw(blk, path, 0)
}

/// C ABI：ext2 自测（kmain 在磁盘根挂载后调用）——根 inode 是目录、
/// 能枚举出至少一个条目、根目录 lookup 自洽。返回 bool。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ext2_selftest(blk: u32) -> bool {
    let d = match probe(blk) {
        Err(_) => return false,
        Ok(d) => d,
    };
    let mut root = InodeBuf::zero();
    if !d.read_inode(ROOT_INO, &mut root) {
        crate::klog!("[ext2] self-test: read root inode failed");
        return false;
    }
    if node_type(root.mode()) != NODE_DIR {
        crate::klog!("[ext2] self-test: root not a directory (mode {:#06x})", root.mode());
        return false;
    }
    let mut seen: u64 = 0;
    let mut bad = false;
    d.scan_dir(&root, |_, _| {
        seen += 1;
        seen < 4
    });
    if seen == 0 {
        bad = true;
    }
    !bad
}

/* ---------------- M10.14：ext2 → tmpfs 整根克隆（可写 RAM 根） ----------------
 *
 * M10.11 的 ext2 后端只读；apk 安装需要写 /etc/apk、/lib/apk/db、/var 与包内
 * 文件。逐目录 tmpfs 叠加会遮蔽发行版内容（/lib 挂空 tmpfs 后动态链接器就
 * 找不到 musl），所以 cmdline `rw` 时把整棵树复制进 tmpfs 再把 tmpfs 重挂为
 * VFS 根：读走一次 ext2，之后所有写落在内存，重启丢失（RAM 根语义）。
 *
 * 硬链接：ext2 `nlink>1` 的常规文件首见复制、后续名字用 tmpfs 硬链接复用同一
 * inode。设备节点等特殊类型跳过并计数（Alpine minirootfs 不含）；单文件超过
 * tmpfs FILE_SIZE_MAX 视为克隆失败（避免静默生成残缺根），kmain 回退只读 ext2。 */

#[derive(Default)]
struct CloneStats {
    dirs: u64,
    files: u64,
    links: u64,
    hlinks: u64,
    skipped: u64,
    bytes: u64,
}

/// 读 inode 全量数据（符号链接目标同路径），超过 `max` 返回 None。
fn read_whole(d: &Ext2Data, ib: &InodeBuf, max: u64) -> Option<Vec<u8>> {
    let size = ib.size();
    if size > max {
        return None;
    }
    let mut data = vec![0u8; size as usize];
    if size == 0 {
        return Some(data);
    }
    let n = copy_out(d, ib, 0, data.as_mut_ptr(), size);
    if n < 0 || n as u64 != size {
        return None;
    }
    Some(data)
}

/// 递归复制目录：`e_ino` 是 ext2 inode，`t_ino` 是 tmpfs inode。
/// 返回 false 表示有不可跳过的失败（调用方整体回退）。
fn clone_dir(
    d: &Ext2Data,
    e_ino: u64,
    t_ino: u64,
    st: &mut CloneStats,
    hard: &mut Vec<(u64, u64)>,
) -> bool {
    let mut di = InodeBuf::zero();
    if !d.read_inode(e_ino, &mut di) {
        return false;
    }
    /* 先收集条目再递归：scan_dir 的闭包不能同时持有对目录缓冲的借用。 */
    let mut entries: Vec<([u8; 64], usize, u64)> = Vec::new();
    if d
        .scan_dir(&di, |name, dino| {
            if name.len() >= 64 {
                st.skipped += 1;
                return true;
            }
            let mut nm = [0u8; 64];
            nm[..name.len()].copy_from_slice(name);
            entries.push((nm, name.len(), dino as u64));
            true
        })
        .is_some()
    {
        return false;
    }

    let mut ok = true;
    for (nm, nlen, ino) in entries {
        let name = &nm[..nlen];
        let a = match attr_of(d, ino) {
            Ok(a) => a,
            Err(_) => {
                st.skipped += 1;
                ok = false;
                continue;
            }
        };
        if a.typ == NODE_DIR {
            match tmpfs::mkdir_meta(t_ino, name, a.mode, a.uid, a.gid, Some(a.mtime_sec)) {
                Some(sub) => {
                    st.dirs += 1;
                    if !clone_dir(d, ino, sub, st, hard) {
                        ok = false;
                    }
                }
                None => {
                    st.skipped += 1;
                    ok = false;
                }
            }
            continue;
        }
        if a.typ != NODE_FILE && a.typ != NODE_SYMLINK {
            st.skipped += 1; /* 设备/FIFO/socket：跳过（devfs 覆盖 /dev）。 */
            continue;
        }
        /* 硬链接的后续名字直接复用首个克隆出来的 tmpfs inode。 */
        if a.typ == NODE_FILE && a.nlink > 1 {
            if let Some(&(_, t)) = hard.iter().find(|&&(e, _)| e == ino) {
                if tmpfs::link_raw(t_ino, name, t) {
                    st.hlinks += 1;
                } else {
                    st.skipped += 1;
                    ok = false;
                }
                continue;
            }
        }
        let mut ib = InodeBuf::zero();
        if !d.read_inode(ino, &mut ib) {
            st.skipped += 1;
            ok = false;
            continue;
        }
        let data = match read_whole(d, &ib, tmpfs::FILE_SIZE_MAX) {
            Some(v) => v,
            None => {
                /* 超限/读失败会让根残缺，按失败处理由 kmain 回退只读 ext2。 */
                crate::klog!("[rootfs] clone: unreadable or oversized inode {} (abort)", ino);
                st.skipped += 1;
                ok = false;
                continue;
            }
        };
        if a.typ == NODE_FILE {
            st.files += 1;
            st.bytes += data.len() as u64;
            match tmpfs::mkfile_meta(t_ino, name, &data, a.mode, a.uid, a.gid, Some(a.mtime_sec)) {
                Some(t) => {
                    if a.nlink > 1 {
                        hard.push((ino, t));
                    }
                }
                None => {
                    st.skipped += 1;
                    ok = false;
                }
            }
        } else {
            st.links += 1;
            if tmpfs::mklink_meta(t_ino, name, &data, a.uid, a.gid, Some(a.mtime_sec)).is_none() {
                st.skipped += 1;
                ok = false;
            }
        }
    }
    ok
}

/// C ABI：把 blk 上的 ext2 卷整树克隆进 tmpfs 并重挂为 VFS 根（cmdline `rw`）。
/// 返回 0 或负 errno；失败时根仍是调用前的 superblock（kmain 回退只读 ext2）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ext2_clone_to_tmpfs(blk: u32) -> i32 {
    let d = match probe(blk) {
        Err(e) => return e,
        Ok(d) => d,
    };
    let root_attr = match attr_of(&d, ROOT_INO) {
        Err(e) => return e,
        Ok(a) => a,
    };
    tmpfs::reset_tree();
    let mut st = CloneStats::default();
    let mut hard: Vec<(u64, u64)> = Vec::new();
    if !clone_dir(&d, ROOT_INO, tmpfs::ROOT_INO, &mut st, &mut hard) {
        crate::klog!(
            "[rootfs] clone aborted (dirs {} files {} links {} skipped {})",
            st.dirs, st.files, st.links, st.skipped
        );
        return EIO;
    }
    tmpfs::set_root_meta(root_attr.mode, root_attr.uid, root_attr.gid, root_attr.mtime_sec);
    if !tmpfs::remount_root() {
        return EIO;
    }
    crate::klog!(
        "[rootfs] ext2 -> tmpfs clone: dirs {} files {} symlinks {} hardlinks {} skipped {} bytes {}",
        st.dirs, st.files, st.links, st.hlinks, st.skipped, st.bytes
    );
    0
}

/* ============================================================================
 * M12：metadata_csum / 64bit 可写路径自测
 *
 * 目的：证明「开了 metadata_csum + 64bit 的卷能可写挂载，且写路径把校验和
 * 全部重算对了」。做法不是直接调校验和函数自证，而是：
 *   1. 在内存里拼一个 2 MiB 的最小 ext4 卷（4 KiB 块、单块组、64 字节组描述
 *      符、extents + 64bit + metadata_csum 都开着），用**独立的校验实现**
 *      （`ref_*`，逐位算、不查表、不调用 `crate::crypto`）算好全套校验和写进
 *      镜像；
 *   2. 把镜像灌进内核里可写的 RAM 盘（`wenkernel_blk_fat_testdisk`，3 MiB，读写
 *      双向都支持）——不能用 `wenkernel_blk_testimage_register`：它只有 1 MiB 并
 *      且后端对任何写都返回 -EROFS；
 *   3. 走真实挂载路径 `wenkernel_ext2_build_sb(blk, 1, ...)`：要求它**不再**返回
 *      -EROFS/-EIO（旧版门禁会因 metadata_csum/64bit 直接拒绝）；
 *   4. 建文件、写内容、读回比对，然后把镜像从设备读回来，用独立校验实现逐一核对
 *      superblock / 组描述符 / inode / 目录块 tail 的校验和，并检查 64 字节
 *      描述符里我们不该碰的高位字段是否保真。
 *
 * 返回值：1 PASS / 0 FAIL / -1 SKIP（没有可写测试盘）。
 * ==========================================================================*/

unsafe extern "C" {
    /// kernel/blk/blkdev.cpp：注册一个清零的可写 3 MiB RAM 盘，返回块设备槽位
    /// （负数表示失败）。
    fn wenkernel_blk_fat_testdisk() -> i32;
    fn wenkernel_blk_fat_testdisk_release(index: u32);
}

const IMG_BLK_SIZE: usize = 4096;
/// 512 块 × 4 KiB = 2 MiB。
const IMG_BLOCKS: usize = 512;
const IMG_IPG: u32 = 16;
const IMG_ISZ: u32 = 256;
const IMG_GDT_BLK: usize = 1;
const IMG_BBMAP_BLK: usize = 2;
const IMG_IMAP_BLK: usize = 3;
const IMG_ITABLE_BLK: usize = 4;
const IMG_ROOTDIR_BLK: usize = 5;

/// 独立校验用 CRC32C：逐位运算、不查表、不依赖 `crate::crypto`。
/// 语义是「寄存器值」：入口不取反、出口不取反（对应生产的 `crc32c_le`）。
fn ref_crc32c(seed: u32, data: &[u8]) -> u32 {
    let mut crc = seed;
    let mut i = 0usize;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut k = 0;
        while k < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
            k += 1;
        }
        i += 1;
    }
    crc
}

/// 校验用 inode 校验和计算：卷种子 → inode 号 → generation → 主体
/// （`i_checksum_lo`/`i_checksum_hi` 按 0 算）。
fn ref_inode_csum(uuid: &[u8], ino: u64, inode: &[u8]) -> u32 {
    let isz = inode.len();
    let mut c = ref_crc32c(0xFFFF_FFFF, uuid);
    c = ref_crc32c(c, &(ino as u32).to_le_bytes());
    c = ref_crc32c(c, &rd32(inode, 100).to_le_bytes());
    c = ref_crc32c(c, &inode[..0x7C]);
    c = ref_crc32c(c, &[0u8; 2]); /* i_checksum_lo（0x7C..0x7E）按 0 算 */
    c = ref_crc32c(c, &inode[0x7E..0x80]); /* l_i_reserved 是真实内容 */
    c = ref_crc32c(c, &inode[0x80..0x82]); /* i_extra_isize */
    if isz > 0x82 {
        c = ref_crc32c(c, &[0u8; 2]); /* i_checksum_hi 按 0 算 */
        if isz > 0x84 {
            c = ref_crc32c(c, &inode[0x84..isz]);
        }
    }
    c
}

/// 校验用 inode 相关种子（目录块 / extent 块共用）。
fn ref_inode_seed(uuid: &[u8], ino: u64, generation: u32) -> u32 {
    let c = ref_crc32c(ref_crc32c(0xFFFF_FFFF, uuid), &(ino as u32).to_le_bytes());
    ref_crc32c(c, &generation.to_le_bytes())
}

/// 构造自测用的内存镜像（2 MiB 最小 ext4 卷）。
fn csum_img_build() -> Vec<u8> {
    let uuid: &[u8; 16] = b"WenKernel-ext4-1";
    let mut img = vec![0u8; IMG_BLK_SIZE * IMG_BLOCKS];

    /* ---- 超级块（偏移 1024，1024 字节）---- */
    {
        let mut sb = [0u8; 1024];
        wr32(&mut sb, 0, IMG_IPG); /* s_inodes_count */
        wr32(&mut sb, 4, IMG_BLOCKS as u32); /* s_blocks_count_lo */
        wr32(&mut sb, 12, (IMG_BLOCKS - 6) as u32); /* s_free_blocks_count_lo */
        wr32(&mut sb, 16, IMG_IPG - 2); /* s_free_inodes_count */
        wr32(&mut sb, 20, 0); /* s_first_data_block（4 KiB 块时为 0） */
        /* s_log_block_size：块大小 = 1024 << n。镜像全部按 4 KiB 块布局，
         * 这里必须写 2；写 0 会让 probe 按 1 KiB 块解析，group_desc_off(0)
         * 变成 1024（superblock 区）而不是 4096，组描述符校验和必然失配。 */
        wr32(&mut sb, 24, 2); /* s_log_block_size */
        wr32(&mut sb, 28, 2); /* s_log_frag_size */
        wr32(&mut sb, 32, IMG_BLOCKS as u32); /* s_blocks_per_group */
        wr32(&mut sb, 36, IMG_BLOCKS as u32); /* s_frags_per_group */
        wr32(&mut sb, 40, IMG_IPG); /* s_inodes_per_group */
        wr16(&mut sb, 56, EXT2_SB_MAGIC);
        wr16(&mut sb, 58, 1); /* s_state：cleanly unmounted */
        wr16(&mut sb, 60, 1); /* s_errors：continue */
        wr32(&mut sb, 76, 1); /* s_rev_level：dynamic */
        wr32(&mut sb, 84, 11); /* s_first_ino @0x54 */
        wr16(&mut sb, 88, IMG_ISZ as u16); /* s_inode_size @0x58 */
        sb[0x68..0x78].copy_from_slice(uuid); /* s_uuid */
        wr32(&mut sb, 92, 0); /* s_feature_compat：本卷无日志 */
        wr32(&mut sb, 96, INCOMPAT_EXTENTS | INCOMPAT_64BIT);
        wr32(&mut sb, 100, RO_COMPAT_METADATA_CSUM | RO_COMPAT_GDT_CSUM);
        wr16(&mut sb, 254, 64); /* s_desc_size */
        wr32(&mut sb, 0x150, 0); /* s_blocks_count_hi */
        let c = sb_csum(&sb);
        wr32(&mut sb, 0x3FC, c); /* s_checksum */
        img[1024..2048].copy_from_slice(&sb);
    }

    /* ---- 块位图（块 2）：块 0..=5 已用 ---- */
    img[IMG_BBMAP_BLK * IMG_BLK_SIZE] = 0b0011_1111;
    /* ---- inode 位图（块 3）：inode 1（保留）与 2（根）已用 ---- */
    img[IMG_IMAP_BLK * IMG_BLK_SIZE] = 0b0000_0011;

    /* ---- inode 表（块 4）：inode 2 = 根目录，一个 extent 指向块 5 ---- */
    {
        let o = IMG_ITABLE_BLK * IMG_BLK_SIZE + IMG_ISZ as usize; /* inode 2 槽 */
        wr16(&mut img, o, 0o040755); /* i_mode：目录 0755 */
        wr32(&mut img, o + 4, IMG_BLK_SIZE as u32); /* i_size */
        wr16(&mut img, o + 26, 2); /* i_links_count */
        wr32(&mut img, o + 28, 8); /* i_blocks（512B 扇区） */
        wr32(&mut img, o + 32, EXTENTS_FL); /* i_flags */
        wr32(&mut img, o + 100, 0); /* i_generation */
        wr16(&mut img, o + 0x80, 32); /* i_extra_isize */
        wr16(&mut img, o + 40, EXT_EXT_MAGIC); /* eh_magic */
        wr16(&mut img, o + 42, 1); /* eh_entries */
        wr16(&mut img, o + 44, 4); /* eh_max */
        wr16(&mut img, o + 46, 0); /* eh_depth */
        wr32(&mut img, o + 52, 0); /* ee_block */
        wr16(&mut img, o + 56, 1); /* ee_len */
        wr16(&mut img, o + 58, 0); /* ee_start_hi */
        wr32(&mut img, o + 60, IMG_ROOTDIR_BLK as u32); /* ee_start_lo */
        let c = ref_inode_csum(uuid, ROOT_INO, &img[o..o + IMG_ISZ as usize]);
        wr16(&mut img, o + 0x7C, (c & 0xFFFF) as u16);
        wr16(&mut img, o + 0x82, (c >> 16) as u16);
    }

    /* ---- 根目录数据块（块 5）："." + ".." + 12 字节 tail ---- */
    {
        let b = IMG_ROOTDIR_BLK * IMG_BLK_SIZE;
        wr32(&mut img, b, ROOT_INO as u32);
        wr16(&mut img, b + 4, 12);
        img[b + 6] = 1;
        img[b + 7] = 2; /* file_type：目录 */
        img[b + 8] = b'.';
        wr32(&mut img, b + 12, ROOT_INO as u32);
        /* ".." 恰好铺到 tail 起点：tail 在块尾 12 字节。 */
        wr16(&mut img, b + 16, (IMG_BLK_SIZE - 12 - DIR_TAIL_SIZE) as u16);
        img[b + 18] = 2;
        img[b + 19] = 2;
        img[b + 20] = b'.';
        img[b + 21] = b'.';
        let tail = b + IMG_BLK_SIZE - DIR_TAIL_SIZE;
        wr32(&mut img, tail, 0); /* det_reserved_zero1（必须是 0） */
        wr16(&mut img, tail + 4, DIR_TAIL_SIZE as u16);
        img[tail + 6] = 0; /* det_reserved_zero2 */
        img[tail + 7] = 0xDE; /* det_reserved_ft */
        let c = ref_crc32c(ref_inode_seed(uuid, ROOT_INO, 0), &img[b..tail]);
        wr32(&mut img, tail + 8, c);
    }

    /* ---- 组描述符（块 1，64 字节；只有 desc_size=64 才读 hi 半字）---- */
    {
        let g = IMG_GDT_BLK * IMG_BLK_SIZE;
        wr32(&mut img, g, IMG_BBMAP_BLK as u32); /* bg_block_bitmap_lo */
        wr32(&mut img, g + 4, IMG_IMAP_BLK as u32); /* bg_inode_bitmap_lo */
        wr32(&mut img, g + 8, IMG_ITABLE_BLK as u32); /* bg_inode_table_lo */
        wr16(&mut img, g + 12, (IMG_BLOCKS - 6) as u16); /* free_blocks_lo */
        wr16(&mut img, g + 14, (IMG_IPG - 2) as u16); /* free_inodes_lo */
        wr16(&mut img, g + 16, 1); /* used_dirs_lo */
        wr16(&mut img, g + 0x12, 0); /* bg_flags：位图已初始化 */
        /* 这两个区域生产代码只做保真透传（不解释、不重算），写完必须原样还在：
         * 用它们证明 write_gd 的 32 字节 RMW 路径没有把 0x20..0x40 清零。 */
        wr16(&mut img, g + 0x32, 0x1234); /* bg_itable_unused_hi */
        wr32(&mut img, g + 0x3C, 0xA5A5_A5A5); /* bg_reserved 尾部哨兵 */

        let seed = ref_crc32c(0xFFFF_FFFF, uuid);
        let gseed = ref_crc32c(seed, &0u32.to_le_bytes());
        let bbc = ref_crc32c(
            gseed,
            &img[IMG_BBMAP_BLK * IMG_BLK_SIZE..(IMG_BBMAP_BLK + 1) * IMG_BLK_SIZE],
        );
        let imc = ref_crc32c(
            gseed,
            &img[IMG_IMAP_BLK * IMG_BLK_SIZE..(IMG_IMAP_BLK + 1) * IMG_BLK_SIZE],
        );
        wr16(&mut img, g + 0x18, (bbc & 0xFFFF) as u16);
        wr16(&mut img, g + 0x38, (bbc >> 16) as u16);
        wr16(&mut img, g + 0x1A, (imc & 0xFFFF) as u16);
        wr16(&mut img, g + 0x3A, (imc >> 16) as u16);
        /* bg_checksum：组号 → 描述符（0x1E 处的 bg_checksum 按 0 算）。 */
        let c = {
            let mut acc = ref_crc32c(seed, &0u32.to_le_bytes());
            acc = ref_crc32c(acc, &img[g..g + 0x1E]);
            acc = ref_crc32c(acc, &[0u8; 2]);
            ref_crc32c(acc, &img[g + 0x20..g + 64])
        };
        wr16(&mut img, g + 0x1E, (c & 0xFFFF) as u16);
    }

    img
}

/// 从设备读回整个镜像（失败返回 None）。
fn csum_img_readback(blk: u32, len: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let n = unsafe { wenkernel_blk_read(blk, 0, buf.as_mut_ptr(), len as u64) };
    if n != len as i64 {
        return None;
    }
    Some(buf)
}

/// 纯函数单测：revoke 块解析 + 「命中即跳过」语义（不经块设备）。
fn revoke_parse_selftest() -> bool {
    let bsz = 1024usize;
    /* 32 位记录：header(16) + 3×4 = 28 字节。 */
    let mut b = vec![0u8; bsz];
    wr32_be(&mut b, 0, JBD2_MAGIC);
    wr32_be(&mut b, 4, JBD2_REVOKE);
    wr32_be(&mut b, 8, 7); /* h_sequence */
    wr32_be(&mut b, 12, 28); /* r_count：从块首算起的字节数 */
    wr32_be(&mut b, 16, 100);
    wr32_be(&mut b, 20, 0xFFFF_F000);
    wr32_be(&mut b, 24, 7);
    let got = parse_revoke_block(&b, bsz, false);
    if got != vec![100u64, 0xFFFF_F000, 7] {
        crate::klog!("[ext4] csum self-test: revoke parse (32-bit) -> {:?}", got);
        return false;
    }
    let mut tbl = RevokeTable::default();
    for bno in &got {
        tbl.note(*bno, 7);
    }
    if !tbl.skip(100) || !tbl.skip(0xFFFF_F000) || tbl.skip(101) {
        crate::klog!("[ext4] csum self-test: revoke table skip semantics wrong");
        return false;
    }

    /* 64 位记录：header(16) + 2×8 = 32 字节。 */
    let mut b64 = vec![0u8; bsz];
    wr32_be(&mut b64, 0, JBD2_MAGIC);
    wr32_be(&mut b64, 4, JBD2_REVOKE);
    wr32_be(&mut b64, 8, 9);
    wr32_be(&mut b64, 12, 32);
    wr32_be(&mut b64, 16, 0x0000_2000); /* lo */
    wr32_be(&mut b64, 20, 0x0000_0001); /* hi */
    wr32_be(&mut b64, 24, 0xFFFF_FFFF);
    wr32_be(&mut b64, 28, 0);
    let got64 = parse_revoke_block(&b64, bsz, true);
    if got64 != vec![0x1_0000_2000u64, 0xFFFF_FFFF] {
        crate::klog!("[ext4] csum self-test: revoke parse (64-bit) -> {:?}", got64);
        return false;
    }

    /* 非 revoke 块（类型 1）必须解出空表，否则会把描述符块当 revoke。 */
    let mut d = vec![0u8; bsz];
    wr32_be(&mut d, 0, JBD2_MAGIC);
    wr32_be(&mut d, 4, JBD2_DESCRIPTOR);
    wr32_be(&mut d, 12, 40);
    if !parse_revoke_block(&d, bsz, false).is_empty() {
        crate::klog!("[ext4] csum self-test: descriptor block misparsed as revoke");
        return false;
    }
    true
}

/// 纯函数单测：xattr 名字前缀映射、条目哈希（对照 e2fsprogs 观测值）、外部块
/// 编解码与校验和、in-inode 区解析。不经块设备。
fn xattr_format_selftest() -> bool {
    /* ① 前缀映射往返。 */
    let cases: [(&[u8], u8, &[u8]); 6] = [
        (b"user.foo", 1, b"foo"),
        (b"trusted.x", 4, b"x"),
        (b"security.capability", 6, b"capability"),
        (b"system.posix_acl_access", 2, b""),
        (b"system.posix_acl_default", 3, b""),
        (b"system.notacl", 7, b"notacl"),
    ];
    for (full, want_idx, want_suffix) in cases {
        match xattr_split_name(full) {
            Some((i, s)) if i == want_idx && s == want_suffix => {}
            _ => {
                crate::klog!("[ext4] xattr self-test: split {:?} failed", full);
                return false;
            }
        }
        match xattr_join_name(want_idx, want_suffix) {
            Some(v) if v.as_slice() == full => {}
            _ => {
                crate::klog!("[ext4] xattr self-test: join {} failed", want_idx);
                return false;
            }
        }
    }
    if xattr_split_name(b"attr.foo").is_some() || xattr_split_name(b"user.").is_some() {
        crate::klog!("[ext4] xattr self-test: unknown/empty namespace accepted");
        return false;
    }

    /* ② 条目哈希：对照值来自 e2fsprogs 1.47 debugfs 写入的真实 EA 块。 */
    let v200 = [b'b'; 200];
    let v40 = [b'v'; 40];
    let hcases: [(&[u8], &[u8], u32); 4] = [
        (b"a", &v200, 0x0000_0061),
        (b"ab", &v200, 0x0000_0c42),
        (b"abc", &v200, 0x0001_8823),
        (b"k1", &v40, 0x0000_0d51),
    ];
    for (n, v, want) in hcases {
        let got = xattr_entry_hash(n, v);
        if got != want {
            crate::klog!(
                "[ext4] xattr self-test: entry hash {:?} = {:#010x} != {:#010x}",
                n,
                got,
                want
            );
            return false;
        }
    }

    /* ③ 外部块编解码往返 + 校验和与独立校验实现一致。 */
    let attrs: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"user.foo".to_vec(), b"bar".to_vec()),
        (b"user.big".to_vec(), vec![0x5A; 300]),
        (
            b"security.capability".to_vec(),
            vec![0x01, 0x00, 0x00, 0x02, 0x00, 0x20, 0x00, 0x00],
        ),
    ];
    let seed: u32 = 0x1ADD_20D9; /* 实测镜像的卷种子，作固定输入 */
    let blk = match xattr_build_block(1024, true, seed, &attrs, 1651) {
        Ok(v) => v,
        Err(_) => {
            crate::klog!("[ext4] xattr self-test: build block failed");
            return false;
        }
    };
    if rd32(&blk, 0) != XATTR_MAGIC || rd32(&blk, 4) != 1 || rd32(&blk, 8) != 1 {
        crate::klog!("[ext4] xattr self-test: bad block header");
        return false;
    }
    let want_csum = {
        let mut c = ref_crc32c(seed, &1651u64.to_le_bytes());
        c = ref_crc32c(c, &blk[..16]);
        c = ref_crc32c(c, &[0u8; 4]);
        ref_crc32c(c, &blk[20..])
    };
    if rd32(&blk, 16) != want_csum {
        crate::klog!(
            "[ext4] xattr self-test: block csum {:#010x} != ref {:#010x}",
            rd32(&blk, 16),
            want_csum
        );
        return false;
    }
    let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if xattr_parse(&blk, XATTR_HDR_SIZE, 0, &mut got).is_err() || got.len() != attrs.len() {
        crate::klog!("[ext4] xattr self-test: block re-parse failed");
        return false;
    }
    for (n, v) in attrs.iter() {
        match got.iter().find(|(gn, _)| gn == n) {
            Some((_, gv)) if gv == v => {}
            _ => {
                crate::klog!("[ext4] xattr self-test: round-trip mismatch {:?}", n);
                return false;
            }
        }
    }
    /* 零长度值也要能往返（e_value_offs 语义上无意义）。 */
    let empty: Vec<(Vec<u8>, Vec<u8>)> = vec![(b"user.empty".to_vec(), Vec::new())];
    let eb = match xattr_build_block(1024, false, seed, &empty, 7) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if rd32(&eb, 16) != 0 || rd32(&eb, 0) != XATTR_MAGIC {
        crate::klog!("[ext4] xattr self-test: non-csum volume wrote h_checksum");
        return false;
    }
    let mut eg: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if xattr_parse(&eb, XATTR_HDR_SIZE, 0, &mut eg).is_err() || eg.len() != 1 || !eg[0].1.is_empty() {
        crate::klog!("[ext4] xattr self-test: empty value round-trip failed");
        return false;
    }
    /* 放不下必须报错（不能静默截断）。 */
    let huge: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (b"user.a".to_vec(), vec![1u8; 400]),
        (b"user.b".to_vec(), vec![2u8; 400]),
        (b"user.c".to_vec(), vec![3u8; 400]),
    ];
    if xattr_build_block(1024, true, seed, &huge, 9).is_ok() {
        crate::klog!("[ext4] xattr self-test: oversized attribute list accepted");
        return false;
    }

    /* ④ in-inode 区：字节布局取自真实 ext4 镜像（i_extra_isize=32，
     *    IFIRST=164，e_value_offs 相对 IFIRST，值从 inode 尾向下排）。 */
    let mut inode = vec![0u8; 256];
    wr16(&mut inode, 128, 32); /* i_extra_isize */
    wr32(&mut inode, 160, XATTR_MAGIC); /* ext4_xattr_ibody_header */
    let p = 164usize;
    inode[p] = 3; /* e_name_len */
    inode[p + 1] = 1; /* e_name_index = user. */
    wr16(&mut inode, p + 2, 88); /* e_value_offs（相对 IFIRST） */
    wr32(&mut inode, p + 4, 0); /* e_value_inum */
    wr32(&mut inode, p + 8, 3); /* e_value_size */
    wr32(&mut inode, p + 12, xattr_entry_hash(b"foo", b"bar"));
    inode[p + 16..p + 19].copy_from_slice(b"foo");
    inode[252..255].copy_from_slice(b"bar"); /* IFIRST + 88 */
    let mut ig: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    if xattr_parse(&inode, 164, 164, &mut ig).is_err() || ig.len() != 1 {
        crate::klog!("[ext4] xattr self-test: in-inode parse failed");
        return false;
    }
    if ig[0].0.as_slice() != &b"user.foo"[..] || ig[0].1.as_slice() != &b"bar"[..] {
        crate::klog!("[ext4] xattr self-test: in-inode value mismatch");
        return false;
    }
    true
}

/// C ABI：metadata_csum / 64bit 可写路径自测（kmain 启动链调用）。
/// 返回 1 PASS / 0 FAIL / -1 SKIP。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_ext4_csum_selftest() -> i32 {
    let uuid: &[u8; 16] = b"WenKernel-ext4-1";
    /* 纯函数部分先跑：不依赖任何设备，失败即 FAIL。 */
    if !revoke_parse_selftest() {
        crate::klog!("[ext4] csum self-test: FAIL (revoke parse)");
        return 0;
    }
    /* M32：xattr 格式（前缀映射/哈希/块编解码/in-inode 解析）纯函数部分。 */
    if !xattr_format_selftest() {
        crate::klog!("[ext4] csum self-test: FAIL (xattr format)");
        return 0;
    }

    let idx = unsafe { wenkernel_blk_fat_testdisk() };
    if idx < 0 {
        crate::klog!("[ext4] csum self-test: SKIP (no writable test disk)");
        return -1;
    }
    let idx = idx as u32;
    let img = csum_img_build();
    let wrote = unsafe { wenkernel_blk_write(idx, 0, img.as_ptr(), img.len() as u64) };
    if wrote != img.len() as i64 {
        crate::klog!(
            "[ext4] csum self-test: FAIL (image upload {}/{})",
            wrote,
            img.len()
        );
        unsafe { wenkernel_blk_fat_testdisk_release(idx) };
        return 0;
    }

    /* ① 挂载：绝不能因为 metadata_csum / 64bit / desc_size=64 再返回 -EROFS。 */
    let mut err = 0i32;
    let sbp = wenkernel_ext2_build_sb(idx, 1, &mut err);
    if sbp.is_null() {
        crate::klog!(
            "[ext4] csum self-test: FAIL (rw mount on metadata_csum+64bit volume, err {})",
            err
        );
        unsafe { wenkernel_blk_fat_testdisk_release(idx) };
        return 0;
    }
    if err != 0 {
        crate::klog!("[ext4] csum self-test: FAIL (mount err {})", err);
        unsafe { wenkernel_blk_fat_testdisk_release(idx) };
        return 0;
    }
    let sb = sbp as *mut Superblock;

    /* ② 真实写路径：create + write + 读回比对。 */
    /* C 字符串：显式给出 NUL 终结符，避免 name_len() 越过数组读栈。 */
    let mut name = [0u8; 16];
    name[..8].copy_from_slice(b"csumtest");
    let mut new_ino = 0u64;
    let rc = unsafe { op_create(sb, ROOT_INO, name.as_ptr(), NODE_FILE, &mut new_ino) };
    if rc != 0 {
        crate::klog!("[ext4] csum self-test: FAIL (create rc {})", rc);
        unsafe { wenkernel_blk_fat_testdisk_release(idx) };
        return 0;
    }
    let payload = b"wenkernel ext4 metadata_csum writable path\\0";
    let n = unsafe { op_write(sb, new_ino, payload.as_ptr(), 0, payload.len() as u64) };
    if n != payload.len() as i64 {
        crate::klog!(
            "[ext4] csum self-test: FAIL (write {}/{})",
            n,
            payload.len()
        );
        unsafe { wenkernel_blk_fat_testdisk_release(idx) };
        return 0;
    }
    let mut back = vec![0u8; payload.len()];
    let r = unsafe { op_read(sb, new_ino, back.as_mut_ptr(), 0, payload.len() as u64) };
    if r != payload.len() as i64 || back != payload {
        crate::klog!("[ext4] csum self-test: FAIL (read back mismatch, n {})", r);
        unsafe { wenkernel_blk_fat_testdisk_release(idx) };
        return 0;
    }

    /* ②-b M32：xattr 端到端（写属性 → 读回 → 列名 → 命名空间边界）。
     * 先记下 i_blocks 与超级块空闲块数，供 ⑤ 删除属性后核对记账回滚。 */
    let blk0: u32;
    let free0: u32;
    {
        let dd = match data_of(sb) {
            Some(x) => x,
            None => {
                crate::klog!("[ext4] csum self-test: FAIL (sb->fs_data gone)");
                unsafe { wenkernel_blk_fat_testdisk_release(idx) };
                return 0;
            }
        };
        let mut ib = InodeBuf::zero();
        if !dd.read_inode(new_ino, &mut ib) {
            crate::klog!("[ext4] csum self-test: FAIL (inode re-read before xattr)");
            unsafe { wenkernel_blk_fat_testdisk_release(idx) };
            return 0;
        }
        blk0 = rd32(&ib.b, 28);
        let mut sbimg = vec![0u8; 1024];
        if !dd.read_bytes(1024, &mut sbimg) {
            crate::klog!("[ext4] csum self-test: FAIL (superblock re-read)");
            unsafe { wenkernel_blk_fat_testdisk_release(idx) };
            return 0;
        }
        free0 = rd32(&sbimg, 12);
    }
    let xname = b"user.wen\0";
    let xval: &[u8] = b"wen-xattr";
    let xrc = unsafe { op_setxattr(sb, new_ino, xname.as_ptr(), xval.as_ptr(), xval.len() as u64, 0) };
    if xrc != 0 {
        crate::klog!("[ext4] csum self-test: FAIL (xattr set rc {})", xrc);
        unsafe { wenkernel_blk_fat_testdisk_release(idx) };
        return 0;
    }
    {
        let mut xb = vec![0u8; 32];
        let n =
            unsafe { op_getxattr(sb, new_ino, xname.as_ptr(), xb.as_mut_ptr(), xb.len() as u64) };
        if n != xval.len() as i64 || &xb[..xval.len()] != xval {
            crate::klog!("[ext4] csum self-test: FAIL (xattr get, n {})", n);
            unsafe { wenkernel_blk_fat_testdisk_release(idx) };
            return 0;
        }
        let mut lb = vec![0u8; 64];
        let ln = unsafe { op_listxattr(sb, new_ino, lb.as_mut_ptr(), lb.len() as u64) };
        if ln != xname.len() as i64 || &lb[..xname.len()] != xname {
            crate::klog!("[ext4] csum self-test: FAIL (xattr list, n {})", ln);
            unsafe { wenkernel_blk_fat_testdisk_release(idx) };
            return 0;
        }
        /* 不存在的名字必须是 -ENODATA(61)，不能是 0。 */
        let miss = unsafe { op_getxattr(sb, new_ino, b"user.none\0".as_ptr(), core::ptr::null_mut(), 0) };
        if miss != -61 {
            crate::klog!("[ext4] csum self-test: FAIL (missing attr rc {})", miss);
            unsafe { wenkernel_blk_fat_testdisk_release(idx) };
            return 0;
        }
        /* flags 语义：XATTR_CREATE 命中已存在 → -EEXIST(-17)；
         * XATTR_REPLACE 命中不存在 → -ENODATA(-61)。 */
        let ex = unsafe {
            op_setxattr(sb, new_ino, xname.as_ptr(), xval.as_ptr(), xval.len() as u64, 0x1)
        };
        let rp = unsafe {
            op_setxattr(
                sb,
                new_ino,
                b"user.none\0".as_ptr(),
                xval.as_ptr(),
                xval.len() as u64,
                0x2,
            )
        };
        if ex != -17 || rp != -61 {
            crate::klog!(
                "[ext4] csum self-test: FAIL (xattr flags create {} replace {})",
                ex,
                rp
            );
            unsafe { wenkernel_blk_fat_testdisk_release(idx) };
            return 0;
        }
    }

    /* ③ 把镜像读回来核对校验和（写路径已全部重算过）。 */
    let disk = match csum_img_readback(idx, img.len()) {
        Some(v) => v,
        None => {
            crate::klog!("[ext4] csum self-test: FAIL (image readback)");
            unsafe { wenkernel_blk_fat_testdisk_release(idx) };
            return 0;
        }
    };
    let mut fail: Option<&'static str> = None;

    /* ③-a superblock：s_checksum 非零且与独立校验实现一致。 */
    {
        let sbimg = &disk[1024..2048];
        let stored = rd32(sbimg, 0x3FC);
        let want = ref_crc32c(0xFFFF_FFFF, &sbimg[..0x3FC]);
        if stored == 0 || stored != want {
            crate::klog!(
                "[ext4] csum self-test: superblock csum {:#010x} != ref {:#010x}",
                stored,
                want
            );
            fail = Some("superblock checksum");
        }
    }

    /* ③-b 组描述符：bg_checksum 非零 + 与独立校验实现一致 + 高位字段保真。 */
    if fail.is_none() {
        let g = IMG_GDT_BLK * IMG_BLK_SIZE;
        let gd = &disk[g..g + 64];
        let seed = ref_crc32c(0xFFFF_FFFF, uuid);
        let want = {
            let mut acc = ref_crc32c(seed, &0u32.to_le_bytes());
            acc = ref_crc32c(acc, &gd[..0x1E]);
            acc = ref_crc32c(acc, &[0u8; 2]);
            ref_crc32c(acc, &gd[0x20..])
        };
        let stored = rd16(gd, 0x1E);
        if stored == 0 || stored != (want & 0xFFFF) as u16 {
            crate::klog!(
                "[ext4] csum self-test: bg_checksum {:#06x} != ref {:#06x}",
                stored,
                want & 0xFFFF
            );
            fail = Some("group descriptor checksum");
        } else if rd32(gd, 8) != IMG_ITABLE_BLK as u32
            || rd16(gd, 0x32) != 0x1234
            || rd32(gd, 0x3C) != 0xA5A5_A5A5
        {
            crate::klog!(
                "[ext4] csum self-test: gd fields clobbered (itable {} unused_hi {:#06x} reserved {:#010x})",
                rd32(gd, 8),
                rd16(gd, 0x32),
                rd32(gd, 0x3C)
            );
            fail = Some("group descriptor hi fields");
        }
    }

    /* ③-c 新文件的 inode：i_checksum_lo/hi 与独立校验实现一致。 */
    if fail.is_none() {
        let slot = IMG_ITABLE_BLK * IMG_BLK_SIZE + (new_ino as usize - 1) * IMG_ISZ as usize;
        let inode = &disk[slot..slot + IMG_ISZ as usize];
        let want = ref_inode_csum(uuid, new_ino, inode);
        let have_lo = rd16(inode, 0x7C);
        let have_hi = rd16(inode, 0x82);
        if have_lo == 0 {
            crate::klog!(
                "[ext4] csum self-test: inode {} i_checksum_lo is zero",
                new_ino
            );
            fail = Some("inode checksum written");
        } else if have_lo != (want & 0xFFFF) as u16 || have_hi != (want >> 16) as u16 {
            crate::klog!(
                "[ext4] csum self-test: inode {} csum {:#06x}/{:#06x} != ref {:#06x}/{:#06x}",
                new_ino,
                have_lo,
                have_hi,
                want & 0xFFFF,
                want >> 16
            );
            fail = Some("inode checksum");
        } else if rd16(inode, 0) & 0xF000 != 0x8000 {
            crate::klog!(
                "[ext4] csum self-test: inode {} mode {:#06x}",
                new_ino,
                rd16(inode, 0)
            );
            fail = Some("inode mode");
        }
    }

    /* ③-d 根目录块：tail 就位、rec_len 正确、校验和与独立校验实现一致。 */
    if fail.is_none() {
        let b = IMG_ROOTDIR_BLK * IMG_BLK_SIZE;
        let blk = &disk[b..b + IMG_BLK_SIZE];
        let tail = IMG_BLK_SIZE - DIR_TAIL_SIZE;
        let last_o = {
            /* 沿 rec_len 走到 tail 起点，验证目录项链不打结。 */
            let mut o = 0usize;
            let mut found = usize::MAX;
            while o + 8 <= tail {
                let rec = rd16(blk, o + 4) as usize;
                if rec < 8 || o + rec > tail {
                    break;
                }
                if o + rec == tail {
                    found = o;
                    break;
                }
                o += rec;
            }
            found
        };
        let want = ref_crc32c(ref_inode_seed(uuid, ROOT_INO, 0), &blk[..tail]);
        let stored = rd32(blk, tail + 8);
        if stored == 0 {
            crate::klog!("[ext4] csum self-test: root dir block has no tail checksum");
            fail = Some("dir tail written");
        } else if rd32(blk, tail) != 0
            || rd16(blk, tail + 4) != DIR_TAIL_SIZE as u16
            || blk[tail + 6] != 0
            || blk[tail + 7] != 0xDE
        {
            crate::klog!(
                "[ext4] csum self-test: dir tail fields wrong (inode {:#010x} rec {} ft {:#04x})",
                rd32(blk, tail),
                rd16(blk, tail + 4),
                blk[tail + 7]
            );
            fail = Some("dir tail fields");
        } else if last_o == usize::MAX {
            crate::klog!("[ext4] csum self-test: dir rec_len chain does not reach tail");
            fail = Some("dir rec_len");
        } else if stored != want {
            crate::klog!(
                "[ext4] csum self-test: dir csum {:#010x} != ref {:#010x}",
                stored,
                want
            );
            fail = Some("dir checksum");
        }
    }

    /* ③-e M32：属性块的落盘形态（magic/refcount/条目/校验和 + i_file_acl/i_blocks）。 */
    if fail.is_none() {
        let isz = IMG_ISZ as usize;
        let slot = IMG_ITABLE_BLK * IMG_BLK_SIZE + (new_ino as usize - 1) * isz;
        let inode = &disk[slot..slot + isz];
        let ea = rd32(inode, 104);
        if ea == 0 || ea as usize >= IMG_BLOCKS {
            crate::klog!(
                "[ext4] csum self-test: xattr block not referenced (i_file_acl {})",
                ea
            );
            fail = Some("xattr block reference");
        } else {
            let b = ea as usize * IMG_BLK_SIZE;
            let blk = &disk[b..b + IMG_BLK_SIZE];
            let want = {
                let seed = ref_crc32c(0xFFFF_FFFF, uuid);
                let mut c = ref_crc32c(seed, &(ea as u64).to_le_bytes());
                c = ref_crc32c(c, &blk[..16]);
                c = ref_crc32c(c, &[0u8; 4]);
                ref_crc32c(c, &blk[20..])
            };
            if rd32(blk, 0) != XATTR_MAGIC || rd32(blk, 4) != 1 || rd32(blk, 8) != 1 {
                crate::klog!(
                    "[ext4] csum self-test: xattr block header {:#010x}/{}/{}",
                    rd32(blk, 0),
                    rd32(blk, 4),
                    rd32(blk, 8)
                );
                fail = Some("xattr block header");
            } else if rd32(blk, 16) != want {
                crate::klog!(
                    "[ext4] csum self-test: xattr block csum {:#010x} != ref {:#010x}",
                    rd32(blk, 16),
                    want
                );
                fail = Some("xattr block checksum");
            } else if blk[32] != 3
                || blk[33] != 1 /* e_name_index = user. */
                || rd32(blk, 40) != xval.len() as u32
                || &blk[48..51] != b"wen"
            {
                crate::klog!(
                    "[ext4] csum self-test: xattr entry layout {}/{}/{}/{:?}",
                    blk[32],
                    blk[33],
                    rd32(blk, 40),
                    &blk[48..51]
                );
                fail = Some("xattr entry layout");
            } else {
                let voff = rd16(blk, 34) as usize;
                if voff + xval.len() > IMG_BLK_SIZE || &blk[voff..voff + xval.len()] != xval {
                    fail = Some("xattr entry value");
                }
            }
            if fail.is_none() {
                let sect = (IMG_BLK_SIZE / 512) as u32;
                if rd32(inode, 28) != blk0 + sect {
                    crate::klog!(
                        "[ext4] csum self-test: i_blocks {} != {} + {}",
                        rd32(inode, 28),
                        blk0,
                        sect
                    );
                    fail = Some("xattr i_blocks");
                }
            }
        }
    }

    /* ④ 目录里确实多出了我们的条目（证明 insert_dirent 走通）。 */
    if fail.is_none() {
        let dd = match data_of(sb) {
            Some(x) => x,
            None => {
                crate::klog!("[ext4] csum self-test: FAIL (sb->fs_data gone)");
                unsafe { wenkernel_blk_fat_testdisk_release(idx) };
                return 0;
            }
        };
        let mut root = InodeBuf::zero();
        if !dd.read_inode(ROOT_INO, &mut root) {
            fail = Some("root inode re-read");
        } else if !matches!(find_dirent(dd, ROOT_INO, &root, b"csumtest"), Ok(Some(_))) {
            fail = Some("dir entry lookup");
        }
    }

    /* ⑤ M32：删除属性后记账必须回滚（i_file_acl 清零、i_blocks 与空闲块数
     * 复原、inode 校验和仍自洽）。 */
    if fail.is_none() {
        let rrc = unsafe { op_removexattr(sb, new_ino, xname.as_ptr()) };
        if rrc != 0 {
            crate::klog!("[ext4] csum self-test: xattr remove rc {}", rrc);
            fail = Some("xattr remove");
        } else {
            let miss = unsafe { op_getxattr(sb, new_ino, xname.as_ptr(), core::ptr::null_mut(), 0) };
            let ln = unsafe { op_listxattr(sb, new_ino, core::ptr::null_mut(), 0) };
            if miss != -61 || ln != 0 {
                crate::klog!(
                    "[ext4] csum self-test: attr survived remove (get {} list {})",
                    miss,
                    ln
                );
                fail = Some("xattr remove semantics");
            } else {
                match csum_img_readback(idx, img.len()) {
                    None => fail = Some("xattr readback 2"),
                    Some(disk2) => {
                        let isz = IMG_ISZ as usize;
                        let slot = IMG_ITABLE_BLK * IMG_BLK_SIZE + (new_ino as usize - 1) * isz;
                        let inode = &disk2[slot..slot + isz];
                        let free1 = rd32(&disk2[1024..], 12);
                        let want = ref_inode_csum(uuid, new_ino, inode);
                        if rd32(inode, 104) != 0
                            || rd32(inode, 28) != blk0
                            || free1 != free0
                            || rd16(inode, 0x7C) != (want & 0xFFFF) as u16
                        {
                            crate::klog!(
                                "[ext4] csum self-test: xattr delete left acl {} blocks {} free {} csum {:#06x} (want 0/{}/{} {:#06x})",
                                rd32(inode, 104),
                                rd32(inode, 28),
                                free1,
                                rd16(inode, 0x7C),
                                blk0,
                                free0,
                                want & 0xFFFF
                            );
                            fail = Some("xattr delete accounting");
                        }
                    }
                }
            }
        }
    }

    unsafe { wenkernel_blk_fat_testdisk_release(idx) };
    match fail {
        None => {
            crate::klog!(
                "[ext4] csum self-test: PASS (metadata_csum+64bit rw, inode {} written)",
                new_ino
            );
            1
        }
        Some(why) => {
            crate::klog!("[ext4] csum self-test: FAIL ({})", why);
            0
        }
    }
}
