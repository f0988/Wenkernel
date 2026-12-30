// SPDX-License-Identifier: GPL-3.0-or-later
//! M14.3 续：Btrfs 只读后端（单设备、无 RAID、无压缩）。
//!
//! 覆盖范围（**只读**，写一律 `-EROFS`）：
//! - 超级块：物理偏移 0x10000，magic `_BHRfS_M`，`csum` 用 crc32c 校验
//!   （覆盖 [0x20, 0x1000)，即标准 CRC-32C = `~crc32c(~0, data)`）。
//! - `sys_chunk_array` 引导映射 + chunk 树（`CHUNK_ITEM`，key type 228）补全
//!   `逻辑 -> (物理, 长度)` 映射表；profile 只支持 `SINGLE`(0) 与 `DUP`(0x20)，
//!   其余（RAID0/1/10/5/6、RAID1C3/C4）打日志后 `-ENOTSUP`。
//! - root 树：找 `FS_TREE_OBJECTID`(5) 的 `ROOT_ITEM`(132) 得到 fs 树根。
//! - fs 树：`INODE_ITEM`(1)、`INODE_REF`(12)、`DIR_ITEM`(84)、`DIR_INDEX`(96)、
//!   `EXTENT_DATA`(108)。`INODE_EXTREF`(13) 只用条数兜 `nlink`，不解析内容。
//! - 文件内容：`EXTENT_INLINE`(0) 直接读 item 内联字节；`EXTENT_REG`(1) 与
//!   `EXTENT_PREALLOC`(2，按读出 0 处理) 经 chunk 映射做逻辑→物理换算。
//!   `disk_bytenr == 0` 或缺失 extent 一律按空洞补 0（`NO_HOLES` 卷也能读）。
//! - 目录遍历：优先 `DIR_INDEX`（key.offset 是稳定序号），该目录一个 index
//!   条目都没有时才回退 `DIR_ITEM`；`.` / `..` 由 VFS 合成，这里跳过。
//! - 符号链接：`INODE_ITEM.mode & S_IFMT == S_IFLNK` 时内容即目标串，与普通
//!   文件同一条读路径。
//! - 特性门禁：`incompat_flags` 里的未实现位、`csum_type != 0`、`num_devices
//!   != 1` → 打日志 + `-ENOTSUP`。容忍并记录：`MIXED_BACKREF`、`DEFAULT_SUBVOL`
//!   （但只挂 5 号树）、`MIXED_GROUPS`、`COMPRESS_LZO/ZSTD`（按 extent 粒度拒绝）、
//!   `BIG_METADATA`（nodesize 上到 64 KiB）、`EXTENDED_IREF`（`EXTREF` 只兜
//!   nlink）、`SKINNY_METADATA`（允许 root item 截断到 239 字节）、`NO_HOLES`、
//!   `METADATA_UUID`。
//!
//! 明确不支持（都按契约返错，不静默瞎读）：
//! - 压缩：zlib / lzo / zstd 的 extent（`compression != 0`）→ `-EOPNOTSUPP`，
//!   首次遇到打一行日志；卷级 `COMPRESS_*` 特性位本身只记日志不拒挂。
//! - RAID0/RAID1/RAID10/RAID5/RAID6/RAID1C3/RAID1C4 与多设备（`num_devices != 1`）。
//! - 快照与 5 号之外的 subvolume（`DEFAULT_SUBVOL` 指向的快照不跟随）。
//! - zoned / extent-tree-v2 / raid-stripe-tree / simple quota 等新布局。
//! - 一个 `EXTENT_DATA` 跨多个 chunk 的拆分只做基础版：按 chunk 边界逐段读
//!   （能读通，但不做跨条带/跨副本的拼接优化）。
//! - 元数据 csum 只是「校验并最多记 3 条日志」，不因不匹配拒读（超级块 csum
//!   是硬校验）；DUP 副本仅在首副本读失败时尝试第二份。
//! - 名字 hash 碰撞链（`DIR_ITEM` 的 `data_len == 17` 形式）按顺序回退解析，
//!   `lookup` 命中不到时再线性扫 `DIR_INDEX` / `DIR_ITEM` 兜底。
//!
//! **代码落地，QEMU 未实测**：`wenkernel_btrfs_selftest()` 会自己造一张 1 MiB 的
//! 内存镜像（超级块 + chunk 树 + root 树 + fs 树 + 一个 REG extent），注册成
//! 块设备后走 build_sb -> mount_at -> open/read -> readdir -> umount 全链路。

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::cmp::min;
use core::ffi::c_void;
use core::ops::ControlFlow;
use core::ptr;

use crate::fsabi::{
    Attr, InodeOps, Superblock, NODE_BLOCKDEV, NODE_CHARDEV, NODE_DIR, NODE_FILE, NODE_SOCKET,
    NODE_SYMLINK,
};

unsafe extern "C" {
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_blk_read(index: u32, offset: u64, buf: *mut u8, len: u64) -> i64;
    /* 自测用的 VFS 桥（见 `kernel/fs/vfs.h`）。 */
    fn wenkernel_vfs_umount(path: *const u8) -> i32;
    fn wenkernel_vfs_open(path: *const u8, flags: u64, mode: u64) -> i64;
    fn wenkernel_vfs_read(fd: i64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_vfs_close(fd: i64) -> i64;
    fn wenkernel_vfs_getdents(
        fd: i64,
        index: u64,
        name_out: *mut u8,
        out_ino: *mut u64,
        out_type: *mut u32,
    ) -> i64;
    fn wenkernel_vfs_mkdir(path: *const u8) -> i32;
    /* 自测用的内存镜像块设备（见 `kernel/blk/blkdev.h`）。 */
    fn wenkernel_blk_testimage_register(data: *const u8, len: u64) -> i32;
    fn wenkernel_blk_testimage_release(index: u32);
}

/* ---------------- 常量 ---------------- */

/// 超级块在设备上的物理偏移（64 KiB）。
const SB_OFFSET: u64 = 0x1_0000;
const SB_SIZE: usize = 4096;
/// `_BHRfS_M` 的小端整数值。
const BTRFS_MAGIC: u64 = 0x4D5F_5366_5248_425F;
/// 后端标识（VFS 只当魔术数记，不参与分派）。
const BTRFS_SB_MAGIC: u64 = 0x4254_5246_5300_0001;

/// 与 `kernel/fs/vfs.h` 的 `WENKERNEL_NAME_MAX` 一致（含结尾 NUL）。
const VFS_NAME_MAX: usize = 256;
/// 单次块设备传输上限（`blk::kMaxIoBytes`）。
const IO_CHUNK: usize = 4096;

const ENOENT: i32 = -2;
const EIO: i32 = -5;
const EEXIST: i32 = -17;
const ENODEV: i32 = -19;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const EROFS: i32 = -30;
const ENAMETOOLONG: i32 = -36;
/// `-EOPNOTSUPP` 与 `-ENOTSUP` 在 Linux x86_64 上是同一个值。
const ENOTSUP: i32 = -95;

/// `btrfs_header` 固定 101 字节，其后是 item / key_ptr 数组。
const HEADER_SIZE: usize = 0x65;
/// `btrfs_disk_key` = le64 objectid + u8 type + le64 offset。
const DISK_KEY_SIZE: usize = 17;
/// `btrfs_item` = key(17) + le32 offset + le32 size。
const ITEM_SIZE: usize = 25;
/// `btrfs_key_ptr` = key(17) + le64 blockptr + le64 generation。
const KEY_PTR_SIZE: usize = 33;
/// 树高度上限（真机最高 8 层，超出视为损坏）。
const MAX_LEVEL: u8 = 8;

const INODE_ITEM: u8 = 1;
const INODE_REF: u8 = 12;
const DIR_ITEM: u8 = 84;
const DIR_INDEX: u8 = 96;
const EXTENT_DATA: u8 = 108;
const ROOT_ITEM: u8 = 132;
const CHUNK_ITEM: u8 = 228;

const EXTENT_TREE_OBJECTID: u64 = 2;
const FS_TREE_OBJECTID: u64 = 5;
const FIRST_CHUNK_TREE_OBJECTID: u64 = 256;

const BTRFS_INODE_ITEM_SIZE: usize = 160;
/// `btrfs_root_item` 至少要 239 字节才能读到 `level`（`SKINNY_METADATA` 会截断）。
const BTRFS_ROOT_ITEM_MIN: usize = 239;
const BTRFS_DIR_ITEM_SIZE: usize = 30;
/// `btrfs_file_extent_item` 内联数据的起点。
const BTRFS_FILE_EXTENT_INLINE_START: usize = 21;
/// `btrfs_file_extent_item` 到 `num_bytes` 结尾的长度（REG/PREALLOC）。
const BTRFS_FILE_EXTENT_REG_SIZE: usize = 53;

const FILE_EXTENT_INLINE: u8 = 0;
const FILE_EXTENT_REG: u8 = 1;
const FILE_EXTENT_PREALLOC: u8 = 2;

/// `BTRFS_BLOCK_GROUP_*` 里的 profile 位。
const CHUNK_PROFILE_MASK: u64 = 0x7F8;
const CHUNK_PROFILE_DUP: u64 = 0x20;

/// `incompat_flags` 位定义（只列与判断相关的）。
const INCOMPAT_MIXED_BACKREF: u64 = 1 << 0;
const INCOMPAT_DEFAULT_SUBVOL: u64 = 1 << 1;
const INCOMPAT_MIXED_GROUPS: u64 = 1 << 2;
const INCOMPAT_COMPRESS_LZO: u64 = 1 << 3;
const INCOMPAT_COMPRESS_ZSTD: u64 = 1 << 4;
const INCOMPAT_BIG_METADATA: u64 = 1 << 5;
const INCOMPAT_EXTENDED_IREF: u64 = 1 << 6;
const INCOMPAT_RAID56: u64 = 1 << 7;
const INCOMPAT_SKINNY_METADATA: u64 = 1 << 8;
const INCOMPAT_NO_HOLES: u64 = 1 << 9;
const INCOMPAT_METADATA_UUID: u64 = 1 << 10;
const INCOMPAT_RAID1C34: u64 = 1 << 11;
const INCOMPAT_ZONED: u64 = 1 << 12;
const INCOMPAT_EXTENT_TREE_V2: u64 = 1 << 13;
const INCOMPAT_RAID_STRIPE_TREE: u64 = 1 << 14;
const INCOMPAT_SIMPLE_QUOTA: u64 = 1 << 16;

const S_IFMT: u32 = 0o170000;
const S_IFSOCK: u32 = 0o140000;
const S_IFLNK: u32 = 0o120000;
const S_IFREG: u32 = 0o100000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
const S_IFCHR: u32 = 0o020000;
const S_IFIFO: u32 = 0o010000;

/* ---------------- 小端读 / crc32c ---------------- */

fn rd16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn rd32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn rd64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}
fn w16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn w32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn w64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// 反射多项式 0x82F63B78 的 CRC-32C 表（`const fn` 生成，无查表文件依赖）。
const fn crc32c_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ 0x82F6_3B78 } else { c >> 1 };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC32C_TABLE: [u32; 256] = crc32c_table();

/// 原始 CRC32C：种子原样进、结果原样出（不做输入/输出取反）。
fn crc32c_raw(seed: u32, data: &[u8]) -> u32 {
    let mut c = seed;
    for &b in data {
        c = CRC32C_TABLE[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
    }
    c
}

/// 标准 CRC-32C（输入/输出都取反），等价内核的 `~crc32c(~0, data, len)`；
/// btrfs 的超级块与树块校验和就是它。自测向量：`crc32c(b"123456789") ==
/// 0xE3069283`。
fn crc32c(data: &[u8]) -> u32 {
    !crc32c_raw(0xFFFF_FFFF, data)
}

/// `btrfs_name_hash()`：`crc32c(seed = ~1)` 且**不做**最终取反。`DIR_ITEM`
/// 的 key.offset 就是这个值。
fn btrfs_name_hash(name: &[u8]) -> u64 {
    crc32c_raw(0xFFFF_FFFE, name) as u64
}

fn is_dot_name(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

/* ---------------- 磁盘 key ---------------- */

/// `btrfs_disk_key`。字段顺序即 btrfs 的 key 排序：(objectid, type, offset)。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    objectid: u64,
    typ: u8,
    offset: u64,
}

fn rd_key(b: &[u8], o: usize) -> Key {
    Key {
        objectid: rd64(b, o),
        typ: b[o + 8],
        offset: rd64(b, o + 9),
    }
}

fn wr_key(b: &mut [u8], o: usize, k: Key) {
    w64(b, o, k.objectid);
    b[o + 8] = k.typ;
    w64(b, o + 9, k.offset);
}

/* ---------------- inode / 目录项 / extent ---------------- */

/// `btrfs_inode_item` 里我们关心的字段。
#[derive(Clone, Copy)]
struct InodeMeta {
    size: u64,
    nlink: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    rdev: u64,
    atime: (i64, u64),
    mtime: (i64, u64),
    ctime: (i64, u64),
}

fn rd_timespec(b: &[u8], o: usize) -> (i64, u64) {
    (rd64(b, o) as i64, rd32(b, o + 8) as u64)
}

fn parse_inode(b: &[u8]) -> InodeMeta {
    InodeMeta {
        size: rd64(b, 16),
        nlink: rd64(b, 40),
        uid: rd32(b, 44),
        gid: rd32(b, 48),
        mode: rd32(b, 52),
        rdev: rd64(b, 56),
        atime: rd_timespec(b, 112),
        ctime: rd_timespec(b, 124),
        mtime: rd_timespec(b, 136),
    }
}

/// `mode & S_IFMT` -> `WENKERNEL_NODE_*`。
fn node_type(mode: u32) -> u32 {
    match mode & S_IFMT {
        S_IFDIR => NODE_DIR,
        S_IFCHR => NODE_CHARDEV,
        S_IFBLK => NODE_BLOCKDEV,
        S_IFLNK => NODE_SYMLINK,
        S_IFSOCK => NODE_SOCKET,
        /* FIFO 在 VFS 里没有独立类型，降级成普通文件。 */
        S_IFIFO | S_IFREG => NODE_FILE,
        _ => NODE_FILE,
    }
}

/// `btrfs_dir_item.type` -> `WENKERNEL_NODE_*`（查不到 inode 时的退路）。
fn dir_type_to_node(t: u8) -> u32 {
    match t {
        2 => NODE_DIR,
        3 => NODE_CHARDEV,
        4 => NODE_BLOCKDEV,
        6 => NODE_SOCKET,
        7 => NODE_SYMLINK,
        /* 1 REG / 5 FIFO / 0 UNKNOWN：都按普通文件。 */
        _ => NODE_FILE,
    }
}

/* ---------------- chunk 映射 ---------------- */

/// 一个 chunk：逻辑起点 `start`、长度 `len`、最多两份副本 `(devid, 物理偏移)`。
/// 只保留前两份——`SINGLE` 一份、`DUP` 两份，其它 profile 在解析阶段就拒了。
#[derive(Clone, Copy)]
struct Chunk {
    start: u64,
    len: u64,
    stripes: [(u64, u64); 2],
    nstripes: u8,
}

/// `btrfs_chunk` 解析（不含前面的 disk_key）。`start` 取 key.offset。
fn parse_chunk(start: u64, b: &[u8]) -> Result<Chunk, i32> {
    if b.len() < 48 + 32 {
        return Err(EIO);
    }
    let len = rd64(b, 0);
    let typ = rd64(b, 24);
    let num_stripes = rd16(b, 44) as usize;
    if len == 0 || num_stripes == 0 || num_stripes > 64 {
        return Err(EIO);
    }
    if 48 + 32 * num_stripes > b.len() {
        return Err(EIO);
    }
    let profile = typ & CHUNK_PROFILE_MASK;
    if profile != 0 && profile != CHUNK_PROFILE_DUP {
        crate::klog!(
            "[btrfs] chunk {:#x}: unsupported profile {:#x} (only SINGLE/DUP)",
            start,
            profile
        );
        return Err(ENOTSUP);
    }
    if profile != 0 && num_stripes < 2 {
        /* DUP 必须有两份，卷不合法。 */
        return Err(EIO);
    }
    let mut c = Chunk {
        start,
        len,
        stripes: [(0, 0); 2],
        nstripes: if profile == 0 { 1 } else { 2 },
    };
    for i in 0..2usize.min(num_stripes) {
        let so = 48 + 32 * i;
        c.stripes[i] = (rd64(b, so), rd64(b, so + 8));
    }
    Ok(c)
}

/* ---------------- 后端数据 ---------------- */

struct BtrfsData {
    blk: u32,
    nodesize: u32,
    sectorsize: u32,
    /// 按 `start` 升序的映射表。
    chunks: Vec<Chunk>,
    fs_root: u64,
    fs_root_level: u8,
    root_ino: u64,
    /// 压缩 extent 日志只打一次。
    compress_logged: Cell<u32>,
    /// 元数据 csum 不匹配最多记 3 条。
    node_csum_warn: Cell<u32>,
    /// chunk 映射缺失最多记 1 条。
    map_warn: Cell<u32>,
}

impl BtrfsData {
    fn read_phys(&self, off: u64, buf: &mut [u8]) -> bool {
        let mut done = 0usize;
        while done < buf.len() {
            let n = min(IO_CHUNK, buf.len() - done);
            let rc = unsafe {
                wenkernel_blk_read(self.blk, off + done as u64, buf.as_mut_ptr().add(done), n as u64)
            };
            if rc != n as i64 {
                return false;
            }
            done += n;
        }
        true
    }

    /// 二分查 chunk（区间半开）。
    fn find_chunk(&self, logical: u64) -> Option<usize> {
        let mut lo = 0usize;
        let mut hi = self.chunks.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let c = self.chunks[mid];
            if logical < c.start {
                hi = mid;
            } else if logical >= c.start.saturating_add(c.len) {
                lo = mid + 1;
            } else {
                return Some(mid);
            }
        }
        None
    }

    /// 逻辑读：按 chunk 边界逐段切（基础版跨 chunk 拆分），DUP 首份失败读第二份。
    fn read_logical(&self, mut logical: u64, buf: &mut [u8]) -> bool {
        let mut done = 0usize;
        while done < buf.len() {
            let idx = match self.find_chunk(logical) {
                Some(i) => i,
                None => {
                    if self.map_warn.get() == 0 {
                        self.map_warn.set(1);
                        crate::klog!("[btrfs] no chunk maps logical {:#x}", logical);
                    }
                    return false;
                }
            };
            let c = self.chunks[idx];
            let off_in = logical - c.start;
            let n = min((buf.len() - done) as u64, c.len - off_in) as usize;
            let mut ok = self.read_phys(c.stripes[0].1 + off_in, &mut buf[done..done + n]);
            if !ok && c.nstripes >= 2 {
                ok = self.read_phys(c.stripes[1].1 + off_in, &mut buf[done..done + n]);
            }
            if !ok {
                return false;
            }
            logical += n as u64;
            done += n;
        }
        true
    }

    /// 读一个树块并做基本健全性检查。
    fn read_node(&self, logical: u64) -> Result<Vec<u8>, i32> {
        let mut buf = vec![0u8; self.nodesize as usize];
        if !self.read_logical(logical, &mut buf) {
            crate::klog!("[btrfs] read tree block failed: {:#x}", logical);
            return Err(EIO);
        }
        if rd64(&buf, 0x30) != logical {
            crate::klog!("[btrfs] tree block bytenr mismatch: want {:#x}", logical);
            return Err(EIO);
        }
        if buf[0x64] > MAX_LEVEL {
            return Err(EIO);
        }
        let want = rd32(&buf, 0);
        let got = crc32c(&buf[0x20..]);
        if want != got {
            let n = self.node_csum_warn.get();
            if n < 3 {
                self.node_csum_warn.set(n + 1);
                crate::klog!(
                    "[btrfs] tree block csum mismatch at {:#x} (tolerated)",
                    logical
                );
            }
        }
        Ok(buf)
    }

    /// 从 `root` 起按 key 顺序遍历，`from` 为起点下界（含）。
    fn walk<F>(&self, root: u64, from: Option<&Key>, f: &mut F) -> Result<ControlFlow<()>, i32>
    where
        F: FnMut(&Key, &[u8]) -> ControlFlow<()>,
    {
        let node = self.read_node(root)?;
        self.walk_node(&node, from, f)
    }

    fn walk_node<F>(&self, node: &[u8], from: Option<&Key>, f: &mut F) -> Result<ControlFlow<()>, i32>
    where
        F: FnMut(&Key, &[u8]) -> ControlFlow<()>,
    {
        let nritems = rd32(node, 0x60) as usize;
        let level = node[0x64];
        if level == 0 {
            if HEADER_SIZE + nritems * ITEM_SIZE > node.len() {
                return Err(EIO);
            }
            let mut start = 0usize;
            if let Some(k) = from {
                start = nritems;
                for i in 0..nritems {
                    if rd_key(node, HEADER_SIZE + i * ITEM_SIZE) >= *k {
                        start = i;
                        break;
                    }
                }
            }
            for i in start..nritems {
                let io = HEADER_SIZE + i * ITEM_SIZE;
                let k = rd_key(node, io);
                let off = rd32(node, io + 17) as usize;
                let size = rd32(node, io + 21) as usize;
                if off < HEADER_SIZE || off.checked_add(size).map_or(true, |e| e > node.len()) {
                    return Err(EIO);
                }
                if f(&k, &node[off..off + size]).is_break() {
                    return Ok(ControlFlow::Break(()));
                }
            }
            Ok(ControlFlow::Continue(()))
        } else if level <= MAX_LEVEL {
            if HEADER_SIZE + nritems * KEY_PTR_SIZE > node.len() {
                return Err(EIO);
            }
            let mut start = 0usize;
            if let Some(k) = from {
                /* 找到「最后一个 key <= from」的槽位；都大于 from 时从 0 开始。 */
                let mut s = nritems;
                for i in (0..nritems).rev() {
                    if rd_key(node, HEADER_SIZE + i * KEY_PTR_SIZE) <= *k {
                        s = i;
                        break;
                    }
                }
                start = if s == nritems { 0 } else { s };
            }
            for i in start..nritems {
                let po = HEADER_SIZE + i * KEY_PTR_SIZE;
                let child = rd64(node, po + DISK_KEY_SIZE);
                let child_from = if i == start { from } else { None };
                let child_node = self.read_node(child)?;
                if self.walk_node(&child_node, child_from, f)?.is_break() {
                    return Ok(ControlFlow::Break(()));
                }
            }
            Ok(ControlFlow::Continue(()))
        } else {
            Err(EIO)
        }
    }

    /// 返回 key >= `key` 的第一项（调用方自己比较 key 是否精确命中）。
    fn find_first(&self, key: Key) -> Result<Option<(Key, Vec<u8>)>, i32> {
        let mut hit: Option<(Key, Vec<u8>)> = None;
        {
            let mut cb = |k: &Key, data: &[u8]| -> ControlFlow<()> {
                hit = Some((*k, data.to_vec()));
                ControlFlow::Break(())
            };
            self.walk(self.fs_root, Some(&key), &mut cb)?;
        }
        Ok(hit)
    }

    fn read_inode(&self, ino: u64) -> Result<Option<InodeMeta>, i32> {
        let want = Key {
            objectid: ino,
            typ: INODE_ITEM,
            offset: 0,
        };
        match self.find_first(want)? {
            Some((k, data)) if k.objectid == ino && k.typ == INODE_ITEM => {
                if data.len() < BTRFS_INODE_ITEM_SIZE {
                    return Err(EIO);
                }
                Ok(Some(parse_inode(&data)))
            }
            _ => Ok(None),
        }
    }

    fn count_inode_refs(&self, ino: u64) -> Result<u64, i32> {
        let mut n = 0u64;
        {
            let mut cb = |k: &Key, _data: &[u8]| -> ControlFlow<()> {
                if k.objectid != ino || k.typ != INODE_REF {
                    return ControlFlow::Break(());
                }
                n += 1;
                ControlFlow::Continue(())
            };
            self.walk(
                self.fs_root,
                Some(&Key {
                    objectid: ino,
                    typ: INODE_REF,
                    offset: 0,
                }),
                &mut cb,
            )?;
        }
        Ok(n)
    }

    /// 遍历某目录的全部目录项（`index_first` 为 true 走 `DIR_INDEX`）。
    fn for_each_dir_entry<F>(&self, dir_ino: u64, index_first: bool, f: &mut F) -> Result<(), i32>
    where
        F: FnMut(&[u8], Key, u8) -> ControlFlow<()>,
    {
        let typ = if index_first { DIR_INDEX } else { DIR_ITEM };
        let from = Key {
            objectid: dir_ino,
            typ,
            offset: 0,
        };
        let mut cb = |k: &Key, data: &[u8]| -> ControlFlow<()> {
            if k.objectid != dir_ino || k.typ != typ {
                return ControlFlow::Break(());
            }
            parse_dir_entries(data, f)
        };
        self.walk(self.fs_root, Some(&from), &mut cb)?;
        Ok(())
    }

    /// 目录遍历：返回「总共看过多少项」与「第 index 项」。
    fn readdir_entry(
        &self,
        dir_ino: u64,
        index: u64,
        index_first: bool,
    ) -> Result<(u64, Option<(Vec<u8>, u64, u8)>), i32> {
        let mut seen = 0u64;
        let mut hit: Option<(Vec<u8>, u64, u8)> = None;
        {
            let mut cb = |name: &[u8], loc: Key, dtyp: u8| -> ControlFlow<()> {
                if is_dot_name(name) || name.len() + 1 >= VFS_NAME_MAX {
                    return ControlFlow::Continue(());
                }
                if seen == index {
                    hit = Some((name.to_vec(), loc.objectid, dtyp));
                    return ControlFlow::Break(());
                }
                seen += 1;
                ControlFlow::Continue(())
            };
            self.for_each_dir_entry(dir_ino, index_first, &mut cb)?;
        }
        Ok((seen, hit))
    }

    /// 线性扫目录项找名字（hash 对不上或索引缺失时的兜底）。
    fn scan_dir_by_name(
        &self,
        dir_ino: u64,
        index_first: bool,
        name: &[u8],
    ) -> Result<Option<Key>, i32> {
        let mut hit: Option<Key> = None;
        {
            let mut cb = |n: &[u8], loc: Key, _t: u8| -> ControlFlow<()> {
                if n == name {
                    hit = Some(loc);
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(())
            };
            self.for_each_dir_entry(dir_ino, index_first, &mut cb)?;
        }
        Ok(hit)
    }

    /// 目录里按名字找子节点，返回 (ino, VFS 节点类型)。
    fn lookup_name(&self, dir_ino: u64, name: &[u8]) -> Result<Option<(u64, u32)>, i32> {
        if name.is_empty() || name.len() + 1 > VFS_NAME_MAX {
            return Ok(None);
        }
        let hash = btrfs_name_hash(name);
        let mut hit: Option<Key> = None;
        {
            /* 1. 精确 hash 的 DIR_ITEM：名字 hash 一致才可能命中，最多看同 key 的几项。 */
            let mut first = true;
            let mut cb = |k: &Key, data: &[u8]| -> ControlFlow<()> {
                if k.objectid != dir_ino || k.typ != DIR_ITEM {
                    return ControlFlow::Break(());
                }
                if !first && k.offset != hash {
                    return ControlFlow::Break(());
                }
                first = false;
                let mut found: Option<Key> = None;
                let _ = parse_dir_entries(data, &mut |n: &[u8], loc: Key, _t: u8| -> ControlFlow<()> {
                    if n == name {
                        found = Some(loc);
                        return ControlFlow::Break(());
                    }
                    ControlFlow::Continue(())
                });
                if found.is_some() {
                    hit = found;
                    return ControlFlow::Break(());
                }
                ControlFlow::Continue(())
            };
            let from = Key {
                objectid: dir_ino,
                typ: DIR_ITEM,
                offset: hash,
            };
            self.walk(self.fs_root, Some(&from), &mut cb)?;
        }
        let mut loc = hit;
        if loc.is_none() {
            /* 2. 兜底：按 DIR_INDEX（稳定序号）线性扫，再退 DIR_ITEM。 */
            loc = self.scan_dir_by_name(dir_ino, true, name)?;
        }
        if loc.is_none() {
            loc = self.scan_dir_by_name(dir_ino, false, name)?;
        }
        let loc = match loc {
            Some(l) => l,
            None => return Ok(None),
        };
        if loc.objectid == 0 {
            return Ok(None);
        }
        let typ = match self.read_inode(loc.objectid)? {
            Some(m) => node_type(m.mode),
            None => NODE_FILE,
        };
        Ok(Some((loc.objectid, typ)))
    }

    fn note_compressed(&self) {
        if self.compress_logged.get() == 0 {
            self.compress_logged.set(1);
            crate::klog!("[btrfs] compressed extent: zlib/lzo/zstd unsupported, read -> EOPNOTSUPP");
        }
    }

    /// 读文件（含符号链接内容），越界截断、空洞补 0。
    fn read_file(&self, ino: u64, off: u64, out: &mut [u8]) -> Result<usize, i32> {
        let meta = match self.read_inode(ino)? {
            Some(m) => m,
            None => return Err(ENOENT),
        };
        if meta.mode & S_IFMT == S_IFDIR {
            return Err(EISDIR);
        }
        if out.is_empty() || off >= meta.size {
            return Ok(0);
        }
        let n = min(out.len() as u64, meta.size - off) as usize;
        let out = &mut out[..n];
        for b in out.iter_mut() {
            *b = 0;
        }
        let want_end = off + n as u64;
        let mut err: Option<i32> = None;
        {
            let mut cb = |k: &Key, data: &[u8]| -> ControlFlow<()> {
                if k.objectid != ino || k.typ != EXTENT_DATA {
                    return ControlFlow::Break(());
                }
                let ext_start = k.offset;
                if ext_start >= want_end {
                    return ControlFlow::Break(());
                }
                if data.len() < BTRFS_FILE_EXTENT_INLINE_START {
                    err = Some(EIO);
                    return ControlFlow::Break(());
                }
                let ram_bytes = rd64(data, 8);
                let compression = data[16];
                let etype = data[20];
                let (len, is_inline) = match etype {
                    FILE_EXTENT_INLINE => {
                        let avail = (data.len() - BTRFS_FILE_EXTENT_INLINE_START) as u64;
                        (min(ram_bytes, avail), true)
                    }
                    FILE_EXTENT_REG | FILE_EXTENT_PREALLOC => {
                        if data.len() < BTRFS_FILE_EXTENT_REG_SIZE {
                            err = Some(EIO);
                            return ControlFlow::Break(());
                        }
                        (rd64(data, 45), false)
                    }
                    _ => {
                        err = Some(EIO);
                        return ControlFlow::Break(());
                    }
                };
                let ext_end = ext_start.saturating_add(len);
                if ext_end <= off {
                    return ControlFlow::Continue(());
                }
                let s = if ext_start > off { ext_start } else { off };
                let e = if ext_end < want_end { ext_end } else { want_end };
                if e <= s {
                    return ControlFlow::Continue(());
                }
                if compression != 0 {
                    self.note_compressed();
                    err = Some(ENOTSUP);
                    return ControlFlow::Break(());
                }
                let count = (e - s) as usize;
                let dst_off = (s - off) as usize;
                let dst = &mut out[dst_off..dst_off + count];
                if is_inline {
                    let src_off = BTRFS_FILE_EXTENT_INLINE_START + (s - ext_start) as usize;
                    let src_end = src_off + count;
                    if src_end > data.len() {
                        err = Some(EIO);
                        return ControlFlow::Break(());
                    }
                    dst.copy_from_slice(&data[src_off..src_end]);
                } else {
                    let disk_bytenr = rd64(data, 21);
                    if disk_bytenr != 0 {
                        /* 块内偏移 `offset`(data[37..45]) 是 extent 起点在磁盘 extent 里的偏移。 */
                        let logical = disk_bytenr + rd64(data, 37) + (s - ext_start);
                        if !self.read_logical(logical, dst) {
                            err = Some(EIO);
                            return ControlFlow::Break(());
                        }
                    }
                    /* disk_bytenr == 0 是 hole：预填的 0 就是正确内容。 */
                }
                ControlFlow::Continue(())
            };
            self.walk(
                self.fs_root,
                Some(&Key {
                    objectid: ino,
                    typ: EXTENT_DATA,
                    offset: 0,
                }),
                &mut cb,
            )?;
        }
        if let Some(e) = err {
            return Err(e);
        }
        Ok(n)
    }
}

/// 逐个解析 `btrfs_dir_item`（一个 item 里可能串着多项，含 hash 碰撞链）。
fn parse_dir_entries<F>(data: &[u8], f: &mut F) -> ControlFlow<()>
where
    F: FnMut(&[u8], Key, u8) -> ControlFlow<()>,
{
    let mut o = 0usize;
    /* 碰撞链：上一项的 data 区（17 字节）存着下一项的 key。 */
    let mut pending: Option<Key> = None;
    while o + BTRFS_DIR_ITEM_SIZE <= data.len() {
        let mut loc = rd_key(data, o);
        let data_len = rd16(data, o + 25) as usize;
        let name_len = rd16(data, o + 27) as usize;
        let dtyp = data[o + 29];
        let name_start = o + BTRFS_DIR_ITEM_SIZE;
        if name_start + name_len + data_len > data.len() {
            return ControlFlow::Continue(());
        }
        if loc.objectid == 0 {
            if let Some(p) = pending {
                loc = p;
            }
        }
        pending = if data_len == DISK_KEY_SIZE {
            Some(rd_key(data, name_start + name_len))
        } else {
            None
        };
        let name = &data[name_start..name_start + name_len];
        if f(name, loc, dtyp).is_break() {
            return ControlFlow::Break(());
        }
        o = name_start + name_len + data_len;
    }
    ControlFlow::Continue(())
}

/* ---------------- VFS 回调 ---------------- */

fn data_of(sb: *mut Superblock) -> Option<&'static BtrfsData> {
    unsafe {
        if sb.is_null() {
            return None;
        }
        let p = (*sb).fs_data as *mut BtrfsData;
        if p.is_null() {
            return None;
        }
        Some(&*p)
    }
}

fn name_arg(name: *const u8) -> Result<Vec<u8>, i32> {
    if name.is_null() {
        return Err(EINVAL);
    }
    let mut n = 0usize;
    while n < VFS_NAME_MAX && unsafe { *name.add(n) } != 0 {
        n += 1;
    }
    if n == 0 {
        return Err(EINVAL);
    }
    if n >= VFS_NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    Ok(unsafe { core::slice::from_raw_parts(name, n) }.to_vec())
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
    let name = match name_arg(name) {
        Ok(n) => n,
        Err(e) => return e,
    };
    match d.lookup_name(dir_ino, &name) {
        Err(e) => e,
        Ok(Some((ino, typ))) => {
            unsafe {
                if !out_ino.is_null() {
                    *out_ino = ino;
                }
                if !out_type.is_null() {
                    *out_type = typ;
                }
            }
            0
        }
        Ok(None) => ENOENT,
    }
}

unsafe extern "C" fn op_getattr(sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if out.is_null() {
        return EINVAL;
    }
    let meta = match d.read_inode(ino) {
        Ok(Some(m)) => m,
        Ok(None) => return ENOENT,
        Err(e) => return e,
    };
    let mut nlink = meta.nlink;
    if nlink == 0 {
        /* 没有 EXTREF 解析时用 INODE_REF 条数兜底，至少报 1。 */
        nlink = match d.count_inode_refs(ino) {
            Ok(n) => {
                if n == 0 {
                    1
                } else {
                    n
                }
            }
            Err(_) => 1,
        };
    }
    let a = Attr {
        ino,
        typ: node_type(meta.mode),
        mode: meta.mode,
        size: meta.size,
        nlink,
        uid: meta.uid,
        gid: meta.gid,
        rdev: meta.rdev,
        atime_sec: meta.atime.0,
        atime_nsec: meta.atime.1,
        mtime_sec: meta.mtime.0,
        mtime_nsec: meta.mtime.1,
        ctime_sec: meta.ctime.0,
        ctime_nsec: meta.ctime.1,
    };
    unsafe { *out = a };
    0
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
    if buf.is_null() || len == 0 {
        return 0;
    }
    let n = min(len, 1 << 20) as usize;
    let slice = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    match d.read_file(ino, off, slice) {
        Ok(k) => k as i64,
        Err(e) => e as i64,
    }
}

unsafe extern "C" fn op_readdir(
    sb: *mut Superblock,
    dir_ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    if name_out.is_null() {
        return EINVAL;
    }
    let meta = match d.read_inode(dir_ino) {
        Ok(Some(m)) => m,
        Ok(None) => return ENOENT,
        Err(e) => return e,
    };
    if meta.mode & S_IFMT != S_IFDIR {
        return ENOTDIR;
    }
    let (seen, first) = match d.readdir_entry(dir_ino, index, true) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let hit = if first.is_some() {
        first
    } else if seen == 0 {
        /* 该目录一个 DIR_INDEX 都没有：回退 DIR_ITEM。 */
        match d.readdir_entry(dir_ino, index, false) {
            Ok((_, h)) => h,
            Err(e) => return e,
        }
    } else {
        None
    };
    let (name, ino, dtyp) = match hit {
        Some(h) => h,
        /* 走到末尾（VFS 约定：非 0 即结束）。 */
        None => return 1,
    };
    let typ = match d.read_inode(ino) {
        Ok(Some(m)) => node_type(m.mode),
        _ => dir_type_to_node(dtyp),
    };
    let n = min(name.len(), VFS_NAME_MAX - 1);
    unsafe {
        for i in 0..n {
            *name_out.add(i) = name[i];
        }
        *name_out.add(n) = 0;
        if !out_ino.is_null() {
            *out_ino = ino;
        }
        if !out_type.is_null() {
            *out_type = typ;
        }
    }
    0
}

/* 写类回调：只读卷一律 -EROFS。 */
unsafe extern "C" fn op_write(
    _sb: *mut Superblock,
    _ino: u64,
    _buf: *const u8,
    _off: u64,
    _len: u64,
) -> i64 {
    EROFS as i64
}

unsafe extern "C" fn op_create(
    _sb: *mut Superblock,
    _dir_ino: u64,
    _name: *const u8,
    _typ: u32,
    _out_ino: *mut u64,
) -> i32 {
    EROFS
}

unsafe extern "C" fn op_unlink(_sb: *mut Superblock, _dir_ino: u64, _name: *const u8) -> i32 {
    EROFS
}

unsafe extern "C" fn op_link(
    _sb: *mut Superblock,
    _dir_ino: u64,
    _name: *const u8,
    _src_ino: u64,
) -> i32 {
    EROFS
}

unsafe extern "C" fn op_rename(
    _sb: *mut Superblock,
    _old_dir: u64,
    _old_name: *const u8,
    _new_dir: u64,
    _new_name: *const u8,
    _flags: u32,
) -> i32 {
    EROFS
}

static OPS: InodeOps = InodeOps {
    lookup: op_lookup,
    getattr: op_getattr,
    read: op_read,
    write: op_write,
    readdir: op_readdir,
    create: op_create,
    unlink: op_unlink,
    /* 显式返 -EROFS，而不是留 NULL（两种都合规，这里选更直白的一种）。 */
    link: Some(op_link),
    rename: op_rename,
    /* 只读：权限/大小/时间不可改，xattr 也不支持。 */
    setattr: None,
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/* ---------------- 超级块解析 ---------------- */

/// 超级块 `sys_chunk_array` 起点候选。新版布局（带 `metadata_uuid` +
/// `nr_global_roots` + `remap_root`）是 0x253；更老的卷依次前移。这里按候选
/// 逐个做结构自校验，命中哪个用哪个——写死在单一偏移上会让旧卷/新卷互相读错。
const SYS_CHUNK_ARRAY_CANDIDATES: [usize; 4] = [0x253, 0x233, 0x24b, 0x23b];
const SYS_CHUNK_ARRAY_MAX: usize = 2048;

fn check_incompat(flags: u64) -> i32 {
    let known = INCOMPAT_MIXED_BACKREF
        | INCOMPAT_DEFAULT_SUBVOL
        | INCOMPAT_MIXED_GROUPS
        | INCOMPAT_COMPRESS_LZO
        | INCOMPAT_COMPRESS_ZSTD
        | INCOMPAT_BIG_METADATA
        | INCOMPAT_EXTENDED_IREF
        | INCOMPAT_RAID56
        | INCOMPAT_SKINNY_METADATA
        | INCOMPAT_NO_HOLES
        | INCOMPAT_METADATA_UUID
        | INCOMPAT_RAID1C34
        | INCOMPAT_ZONED
        | INCOMPAT_EXTENT_TREE_V2
        | INCOMPAT_RAID_STRIPE_TREE
        | INCOMPAT_SIMPLE_QUOTA;
    let unknown = flags & !known;
    if unknown != 0 {
        crate::klog!("[btrfs] unknown incompat_flags {:#x}", unknown);
        return ENOTSUP;
    }
    let unsupported = INCOMPAT_RAID56
        | INCOMPAT_RAID1C34
        | INCOMPAT_ZONED
        | INCOMPAT_EXTENT_TREE_V2
        | INCOMPAT_RAID_STRIPE_TREE
        | INCOMPAT_SIMPLE_QUOTA;
    if flags & unsupported != 0 {
        crate::klog!(
            "[btrfs] unsupported incompat_flags {:#x} (raid56/zoned/tree-v2/quota)",
            flags & unsupported
        );
        return ENOTSUP;
    }
    /* 可容忍但记一笔的位。 */
    if flags & INCOMPAT_COMPRESS_LZO != 0 || flags & INCOMPAT_COMPRESS_ZSTD != 0 {
        crate::klog!("[btrfs] volume may hold compressed extents; per-extent ENOTSUP");
    }
    if flags & INCOMPAT_DEFAULT_SUBVOL != 0 {
        crate::klog!("[btrfs] default subvolume set; mounting fs tree 5 anyway");
    }
    0
}

/// 只做结构校验，确定 `sys_chunk_array` 在哪：能正好铺满 `size` 字节、
/// key 全是 (256, CHUNK_ITEM, *)。
fn find_sys_chunk_offset(sb: &[u8], size: usize) -> Option<usize> {
    if size == 0 || size > SYS_CHUNK_ARRAY_MAX {
        return None;
    }
    for cand in SYS_CHUNK_ARRAY_CANDIDATES {
        if cand + size > sb.len() {
            continue;
        }
        let arr = &sb[cand..cand + size];
        let mut o = 0usize;
        let mut entries = 0usize;
        let mut ok = true;
        while o < arr.len() {
            if o + DISK_KEY_SIZE + 48 > arr.len() {
                ok = false;
                break;
            }
            let k = rd_key(arr, o);
            let ns = rd16(arr, o + DISK_KEY_SIZE + 44) as usize;
            if k.objectid != FIRST_CHUNK_TREE_OBJECTID || k.typ != CHUNK_ITEM || ns == 0 || ns > 64 {
                ok = false;
                break;
            }
            let ent = DISK_KEY_SIZE + 48 + 32 * ns;
            if o + ent > arr.len() {
                ok = false;
                break;
            }
            o += ent;
            entries += 1;
        }
        if ok && o == arr.len() && entries > 0 {
            return Some(cand);
        }
    }
    None
}

/// 解析 `sys_chunk_array` 里的 chunk 项（与 chunk 树里的项同格式）。
fn parse_sys_chunk_array(arr: &[u8]) -> Result<Vec<Chunk>, i32> {
    let mut out = Vec::new();
    let mut o = 0usize;
    while o < arr.len() {
        if o + DISK_KEY_SIZE + 48 > arr.len() {
            return Err(EIO);
        }
        let k = rd_key(arr, o);
        let ns = rd16(arr, o + DISK_KEY_SIZE + 44) as usize;
        let ent = DISK_KEY_SIZE + 48 + 32 * ns;
        if ns == 0 || o + ent > arr.len() {
            return Err(EIO);
        }
        let c = parse_chunk(k.offset, &arr[o + DISK_KEY_SIZE..o + ent])?;
        out.push(c);
        o += ent;
    }
    Ok(out)
}

fn probe_impl(blk: u32) -> Result<Box<BtrfsData>, i32> {
    let mut sb = vec![0u8; SB_SIZE];
    let rc = unsafe { wenkernel_blk_read(blk, SB_OFFSET, sb.as_mut_ptr(), SB_SIZE as u64) };
    if rc != SB_SIZE as i64 {
        crate::klog!("[btrfs] probe: read superblock failed (blk {})", blk);
        return Err(EIO);
    }
    if rd64(&sb, 0x40) != BTRFS_MAGIC {
        return Err(ENODEV);
    }
    let want = rd32(&sb, 0);
    let got = crc32c(&sb[0x20..SB_SIZE]);
    if want != got {
        crate::klog!("[btrfs] superblock csum mismatch (blk {})", blk);
        return Err(ENODEV);
    }
    if rd64(&sb, 0x30) != SB_OFFSET {
        return Err(ENODEV);
    }
    if rd16(&sb, 0xc4) != 0 {
        crate::klog!("[btrfs] csum_type {} unsupported (only crc32c)", rd16(&sb, 0xc4));
        return Err(ENOTSUP);
    }
    let incompat = rd64(&sb, 0xbc);
    let rc = check_incompat(incompat);
    if rc != 0 {
        return Err(rc);
    }
    if rd64(&sb, 0x88) != 1 {
        crate::klog!("[btrfs] num_devices {} unsupported (single device only)", rd64(&sb, 0x88));
        return Err(ENOTSUP);
    }
    let nodesize = rd32(&sb, 0x94);
    if nodesize < 4096 || nodesize > 65536 || nodesize & (nodesize - 1) != 0 {
        crate::klog!("[btrfs] bad nodesize {}", nodesize);
        return Err(ENOTSUP);
    }
    let sectorsize = rd32(&sb, 0x90);
    if sectorsize == 0 || sectorsize & (sectorsize - 1) != 0 {
        crate::klog!("[btrfs] bad sectorsize {}", sectorsize);
        return Err(ENOTSUP);
    }
    let sys_size = rd32(&sb, 0xa0) as usize;
    let arr_off = match find_sys_chunk_offset(&sb, sys_size) {
        Some(o) => o,
        None => {
            crate::klog!("[btrfs] sys_chunk_array not found (size {})", sys_size);
            return Err(ENOTSUP);
        }
    };
    let chunks = parse_sys_chunk_array(&sb[arr_off..arr_off + sys_size])?;

    let mut d = Box::new(BtrfsData {
        blk,
        nodesize,
        sectorsize,
        chunks,
        fs_root: rd64(&sb, 0x50),
        fs_root_level: sb[0xc6],
        root_ino: 256,
        compress_logged: Cell::new(0),
        node_csum_warn: Cell::new(0),
        map_warn: Cell::new(0),
    });
    d.sort_chunks();

    /* 1. 用引导映射读 chunk 树，补全整张映射表。 */
    let chunk_root = rd64(&sb, 0x58);
    let chunk_root_level = sb[0xc7];
    d.load_chunk_tree(chunk_root, chunk_root_level)?;
    d.sort_chunks();
    if chunk_root_level > 0 && d.find_chunk(chunk_root).is_none() {
        crate::klog!("[btrfs] chunk tree root {:#x} unmapped", chunk_root);
        return Err(EIO);
    }

    /* 2. root 树里找 5 号树的 ROOT_ITEM。 */
    let (fs_root, fs_root_level, root_dirid) = d.find_fs_tree(rd64(&sb, 0x50), sb[0xc6])?;
    d.fs_root = fs_root;
    d.fs_root_level = fs_root_level;
    let super_root_dir = rd64(&sb, 0x80);
    d.root_ino = if root_dirid != 0 {
        root_dirid
    } else if super_root_dir != 0 {
        super_root_dir
    } else {
        256
    };

    /* 3. 根目录 inode 必须存在，否则树根本没读对。 */
    match d.read_inode(d.root_ino) {
        Ok(Some(_)) => {}
        Ok(None) => {
            crate::klog!("[btrfs] root inode {} missing", d.root_ino);
            return Err(EIO);
        }
        Err(e) => return Err(e),
    }
    crate::klog!(
        "[btrfs] blk {}: nodesize={} sectsize={} chunks={} fs_root={:#x} root_ino={} (ro)",
        blk,
        d.nodesize,
        d.sectorsize,
        d.chunks.len(),
        d.fs_root,
        d.root_ino
    );
    Ok(d)
}

impl BtrfsData {
    fn sort_chunks(&mut self) {
        self.chunks.sort_by(|a, b| a.start.cmp(&b.start));
    }

    /// 走一遍 chunk 树，把映射表补全（树里的项覆盖引导映射里的同起点项）。
    fn load_chunk_tree(&mut self, chunk_root: u64, level: u8) -> Result<(), i32> {
        if level > MAX_LEVEL {
            return Err(EIO);
        }
        let mut found: Vec<Chunk> = Vec::new();
        {
            let mut cb = |k: &Key, data: &[u8]| -> ControlFlow<()> {
                if k.objectid != FIRST_CHUNK_TREE_OBJECTID || k.typ != CHUNK_ITEM {
                    return ControlFlow::Break(());
                }
                match parse_chunk(k.offset, data) {
                    Ok(c) => found.push(c),
                    Err(_) => return ControlFlow::Break(()),
                }
                ControlFlow::Continue(())
            };
            self.walk(
                chunk_root,
                Some(&Key {
                    objectid: FIRST_CHUNK_TREE_OBJECTID,
                    typ: CHUNK_ITEM,
                    offset: 0,
                }),
                &mut cb,
            )?;
        }
        if found.is_empty() {
            crate::klog!("[btrfs] chunk tree yielded no CHUNK_ITEM");
            return Err(EIO);
        }
        for c in found {
            match self.chunks.iter().position(|x| x.start == c.start) {
                Some(i) => self.chunks[i] = c,
                None => self.chunks.push(c),
            }
        }
        Ok(())
    }

    /// 在 root 树里找 5 号树的 ROOT_ITEM，返回 (bytenr, level, root_dirid)。
    fn find_fs_tree(&self, root: u64, level: u8) -> Result<(u64, u8, u64), i32> {
        let mut hit: Option<(u64, u8, u64)> = None;
        {
            let mut cb = |k: &Key, data: &[u8]| -> ControlFlow<()> {
                if k.objectid != FS_TREE_OBJECTID || k.typ != ROOT_ITEM {
                    return ControlFlow::Break(());
                }
                if data.len() < BTRFS_ROOT_ITEM_MIN {
                    return ControlFlow::Break(());
                }
                hit = Some((rd64(data, 176), data[238], rd64(data, 168)));
                ControlFlow::Break(())
            };
            self.walk(
                root,
                Some(&Key {
                    objectid: FS_TREE_OBJECTID,
                    typ: ROOT_ITEM,
                    offset: 0,
                }),
                &mut cb,
            )?;
        }
        match hit {
            Some((bytenr, lvl, dirid)) => {
                if bytenr == 0 || lvl > MAX_LEVEL {
                    return Err(EIO);
                }
                let _ = level;
                Ok((bytenr, lvl, dirid))
            }
            None => {
                crate::klog!("[btrfs] FS_TREE ROOT_ITEM missing");
                Err(EIO)
            }
        }
    }
}

fn make_sb(d: Box<BtrfsData>) -> *mut Superblock {
    let root_ino = d.root_ino;
    let data = Box::leak(d);
    Box::leak(Box::new(Superblock {
        magic: BTRFS_SB_MAGIC,
        fs_data: data as *mut BtrfsData as *mut c_void,
        ops: &OPS,
        root_ino,
    }))
}

/* ---------------- C ABI 导出 ---------------- */

/// C ABI：只探测是不是能挂的 Btrfs 卷。0 = 识别成功，负 errno = 拒绝原因。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_btrfs_probe(blk: u32) -> i32 {
    match probe_impl(blk) {
        Ok(d) => {
            drop(d);
            0
        }
        Err(e) => e,
    }
}

/// C ABI：只造超级块、不挂载（fsmount 用）。成功返回 sb 指针，失败把负 errno
/// 写进 `*out_err` 并返回 null。`rw != 0` 一律 `-EROFS`。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_btrfs_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut c_void {
    if !out_err.is_null() {
        unsafe {
            *out_err = 0;
        }
    }
    if rw != 0 {
        if !out_err.is_null() {
            unsafe {
                *out_err = EROFS;
            }
        }
        return ptr::null_mut();
    }
    match probe_impl(blk) {
        Ok(d) => make_sb(d) as *mut c_void,
        Err(e) => {
            if !out_err.is_null() {
                unsafe {
                    *out_err = e;
                }
            }
            ptr::null_mut()
        }
    }
}

/// C ABI：把 `blk` 上的 Btrfs 卷挂到 `path`（必须是已存在的目录）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_btrfs_mount_at(blk: u32, path: *const u8) -> i32 {
    if path.is_null() {
        return EINVAL;
    }
    match probe_impl(blk) {
        Err(e) => e,
        Ok(d) => unsafe { wenkernel_vfs_mount(path, make_sb(d) as *mut c_void) },
    }
}

/* ---------------- 自测：内存里造一张最小合法镜像 ---------------- */

const TEST_NODESIZE: usize = 16384;
const TEST_IMAGE_BYTES: usize = 1 << 20;
/// 唯一 chunk 的逻辑起点 / 长度。物理映射是 `stripe.offset + (logical - start)`，
/// 刻意让 `stripe.offset` 为 0 而逻辑起点非 0，这样映射算术写错就必挂。
const TEST_CHUNK_START: u64 = 0x40_0000;
const TEST_CHUNK_LEN: u64 = 0x10_0000;
const TEST_CHUNK_LEAF: u64 = 0x40_0000;
const TEST_ROOT_LEAF: u64 = 0x40_4000;
const TEST_FS_LEAF: u64 = 0x40_8000;
const TEST_DATA_BLOCK: u64 = 0x40_C000;
const TEST_TIME: u64 = 1_700_000_000;

const TEST_HELLO: &[u8] = b"btrfs ok\n";
const TEST_REGULAR: &[u8] = b"regular chunk read ok\n";
const TEST_LINK: &[u8] = b"hello";

fn test_fsid() -> [u8; 16] {
    [
        0x57, 0x65, 0x6E, 0x4F, 0x53, 0x62, 0x74, 0x72, 0x66, 0x73, 0x74, 0x65, 0x73, 0x74, 0x01,
        0x01,
    ]
}

fn test_dev_uuid() -> [u8; 16] {
    [
        0x57, 0x65, 0x6E, 0x4F, 0x53, 0x64, 0x65, 0x76, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x01,
        0x02,
    ]
}

/// 逻辑地址 -> 镜像内物理偏移。
fn test_phys(logical: u64) -> usize {
    (logical - TEST_CHUNK_START) as usize
}

fn wtimespec(b: &mut [u8], o: usize, sec: u64) {
    w64(b, o, sec);
    w32(b, o + 8, 0);
}

fn test_inode_item(mode: u32, size: u64, nlink: u64) -> Vec<u8> {
    let mut b = vec![0u8; BTRFS_INODE_ITEM_SIZE];
    w64(&mut b, 0, 1); /* generation */
    w64(&mut b, 8, 1); /* transid */
    w64(&mut b, 16, size);
    w64(&mut b, 24, size); /* nbytes */
    w64(&mut b, 40, nlink);
    w32(&mut b, 44, 0); /* uid */
    w32(&mut b, 48, 0); /* gid */
    w32(&mut b, 52, mode);
    w64(&mut b, 56, 0); /* rdev */
    wtimespec(&mut b, 112, TEST_TIME); /* atime */
    wtimespec(&mut b, 124, TEST_TIME); /* ctime */
    wtimespec(&mut b, 136, TEST_TIME); /* mtime */
    b
}

fn test_dir_item(name: &[u8], child_ino: u64, child_type: u8) -> Vec<u8> {
    let mut b = vec![0u8; BTRFS_DIR_ITEM_SIZE + name.len()];
    let loc = Key {
        objectid: child_ino,
        typ: INODE_ITEM,
        offset: 0,
    };
    wr_key(&mut b, 0, loc);
    w64(&mut b, 17, 1); /* transid */
    w16(&mut b, 25, 0); /* data_len */
    w16(&mut b, 27, name.len() as u16);
    b[29] = child_type;
    b[30..].copy_from_slice(name);
    b
}

fn test_inode_ref(name: &[u8], index: u64) -> Vec<u8> {
    let mut b = vec![0u8; 10 + name.len()];
    w64(&mut b, 0, index);
    w16(&mut b, 8, name.len() as u16);
    b[10..].copy_from_slice(name);
    b
}

fn test_inline_extent(data: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; BTRFS_FILE_EXTENT_INLINE_START + data.len()];
    w64(&mut b, 0, 1); /* generation */
    w64(&mut b, 8, data.len() as u64); /* ram_bytes */
    b[16] = 0; /* compression */
    b[17] = 0; /* encryption */
    w16(&mut b, 18, 0); /* other_encoding */
    b[20] = FILE_EXTENT_INLINE;
    b[BTRFS_FILE_EXTENT_INLINE_START..].copy_from_slice(data);
    b
}

fn test_reg_extent(disk_bytenr: u64, disk_len: u64, num_bytes: u64) -> Vec<u8> {
    let mut b = vec![0u8; BTRFS_FILE_EXTENT_REG_SIZE];
    w64(&mut b, 0, 1); /* generation */
    w64(&mut b, 8, num_bytes); /* ram_bytes */
    b[16] = 0;
    b[17] = 0;
    w16(&mut b, 18, 0);
    b[20] = FILE_EXTENT_REG;
    w64(&mut b, 21, disk_bytenr);
    w64(&mut b, 29, disk_len);
    w64(&mut b, 37, 0); /* offset */
    w64(&mut b, 45, num_bytes);
    b
}

fn test_chunk_item(len: u64) -> Vec<u8> {
    let mut b = vec![0u8; 48 + 32];
    w64(&mut b, 0, len);
    w64(&mut b, 8, EXTENT_TREE_OBJECTID);
    w64(&mut b, 16, 65536); /* stripe_len */
    /* DATA|SYSTEM|METADATA，profile 位为 0（SINGLE）。 */
    w64(&mut b, 24, 0x7);
    w32(&mut b, 32, 4096); /* io_align */
    w32(&mut b, 36, 4096); /* io_width */
    w32(&mut b, 40, 4096); /* sector_size */
    w16(&mut b, 44, 1); /* num_stripes */
    w16(&mut b, 46, 1); /* sub_stripes */
    w64(&mut b, 48, 1); /* stripes[0].devid */
    w64(&mut b, 56, 0); /* stripes[0].offset（物理起点） */
    b[64..80].copy_from_slice(&test_dev_uuid());
    b
}

fn test_root_item(bytenr: u64, root_dirid: u64) -> Vec<u8> {
    let mut b = vec![0u8; BTRFS_ROOT_ITEM_MIN];
    w64(&mut b, 160, 1); /* generation */
    w64(&mut b, 168, root_dirid);
    w64(&mut b, 176, bytenr);
    w32(&mut b, 216, 1); /* refs */
    b[238] = 0; /* level */
    b
}

/// 写一个叶子节点：item 数据从块尾向下堆，item 数组紧跟 101 字节头。
fn test_write_leaf(img: &mut [u8], logical: u64, owner: u64, items: &[(Key, Vec<u8>)]) {
    let base = test_phys(logical);
    let end = base + TEST_NODESIZE;
    for b in img[base..end].iter_mut() {
        *b = 0;
    }
    let fsid = test_fsid();
    img[base + 0x20..base + 0x30].copy_from_slice(&fsid);
    w64(img, base + 0x30, logical); /* bytenr */
    w64(img, base + 0x50, 1); /* generation */
    w64(img, base + 0x58, owner);
    w32(img, base + 0x60, items.len() as u32);
    img[base + 0x64] = 0; /* level */
    let mut data_end = end;
    for (i, (k, data)) in items.iter().enumerate() {
        data_end -= data.len();
        img[data_end..data_end + data.len()].copy_from_slice(data);
        let io = base + HEADER_SIZE + i * ITEM_SIZE;
        wr_key(img, io, *k);
        w32(img, io + 17, (data_end - base) as u32);
        w32(img, io + 21, data.len() as u32);
    }
    let csum = crc32c(&img[base + 0x20..end]);
    w32(img, base, csum);
}

fn test_write_super(img: &mut [u8]) {
    let base = SB_OFFSET as usize;
    for b in img[base..base + SB_SIZE].iter_mut() {
        *b = 0;
    }
    let fsid = test_fsid();
    img[base + 0x20..base + 0x30].copy_from_slice(&fsid);
    w64(img, base + 0x30, SB_OFFSET); /* bytenr */
    w64(img, base + 0x38, 0); /* flags */
    img[base + 0x40..base + 0x48].copy_from_slice(b"_BHRfS_M");
    w64(img, base + 0x48, 1); /* generation */
    w64(img, base + 0x50, TEST_ROOT_LEAF); /* root */
    w64(img, base + 0x58, TEST_CHUNK_LEAF); /* chunk_root */
    w64(img, base + 0x60, 0); /* log_root */
    w64(img, base + 0x70, TEST_IMAGE_BYTES as u64); /* total_bytes */
    w64(img, base + 0x78, 0); /* bytes_used */
    w64(img, base + 0x80, 256); /* root_dir_objectid */
    w64(img, base + 0x88, 1); /* num_devices */
    w32(img, base + 0x90, 4096); /* sectorsize */
    w32(img, base + 0x94, TEST_NODESIZE as u32);
    w32(img, base + 0x98, TEST_NODESIZE as u32);
    w32(img, base + 0x9c, 4096); /* stripesize */
    w64(img, base + 0xac, 0); /* compat_flags */
    w64(img, base + 0xb4, 0); /* compat_ro_flags */
    w64(img, base + 0xbc, 0); /* incompat_flags */
    w16(img, base + 0xc4, 0); /* csum_type = crc32c */
    img[base + 0xc6] = 0; /* root_level */
    img[base + 0xc7] = 0; /* chunk_root_level */
    img[base + 0xc8] = 0; /* log_root_level */
    /* sys_chunk_array：一条 (256, CHUNK_ITEM, 逻辑起点) + chunk 项。 */
    let key = Key {
        objectid: FIRST_CHUNK_TREE_OBJECTID,
        typ: CHUNK_ITEM,
        offset: TEST_CHUNK_START,
    };
    let chunk = test_chunk_item(TEST_CHUNK_LEN);
    let ent_len = DISK_KEY_SIZE + chunk.len();
    w32(img, base + 0xa0, ent_len as u32); /* sys_chunk_array_size */
    let aoff = base + SYS_CHUNK_ARRAY_CANDIDATES[0];
    wr_key(img, aoff, key);
    img[aoff + DISK_KEY_SIZE..aoff + ent_len].copy_from_slice(&chunk);
    /* csum 必须最后算（覆盖 [0x20, 0x1000)）。 */
    let csum = crc32c(&img[base + 0x20..base + SB_SIZE]);
    w32(img, base, csum);
}

fn build_test_image() -> Vec<u8> {
    let mut img = vec![0u8; TEST_IMAGE_BYTES];
    let mut items: Vec<(Key, Vec<u8>)> = Vec::new();

    /* 根目录 inode 256 + 三个目录项（DIR_INDEX 序号与 DIR_ITEM 名字 hash 都写）。 */
    items.push((
        Key {
            objectid: 256,
            typ: INODE_ITEM,
            offset: 0,
        },
        test_inode_item(S_IFDIR | 0o755, 4096, 2),
    ));
    let entries: [(&[u8], u64, u8); 3] = [
        (b"hello", 257, 1),    /* REG */
        (b"regular", 258, 1),  /* REG（走 chunk 映射） */
        (b"link", 259, 7),     /* SYMLINK */
    ];
    for (i, (name, ino, dtyp)) in entries.iter().enumerate() {
        items.push((
            Key {
                objectid: 256,
                typ: DIR_INDEX,
                offset: 2 + i as u64,
            },
            test_dir_item(name, *ino, *dtyp),
        ));
        items.push((
            Key {
                objectid: 256,
                typ: DIR_ITEM,
                offset: btrfs_name_hash(name),
            },
            test_dir_item(name, *ino, *dtyp),
        ));
    }

    /* 257 hello：内联 extent。 */
    items.push((
        Key {
            objectid: 257,
            typ: INODE_ITEM,
            offset: 0,
        },
        test_inode_item(S_IFREG | 0o644, TEST_HELLO.len() as u64, 1),
    ));
    items.push((
        Key {
            objectid: 257,
            typ: INODE_REF,
            offset: 256,
        },
        test_inode_ref(b"hello", 2),
    ));
    items.push((
        Key {
            objectid: 257,
            typ: EXTENT_DATA,
            offset: 0,
        },
        test_inline_extent(TEST_HELLO),
    ));

    /* 258 regular：REG extent，数据在 TEST_DATA_BLOCK（必须先过 chunk 映射）。 */
    items.push((
        Key {
            objectid: 258,
            typ: INODE_ITEM,
            offset: 0,
        },
        test_inode_item(S_IFREG | 0o644, TEST_REGULAR.len() as u64, 1),
    ));
    items.push((
        Key {
            objectid: 258,
            typ: INODE_REF,
            offset: 256,
        },
        test_inode_ref(b"regular", 3),
    ));
    items.push((
        Key {
            objectid: 258,
            typ: EXTENT_DATA,
            offset: 0,
        },
        test_reg_extent(TEST_DATA_BLOCK, 4096, TEST_REGULAR.len() as u64),
    ));

    /* 259 link：符号链接，目标是 "hello"（内联）。 */
    items.push((
        Key {
            objectid: 259,
            typ: INODE_ITEM,
            offset: 0,
        },
        test_inode_item(S_IFLNK | 0o777, TEST_LINK.len() as u64, 1),
    ));
    items.push((
        Key {
            objectid: 259,
            typ: INODE_REF,
            offset: 256,
        },
        test_inode_ref(b"link", 4),
    ));
    items.push((
        Key {
            objectid: 259,
            typ: EXTENT_DATA,
            offset: 0,
        },
        test_inline_extent(TEST_LINK),
    ));

    items.sort_by(|a, b| a.0.cmp(&b.0));
    test_write_leaf(&mut img, TEST_FS_LEAF, FS_TREE_OBJECTID, &items);

    /* root 树：只有一个 5 号树的 ROOT_ITEM。 */
    let root_items = vec![(
        Key {
            objectid: FS_TREE_OBJECTID,
            typ: ROOT_ITEM,
            offset: 0,
        },
        test_root_item(TEST_FS_LEAF, 256),
    )];
    test_write_leaf(&mut img, TEST_ROOT_LEAF, 1, &root_items);

    /* chunk 树：唯一的 chunk 项。 */
    let chunk_items = vec![(
        Key {
            objectid: FIRST_CHUNK_TREE_OBJECTID,
            typ: CHUNK_ITEM,
            offset: TEST_CHUNK_START,
        },
        test_chunk_item(TEST_CHUNK_LEN),
    )];
    test_write_leaf(&mut img, TEST_CHUNK_LEAF, 3, &chunk_items);

    /* REG extent 的数据块。 */
    let dbase = test_phys(TEST_DATA_BLOCK);
    img[dbase..dbase + TEST_REGULAR.len()].copy_from_slice(TEST_REGULAR);

    test_write_super(&mut img);
    img
}

fn st_open(path: &[u8]) -> Result<i64, &'static str> {
    let fd = unsafe { wenkernel_vfs_open(path.as_ptr(), 0, 0) };
    if fd < 0 {
        return Err("open failed");
    }
    Ok(fd)
}

fn st_check_file(path: &[u8], want: &[u8]) -> Result<(), &'static str> {
    let fd = st_open(path)?;
    let mut buf = [0u8; 64];
    let n = unsafe { wenkernel_vfs_read(fd, buf.as_mut_ptr(), buf.len() as u64) };
    unsafe {
        wenkernel_vfs_close(fd);
    }
    if n < 0 {
        return Err("read failed");
    }
    if n as usize != want.len() || &buf[..want.len()] != want {
        return Err("content mismatch");
    }
    Ok(())
}

fn st_check_readdir() -> Result<(), &'static str> {
    let fd = st_open(b"/btrfs_t\0")?;
    let mut found = false;
    let mut i = 2u64; /* 0/1 是 VFS 合成的 "." 与 ".." */
    while i < 16 {
        let mut name = [0u8; VFS_NAME_MAX];
        let mut ino = 0u64;
        let mut typ = 0u32;
        let r = unsafe { wenkernel_vfs_getdents(fd, i, name.as_mut_ptr(), &mut ino, &mut typ) };
        if r != 0 {
            break;
        }
        let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        if &name[..len] == b"hello" && ino == 257 && typ == NODE_FILE {
            found = true;
            break;
        }
        i += 1;
    }
    unsafe {
        wenkernel_vfs_close(fd);
    }
    if !found {
        return Err("readdir missing hello");
    }
    Ok(())
}

fn run_selftest(slot: i32) -> Result<(), &'static str> {
    let mut err: i32 = 0;
    let sb = unsafe { wenkernel_btrfs_build_sb(slot as u32, 0, &mut err) };
    if sb.is_null() {
        crate::klog!("[btrfs] selftest: build_sb err {}", err);
        return Err("build_sb rejected image");
    }
    let mp = b"/btrfs_t\0";
    let rc = unsafe { wenkernel_btrfs_mount_at(slot as u32, mp.as_ptr()) };
    if rc != 0 {
        crate::klog!("[btrfs] selftest: mount_at rc {}", rc);
        return Err("mount_at failed");
    }
    let mut res = Ok(());
    if let Err(e) = st_check_file(b"/btrfs_t/hello\0", TEST_HELLO) {
        crate::klog!("[btrfs] selftest: inline file {}", e);
        res = Err("inline read failed");
    } else if let Err(e) = st_check_file(b"/btrfs_t/regular\0", TEST_REGULAR) {
        crate::klog!("[btrfs] selftest: chunk-mapped file {}", e);
        res = Err("reg extent read failed");
    } else if let Err(e) = st_check_readdir() {
        crate::klog!("[btrfs] selftest: {}", e);
        res = Err("readdir failed");
    }
    let urc = unsafe { wenkernel_vfs_umount(mp.as_ptr()) };
    if res.is_ok() && urc != 0 {
        crate::klog!("[btrfs] selftest: umount rc {}", urc);
        res = Err("umount failed");
    }
    res
}

/// C ABI：Btrfs 后端自测。1 = PASS，0 = FAIL，-1 = 不适用（本后端没有 SKIP 分支：
/// 内存镜像块设备桥在编译期就存在，造不出镜像就是真失败）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_btrfs_selftest() -> i32 {
    let img = build_test_image();
    /* 挂载点先建出来，已存在（-EEXIST）忽略。 */
    unsafe {
        wenkernel_vfs_mkdir(b"/btrfs_t\0".as_ptr());
    }
    let slot = unsafe { wenkernel_blk_testimage_register(img.as_ptr(), img.len() as u64) };
    if slot < 0 {
        crate::klog!("[btrfs] selftest: testimage_register rc {}", slot);
        return 0;
    }
    let res = run_selftest(slot);
    unsafe {
        wenkernel_blk_testimage_release(slot as u32);
    }
    match res {
        Ok(()) => {
            crate::klog!("[btrfs] self-test (blk {}) -> PASS", slot);
            1
        }
        Err(e) => {
            crate::klog!("[btrfs] selftest: {}", e);
            0
        }
    }
}

/* `EEXIST` 只用于说明 mkdir 的容忍语义，避免「定义了没用」的死代码。 */
const _: i32 = EEXIST;
