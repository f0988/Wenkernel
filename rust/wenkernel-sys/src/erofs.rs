// SPDX-License-Identifier: GPL-3.0-or-later
//! EROFS 只读后端（Enhanced Read-Only File System）。
//!
//! 唯一依据是内核权威文档与源码（`Documentation/filesystems/erofs.rst`、
//! `fs/erofs/erofs_fs.h`、`fs/erofs/data.c`、`fs/erofs/dir.c`、
//! `fs/erofs/inode.c`、<https://erofs.docs.kernel.org/en/latest/>），不照抄
//! 任何 GPL 代码。**任务书里两处描述与现状不符，本实现按权威文档写**：
//!
//! 1. 目录项不是「`type:u8` + `namelen:u8` + 名字 + 可选 nid 增量」那种旧格式，
//!    现代 core 格式是 12 字节定长项
//!    `struct erofs_dirent { __le64 nid; __le16 nameoff; __u8 file_type; __u8 reserved; }`
//!    ——每个目录块被切成「定长项数组 + 变长名字区」，名字**非 NUL 结尾**
//!    （块内最后一个名字除外，靠块尾/`i_size` 截断），长度由相邻 `nameoff` 差分得出。
//! 2. 不存在 `EROFS_FEATURE_INCOMPAT_PACKED` 这种 incompat 位；packed inode 由
//!    superblock 的 `packed_nid`(u64@0x60) 与 z-map header 的 `h_clusterbits` bit7
//!    表示，因此本后端对它没有「拒绝某位」的动作——0x2/0x1 等压缩相关位才是拒绝依据。
//!
//! ## 支持范围
//!
//! * inode：compact（32 字节）与 extended（64 字节，`i_format` bit0 = 1）。
//!   `nid` 是 32 字节 inode 槽号，`iloc = meta_blkaddr * block_size + 32 * nid`，
//!   VFS ino 直接取 nid（u64 直通）。
//! * 数据布局：`FLAT_PLAIN`(0)、`FLAT_INLINE`(2)、`CHUNK_BASED`(4)。
//!   压缩布局 `COMPRESSED_FULL`(1)/`COMPRESSED_COMPACT`(3) 与 5..7 保留值一律
//!   `-EOPNOTSUPP`。
//! * 目录：`FLAT_INLINE`（小目录带内联尾）与 `FLAT_PLAIN`（裸块）。EROFS 不产生
//!   `CHUNK_BASED` 目录，遇到直接 `-EOPNOTSUPP`。
//! * `feature_incompat` 只接受 `CHUNKED_FILE`(0x4) 一位；其余位（压缩、多设备表、
//!   48BIT、METABOX、FRAGMENTS/DEDUPE、XATTR_PREFIXES、ZTAILPACKING、BIG_PCLUSTER）
//!   在挂载期 klog + `-EOPNOTSUPP` 拒绝，绝不在读路径上 panic。
//! * 只读：write/create/unlink/link/rename 一律 `-EROFS`；`setattr` 与四个 xattr
//!   回调置 `None`（C++ VFS 层统一返回 `-EROFS`/`-ENOTSUP`）。
//! * 不接页缓存（`wenkernel_pagecache_attach` 未调用）：读全部经本后端直通设备，
//!   `MAP_SHARED` mmap 走 VFS 通用路径，属已知偏差。
//!
//! ## 健壮性
//!
//! 盘上数据全当不可信：所有偏移/长度/计数走 `checked_*`，越界 `-EIO`；目录与
//! chunk 迭代都有上界；用 `get()`/`get_mut()` 取切片，无 `unwrap`/`expect`，
//! 无直接下标，任何输入都不会 panic。

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;

use crate::fsabi::{
    Attr, InodeOps, Superblock, NODE_BLOCKDEV, NODE_CHARDEV, NODE_DIR, NODE_FILE, NODE_SOCKET,
    NODE_SYMLINK,
};

unsafe extern "C" {
    /// 把已构建的超级块挂到 `path`（kernel/fs/vfs.cpp）。
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    /// 块设备层桥：按**字节偏移**读，任意长度（内部按扇区切分）。
    fn wenkernel_blk_read(index: u32, offset: u64, buf: *mut u8, len: u64) -> i64;
    /// 自测用只读内存盘（kernel/blk/blkdev.cpp，1 MiB 静态池），返回槽位。
    fn wenkernel_blk_testimage_register(data: *const u8, len: u64) -> i32;
    /// 归还自测内存盘槽位。
    fn wenkernel_blk_testimage_release(index: u32);
}

/* ------------------------------------------------------------------ *
 * 常量
 * ------------------------------------------------------------------ */

/// superblock 固定偏移（与块大小无关）。
const SB_OFFSET: u64 = 1024;
/// superblock 魔数（小端 u32）。
const EROFS_SB_MAGIC: u32 = 0xE0F5_E1E2;
/// Superblock 的 magic（u64 形态，给 `Superblock.magic` 用）。
const EROFS_MAGIC: u64 = 0xE0F5_E1E2;
/// `EROFS_NULL_ADDR`：flat 布局的 startblk / block-map 空条目。
const EROFS_NULL_ADDR: u64 = 0xFFFF_FFFF;
/// 定长目录项大小。
const DIRENT_SIZE: usize = 12;
/// EROFS 名字上限（`EROFS_NAME_LEN`）。
const EROFS_NAME_MAX: usize = 255;
/// VFS 名字上限（`kernel/fs/vfs.h` 的 `WENKERNEL_VFS_NAME_MAX`）。
const VFS_NAME_MAX: usize = 256;
/// `readdir` 输出缓冲能放的最大名字字节数（NUL 之外）。
const NAME_OUT_MAX: usize = VFS_NAME_MAX - 1;
/// inode 槽粒度（nid 单位）。
const INODE_SLOT: u64 = 32;
/// 目录项 nid 的 METABOX 标志位，取 nid 时须掩掉。
const DIRENT_NID_MASK: u64 = (1u64 << 63) - 1;
/// 目录扫描的块数上界（防损坏 `i_size` 让 readdir 读爆设备）。
const MAX_DIR_BLOCKS: u64 = 1 << 16;

/* feature_incompat 位（core 格式定义为 0）。 */
const INCOMPAT_LZ4_0PADDING: u32 = 0x1;
/// 压缩配置（新名字）／BIG_PCLUSTER（旧名字，同一位）。
const INCOMPAT_COMPR_CFGS: u32 = 0x2;
const INCOMPAT_CHUNKED_FILE: u32 = 0x4;
/// 多设备表（新名字）／COMPR_HEAD2（旧名字，同一位）。
const INCOMPAT_DEVICE_TABLE: u32 = 0x8;
const INCOMPAT_ZTAILPACKING: u32 = 0x10;
/// fragments（新名字）／dedupe（旧名字，同一位）。
const INCOMPAT_FRAGMENTS: u32 = 0x20;
const INCOMPAT_XATTR_PREFIXES: u32 = 0x40;
const INCOMPAT_48BIT: u32 = 0x80;
const INCOMPAT_METABOX: u32 = 0x100;
/// 本后端**唯一**支持的 incompat 位。
const INCOMPAT_SUPPORTED: u32 = INCOMPAT_CHUNKED_FILE;
/// 「已知且明确拒绝」的位集合（仅用于日志，`& !INCOMPAT_SUPPORTED` 才是判据）。
const INCOMPAT_REJECT: u32 = INCOMPAT_LZ4_0PADDING
    | INCOMPAT_COMPR_CFGS
    | INCOMPAT_DEVICE_TABLE
    | INCOMPAT_ZTAILPACKING
    | INCOMPAT_FRAGMENTS
    | INCOMPAT_XATTR_PREFIXES
    | INCOMPAT_48BIT
    | INCOMPAT_METABOX;

/* i_format 的数据布局（bit1-3）。 */
const LAYOUT_FLAT_PLAIN: u32 = 0;
const LAYOUT_COMPRESSED_FULL: u32 = 1;
const LAYOUT_FLAT_INLINE: u32 = 2;
const LAYOUT_COMPRESSED_COMPACT: u32 = 3;
const LAYOUT_CHUNK_BASED: u32 = 4;

/* errno（与 ext2.rs 同风格、同取值）。 */
const ENOENT: i32 = -2;
const EIO: i32 = -5;
const ENODEV: i32 = -19;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const EROFS: i32 = -30;
const ENAMETOOLONG: i32 = -36;
const EOPNOTSUPP: i32 = -95;

/* ------------------------------------------------------------------ *
 * 字节读取工具（全部走 get()，越界返回 None → 调用方转 -EIO）
 * ------------------------------------------------------------------ */

fn rd_arr<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    let end = off.checked_add(N)?;
    let src = b.get(off..end)?;
    let mut out = [0u8; N];
    out.copy_from_slice(src);
    Some(out)
}

fn rd_u16(b: &[u8], off: usize) -> u16 {
    rd_arr::<2>(b, off).map_or(0, u16::from_le_bytes)
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    rd_arr::<4>(b, off).map_or(0, u32::from_le_bytes)
}

fn rd_u64(b: &[u8], off: usize) -> u64 {
    rd_arr::<8>(b, off).map_or(0, u64::from_le_bytes)
}

fn rd_u8(b: &[u8], off: usize) -> u8 {
    b.get(off).copied().unwrap_or(0)
}

/// 只读设备读：整段成功才算成功（`wenkernel_blk_read` 返回实际字节数，
/// 越界/坏设备返回短读或负值）。
fn read_dev(blk: u32, off: u64, buf: &mut [u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let want = buf.len() as u64;
    let got = unsafe { wenkernel_blk_read(blk, off, buf.as_mut_ptr(), want) };
    got == want as i64
}

/// `ALIGN(v, a)`，`a` 必须是 2 的幂。
fn align_up(v: u64, a: u64) -> Option<u64> {
    if a == 0 {
        return None;
    }
    let rem = v % a;
    if rem == 0 {
        Some(v)
    } else {
        v.checked_add(a - rem)
    }
}

/* ------------------------------------------------------------------ *
 * 卷数据与 inode
 * ------------------------------------------------------------------ */

/// 卷私有数据（`Superblock::fs_data`）。
struct ErofsData {
    /// 块设备槽位。
    blk: u32,
    /// `2^blkszbits` 的指数。
    blkszbits: u32,
    /// 块大小（字节）。
    block_size: u64,
    /// 元数据区字节基址 = `meta_blkaddr * block_size`。
    meta_base: u64,
    /// 紧凑 inode 的时间戳基准秒（superblock 的 `epoch`）。
    epoch: i64,
    /// 紧凑 inode 的时间戳基准纳秒（superblock 的 `fixed_nsec`）。
    fixed_nsec: u64,
    /// 根目录 nid。
    root_nid: u64,
    /// inode 总数（仅供 statvfs 参考，不参与边界校验）。
    inos: u64,
    /// `feature_incompat` 原值（已校验只含支持位）。
    feature_incompat: u32,
}

/// 解析后的 inode（compact/extended 归一）。
struct Inode {
    nid: u64,
    /// inode 元数据绝对字节偏移。
    iloc: u64,
    /// inode 元数据自身长度（32 或 64）。
    isize: u32,
    /// 数据布局（`i_format` bit1-3）。
    datalayout: u32,
    /// xattr 体大小（0 或 `12 + 4*(icount-1)`）。
    xattr_isize: u32,
    /// `i_mode`（含 S_IF* 类型位）。
    mode: u16,
    /// 文件/目录字节数。
    size: u64,
    /// 链接数。
    nlink: u32,
    uid: u32,
    gid: u32,
    /// 字符/块设备号（其余类型为 0）。
    rdev: u32,
    /// flat 布局起始块号（`EROFS_NULL_ADDR` = 整段空洞）。
    startblk: u64,
    mtime_sec: i64,
    mtime_nsec: u64,
    /// chunk 布局的块内簇指数（`chunksize = 2^(blkszbits + chunkbits)`）。
    chunkbits: u32,
    /// chunk 索引条目是否是 8 字节（`CHUNK_FORMAT_INDEXES`）。
    chunk_indexes: bool,
}

/// `i_mode` 的 S_IF* 掩码。
const S_IFMT: u16 = 0o170000;
const S_IFIFO: u16 = 0o010000;
const S_IFCHR: u16 = 0o020000;
const S_IFDIR: u16 = 0o040000;
const S_IFBLK: u16 = 0o060000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;
const S_IFSOCK: u16 = 0o140000;

/// S_IF* → VFS 节点类型。
///
/// 偏差：VFS 只有 `WENKERNEL_NODE_FILE/DIR/CHARDEV/BLOCKDEV/SYMLINK/SOCKET`
/// 六种，**没有** NODE_FIFO，因此 FIFO 映射成普通文件（`stat` 会显示
/// `S_IFREG`；EROFS 镜像里的 FIFO 极罕见）。
fn node_type(mode: u16) -> u32 {
    match mode & S_IFMT {
        S_IFDIR => NODE_DIR,
        S_IFLNK => NODE_SYMLINK,
        S_IFCHR => NODE_CHARDEV,
        S_IFBLK => NODE_BLOCKDEV,
        S_IFSOCK => NODE_SOCKET,
        S_IFREG => NODE_FILE,
        S_IFIFO => NODE_FILE,
        _ => NODE_FILE,
    }
}

/// 目录项 `file_type`（= `DT_*`）→ VFS 节点类型；未知返回 `None`
/// （调用方回退成读 inode 看 `i_mode`）。
fn node_type_from_dt(dt: u8) -> Option<u32> {
    match dt {
        1 => Some(NODE_FILE),     // DT_REG
        2 => Some(NODE_DIR),      // DT_DIR
        3 => Some(NODE_CHARDEV),  // DT_CHR
        4 => Some(NODE_BLOCKDEV), // DT_BLK
        5 => Some(NODE_FILE),     // DT_FIFO（VFS 无 FIFO，见 node_type）
        6 => Some(NODE_SOCKET),   // DT_SOCK
        7 => Some(NODE_SYMLINK),  // DT_LNK
        _ => None,
    }
}

/// 取 `Superblock::fs_data`。
fn data_of(sb: *mut Superblock) -> Option<&'static ErofsData> {
    if sb.is_null() {
        return None;
    }
    let fs_data = unsafe { (*sb).fs_data };
    if fs_data.is_null() {
        return None;
    }
    Some(unsafe { &*(fs_data as *const ErofsData) })
}

/* ------------------------------------------------------------------ *
 * superblock / inode 解析
 * ------------------------------------------------------------------ */

/// 读并校验 superblock，构造卷数据。`Err(负 errno)`。
fn probe_fs(blk: u32) -> Result<ErofsData, i32> {
    let mut sb = [0u8; 128];
    if !read_dev(blk, SB_OFFSET, &mut sb) {
        crate::klog!("[erofs] probe: superblock read failed (blk {})", blk);
        return Err(EIO);
    }
    if rd_u32(&sb, 0x00) != EROFS_SB_MAGIC {
        return Err(ENODEV);
    }
    let blkszbits = u32::from(rd_u8(&sb, 0x0C));
    /* 512B..64KiB；再大没有现实镜像，且页/块换算会溢出。 */
    if !(9..=16).contains(&blkszbits) {
        crate::klog!("[erofs] probe: blkszbits {} unsupported (blk {})", blkszbits, blk);
        return Err(EINVAL);
    }
    let block_size = 1u64 << blkszbits;
    let feature_incompat = rd_u32(&sb, 0x50);
    let unsupported = feature_incompat & !INCOMPAT_SUPPORTED;
    if unsupported != 0 {
        crate::klog!(
            "[erofs] unsupported feature_incompat {:#010x} (reject mask {:#x}, supported {:#x}, blk {})",
            unsupported,
            INCOMPAT_REJECT,
            INCOMPAT_SUPPORTED,
            blk
        );
        return Err(EOPNOTSUPP);
    }
    /* `is_compressed` 是「压缩簇字节数」，老镜像可能不带 COMPR_CFGS 位，
     * 因此单独再判一次。 */
    let is_compressed = rd_u16(&sb, 0x54);
    if is_compressed != 0 {
        crate::klog!(
            "[erofs] compressed image (is_compressed={}) unsupported (blk {})",
            is_compressed,
            blk
        );
        return Err(EOPNOTSUPP);
    }
    /* core 格式要求 `dirblkbits` 为 0（目录块 = 文件系统块）。非 0 是扩展，
     * 本后端不支持。 */
    let dirblkbits = rd_u8(&sb, 0x5A);
    if dirblkbits != 0 {
        crate::klog!("[erofs] dirblkbits {} unsupported (blk {})", dirblkbits, blk);
        return Err(EOPNOTSUPP);
    }
    let meta_blkaddr = u64::from(rd_u32(&sb, 0x28));
    let meta_base = match meta_blkaddr.checked_mul(block_size) {
        Some(v) => v,
        None => return Err(EINVAL),
    };
    /* 48BIT 已在上面的 incompat 判里被拒，root nid 只需看 16 位字段。 */
    let root_nid = u64::from(rd_u16(&sb, 0x0E)) & DIRENT_NID_MASK;
    let epoch = rd_u64(&sb, 0x18) as i64;
    let fixed_nsec = u64::from(rd_u32(&sb, 0x20));
    let inos = rd_u64(&sb, 0x10);
    Ok(ErofsData {
        blk,
        blkszbits,
        block_size,
        meta_base,
        epoch,
        fixed_nsec,
        root_nid,
        inos,
        feature_incompat,
    })
}

/// 读 nid 对应的 inode。`Err(负 errno)`。
fn load_inode(d: &ErofsData, nid: u64) -> Result<Inode, i32> {
    let slot = nid.checked_mul(INODE_SLOT).ok_or(EINVAL)?;
    let iloc = d.meta_base.checked_add(slot).ok_or(EINVAL)?;
    /* 先读 32 字节核心头（compact），是 extended 再补 32 字节——
     * 避免对紧凑 inode 多读一段可能越界的字节。 */
    let mut raw = [0u8; 64];
    {
        let head = raw.get_mut(..32).ok_or(EIO)?;
        if !read_dev(d.blk, iloc, head) {
            return Err(EIO);
        }
    }
    let format = rd_u16(&raw, 0x00);
    let extended = (format & 0x1) != 0;
    if extended {
        let tail_off = iloc.checked_add(32).ok_or(EIO)?;
        let tail = raw.get_mut(32..64).ok_or(EIO)?;
        if !read_dev(d.blk, tail_off, tail) {
            return Err(EIO);
        }
    }
    let isize: u32 = if extended { 64 } else { 32 };
    let icount = rd_u16(&raw, 0x02);
    let xattr_isize = if icount == 0 {
        0
    } else {
        /* erofs_xattr_ibody_size：12 + 4*(icount-1)。 */
        let extra = (u32::from(icount) - 1).checked_mul(4).ok_or(EIO)?;
        extra.checked_add(12).ok_or(EIO)?
    };
    let mode = rd_u16(&raw, 0x04);
    let ftype = mode & S_IFMT;
    let datalayout = (u32::from(format) >> 1) & 0x7;

    let (size, uid, gid, nlink, mtime_sec, mtime_nsec) = if extended {
        (
            rd_u64(&raw, 0x08),
            rd_u32(&raw, 0x18),
            rd_u32(&raw, 0x1C),
            rd_u32(&raw, 0x2C),
            rd_u64(&raw, 0x20) as i64,
            u64::from(rd_u32(&raw, 0x28)),
        )
    } else {
        /* compact：`i_nb` 是 nlink，但 bit4 置位时隐含为 1（该字段让位
         * 给 48BIT 的 startblk_hi）。core 格式下时间戳来自 superblock。 */
        let nb = rd_u16(&raw, 0x06);
        let links = if (format & 0x10) != 0 { 1 } else { u32::from(nb) };
        (
            u64::from(rd_u32(&raw, 0x08)),
            u32::from(rd_u16(&raw, 0x18)),
            u32::from(rd_u16(&raw, 0x1A)),
            links,
            d.epoch,
            d.fixed_nsec,
        )
    };

    let i_u = rd_u32(&raw, 0x10);
    let mut startblk: u64 = 0;
    let mut rdev: u32 = 0;
    let mut chunkbits: u32 = 0;
    let mut chunk_indexes = false;
    match datalayout {
        LAYOUT_FLAT_PLAIN | LAYOUT_FLAT_INLINE => {
            if ftype == S_IFCHR || ftype == S_IFBLK {
                /* 设备节点：`i_u` 是 rdev，没有数据。 */
                rdev = i_u;
            } else {
                startblk = u64::from(i_u);
            }
        }
        LAYOUT_CHUNK_BASED => {
            let cf = (i_u & 0xFFFF) as u16;
            chunkbits = u32::from(cf) & 0x1F;
            chunk_indexes = (cf & 0x0020) != 0; // CHUNK_FORMAT_INDEXES
            if (cf & 0x0040) != 0 {
                /* CHUNK_FORMAT_48BIT 需要 superblock 的 48BIT 位，已在挂载期拒。 */
                return Err(EOPNOTSUPP);
            }
            if (cf & 0xFF80) != 0 {
                return Err(EOPNOTSUPP);
            }
            let total = d.blkszbits.checked_add(chunkbits).ok_or(EINVAL)?;
            if total > 31 {
                crate::klog!("[erofs] nid {}: chunkbits {} too large", nid, chunkbits);
                return Err(EOPNOTSUPP);
            }
        }
        LAYOUT_COMPRESSED_FULL | LAYOUT_COMPRESSED_COMPACT => {
            crate::klog!("[erofs] nid {}: compressed inode unsupported", nid);
            return Err(EOPNOTSUPP);
        }
        _ => {
            crate::klog!("[erofs] nid {}: reserved datalayout {}", nid, datalayout);
            return Err(EOPNOTSUPP);
        }
    }

    Ok(Inode {
        nid,
        iloc,
        isize,
        datalayout,
        xattr_isize,
        mode,
        size,
        nlink,
        uid,
        gid,
        rdev,
        startblk,
        mtime_sec,
        mtime_nsec,
        chunkbits,
        chunk_indexes,
    })
}

/* ------------------------------------------------------------------ *
 * 数据读取（plain / inline / chunk + 空洞）
 * ------------------------------------------------------------------ */

/// inode 数据区起点（inline 数据与 chunk 条目表都紧跟 inode 元数据）。
fn body_off(i: &Inode) -> Result<u64, i32> {
    let a = i.iloc.checked_add(u64::from(i.isize)).ok_or(EIO)?;
    a.checked_add(u64::from(i.xattr_isize)).ok_or(EIO)
}

/// flat / inline 布局：`[0, prefix)` 是裸块，`[prefix, size)` 是 inode 后的内联尾。
fn fill_flat(d: &ErofsData, i: &Inode, off: u64, out: &mut [u8]) -> Result<(), i32> {
    let bs = d.block_size;
    let tail = if i.datalayout == LAYOUT_FLAT_INLINE {
        i.size % bs
    } else {
        0
    };
    let prefix = i.size - tail;
    let inline_off = if tail > 0 { body_off(i)? } else { 0 };
    let mut done = 0usize;
    while done < out.len() {
        let pos = off.checked_add(done as u64).ok_or(EIO)?;
        let left = out.len() - done;
        if pos < prefix {
            let take = core::cmp::min(left as u64, prefix - pos) as usize;
            {
                let dst = out.get_mut(done..done + take).ok_or(EIO)?;
                if i.startblk == EROFS_NULL_ADDR {
                    /* EROFS_NULL_ADDR：整段是空洞，补 0。 */
                    for b in dst.iter_mut() {
                        *b = 0;
                    }
                } else {
                    let phys = i
                        .startblk
                        .checked_mul(bs)
                        .and_then(|v| v.checked_add(pos))
                        .ok_or(EIO)?;
                    if !read_dev(d.blk, phys, dst) {
                        return Err(EIO);
                    }
                }
            }
            done += take;
        } else {
            let in_tail = pos - prefix;
            let take = core::cmp::min(left as u64, tail - in_tail) as usize;
            {
                let dst = out.get_mut(done..done + take).ok_or(EIO)?;
                let phys = inline_off.checked_add(in_tail).ok_or(EIO)?;
                if !read_dev(d.blk, phys, dst) {
                    return Err(EIO);
                }
            }
            done += take;
        }
    }
    Ok(())
}

/// `CHUNK_BASED`：条目表按 `ceil(size / chunksize)` 个定长项排布，
/// 空条目（`EROFS_NULL_ADDR`）是空洞。不支持跨设备（`device_id != 0`）。
fn fill_chunk(d: &ErofsData, i: &Inode, off: u64, out: &mut [u8]) -> Result<(), i32> {
    let bs = d.block_size;
    let total_bits = d.blkszbits.checked_add(i.chunkbits).ok_or(EINVAL)?;
    if total_bits > 31 {
        return Err(EOPNOTSUPP);
    }
    let chunk_size = 1u64 << total_bits;
    let unit: u64 = if i.chunk_indexes { 8 } else { 4 };
    let entries = align_up(body_off(i)?, unit).ok_or(EIO)?;
    let mut done = 0usize;
    while done < out.len() {
        let pos = off.checked_add(done as u64).ok_or(EIO)?;
        let ci = pos >> total_bits;
        let within = pos & (chunk_size - 1);
        let take = core::cmp::min((out.len() - done) as u64, chunk_size - within) as usize;
        let ent_off = ci
            .checked_mul(unit)
            .and_then(|v| v.checked_add(entries))
            .ok_or(EIO)?;
        let mut ent = [0u8; 8];
        {
            let eslice = ent.get_mut(..unit as usize).ok_or(EIO)?;
            if !read_dev(d.blk, ent_off, eslice) {
                return Err(EIO);
            }
        }
        let lo = u64::from(rd_u32(&ent, 0));
        let (hole, pblk) = if i.chunk_indexes {
            /* 8 字节 `struct erofs_inode_chunk_index`（顺序极易写反）：
             *   __le16 startblk_hi; __le16 device_id; __le32 startblk_lo; */
            let hi = u64::from(rd_u16(&ent, 0));
            let dev = rd_u16(&ent, 2);
            if dev != 0 {
                /* 需要 DEVICE_TABLE 外部设备；挂载期已拒 0x8 位，这里再兜一层。 */
                crate::klog!("[erofs] nid {}: chunk on device {} unsupported", i.nid, dev);
                return Err(EOPNOTSUPP);
            }
            if hi != 0 {
                /* 高位块号需要 48BIT（已在挂载期拒），32 位后端无法定位。 */
                crate::klog!("[erofs] nid {}: chunk startblk_hi {} unsupported", i.nid, hi);
                return Err(EOPNOTSUPP);
            }
            let addr = u64::from(rd_u32(&ent, 4));
            (addr == u64::from(EROFS_NULL_ADDR), addr)
        } else {
            /* 4 字节 block map 条目：`__le32 startblk_lo` */
            (lo == u64::from(EROFS_NULL_ADDR), lo)
        };
        {
            let dst = out.get_mut(done..done + take).ok_or(EIO)?;
            if hole {
                for b in dst.iter_mut() {
                    *b = 0;
                }
            } else {
                let phys = pblk
                    .checked_mul(bs)
                    .and_then(|v| v.checked_add(within))
                    .ok_or(EIO)?;
                if !read_dev(d.blk, phys, dst) {
                    return Err(EIO);
                }
            }
        }
        done += take;
    }
    Ok(())
}

/// 读 inode 的 `[off, off+out.len())`（按 `i_size` 截断），返回实际字节数。
fn read_inode_data(d: &ErofsData, i: &Inode, off: u64, out: &mut [u8]) -> Result<usize, i32> {
    if out.is_empty() || off >= i.size {
        return Ok(0);
    }
    let avail = i.size - off;
    let n = core::cmp::min(out.len() as u64, avail) as usize;
    {
        let dst = out.get_mut(..n).ok_or(EIO)?;
        match i.datalayout {
            LAYOUT_FLAT_PLAIN | LAYOUT_FLAT_INLINE => fill_flat(d, i, off, dst)?,
            LAYOUT_CHUNK_BASED => fill_chunk(d, i, off, dst)?,
            _ => return Err(EOPNOTSUPP),
        }
    }
    Ok(n)
}

/* ------------------------------------------------------------------ *
 * 目录扫描
 * ------------------------------------------------------------------ */

/// `name` 是否 "." 或 ".."。
fn is_dot(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

/// 取名字的可见长度（截到第一个 NUL；块内最后一个名字可能带尾部 0 填充）。
fn trim_name(name: &[u8]) -> &[u8] {
    let mut end = name.len();
    let mut k = 0usize;
    while k < name.len() {
        if name.get(k).copied().unwrap_or(1) == 0 {
            end = k;
            break;
        }
        k += 1;
    }
    match name.get(..end) {
        Some(s) => s,
        None => name,
    }
}

/// 遍历目录项，回调返回 `false` 即提前结束（`Ok(())` 表示无论是否提前结束）。
///
/// 每个目录块 = 「`nameoff[0]/12` 个定长项」+「从 `nameoff[0]` 起的名字区」；
/// 第 i 项名字长 = `nameoff[i+1] - nameoff[i]`，最后一项到块尾（或 `i_size`）。
fn scan_dir<F>(d: &ErofsData, dir: &Inode, mut cb: F) -> Result<(), i32>
where
    F: FnMut(&[u8], u64, u8) -> bool,
{
    match dir.datalayout {
        LAYOUT_FLAT_PLAIN | LAYOUT_FLAT_INLINE => {}
        _ => {
            /* EROFS 目录只有平坦两种布局；压缩/簇化目录不存在于现实镜像。 */
            crate::klog!(
                "[erofs] dir nid {}: datalayout {} unsupported",
                dir.nid,
                dir.datalayout
            );
            return Err(EOPNOTSUPP);
        }
    }
    if dir.size == 0 {
        return Ok(());
    }
    let bs = d.block_size;
    /* 不用 `(size + bs - 1) / bs`：损坏镜像的 size 可能接近 u64::MAX，
     * debug 构建会在加法上溢出 panic。 */
    let tail_rem = dir.size % bs;
    let nblocks = dir.size / bs + if tail_rem != 0 { 1 } else { 0 };
    if nblocks > MAX_DIR_BLOCKS {
        crate::klog!(
            "[erofs] dir nid {}: {} blocks exceeds cap {}",
            dir.nid,
            nblocks,
            MAX_DIR_BLOCKS
        );
        return Err(EIO);
    }
    let mut buf: Vec<u8> = vec![0u8; bs as usize];
    let mut bi: u64 = 0;
    while bi < nblocks {
        let base = bi.checked_mul(bs).ok_or(EIO)?;
        let avail = dir.size - base;
        let maxsize = if avail < bs { avail as usize } else { bs as usize };
        if maxsize < DIRENT_SIZE {
            return Err(EIO);
        }
        {
            let dst = buf.get_mut(..maxsize).ok_or(EIO)?;
            let n = read_inode_data(d, dir, base, dst)?;
            if n != maxsize {
                return Err(EIO);
            }
        }
        let blk = buf.get(..maxsize).ok_or(EIO)?;
        /* 目录项数组的长度藏在**首项自己的 `nameoff` 字段**里（项内偏移 8），
         * 块内偏移 0 处是首项的 nid，不是长度。项数 = nameoff0 / sizeof(dirent)。 */
        let nameoff0 = rd_u16(blk, 8) as usize;
        if nameoff0 < DIRENT_SIZE || nameoff0 > maxsize || nameoff0 % DIRENT_SIZE != 0 {
            crate::klog!(
                "[erofs] dir nid {}: bad dirent head {} (max {})",
                dir.nid,
                nameoff0,
                maxsize
            );
            return Err(EIO);
        }
        let count = nameoff0 / DIRENT_SIZE;
        let mut prev_off = nameoff0;
        let mut k = 0usize;
        while k < count {
            let eo = match k.checked_mul(DIRENT_SIZE) {
                Some(v) => v,
                None => return Err(EIO),
            };
            let ent = match blk.get(eo..eo + DIRENT_SIZE) {
                Some(s) => s,
                None => return Err(EIO),
            };
            let nid = rd_u64(ent, 0) & DIRENT_NID_MASK;
            let nameoff = rd_u16(ent, 8) as usize;
            let ftype = rd_u8(ent, 10);
            let next_off = if k + 1 < count {
                let neo = k
                    .checked_add(1)
                    .and_then(|v| v.checked_mul(DIRENT_SIZE))
                    .ok_or(EIO)?;
                match blk.get(neo..) {
                    Some(s) => rd_u16(s, 8) as usize,
                    None => return Err(EIO),
                }
            } else {
                maxsize
            };
            if nameoff < prev_off
                || nameoff < nameoff0
                || next_off > maxsize
                || next_off < nameoff
            {
                crate::klog!(
                    "[erofs] dir nid {}: bad nameoff {}..{} (max {})",
                    dir.nid,
                    nameoff,
                    next_off,
                    maxsize
                );
                return Err(EIO);
            }
            prev_off = nameoff;
            if let Some(raw) = blk.get(nameoff..next_off) {
                let name = trim_name(raw);
                if !name.is_empty() && name.len() <= EROFS_NAME_MAX && !cb(name, nid, ftype) {
                    return Ok(());
                }
            }
            k += 1;
        }
        bi += 1;
    }
    Ok(())
}

/* ------------------------------------------------------------------ *
 * 属性与操作表
 * ------------------------------------------------------------------ */

/// 读 inode 并组装 VFS 属性。
fn attr_of(d: &ErofsData, ino: u64) -> Result<Attr, i32> {
    let i = load_inode(d, ino)?;
    let typ = node_type(i.mode);
    /* 目录带类型位（与 ext2.rs 的 attr_of 一致）；其余只放权限位，
     * 类型位由 VFS 自己拼（syscall.rs::stat_mode_full）。 */
    let mode = if typ == NODE_DIR {
        u32::from(S_IFDIR) | (u32::from(i.mode) & 0o7777)
    } else {
        u32::from(i.mode) & 0o7777
    };
    let rdev = if typ == NODE_CHARDEV || typ == NODE_BLOCKDEV {
        u64::from(i.rdev)
    } else {
        0
    };
    Ok(Attr {
        ino: i.nid,
        typ,
        mode,
        size: i.size,
        nlink: u64::from(i.nlink),
        uid: i.uid,
        gid: i.gid,
        rdev,
        /* EROFS 只有单个时间戳（mtime；feature_compat 的 MTIME 位决定它是
         * mtime 还是 ctime，语义上仍是一个值）。atime 无来源填 0。 */
        atime_sec: 0,
        atime_nsec: 0,
        mtime_sec: i.mtime_sec,
        mtime_nsec: i.mtime_nsec,
        ctime_sec: i.mtime_sec,
        ctime_nsec: i.mtime_nsec,
    })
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
    if name.is_null() || out_ino.is_null() || out_type.is_null() {
        return EINVAL;
    }
    let dir = match load_inode(d, dir_ino) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if node_type(dir.mode) != NODE_DIR {
        return ENOTDIR;
    }
    /* C 名字长度：上限 VFS_NAME_MAX，越界即「太长」。 */
    let mut nlen = 0usize;
    while nlen < VFS_NAME_MAX {
        if unsafe { ptr::read(name.add(nlen)) } == 0 {
            break;
        }
        nlen += 1;
    }
    if nlen == 0 || nlen >= VFS_NAME_MAX {
        return if nlen == 0 { ENOENT } else { ENAMETOOLONG };
    }
    if nlen > EROFS_NAME_MAX {
        return ENOENT;
    }
    let want = unsafe { core::slice::from_raw_parts(name, nlen) };
    let mut hit_nid: u64 = 0;
    let mut hit_dt: u8 = 0;
    let mut found = false;
    let r = scan_dir(d, &dir, |en, nid, dt| {
        if en.len() == nlen && en == want {
            hit_nid = nid;
            hit_dt = dt;
            found = true;
            false
        } else {
            true
        }
    });
    if let Err(e) = r {
        return e;
    }
    if !found {
        return ENOENT;
    }
    let typ = match node_type_from_dt(hit_dt) {
        Some(t) => t,
        None => match load_inode(d, hit_nid) {
            Ok(ti) => node_type(ti.mode),
            Err(e) => return e,
        },
    };
    unsafe {
        *out_ino = hit_nid;
        *out_type = typ;
    }
    0
}

unsafe extern "C" fn op_getattr(sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    let d = match data_of(sb) {
        Some(d) => d,
        None => return EINVAL,
    };
    match attr_of(d, ino) {
        Ok(a) => {
            unsafe { *out = a };
            0
        }
        Err(e) => e,
    }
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
    if len == 0 {
        return 0;
    }
    if buf.is_null() {
        return EINVAL as i64;
    }
    let i = match load_inode(d, ino) {
        Ok(i) => i,
        Err(e) => return e as i64,
    };
    let typ = node_type(i.mode);
    if typ == NODE_DIR {
        return EISDIR as i64;
    }
    if typ == NODE_CHARDEV || typ == NODE_BLOCKDEV {
        return EINVAL as i64;
    }
    let cap = core::cmp::min(len, 1 << 20) as usize; // 单次最多 1 MiB，防超大 len
    let dst = unsafe { core::slice::from_raw_parts_mut(buf, cap) };
    match read_inode_data(d, &i, off, dst) {
        Ok(n) => n as i64,
        Err(e) => {
            if off < i.size {
                crate::klog!("[erofs] read nid {} off {} len {} failed: {}", ino, off, len, e);
            }
            e as i64
        }
    }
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
    if name_out.is_null() || out_ino.is_null() || out_type.is_null() {
        return EINVAL;
    }
    let dir = match load_inode(d, ino) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if node_type(dir.mode) != NODE_DIR {
        return ENOTDIR;
    }
    /* VFS 已剔除 "." / ".."，这里按「第 index 个真实条目」枚举；
     * 超过 VFS 名字上限的条目跳过（不占 index）。 */
    let mut nth: u64 = 0;
    let mut hit: Option<(u64, [u8; NAME_OUT_MAX], usize, u8)> = None;
    let r = scan_dir(d, &dir, |name, nid, dt| {
        if is_dot(name) {
            return true;
        }
        if name.len() > NAME_OUT_MAX {
            return true;
        }
        if nth == index {
            let mut nm = [0u8; NAME_OUT_MAX];
            match nm.get_mut(..name.len()) {
                Some(s) => s.copy_from_slice(name),
                None => return false,
            }
            hit = Some((nid, nm, name.len(), dt));
            false
        } else {
            nth += 1;
            true
        }
    });
    if let Err(e) = r {
        return e;
    }
    let (nid, nm, nlen, dt) = match hit {
        Some(v) => v,
        None => return 1, // 结束
    };
    let typ = match node_type_from_dt(dt) {
        Some(t) => t,
        None => match load_inode(d, nid) {
            Ok(ti) => node_type(ti.mode),
            Err(e) => return e,
        },
    };
    unsafe {
        ptr::copy_nonoverlapping(nm.as_ptr(), name_out, nlen);
        *name_out.add(nlen) = 0;
        *out_ino = nid;
        *out_type = typ;
    }
    0
}

/* 只读回调：一律 -EROFS。 */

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
    _dir: u64,
    _name: *const u8,
    _mode: u32,
    _out_ino: *mut u64,
) -> i32 {
    EROFS
}

unsafe extern "C" fn op_unlink(_sb: *mut Superblock, _dir: u64, _name: *const u8) -> i32 {
    EROFS
}

unsafe extern "C" fn op_link(
    _sb: *mut Superblock,
    _dir: u64,
    _name: *const u8,
    _src: u64,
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
    /* link 是 Option：给 Some 才能让 VFS 走到我们这里返回 -EROFS
     * （vfs.cpp 对 NULL link 直接 -ENOSYS）。 */
    link: Some(op_link),
    rename: op_rename,
    /* 只读卷：setattr 与四个 xattr 回调一律 NULL，C++ VFS 层统一 -EROFS。 */
    setattr: None,
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/* ------------------------------------------------------------------ *
 * 导出入口
 * ------------------------------------------------------------------ */

fn make_sb(d: Box<ErofsData>) -> *mut Superblock {
    let root_ino = d.root_nid;
    let data = Box::leak(d);
    let sb = Box::leak(Box::new(Superblock {
        magic: EROFS_MAGIC,
        fs_data: data as *mut ErofsData as *mut c_void,
        ops: &OPS,
        root_ino,
    }));
    sb as *mut Superblock
}

/// 探测 + 构造超级块。erofs 恒只读：`rw != 0` 直接 `-EROFS`。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_erofs_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut c_void {
    let mut scratch = 0i32;
    let errp: *mut i32 = if out_err.is_null() {
        core::ptr::addr_of_mut!(scratch)
    } else {
        out_err
    };
    unsafe { *errp = 0 };
    if rw != 0 {
        unsafe { *errp = EROFS };
        crate::klog!("[erofs] build_sb: erofs is read-only (rw={})", rw);
        return core::ptr::null_mut();
    }
    let d = match probe_fs(blk) {
        Ok(d) => d,
        Err(e) => {
            unsafe { *errp = e };
            return core::ptr::null_mut();
        }
    };
    /* 根 inode 必须是这两类布局之一的可读目录，否则挂上去也是坏的。 */
    match load_inode(&d, d.root_nid) {
        Ok(root) => {
            if node_type(root.mode) != NODE_DIR {
                crate::klog!(
                    "[erofs] build_sb: root nid {} is not a directory (mode {:#o})",
                    d.root_nid,
                    root.mode
                );
                unsafe { *errp = EINVAL };
                return core::ptr::null_mut();
            }
            match root.datalayout {
                LAYOUT_FLAT_PLAIN | LAYOUT_FLAT_INLINE => {}
                _ => {
                    crate::klog!(
                        "[erofs] build_sb: root dir datalayout {} unsupported",
                        root.datalayout
                    );
                    unsafe { *errp = EOPNOTSUPP };
                    return core::ptr::null_mut();
                }
            }
        }
        Err(e) => {
            crate::klog!("[erofs] build_sb: root nid {} unreadable: {}", d.root_nid, e);
            unsafe { *errp = e };
            return core::ptr::null_mut();
        }
    }
    crate::klog!(
        "[erofs] mounted: blk={} blksz={} meta=0x{:x} rootnid={} inos={} incompat={:#x}",
        blk,
        d.block_size,
        d.meta_base,
        d.root_nid,
        d.inos,
        d.feature_incompat
    );
    make_sb(Box::new(d)) as *mut c_void
}

/// 构建并挂载（`build_sb` + `wenkernel_vfs_mount`）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_erofs_mount_at(blk: u32, path: *const u8) -> i32 {
    if path.is_null() {
        return EINVAL;
    }
    let mut err = 0i32;
    let sb = wenkernel_erofs_build_sb(blk, 0, &mut err);
    if sb.is_null() {
        return if err != 0 { err } else { EINVAL };
    }
    unsafe { wenkernel_vfs_mount(path, sb) }
}

/// 识别：0 = 是 EROFS，负 errno = 不是/不支持。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_erofs_probe(blk: u32) -> i32 {
    match probe_fs(blk) {
        Ok(_) => 0,
        Err(e) => e,
    }
}

/* ------------------------------------------------------------------ *
 * 自测：自建最小合法 EROFS 镜像（字段逐字节按规范写死，不依赖读路径）
 * ------------------------------------------------------------------ */

const T_BLOCK: usize = 4096;
const T_BLKSZ_BITS: u32 = 12;
const T_NBLOCKS: usize = 12;
const T_META_BLK: usize = 1;
const T_EPOCH: u64 = 1_700_000_000;

/* 布局（nid = 元数据块内 32 字节槽号）：
 *
 *   block 0        : superblock @1024
 *   block 1        : 全部 inode + inline 数据 / chunk 条目表
 *     nid 0  (4096) root  compact FLAT_INLINE  目录数据 106B @4128
 *     nid 5  (4256) hello compact FLAT_INLINE  12B @4288
 *     nid 7  (4320) big   compact FLAT_PLAIN   5000B @block3（跨 3/4）
 *     nid 8  (4352) link  compact FLAT_INLINE  11B @4384（symlink）
 *     nid 10 (4416) hole  compact CHUNK_BASED  12288B（chunk1 空洞）
 *                       chunk 条目表 @4448：block7 / NULL / block8
 *     nid 12 (4480) sub   extended FLAT_PLAIN  目录数据 40B @block9（uid/gid=1000）
 *     nid 14 (4544) f     compact FLAT_INLINE  4B @4576（NLINK_1 位）
 *     nid 16 (4608) many  compact FLAT_INLINE  1 整块前缀 @block10 + 800B 内联尾 @4640
 *     nid 44 (5504) cidx compact CHUNK+INDEXES 8B 条目 @5536（chunk0→block7，chunk1→空洞）
 *   block 3,4      : big 的 5000 字节数据（跨块，block 6 是根目录，不能碰）
 *   block 7        : chunk0 全 'A'
 *   block 8        : chunk2 数据
 *   block 9        : sub 的目录块
 *   block 10       : many 的前缀目录块
 */

fn nid_off(nid: u64) -> Option<usize> {
    T_META_BLK
        .checked_mul(T_BLOCK)?
        .checked_add(usize::try_from(nid).ok()?.checked_mul(INODE_SLOT as usize)?)
}

fn put(img: &mut [u8], off: usize, bytes: &[u8]) -> Option<()> {
    let end = off.checked_add(bytes.len())?;
    img.get_mut(off..end)?.copy_from_slice(bytes);
    Some(())
}

fn put_u8(img: &mut [u8], off: usize, v: u8) -> Option<()> {
    put(img, off, &[v])
}

fn put_u16(img: &mut [u8], off: usize, v: u16) -> Option<()> {
    put(img, off, &v.to_le_bytes())
}

fn put_u32(img: &mut [u8], off: usize, v: u32) -> Option<()> {
    put(img, off, &v.to_le_bytes())
}

fn put_u64(img: &mut [u8], off: usize, v: u64) -> Option<()> {
    put(img, off, &v.to_le_bytes())
}

/// inode 公共字段（compact / extended 写盘共用）。
struct Core {
    mode: u16,
    size: u64,
    i_u: u32,
    uid: u32,
    gid: u32,
    nlink: u32,
    icount: u16,
    /// bit1-3 的布局值。
    datalayout: u16,
    /// compact 专用：置 `i_format` bit4（非目录 nlink 隐含为 1）。
    nlink_one: bool,
    mtime: u64,
    mtime_nsec: u32,
}

fn write_inode_compact(img: &mut [u8], off: usize, c: &Core) -> Option<()> {
    let mut format: u16 = c.datalayout << 1;
    if c.nlink_one {
        format |= 0x10;
    }
    put_u16(img, off, format)?;
    put_u16(img, off.checked_add(0x02)?, c.icount)?;
    put_u16(img, off.checked_add(0x04)?, c.mode)?;
    put_u16(img, off.checked_add(0x06)?, u16::try_from(c.nlink).ok()?)?;
    put_u32(img, off.checked_add(0x08)?, u32::try_from(c.size).ok()?)?;
    put_u32(img, off.checked_add(0x0C)?, 0)?; // i_mtime（48BIT 专用）
    put_u32(img, off.checked_add(0x10)?, c.i_u)?;
    put_u32(img, off.checked_add(0x14)?, 0)?; // i_ino（无 ext4 兼容需求）
    put_u16(img, off.checked_add(0x18)?, u16::try_from(c.uid).ok()?)?;
    put_u16(img, off.checked_add(0x1A)?, u16::try_from(c.gid).ok()?)?;
    put_u32(img, off.checked_add(0x1C)?, 0)?; // reserved
    Some(())
}

fn write_inode_extended(img: &mut [u8], off: usize, c: &Core) -> Option<()> {
    let format: u16 = 0x1 | (c.datalayout << 1);
    put_u16(img, off, format)?;
    put_u16(img, off.checked_add(0x02)?, c.icount)?;
    put_u16(img, off.checked_add(0x04)?, c.mode)?;
    put_u16(img, off.checked_add(0x06)?, 0)?; // reserved
    put_u64(img, off.checked_add(0x08)?, c.size)?;
    put_u32(img, off.checked_add(0x10)?, c.i_u)?;
    put_u32(img, off.checked_add(0x14)?, 0)?; // i_ino
    put_u32(img, off.checked_add(0x18)?, c.uid)?;
    put_u32(img, off.checked_add(0x1C)?, c.gid)?;
    put_u64(img, off.checked_add(0x20)?, c.mtime)?;
    put_u32(img, off.checked_add(0x28)?, c.mtime_nsec)?;
    put_u32(img, off.checked_add(0x2C)?, c.nlink)?;
    put(img, off.checked_add(0x30)?, &[0u8; 16])?; // reserved
    Some(())
}

/// 构造一个（可能跨块的）目录数据流：名字全按字节升序给出。
fn build_dir_data(img: &mut [u8], off: usize, ents: &[(&[u8], u64, u8)]) -> Option<usize> {
    let mut names: Vec<u8> = Vec::new();
    let mut nameoff = ents.len().checked_mul(DIRENT_SIZE)?;
    let nameoff0 = nameoff;
    let mut k = 0usize;
    while k < ents.len() {
        let (name, nid, ftype) = ents.get(k)?;
        let eo = off.checked_add(k.checked_mul(DIRENT_SIZE)?)?;
        put_u64(img, eo, *nid)?;
        put_u16(img, eo.checked_add(8)?, u16::try_from(nameoff).ok()?)?;
        put_u8(img, eo.checked_add(10)?, *ftype)?;
        put_u8(img, eo.checked_add(11)?, 0)?;
        names.extend_from_slice(name);
        nameoff = nameoff.checked_add(name.len())?;
        k += 1;
    }
    put(img, off.checked_add(nameoff0)?, &names)?;
    Some(nameoff)
}

/// big 文件的数据模式（自测里两边都用这个函数重算，不靠读路径自洽）。
fn big_pattern(len: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(len);
    let mut k = 0usize;
    while k < len {
        let x = (k as u32).wrapping_mul(7).wrapping_add(3) % 251;
        v.push(x as u8);
        k += 1;
    }
    v
}

/// chunk2 的数据模式。
fn chunk2_pattern(len: usize) -> Vec<u8> {
    let mut v: Vec<u8> = Vec::with_capacity(len);
    let mut k = 0usize;
    while k < len {
        v.push((k as u32 % 7) as u8 + 40);
        k += 1;
    }
    v
}

fn build_image() -> Option<Vec<u8>> {
    let mut img: Vec<u8> = vec![0u8; T_NBLOCKS.checked_mul(T_BLOCK)?];
    let sb = 1024usize;

    /* ---- superblock ---- */
    put_u32(&mut img, sb, EROFS_SB_MAGIC)?; // 0x00 magic
    put_u32(&mut img, sb + 0x04, 0)?; // 0x04 checksum（未开 SB_CHKSUM）
    put_u32(&mut img, sb + 0x08, 0)?; // 0x08 feature_compat
    put_u8(&mut img, sb + 0x0C, T_BLKSZ_BITS as u8)?; // 0x0C blkszbits
    put_u8(&mut img, sb + 0x0D, 0)?; // 0x0D sb_extslots
    put_u16(&mut img, sb + 0x0E, 0)?; // 0x0E root_nid（compact）= 0
    put_u64(&mut img, sb + 0x10, 7)?; // 0x10 inos（仅供 statvfs）
    put_u64(&mut img, sb + 0x18, T_EPOCH)?; // 0x18 epoch
    put_u32(&mut img, sb + 0x20, 123_456_789)?; // 0x20 fixed_nsec
    put_u32(&mut img, sb + 0x24, T_NBLOCKS as u32)?; // 0x24 blocks
    put_u32(&mut img, sb + 0x28, T_META_BLK as u32)?; // 0x28 meta_blkaddr
    put_u32(&mut img, sb + 0x2C, 10)?; // 0x2C xattr_blkaddr（本镜像无 xattr）
    put(&mut img, sb + 0x30, b"wenkernel-erofs-img\0")?; // 0x30 uuid（16B）
    put(&mut img, sb + 0x40, b"WenOS-EROFS\0\0\0\0\0")?; // 0x40 volume_name（16B）
    put_u32(&mut img, sb + 0x50, INCOMPAT_CHUNKED_FILE)?; // 0x50 feature_incompat
    put_u16(&mut img, sb + 0x54, 0)?; // 0x54 is_compressed
    put_u16(&mut img, sb + 0x56, 0)?; // 0x56 extra_devices
    put_u16(&mut img, sb + 0x58, 0)?; // 0x58 devt_slotoff
    put_u8(&mut img, sb + 0x5A, 0)?; // 0x5A dirblkbits（core 必须 0）
    put_u8(&mut img, sb + 0x5B, 0)?; // 0x5B xattr_prefix_count
    put_u32(&mut img, sb + 0x5C, 0)?; // 0x5C xattr_prefix_start
    put_u64(&mut img, sb + 0x60, 0)?; // 0x60 packed_nid
    put_u64(&mut img, sb + 0x68, 0)?; // 0x68 rootnid_8b（48BIT 未开，未用）

    /* ---- sub 目录的数据块（先建，nid 12 的 i_size 要用） ---- */
    let sub_off = nid_off(12)?;
    let sub_ents: [(&[u8], u64, u8); 3] = [(b".", 12, 2), (b"..", 0, 2), (b"f", 14, 1)];
    let sub_len = build_dir_data(&mut img, 9 * T_BLOCK, &sub_ents)?;

    /* ---- root 目录（nid 0，compact + FLAT_PLAIN） ----
     * 根目录有 9 个条目（138B 数据）。若用 FLAT_INLINE，数据要从 root_off+32
     * 连续放 138 字节，会跨过 nid 4/nid 5 两个 inode 槽，覆盖 hello 的 inode
     * 元数据（实测 readdir 只出 5 项、link/sub/many lookup 全丢）。所以根目录
     * 用 FLAT_PLAIN 独占 block 6（其余块号已被 big/sub/many/chunk 占用）。 */
    let root_off = nid_off(0)?;
    let root_ents: [(&[u8], u64, u8); 9] = [
        (b".", 0, 2),
        (b"..", 0, 2),
        (b"big", 7, 1),
        (b"cidx", 44, 1),
        (b"hello", 5, 1),
        (b"hole", 10, 1),
        (b"link", 8, 7),
        (b"many", 16, 2),
        (b"sub", 12, 2),
    ];
    let root_len = build_dir_data(&mut img, 6 * T_BLOCK, &root_ents)?;
    write_inode_compact(
        &mut img,
        root_off,
        &Core {
            mode: S_IFDIR | 0o755,
            size: root_len as u64,
            i_u: 6,
            uid: 0,
            gid: 0,
            nlink: 3,
            icount: 0,
            datalayout: LAYOUT_FLAT_PLAIN as u16,
            nlink_one: false,
            mtime: 0,
            mtime_nsec: 0,
        },
    )?;

    /* ---- hello（nid 5，compact + FLAT_INLINE） ---- */
    let hello_off = nid_off(5)?;
    let hello = b"hello erofs\n";
    write_inode_compact(
        &mut img,
        hello_off,
        &Core {
            mode: S_IFREG | 0o644,
            size: hello.len() as u64,
            i_u: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            icount: 0,
            datalayout: LAYOUT_FLAT_INLINE as u16,
            nlink_one: false,
            mtime: 0,
            mtime_nsec: 0,
        },
    )?;
    put(&mut img, hello_off.checked_add(32)?, hello)?;

    /* ---- big（nid 7，compact + FLAT_PLAIN，5000B 跨块 @block 3-4） ---- */
    /* 修复：原布局把 5000B 写在 block 5，跨进 block 6 覆盖了根目录数据
     * （根目录 FLAT_PLAIN 在 block 6）→ readdir 读到垃圾 dirent，自测永远
     * 在「bad dirent head」处失败。改为放 block 3（块 3/4 全镜像无人占用，
     * 见文件头布局表），既避开根目录块又保留「跨块读」这一被测语义。
     * 自测断言（读 0..5000 与 4000..5000 窗口）因此与时序布局一致。 */
    let big_off = nid_off(7)?;
    let big = big_pattern(5000);
    write_inode_compact(
        &mut img,
        big_off,
        &Core {
            mode: S_IFREG | 0o600,
            size: big.len() as u64,
            i_u: 3,
            uid: 0,
            gid: 0,
            nlink: 1,
            icount: 0,
            datalayout: LAYOUT_FLAT_PLAIN as u16,
            nlink_one: false,
            mtime: 0,
            mtime_nsec: 0,
        },
    )?;
    put(&mut img, 3 * T_BLOCK, &big)?;

    /* ---- link（nid 8，compact + FLAT_INLINE 符号链接） ---- */
    let link_off = nid_off(8)?;
    let target = b"/sub/target";
    write_inode_compact(
        &mut img,
        link_off,
        &Core {
            mode: S_IFLNK | 0o777,
            size: target.len() as u64,
            i_u: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            icount: 0,
            datalayout: LAYOUT_FLAT_INLINE as u16,
            nlink_one: false,
            mtime: 0,
            mtime_nsec: 0,
        },
    )?;
    put(&mut img, link_off.checked_add(32)?, target)?;

    /* ---- hole（nid 10，compact + CHUNK_BASED，chunksize = 1<<12） ---- */
    let hole_off = nid_off(10)?;
    let chunk0 = 7u32;
    let chunk2 = 8u32;
    write_inode_compact(
        &mut img,
        hole_off,
        &Core {
            mode: S_IFREG | 0o444,
            size: 3 * T_BLOCK as u64,
            /* chunkformat：bit0-4 chunkbits=0，bit5 INDEXES=0，bit6 48BIT=0 */
            i_u: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            icount: 0,
            datalayout: LAYOUT_CHUNK_BASED as u16,
            nlink_one: false,
            mtime: 0,
            mtime_nsec: 0,
        },
    )?;
    /* 条目表紧跟 inode（32 字节，已 4 对齐）：3 个 4 字节 block-map 条目。 */
    let ents = hole_off.checked_add(32)?;
    put_u32(&mut img, ents, chunk0)?;
    put_u32(&mut img, ents.checked_add(4)?, EROFS_NULL_ADDR as u32)?; // 空洞
    put_u32(&mut img, ents.checked_add(8)?, chunk2)?;
    put(&mut img, 7 * T_BLOCK, &[b'A'; T_BLOCK])?;
    put(&mut img, 8 * T_BLOCK, &chunk2_pattern(T_BLOCK))?;

    /* ---- sub（nid 12，extended + FLAT_PLAIN 目录，uid/gid/mtime 全非 0） ---- */
    write_inode_extended(
        &mut img,
        sub_off,
        &Core {
            mode: S_IFDIR | 0o750,
            size: sub_len as u64,
            i_u: 9,
            uid: 1000,
            gid: 1000,
            nlink: 2,
            icount: 0,
            datalayout: LAYOUT_FLAT_PLAIN as u16,
            nlink_one: false,
            mtime: 1_600_000_000,
            mtime_nsec: 987_654_321,
        },
    )?;

    /* ---- f（nid 14，compact + FLAT_INLINE + NLINK_1 位） ---- */
    let f_off = nid_off(14)?;
    let fdata = b"abc\n";
    write_inode_compact(
        &mut img,
        f_off,
        &Core {
            mode: S_IFREG | 0o644,
            size: fdata.len() as u64,
            i_u: 0,
            uid: 0,
            gid: 0,
            nlink: 1,
            icount: 0,
            datalayout: LAYOUT_FLAT_INLINE as u16,
            nlink_one: true,
            mtime: 0,
            mtime_nsec: 0,
        },
    )?;
    put(&mut img, f_off.checked_add(32)?, fdata)?;

    /* ---- many（nid 16，compact FLAT_INLINE：1 个完整前缀块 + 内联尾块） ----
     * 这是 mkfs.erofs 造「超过一块的目录」时的典型形态：`i_size = 4096 + tail`，
     * 前缀整块数据在 startblk（这里是 block 10），**最后一块（不足整块）内联**
     * 在 inode 之后。第 0 块 = "." ".." e000..e249；尾块（800B）= e250..e299。 */
    const MANY0: usize = 250;
    const MANY1: usize = 50;
    /* 名字逐字节手写（"e%03u"），不依赖格式化设施。 */
    let mut namebuf: [[u8; 4]; 300] = [[0u8; 4]; 300];
    let mut n = 0usize;
    while n < 300 {
        if let Some(slot) = namebuf.get_mut(n) {
            if let Some(d0) = slot.get_mut(1) {
                *d0 = b'0' + ((n / 100) % 10) as u8;
            }
            if let Some(d1) = slot.get_mut(2) {
                *d1 = b'0' + ((n / 10) % 10) as u8;
            }
            if let Some(d2) = slot.get_mut(3) {
                *d2 = b'0' + (n % 10) as u8;
            }
            if let Some(e) = slot.get_mut(0) {
                *e = b'e';
            }
        }
        n += 1;
    }
    let mut ents0: Vec<(&[u8], u64, u8)> = Vec::with_capacity(MANY0 + 2);
    ents0.push((b".", 16, 2));
    ents0.push((b"..", 0, 2));
    let mut n = 0usize;
    while n < MANY0 {
        if let Some(nm) = namebuf.get(n) {
            ents0.push((nm, 5, 1));
        }
        n += 1;
    }
    let mut ents1: Vec<(&[u8], u64, u8)> = Vec::with_capacity(MANY1);
    let mut n = MANY0;
    while n < MANY0 + MANY1 {
        if let Some(nm) = namebuf.get(n) {
            ents1.push((nm, 5, 1));
        }
        n += 1;
    }
    let mut blk0: Vec<u8> = vec![0u8; T_BLOCK];
    let l0 = build_dir_data(&mut blk0, 0, &ents0)?;
    /* 尾块长度必须正好等于「项数组 + 名字」，否则镜像不合法（返回 None → SKIP）。 */
    let tail_len = MANY1.checked_mul(DIRENT_SIZE)?.checked_add(MANY1 * 4)?;
    let mut tailbuf: Vec<u8> = vec![0u8; tail_len];
    let l1 = build_dir_data(&mut tailbuf, 0, &ents1)?;
    if l0 > T_BLOCK || l1 != tail_len {
        return None;
    }
    let many_off = nid_off(16)?;
    put(&mut img, 10 * T_BLOCK, blk0.get(..T_BLOCK)?)?;
    put(&mut img, many_off.checked_add(32)?, tailbuf.get(..tail_len)?)?;
    write_inode_compact(
        &mut img,
        many_off,
        &Core {
            mode: S_IFDIR | 0o755,
            size: T_BLOCK.checked_add(tail_len)? as u64,
            i_u: 10,
            uid: 0,
            gid: 0,
            nlink: 2,
            icount: 0,
            datalayout: LAYOUT_FLAT_INLINE as u16,
            nlink_one: false,
            mtime: 0,
            mtime_nsec: 0,
        },
    )?;

    /* ---- cidx（nid 44，CHUNK_BASED + EROFS_CHUNK_FORMAT_INDEXES） ---- */
    /* 8 字节条目 `{ __le16 startblk_hi; __le16 device_id; __le32 startblk_lo; }`
     * 是最容易写反的字段顺序：chunk0 → block 7（全 'A'），chunk1 → 空洞。 */
    let cidx_off = nid_off(44)?;
    let cidx_ent = cidx_off.checked_add(32)?;
    put_u16(&mut img, cidx_ent, 0)?; /* startblk_hi */
    put_u16(&mut img, cidx_ent.checked_add(2)?, 0)?; /* device_id */
    put_u32(&mut img, cidx_ent.checked_add(4)?, 7)?; /* startblk_lo = block 7 */
    put_u16(&mut img, cidx_ent.checked_add(8)?, 0)?; /* startblk_hi */
    put_u16(&mut img, cidx_ent.checked_add(10)?, 0)?; /* device_id */
    put_u32(&mut img, cidx_ent.checked_add(12)?, EROFS_NULL_ADDR as u32)?; /* 空洞 */
    write_inode_compact(
        &mut img,
        cidx_off,
        &Core {
            mode: S_IFREG | 0o644,
            size: 8192,
            /* chunkbits = 0（chunk == block == 4096）+ CHUNK_FORMAT_INDEXES */
            i_u: 0x0020,
            uid: 0,
            gid: 0,
            nlink: 1,
            icount: 0,
            datalayout: LAYOUT_CHUNK_BASED as u16,
            nlink_one: true,
            mtime: 0,
            mtime_nsec: 0,
        },
    )?;

    Some(img)
}

fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x == y)
}

/// 读 `len` 字节到新缓冲（失败返回 None）。
fn read_at(sb: *mut Superblock, ino: u64, off: u64, len: usize) -> Option<Vec<u8>> {
    let mut v: Vec<u8> = vec![0u8; len];
    let n = unsafe { (OPS.read)(sb, ino, v.as_mut_ptr(), off, len as u64) };
    if n != len as i64 {
        return None;
    }
    Some(v)
}

/// 用直调 ops 验证镜像语义（不经过 VFS）。
fn check_ops(blk: u32) -> bool {
    let mut ok = true;
    /* 经过生产路径造一个超级块（顺带验证 rw != 0 的拒绝）。 */
    let mut err = 0i32;
    let sb = wenkernel_erofs_build_sb(blk, 0, &mut err) as *mut Superblock;
    if sb.is_null() || err != 0 {
        crate::klog!("[erofs] selftest: build_sb failed ({})", err);
        return false;
    }
    let mut rw_err = 0i32;
    if !wenkernel_erofs_build_sb(blk, 1, &mut rw_err).is_null() || rw_err != EROFS {
        crate::klog!("[erofs] selftest: rw=1 not rejected ({})", rw_err);
        ok = false;
    }
    let root = unsafe { (*sb).root_ino };
    if root != 0 {
        ok = false;
    }
    unsafe {
        /* 根目录属性 */
        let mut a: Attr = core::mem::zeroed();
        if (OPS.getattr)(sb, root, &mut a) != 0
            || a.typ != NODE_DIR
            || a.size != 138
            || (a.mode & 0o777) != 0o755
            || a.nlink != 3
        {
            crate::klog!(
                "[erofs] selftest: root attr mismatch (typ {} size {} mode {:#o} nlink {})",
                a.typ,
                a.size,
                a.mode,
                a.nlink
            );
            ok = false;
        }
        /* lookup hello */
        let cname = b"hello\0";
        let mut ino = 0u64;
        let mut typ = 0u32;
        let r = (OPS.lookup)(sb, root, cname.as_ptr(), &mut ino, &mut typ);
        if r != 0 || ino != 5 || typ != NODE_FILE {
            crate::klog!("[erofs] selftest: lookup hello -> {} ino {} typ {}", r, ino, typ);
            ok = false;
        }
        /* lookup 不存在 */
        let missing = b"nope\0";
        if (OPS.lookup)(sb, root, missing.as_ptr(), &mut ino, &mut typ) != ENOENT {
            crate::klog!("[erofs] selftest: lookup missing not ENOENT");
            ok = false;
        }
        /* readdir：应恰好枚举出 6 个名字，且跳过 "."/".." */
        let mut names: Vec<Vec<u8>> = Vec::new();
        let mut idx = 0u64;
        loop {
            let mut nm = [0u8; 64];
            let mut dino = 0u64;
            let mut dt = 0u32;
            let r = (OPS.readdir)(sb, root, idx, nm.as_mut_ptr(), &mut dino, &mut dt);
            if r == 1 {
                break;
            }
            if r != 0 {
                crate::klog!("[erofs] selftest: readdir idx {} -> {}", idx, r);
                ok = false;
                break;
            }
            let mut l = 0usize;
            while l < nm.len() && nm.get(l).copied().unwrap_or(0) != 0 {
                l += 1;
            }
            names.push(Vec::from(nm.get(..l).unwrap_or(&[])));
            idx += 1;
            if idx > 16 {
                crate::klog!("[erofs] selftest: readdir did not terminate");
                ok = false;
                break;
            }
        }
        let expect: [&[u8]; 7] = [b"big", b"cidx", b"hello", b"hole", b"link", b"many", b"sub"];
        if names.len() != expect.len() {
            crate::klog!(
                "[erofs] selftest: readdir count {} != {}",
                names.len(),
                expect.len()
            );
            ok = false;
        } else {
            let mut k = 0usize;
            while k < expect.len() {
                let got = names.get(k);
                let want = expect.get(k);
                match (got, want) {
                    (Some(g), Some(w)) => {
                        if !bytes_eq(g.as_slice(), w) {
                            crate::klog!("[erofs] selftest: readdir entry {} mismatch", k);
                            ok = false;
                        }
                    }
                    _ => ok = false,
                }
                k += 1;
            }
        }
        /* read hello 全文与部分读 */
        match read_at(sb, 5, 0, 12) {
            Some(v) => {
                if !bytes_eq(&v, b"hello erofs\n") {
                    crate::klog!("[erofs] selftest: hello content mismatch");
                    ok = false;
                }
            }
            None => ok = false,
        }
        match read_at(sb, 5, 6, 5) {
            Some(v) => {
                if !bytes_eq(&v, b"erofs") {
                    crate::klog!("[erofs] selftest: hello partial mismatch");
                    ok = false;
                }
            }
            None => ok = false,
        }
        /* read big：全文 + 跨块窗口 */
        match read_at(sb, 7, 0, 5000) {
            Some(v) => {
                if !bytes_eq(&v, &big_pattern(5000)) {
                    crate::klog!("[erofs] selftest: big content mismatch");
                    ok = false;
                }
            }
            None => ok = false,
        }
        match read_at(sb, 7, 4000, 1000) {
            Some(v) => {
                if !bytes_eq(&v, &big_pattern(5000).get(4000..5000).unwrap_or(&[])) {
                    crate::klog!("[erofs] selftest: big cross-block window mismatch");
                    ok = false;
                }
            }
            None => ok = false,
        }
        /* 符号链接 */
        let lname = b"link\0";
        let mut lino = 0u64;
        let mut ltyp = 0u32;
        if (OPS.lookup)(sb, root, lname.as_ptr(), &mut lino, &mut ltyp) != 0
            || lino != 8
            || ltyp != NODE_SYMLINK
        {
            crate::klog!("[erofs] selftest: lookup link mismatch");
            ok = false;
        }
        match read_at(sb, 8, 0, 11) {
            Some(v) => {
                if !bytes_eq(&v, b"/sub/target") {
                    crate::klog!("[erofs] selftest: symlink target mismatch");
                    ok = false;
                }
            }
            None => ok = false,
        }
        /* extended inode（sub）：uid/gid/mtime/size/32 位字段全查一遍 */
        let sname = b"sub\0";
        let mut sino = 0u64;
        let mut styp = 0u32;
        if (OPS.lookup)(sb, root, sname.as_ptr(), &mut sino, &mut styp) != 0
            || sino != 12
            || styp != NODE_DIR
        {
            crate::klog!("[erofs] selftest: lookup sub mismatch");
            ok = false;
        }
        let mut sa: Attr = core::mem::zeroed();
        if (OPS.getattr)(sb, 12, &mut sa) != 0
            || sa.typ != NODE_DIR
            || sa.uid != 1000
            || sa.gid != 1000
            || sa.size != 40
            || sa.mtime_sec != 1_600_000_000
            || sa.mtime_nsec != 987_654_321
            || sa.nlink != 2
        {
            crate::klog!(
                "[erofs] selftest: sub attr mismatch (uid {} gid {} size {} mtime {}.{} nlink {})",
                sa.uid,
                sa.gid,
                sa.size,
                sa.mtime_sec,
                sa.mtime_nsec,
                sa.nlink
            );
            ok = false;
        }
        /* 子目录里的 f（compact + NLINK_1 位） */
        let fname = b"f\0";
        let mut fino = 0u64;
        let mut ftyp = 0u32;
        if (OPS.lookup)(sb, 12, fname.as_ptr(), &mut fino, &mut ftyp) != 0
            || fino != 14
            || ftyp != NODE_FILE
        {
            crate::klog!("[erofs] selftest: lookup sub/f mismatch");
            ok = false;
        }
        let mut fa: Attr = core::mem::zeroed();
        if (OPS.getattr)(sb, 14, &mut fa) != 0 || fa.nlink != 1 || fa.size != 4 {
            crate::klog!("[erofs] selftest: NLINK_1 inode attr mismatch");
            ok = false;
        }
        match read_at(sb, 14, 0, 4) {
            Some(v) => {
                if !bytes_eq(&v, b"abc\n") {
                    crate::klog!("[erofs] selftest: sub/f content mismatch");
                    ok = false;
                }
            }
            None => ok = false,
        }
        /* 多块目录（1 整块前缀 + 内联尾块）：300 个条目跨两块枚举 */
        let mname = b"many\0";
        let mut mino = 0u64;
        let mut mtyp = 0u32;
        if (OPS.lookup)(sb, root, mname.as_ptr(), &mut mino, &mut mtyp) != 0
            || mino != 16
            || mtyp != NODE_DIR
        {
            crate::klog!("[erofs] selftest: lookup many mismatch");
            ok = false;
        }
        let mut ma: Attr = core::mem::zeroed();
        if (OPS.getattr)(sb, 16, &mut ma) != 0 || ma.typ != NODE_DIR || ma.size != 4896 {
            crate::klog!(
                "[erofs] selftest: many attr mismatch (typ {} size {})",
                ma.typ,
                ma.size
            );
            ok = false;
        }
        let mut cnt = 0u64;
        let mut first: Vec<u8> = Vec::new();
        let mut last: Vec<u8> = Vec::new();
        let mut midx = 0u64;
        loop {
            let mut nm = [0u8; 64];
            let mut dino = 0u64;
            let mut mdt = 0u32;
            let r = (OPS.readdir)(sb, 16, midx, nm.as_mut_ptr(), &mut dino, &mut mdt);
            if r == 1 {
                break;
            }
            if r != 0 {
                crate::klog!("[erofs] selftest: many readdir idx {} -> {}", midx, r);
                ok = false;
                break;
            }
            let mut l = 0usize;
            while l < nm.len() && nm.get(l).copied().unwrap_or(0) != 0 {
                l += 1;
            }
            if let Some(s) = nm.get(..l) {
                if cnt == 0 {
                    first = Vec::from(s);
                }
                last = Vec::from(s);
            }
            if dino != 5 || mdt != NODE_FILE {
                crate::klog!(
                    "[erofs] selftest: many entry ino {} dt {} mismatch",
                    dino,
                    mdt
                );
                ok = false;
                break;
            }
            cnt += 1;
            midx += 1;
            if midx > 512 {
                crate::klog!("[erofs] selftest: many readdir did not terminate");
                ok = false;
                break;
            }
        }
        if cnt != 300 || !bytes_eq(&first, b"e000") || !bytes_eq(&last, b"e299") {
            crate::klog!(
                "[erofs] selftest: many enumeration wrong (count {} first {:?} last {:?})",
                cnt,
                first.len(),
                last.len()
            );
            ok = false;
        }
        /* 跨块 lookup：前缀块最后一项（e249）与内联尾块最后一项（e299） */
        let mut probes: [&[u8; 5]; 2] = [b"e249\0", b"e299\0"];
        let mut p = 0usize;
        while p < probes.len() {
            let nm: &[u8; 5] = match probes.get(p) {
                Some(v) => v,
                None => break,
            };
            let mut pino = 0u64;
            let mut ptyp = 0u32;
            if (OPS.lookup)(sb, 16, nm.as_ptr(), &mut pino, &mut ptyp) != 0
                || pino != 5
                || ptyp != NODE_FILE
            {
                crate::klog!("[erofs] selftest: multi-block lookup {} failed", p);
                ok = false;
            }
            p += 1;
        }
        /* chunk + EROFS_CHUNK_FORMAT_INDEXES（8 字节条目）：chunk0 全 'A'，chunk1 空洞 */
        let xname = b"cidx\0";
        let mut xino = 0u64;
        let mut xt = 0u32;
        let xr = (OPS.lookup)(sb, root, xname.as_ptr(), &mut xino, &mut xt);
        if xr != 0 || xino != 44 || xt != NODE_FILE {
            crate::klog!(
                "[erofs] selftest: lookup cidx mismatch (r {} ino {} typ {})",
                xr,
                xino,
                xt
            );
            /* 一次性转储根目录项：把「镜像构造」与「扫描器」的分歧点直接打出来。 */
            if let Some(dd) = data_of(sb) {
                if let Ok(rdir) = load_inode(dd, root) {
                    let _ = scan_dir(dd, &rdir, |en, nid, dt| {
                        let nm = core::str::from_utf8(en).unwrap_or("?");
                        crate::klog!("[erofs]   dirent '{}' nid {} dt {}", nm, nid, dt);
                        true
                    });
                }
            }
            ok = false;
        }
        match read_at(sb, 44, 0, 4) {
            Some(v) => {
                if !bytes_eq(&v, b"AAAA") {
                    crate::klog!("[erofs] selftest: cidx chunk0 not mapped to block 7");
                    ok = false;
                }
            }
            None => ok = false,
        }
        match read_at(sb, 44, 4096, 8) {
            Some(v) => {
                if v.iter().any(|b| *b != 0) {
                    crate::klog!("[erofs] selftest: cidx hole not zeroed");
                    ok = false;
                }
            }
            None => ok = false,
        }
        /* chunk 布局：chunk0 有数据、chunk1 空洞补 0、chunk2 有数据 */
        let mut ha: Attr = core::mem::zeroed();
        if (OPS.getattr)(sb, 10, &mut ha) != 0 || ha.size != 12288 {
            crate::klog!("[erofs] selftest: hole inode size mismatch");
            ok = false;
        }
        match read_at(sb, 10, 0, 4096) {
            Some(v) => {
                if !v.iter().all(|b| *b == b'A') {
                    crate::klog!("[erofs] selftest: chunk0 content mismatch");
                    ok = false;
                }
            }
            None => ok = false,
        }
        match read_at(sb, 10, 4096, 4096) {
            Some(v) => {
                if !v.iter().all(|b| *b == 0) {
                    crate::klog!("[erofs] selftest: chunk1 hole not zero-filled");
                    ok = false;
                }
            }
            None => ok = false,
        }
        match read_at(sb, 10, 8192, 4096) {
            Some(v) => {
                if !bytes_eq(&v, &chunk2_pattern(4096)) {
                    crate::klog!("[erofs] selftest: chunk2 content mismatch");
                    ok = false;
                }
            }
            None => ok = false,
        }
        /* 只读语义 */
        if (OPS.write)(sb, 5, b"x".as_ptr(), 0, 1) != EROFS as i64 {
            crate::klog!("[erofs] selftest: write not EROFS");
            ok = false;
        }
        if (OPS.create)(sb, root, cname.as_ptr(), 0o644u32, &mut ino) != EROFS {
            crate::klog!("[erofs] selftest: create not EROFS");
            ok = false;
        }
        if (OPS.unlink)(sb, root, cname.as_ptr()) != EROFS {
            crate::klog!("[erofs] selftest: unlink not EROFS");
            ok = false;
        }
        if (OPS.rename)(sb, root, cname.as_ptr(), root, cname.as_ptr(), 0) != EROFS {
            crate::klog!("[erofs] selftest: rename not EROFS");
            ok = false;
        }
        match OPS.link {
            Some(f) => {
                if f(sb, root, cname.as_ptr(), 5) != EROFS {
                    crate::klog!("[erofs] selftest: link not EROFS");
                    ok = false;
                }
            }
            None => {
                crate::klog!("[erofs] selftest: link callback missing");
                ok = false;
            }
        }
        /* 非目录上 readdir / 目录上 read 的错误码 */
        let mut nm = [0u8; 64];
        let mut dino = 0u64;
        let mut dt = 0u32;
        if (OPS.readdir)(sb, 5, 0, nm.as_mut_ptr(), &mut dino, &mut dt) != ENOTDIR {
            crate::klog!("[erofs] selftest: readdir on file not ENOTDIR");
            ok = false;
        }
        let mut one = [0u8; 1];
        if (OPS.read)(sb, root, one.as_mut_ptr(), 0, 1) != EISDIR as i64 {
            crate::klog!("[erofs] selftest: read on dir not EISDIR");
            ok = false;
        }
    }
    ok
}

/// EROFS 只读后端自测：自建内存镜像 → probe → build_sb → 直调 ops。
/// 返回 1 PASS / 0 FAIL / -1 SKIP（构造不出镜像或拿不到内存盘槽位）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_erofs_selftest() -> i32 {
    let img = match build_image() {
        Some(v) => v,
        None => {
            crate::klog!("[erofs] selftest: image build failed");
            return -1;
        }
    };
    let slot = unsafe { wenkernel_blk_testimage_register(img.as_ptr(), img.len() as u64) };
    if slot < 0 {
        crate::klog!("[erofs] selftest: testimage register failed ({})", slot);
        return -1;
    }
    let blk = slot as u32;
    let mut ok = true;
    if wenkernel_erofs_probe(blk) != 0 {
        crate::klog!("[erofs] selftest: probe failed");
        ok = false;
    }
    if ok && !check_ops(blk) {
        ok = false;
    }
    unsafe { wenkernel_blk_testimage_release(blk) };
    if ok {
        crate::klog!(
            "[erofs] selftest -> PASS (probe + build_sb + lookup/readdir/read/chunk-hole/EROFS)"
        );
        1
    } else {
        crate::klog!("[erofs] selftest -> FAIL");
        0
    }
}

