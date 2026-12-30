// SPDX-License-Identifier: GPL-3.0-or-later
//! F2FS 只读文件系统后端（单设备、4 KiB 块）。


use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::min;
use core::ffi::c_void;
use core::ptr;

use crate::fsabi::{
    Attr, InodeOps, Superblock, NODE_BLOCKDEV, NODE_CHARDEV, NODE_DIR, NODE_FILE, NODE_SOCKET,
    NODE_SYMLINK,
};

unsafe extern "C" {
    fn wenkernel_vfs_mount(path: *const u8, sb: *mut c_void) -> i32;
    fn wenkernel_vfs_umount(path: *const u8) -> i32;
    fn wenkernel_vfs_mkdir(path: *const u8) -> i32;
    fn wenkernel_blk_read(index: u32, offset: u64, buf: *mut u8, len: u64) -> i64;
    fn wenkernel_blk_testimage_register(data: *const u8, len: u64) -> i32;
    fn wenkernel_blk_testimage_release(index: u32);
}

/* ---------------- 常量 ---------------- */

/// 磁盘上的 `struct f2fs_super_block` magic。
const F2FS_MAGIC: u32 = 0xF2F5_2010;
/// VFS 超级块 magic（仅本后端标识用，不参与分派）。
const F2FS_SB_MAGIC: u64 = 0xF2F5_20F5_0001;

const BLKSIZE: usize = 4096;
/// 超级块在块内的偏移（块 0 前 1024 字节是保留区）。
const SUPER_OFFSET: usize = 1024;
/// VFS 名字上限（含结尾 NUL）。
const VFS_NAME_MAX: usize = 256;

/// NAT：每块 455 项、每项紧凑 9 字节。
const NAT_ENTRY_PER_BLOCK: u32 = 455;
const NAT_ENTRY_SIZE: usize = 9;
/// checkpoint 块内版本位图的起始偏移（`sit_nat_version_bitmap[]`）。
const CP_BITMAP_OFFSET: usize = 192;

/// inode 磁盘内偏移。
const I_OFF_MODE: usize = 0;
const I_OFF_INLINE: usize = 3;
const I_OFF_UID: usize = 4;
const I_OFF_GID: usize = 8;
const I_OFF_LINKS: usize = 12;
const I_OFF_SIZE: usize = 16;
const I_OFF_BLOCKS: usize = 24;
const I_OFF_ATIME: usize = 32;
const I_OFF_CTIME: usize = 40;
const I_OFF_MTIME: usize = 48;
const I_OFF_ATIME_NSEC: usize = 56;
const I_OFF_CTIME_NSEC: usize = 60;
const I_OFF_MTIME_NSEC: usize = 64;
const I_OFF_PINO: usize = 84;
/// 联合体起点：`i_addr[0]`（无 extra attr 时）或 `i_extra_isize`。
const I_OFF_ADDR: usize = 360;
/// `i_nid[5]`：4072 - 20。
const I_OFF_NID: usize = 4052;
/// inode 内直接/内联数据地址槽位数。
const DEF_ADDRS_PER_INODE: u32 = 923;
/// 节点块里 direct/indirect 表项数：(4096 - 24) / 4。
const NIDS_PER_BLOCK: u32 = 1018;
/// 内联 xattr 默认占用的 i_addr 槽位数。
const DEFAULT_INLINE_XATTR_ADDRS: u32 = 50;
/// 内联区尾部保留 1 个 slot。
const DEF_INLINE_RESERVED_SIZE: u32 = 1;

/// i_inline 位。
const INLINE_XATTR: u8 = 0x01;
const INLINE_DATA: u8 = 0x02;
const INLINE_DENTRY: u8 = 0x04;
const EXTRA_ATTR: u8 = 0x20;

/// 槽位/目录项布局。
const DIR_ENTRY_SIZE: usize = 11;
const DENTRY_SLOT_LEN: usize = 8;
const NR_DENTRY_IN_BLOCK: usize = 214;
const SIZE_OF_DENTRY_BITMAP: usize = 27;
/// `dentry[214]` 在块内的偏移（bitmap 27 + reserved 3）。
const DENTRY_BLOCK_DENTRIES_OFF: usize = 30;
/// `filename[214][8]` 在块内的偏移（30 + 214 * 11）。
const DENTRY_BLOCK_FILENAME_OFF: usize = 2384;
/// 内联目录项的「每项 11 字节 + 名字 8 字节 + 1 bit」分母。
const INLINE_DENTRY_DENOM: usize = (DIR_ENTRY_SIZE + DENTRY_SLOT_LEN) * 8 + 1;
/// 内联区里每项的固定开销（11 字节 dentry + 8 字节名字桶）。
const INLINE_ENTRY_COST: usize = DIR_ENTRY_SIZE + DENTRY_SLOT_LEN;

/// `ckpt_flags`。
const CP_UMOUNT_FLAG: u32 = 0x0001;

/// feature 位。
const FEAT_ENCRYPT: u32 = 0x0001;
const FEAT_BLKZONED: u32 = 0x0002;
const FEAT_FLEXIBLE_INLINE_XATTR: u32 = 0x0040;
const FEAT_VERITY: u32 = 0x0400;
const FEAT_SB_CHKSUM: u32 = 0x0800;
const FEAT_CASEFOLD: u32 = 0x1000;
const FEAT_COMPRESSION: u32 = 0x2000;

/// 拒绝挂载的 feature 位（我们没实现，硬来只会读出垃圾）。
const FEAT_FATAL: u32 =
    FEAT_COMPRESSION | FEAT_CASEFOLD | FEAT_VERITY | FEAT_SB_CHKSUM | FEAT_BLKZONED;

const ENOENT: i32 = -2;
const EIO: i32 = -5;
const ENODEV: i32 = -19;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const EFBIG: i32 = -27;
const EROFS: i32 = -30;
const EOPNOTSUPP: i32 = -95;

/* ---------------- 小端读写 ---------------- */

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
fn wr16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
fn wr32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn wr64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

fn ceil_div(a: u64, b: u64) -> u64 {
    if b == 0 { 0 } else { (a + b - 1) / b }
}

/* ---------------- 后端私有数据 ---------------- */

/// 一次挂载的全部静态信息（由 `Box::leak` 住，生命周期跟超级块）。
struct FsData {
    /// 块设备下标。
    blk: u32,
    /// 每段块数。
    blocks_per_seg: u32,
    /// `log2(blocks_per_seg)`。
    log_blocks_per_seg: u32,
    /// 设备总块数（读越界保护）。
    block_count: u64,
    /// NAT 区起始块。
    nat_blkaddr: u32,
    /// 根 inode 号。
    root_ino: u32,
    /// feature 位（解析 inode 的内联布局要用 FLEXIBLE_INLINE_XATTR）。
    feature: u32,
    /// NAT 版本位图（决定 nid 落在段对里的第一份还是第二份镜像）。
    nat_bitmap: Vec<u8>,
}

/* ---------------- 块 IO ---------------- */

/// 读一个 4 KiB 块；成功返回 0，失败返回负 errno。
fn read_blk(d: &FsData, blk: u32, buf: &mut [u8]) -> i32 {
    if buf.len() < BLKSIZE {
        return EINVAL;
    }
    if blk as u64 >= d.block_count {
        return EINVAL;
    }
    let off = (blk as u64) * (BLKSIZE as u64);
    let n = unsafe { wenkernel_blk_read(d.blk, off, buf.as_mut_ptr(), BLKSIZE as u64) };
    if n == BLKSIZE as i64 {
        0
    } else if n < 0 {
        n as i32
    } else {
        EIO
    }
}

fn read_block_vec(d: &FsData, blk: u32) -> Result<Vec<u8>, i32> {
    let mut b = vec![0u8; BLKSIZE];
    let rc = read_blk(d, blk, &mut b);
    if rc < 0 { Err(rc) } else { Ok(b) }
}

/* ---------------- NAT ---------------- */

fn bit_set(bits: &[u8], idx: usize) -> bool {
    let byte = idx >> 3;
    if byte >= bits.len() {
        return false;
    }
    bits[byte] & (1u8 << (idx & 7)) != 0
}

/// 读某份 NAT 镜像里的表项；`ino` 校验不过或 `block_addr == 0` 视为无效。
fn nat_entry_at(d: &FsData, blk: u32, idx_in_block: usize, nid: u32) -> Option<u32> {
    let mut buf = [0u8; BLKSIZE];
    if read_blk(d, blk, &mut buf) < 0 {
        return None;
    }
    let off = idx_in_block * NAT_ENTRY_SIZE;
    let ino = rd32(&buf, off + 1);
    let blk_addr = rd32(&buf, off + 5);
    if blk_addr == 0 || ino != nid {
        return None;
    }
    Some(blk_addr)
}

/// `nid → 节点块地址`。先按 NAT 版本位图选镜像，校验不过再试另一份。
fn nat_lookup(d: &FsData, nid: u32) -> Result<u32, i32> {
    if nid == 0 {
        return Err(EINVAL);
    }
    let bps = d.blocks_per_seg;
    let block_off = nid / NAT_ENTRY_PER_BLOCK;
    let idx_in_block = (nid % NAT_ENTRY_PER_BLOCK) as usize;
    let seg_off = block_off >> d.log_blocks_per_seg;
    let pair_base = d.nat_blkaddr + (seg_off << d.log_blocks_per_seg << 1);
    let first = pair_base + (block_off & (bps - 1));
    let second = first + bps;
    let addr = if bit_set(&d.nat_bitmap, block_off as usize) {
        second
    } else {
        first
    };
    if let Some(v) = nat_entry_at(d, addr, idx_in_block, nid) {
        return Ok(v);
    }
    let alt = if addr == first { second } else { first };
    if let Some(v) = nat_entry_at(d, alt, idx_in_block, nid) {
        return Ok(v);
    }
    Err(ENOENT)
}

/* ---------------- inode ---------------- */

/// 解析后的 inode 关键字段（块内容另行保存）。
struct Inode {
    mode: u16,
    /// `i_inline`：内联标志位。
    inline_flags: u8,
    uid: u32,
    gid: u32,
    links: u32,
    size: u64,
    atime: u64,
    ctime: u64,
    mtime: u64,
    atime_nsec: u32,
    ctime_nsec: u32,
    mtime_nsec: u32,
    /// `i_extra_isize / 4`（EXTRA_ATTR 未开时为 0）。
    extra_words: u32,
    /// 内联 xattr 占用的 i_addr 槽位数。
    xattr_words: u32,
}

impl Inode {
    fn is_dir(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }
    /// `i_addr` 里第一个可用槽位的块内字节偏移。
    fn addr_base(&self) -> usize {
        I_OFF_ADDR + 4 * self.extra_words as usize
    }
    /// inode 内可直接寻址的数据块个数。
    fn addrs_per_inode(&self) -> u32 {
        DEF_ADDRS_PER_INODE
            .saturating_sub(self.extra_words)
            .saturating_sub(self.xattr_words)
    }
    /// 内联区字节数（数据或 dentry 共用同一算式）。
    fn max_inline_data(&self) -> u32 {
        4 * self
            .addrs_per_inode()
            .saturating_sub(DEF_INLINE_RESERVED_SIZE)
    }
    fn has_inline_data(&self) -> bool {
        self.inline_flags & INLINE_DATA != 0
    }
    fn has_inline_dentry(&self) -> bool {
        self.inline_flags & INLINE_DENTRY != 0
    }
}

fn parse_inode(d: &FsData, ino: u32, blk: &[u8]) -> Inode {
    let mut i = Inode {
        mode: rd16(blk, I_OFF_MODE),
        inline_flags: blk[I_OFF_INLINE],
        uid: rd32(blk, I_OFF_UID),
        gid: rd32(blk, I_OFF_GID),
        links: rd32(blk, I_OFF_LINKS),
        size: rd64(blk, I_OFF_SIZE),
        atime: rd64(blk, I_OFF_ATIME),
        ctime: rd64(blk, I_OFF_CTIME),
        mtime: rd64(blk, I_OFF_MTIME),
        atime_nsec: rd32(blk, I_OFF_ATIME_NSEC),
        ctime_nsec: rd32(blk, I_OFF_CTIME_NSEC),
        mtime_nsec: rd32(blk, I_OFF_MTIME_NSEC),
        extra_words: 0,
        xattr_words: 0,
    };
    // `__get_extra_isize`：EXTRA_ATTR 未置位时恒 0。
    if i.inline_flags & EXTRA_ATTR != 0 {
        i.extra_words = rd16(blk, I_OFF_ADDR) as u32 / 4;
    }
    // `get_inline_xattr_addrs`：FLEXIBLE_INLINE_XATTR 时取显式值，否则内联
    // xattr / 内联 dentry 固定按 50 个槽位算。
    i.xattr_words = if d.feature & FEAT_FLEXIBLE_INLINE_XATTR != 0 {
        rd16(blk, I_OFF_ADDR + 2) as u32
    } else if i.inline_flags & (INLINE_XATTR | INLINE_DENTRY) != 0 {
        DEFAULT_INLINE_XATTR_ADDRS
    } else {
        0
    };
    if i.addrs_per_inode() == 0 {
        // 病态值：至少保证能寻址 1 块，避免后续减法下溢。
        i.extra_words = 0;
        i.xattr_words = 0;
        crate::klog!("[f2fs] ino {}: 非法 extra/xattr 槽位数，已按 0 处理", ino);
    }
    i
}

fn load_inode(d: &FsData, ino: u32) -> Result<(Vec<u8>, Inode), i32> {
    let addr = nat_lookup(d, ino)?;
    let node = read_block_vec(d, addr)?;
    let ind = parse_inode(d, ino, &node);
    if ind.mode == 0 {
        // 已删除 / 空 inode。
        return Err(ENOENT);
    }
    Ok((node, ind))
}

/* ---------------- 数据块寻址 ---------------- */

fn node_block_of(d: &FsData, nid: u32) -> Result<Vec<u8>, i32> {
    let addr = nat_lookup(d, nid)?;
    read_block_vec(d, addr)
}

/// 逻辑块号 → 物理块地址；0 表示空洞。
fn data_addr(d: &FsData, node: &[u8], ind: &Inode, index: u64) -> Result<u32, i32> {
    let per_inode = ind.addrs_per_inode() as u64;
    if index < per_inode {
        let off = ind.addr_base() + 4 * index as usize;
        return Ok(rd32(node, off));
    }
    let mut left = index - per_inode;
    let direct_cap = NIDS_PER_BLOCK as u64; // 1018

    // i_nid[0], i_nid[1]：直接节点块（1018 个数据块地址）。
    let mut k = 0usize;
    while k < 2 {
        if left < direct_cap {
            let nid = rd32(node, I_OFF_NID + 4 * k);
            if nid == 0 {
                return Ok(0);
            }
            let nb = node_block_of(d, nid)?;
            return Ok(rd32(&nb, 4 * left as usize));
        }
        left -= direct_cap;
        k += 1;
    }

    // i_nid[2], i_nid[3]：间接（nid 表 → 直接节点块）。
    let indirect_cap = direct_cap * direct_cap;
    while k < 4 {
        if left < indirect_cap {
            let nid = rd32(node, I_OFF_NID + 4 * k);
            if nid == 0 {
                return Ok(0);
            }
            let tbl = node_block_of(d, nid)?;
            let nid2 = rd32(&tbl, 4 * (left / direct_cap) as usize);
            if nid2 == 0 {
                return Ok(0);
            }
            let nb = node_block_of(d, nid2)?;
            return Ok(rd32(&nb, 4 * (left % direct_cap) as usize));
        }
        left -= indirect_cap;
        k += 1;
    }

    // i_nid[4]：双间接（nid 表 → nid 表 → 直接节点块）。
    let dindirect_cap = indirect_cap * direct_cap;
    if left < dindirect_cap {
        let nid = rd32(node, I_OFF_NID + 4 * 4);
        if nid == 0 {
            return Ok(0);
        }
        let t1 = node_block_of(d, nid)?;
        let nid2 = rd32(&t1, 4 * (left / indirect_cap) as usize);
        if nid2 == 0 {
            return Ok(0);
        }
        let t2 = node_block_of(d, nid2)?;
        let rem = left % indirect_cap;
        let nid3 = rd32(&t2, 4 * (rem / direct_cap) as usize);
        if nid3 == 0 {
            return Ok(0);
        }
        let nb = node_block_of(d, nid3)?;
        return Ok(rd32(&nb, 4 * (rem % direct_cap) as usize));
    }
    // 超出 F2FS 最大文件偏移。
    Err(EFBIG)
}

/* ---------------- 目录项遍历 ---------------- */

fn is_dot_name(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

/// 遍历目录里的所有 dentry（含 `.`/`..`，由调用方过滤）。
/// 回调收到 `(名字字节, inode 号, f2fs 文件类型)`，返回 `false` 提前结束。
fn for_each_dentry(
    d: &FsData,
    ind: &Inode,
    node: &[u8],
    f: &mut dyn FnMut(&[u8], u32, u8) -> bool,
) -> Result<(), i32> {
    if ind.has_inline_dentry() {
        let base = ind.addr_base();
        let max_inline = ind.max_inline_data() as usize;
        if max_inline == 0 || base + max_inline > BLKSIZE {
            return Err(EINVAL);
        }
        let region = &node[base..base + max_inline];
        let n = max_inline * 8 / INLINE_DENTRY_DENOM;
        if n == 0 {
            return Ok(());
        }
        let bitmap_size = (n + 7) / 8;
        let used = INLINE_ENTRY_COST * n + bitmap_size;
        if used > region.len() {
            return Err(EINVAL);
        }
        // 布局：bitmap | reserved | dentry[n] | filename[n][8]
        let dent_off = bitmap_size + (region.len() - used);
        let name_off = dent_off + DIR_ENTRY_SIZE * n;
        let mut i = 0usize;
        while i < n {
            if !bit_set(&region[..bitmap_size], i) {
                i += 1;
                continue;
            }
            let off = dent_off + DIR_ENTRY_SIZE * i;
            let ino = rd32(region, off + 4);
            let len = rd16(region, off + 8) as usize;
            let ft = region[off + 10];
            let slots = if len == 0 {
                1
            } else {
                ceil_div(len as u64, DENTRY_SLOT_LEN as u64) as usize
            };
            let at = name_off + DENTRY_SLOT_LEN * i;
            if len > 0 && at + len <= region.len() && !f(&region[at..at + len], ino, ft) {
                return Ok(());
            }
            i += slots;
        }
        return Ok(());
    }

    let nblocks = ceil_div(ind.size, BLKSIZE as u64);
    let mut b = 0u64;
    while b < nblocks {
        let addr = data_addr(d, node, ind, b)?;
        b += 1;
        if addr == 0 {
            continue;
        }
        let blk = read_block_vec(d, addr)?;
        let mut i = 0usize;
        while i < NR_DENTRY_IN_BLOCK {
            if !bit_set(&blk[..SIZE_OF_DENTRY_BITMAP], i) {
                i += 1;
                continue;
            }
            let off = DENTRY_BLOCK_DENTRIES_OFF + DIR_ENTRY_SIZE * i;
            let ino = rd32(&blk, off + 4);
            let len = rd16(&blk, off + 8) as usize;
            let ft = blk[off + 10];
            let slots = if len == 0 {
                1
            } else {
                ceil_div(len as u64, DENTRY_SLOT_LEN as u64) as usize
            };
            let at = DENTRY_BLOCK_FILENAME_OFF + DENTRY_SLOT_LEN * i;
            if len > 0 && at + len <= BLKSIZE && !f(&blk[at..at + len], ino, ft) {
                return Ok(());
            }
            i += slots;
        }
    }
    Ok(())
}

/* ---------------- 类型映射 ---------------- */

fn node_type_of_mode(mode: u16) -> u32 {
    match mode & 0xF000 {
        0x4000 => NODE_DIR,
        0x2000 => NODE_CHARDEV,
        0x6000 => NODE_BLOCKDEV,
        0xA000 => NODE_SYMLINK,
        0xC000 => NODE_SOCKET,
        _ => NODE_FILE,
    }
}

/// F2FS `enum FILE_TYPE` → VFS 节点类型。
fn node_type_of_ft(ft: u8) -> u32 {
    match ft {
        2 => NODE_DIR,
        3 => NODE_CHARDEV,
        4 => NODE_BLOCKDEV,
        5 => NODE_FILE, // FIFO 按普通文件呈现
        6 => NODE_SOCKET,
        7 => NODE_SYMLINK,
        _ => NODE_FILE,
    }
}

/* ---------------- InodeOps ---------------- */

fn data_of(sb: *mut Superblock) -> Option<&'static FsData> {
    if sb.is_null() {
        return None;
    }
    let sb = unsafe { &*sb };
    if sb.magic != F2FS_SB_MAGIC || sb.fs_data.is_null() {
        return None;
    }
    Some(unsafe { &*(sb.fs_data as *const FsData) })
}

/// 读取以 NUL 结尾的名字，最多 `VFS_NAME_MAX - 1` 字节。
unsafe fn name_of(p: *const u8) -> &'static [u8] {
    if p.is_null() {
        return b"";
    }
    let mut n = 0usize;
    while n + 1 < VFS_NAME_MAX && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    unsafe { core::slice::from_raw_parts(p, n) }
}

unsafe extern "C" fn op_lookup(
    sb: *mut Superblock,
    dir_ino: u64,
    name: *const u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let Some(d) = data_of(sb) else {
        return EINVAL;
    };
    let Ok((node, ind)) = load_inode(d, dir_ino as u32) else {
        return ENOENT;
    };
    if !ind.is_dir() {
        return ENOTDIR;
    }
    let want = unsafe { name_of(name) };
    let mut hit: Option<(u32, u8)> = None;
    let rc = for_each_dentry(d, &ind, &node, &mut |n, e_ino, ft| {
        if n == want {
            hit = Some((e_ino, ft));
            false
        } else {
            true
        }
    });
    if let Err(e) = rc {
        return e;
    }
    match hit {
        Some((ino, ft)) => {
            if out_ino.is_null() || out_type.is_null() {
                return EINVAL;
            }
            unsafe {
                *out_ino = ino as u64;
                *out_type = node_type_of_ft(ft);
            }
            0
        }
        None => ENOENT,
    }
}

unsafe extern "C" fn op_getattr(sb: *mut Superblock, ino: u64, out: *mut Attr) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    let Some(d) = data_of(sb) else {
        return EINVAL;
    };
    let (_node, ind) = match load_inode(d, ino as u32) {
        Ok(v) => v,
        Err(e) => return e,
    };
    unsafe {
        ptr::write_bytes(out, 0, 1);
        let a = &mut *out;
        a.ino = ino;
        a.typ = node_type_of_mode(ind.mode);
        a.mode = ind.mode as u32;
        a.size = ind.size;
        a.nlink = ind.links as u64;
        a.uid = ind.uid;
        a.gid = ind.gid;
        a.rdev = 0;
        a.atime_sec = ind.atime as i64;
        a.atime_nsec = ind.atime_nsec as u64;
        a.mtime_sec = ind.mtime as i64;
        a.mtime_nsec = ind.mtime_nsec as u64;
        a.ctime_sec = ind.ctime as i64;
        a.ctime_nsec = ind.ctime_nsec as u64;
    }
    0
}

unsafe extern "C" fn op_read(sb: *mut Superblock, ino: u64, buf: *mut u8, off: u64, len: u64) -> i64 {
    if buf.is_null() {
        return EINVAL as i64;
    }
    let Some(d) = data_of(sb) else {
        return EINVAL as i64;
    };
    let (node, ind) = match load_inode(d, ino as u32) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    if ind.is_dir() {
        return EISDIR as i64;
    }
    if off >= ind.size {
        return 0;
    }
    let n = min(len, ind.size - off);

    // 内联数据：内容直接落在 inode 节点块的内联区里。
    let max_inline = ind.max_inline_data() as u64;
    if ind.has_inline_data() && ind.size <= max_inline {
        let at = ind.addr_base() + off as usize;
        let cnt = n as usize;
        if at + cnt > BLKSIZE {
            return EINVAL as i64;
        }
        unsafe { ptr::copy_nonoverlapping(node.as_ptr().add(at), buf, cnt) };
        return n as i64;
    }

    let mut done: u64 = 0;
    while done < n {
        let cur = off + done;
        let blk_idx = cur / BLKSIZE as u64;
        let in_blk = (cur % BLKSIZE as u64) as usize;
        let chunk = min((n - done) as usize, BLKSIZE - in_blk);
        let addr = match data_addr(d, &node, &ind, blk_idx) {
            Ok(a) => a,
            Err(e) => return if done > 0 { done as i64 } else { e as i64 },
        };
        if addr == 0 {
            // 空洞：零填充。
            unsafe { ptr::write_bytes(buf.add(done as usize), 0, chunk) };
        } else {
            match read_block_vec(d, addr) {
                Ok(b) => unsafe {
                    ptr::copy_nonoverlapping(b.as_ptr().add(in_blk), buf.add(done as usize), chunk)
                },
                Err(e) => return if done > 0 { done as i64 } else { e as i64 },
            }
        }
        done += chunk as u64;
    }
    done as i64
}

unsafe extern "C" fn op_write(
    _sb: *mut Superblock,
    _ino: u64,
    _buf: *const u8,
    _off: u64,
    _len: u64,
) -> i64 {
    EROFS as i64
}

unsafe extern "C" fn op_readdir(
    sb: *mut Superblock,
    ino: u64,
    index: u64,
    name_out: *mut u8,
    out_ino: *mut u64,
    out_type: *mut u32,
) -> i32 {
    let Some(d) = data_of(sb) else {
        return EINVAL;
    };
    let (node, ind) = match load_inode(d, ino as u32) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if !ind.is_dir() {
        return ENOTDIR;
    }
    if name_out.is_null() || out_ino.is_null() || out_type.is_null() {
        return EINVAL;
    }

    let mut nth: u64 = 0;
    let mut namebuf = [0u8; VFS_NAME_MAX];
    let mut name_len = 0usize;
    let mut hit_ino = 0u32;
    let mut hit_ft = 0u8;
    let mut found = false;
    let rc = for_each_dentry(d, &ind, &node, &mut |name, e_ino, ft| {
        if is_dot_name(name) {
            return true;
        }
        if nth == index {
            let l = min(name.len(), VFS_NAME_MAX - 1);
            namebuf[..l].copy_from_slice(&name[..l]);
            name_len = l;
            hit_ino = e_ino;
            hit_ft = ft;
            found = true;
            return false;
        }
        nth += 1;
        true
    });
    if let Err(e) = rc {
        return e;
    }
    if !found {
        return 1; // 迭代结束
    }
    unsafe {
        ptr::copy_nonoverlapping(namebuf.as_ptr(), name_out, name_len);
        *name_out.add(name_len) = 0;
        *out_ino = hit_ino as u64;
        *out_type = node_type_of_ft(hit_ft);
    }
    0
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
    link: None,
    rename: op_rename,
    setattr: None,
    getxattr: None,
    setxattr: None,
    listxattr: None,
    removexattr: None,
};

/* ---------------- 挂载 ---------------- */

fn make_sb(d: Box<FsData>) -> *mut Superblock {
    let root_ino = d.root_ino as u64;
    let data = Box::leak(d);
    Box::leak(Box::new(Superblock {
        magic: F2FS_SB_MAGIC,
        fs_data: data as *mut FsData as *mut c_void,
        ops: &OPS,
        root_ino,
    }))
}

/// 解析超级块（`buf` 是整块 4 KiB 内容，超级块在 `SUPER_OFFSET` 起）。
fn parse_sb(blk: u32, buf: &[u8]) -> Result<SbInfo, i32> {
    let sb = &buf[SUPER_OFFSET..];
    if rd32(sb, 0) != F2FS_MAGIC {
        return Err(ENODEV);
    }
    let log_blocksize = rd32(sb, 16);
    if log_blocksize != 12 {
        crate::klog!(
            "[f2fs] blk {}: log_blocksize={}，只支持 4 KiB 块，拒绝挂载",
            blk,
            log_blocksize
        );
        return Err(EOPNOTSUPP);
    }
    let log_sectorsize = rd32(sb, 8);
    if log_sectorsize != 9 {
        crate::klog!(
            "[f2fs] blk {}: log_sectorsize={}，只支持 512 B 扇区，拒绝挂载",
            blk,
            log_sectorsize
        );
        return Err(EOPNOTSUPP);
    }
    let log_blocks_per_seg = rd32(sb, 20);
    if !(1..=12).contains(&log_blocks_per_seg) {
        crate::klog!(
            "[f2fs] blk {}: log_blocks_per_seg={} 越界",
            blk,
            log_blocks_per_seg
        );
        return Err(EINVAL);
    }
    let feature = rd32(sb, 1668);
    if feature & FEAT_FATAL != 0 {
        crate::klog!(
            "[f2fs] blk {}: feature={:#x} 含未实现特性（压缩/大小写折叠/verity/校验和/分区设备），拒绝挂载",
            blk,
            feature
        );
        return Err(EOPNOTSUPP);
    }
    if feature & FEAT_ENCRYPT != 0 {
        crate::klog!(
            "[f2fs] blk {}: feature 含 ENCRYPT，加密 inode 将读出密文",
            blk
        );
    }
    let block_count = rd64(sb, 36);
    if block_count == 0 {
        crate::klog!("[f2fs] blk {}: block_count=0，超级块损坏", blk);
        return Err(EINVAL);
    }
    let segment0 = rd32(sb, 72);
    let cp_blkaddr = rd32(sb, 76);
    let nat_blkaddr = rd32(sb, 84);
    let main_blkaddr = rd32(sb, 92);
    let root_ino = rd32(sb, 96);
    if nat_blkaddr == 0 || cp_blkaddr == 0 || main_blkaddr == 0 {
        crate::klog!(
            "[f2fs] blk {}: 区块地址非法 (cp {} nat {} main {})",
            blk,
            cp_blkaddr,
            nat_blkaddr,
            main_blkaddr
        );
        return Err(EINVAL);
    }
    if main_blkaddr < segment0 || nat_blkaddr >= block_count as u32 {
        crate::klog!(
            "[f2fs] blk {}: 区域布局非法 (segment0 {} nat {} main {} block_count {})",
            blk,
            segment0,
            nat_blkaddr,
            main_blkaddr,
            block_count
        );
        return Err(EINVAL);
    }
    if root_ino == 0 || root_ino > 1024 {
        crate::klog!("[f2fs] blk {}: root_ino={} 非法", blk, root_ino);
        return Err(EINVAL);
    }
    let cp_payload = rd32(sb, 1152);
    Ok(SbInfo {
        cp_blkaddr,
        nat_blkaddr,
        root_ino,
        feature,
        block_count,
        blocks_per_seg: 1u32 << log_blocks_per_seg,
        log_blocks_per_seg,
        cp_payload,
    })
}

struct SbInfo {
    cp_blkaddr: u32,
    nat_blkaddr: u32,
    root_ino: u32,
    feature: u32,
    block_count: u64,
    blocks_per_seg: u32,
    log_blocks_per_seg: u32,
    cp_payload: u32,
}

struct CkptInfo {
    ver: u64,
    flags: u32,
    nat_bitmap: Vec<u8>,
}

/// 读一份 checkpoint，只接受自洽的那份（没有 magic 字段，只能靠数值判断）。
fn read_ckpt(blk: u32, cp_blk: u32, cp_payload: u32) -> Option<CkptInfo> {
    let mut buf = [0u8; BLKSIZE];
    let off = (cp_blk as u64) * BLKSIZE as u64;
    let n = unsafe { wenkernel_blk_read(blk, off, buf.as_mut_ptr(), BLKSIZE as u64) };
    if n != BLKSIZE as i64 {
        return None;
    }
    let ver = rd64(&buf, 0);
    if ver == 0 {
        return None;
    }
    let flags = rd32(&buf, 132);
    let sit_bytes = rd32(&buf, 156) as usize;
    let nat_bytes = rd32(&buf, 160) as usize;
    // 版本位图必须落在 checkpoint 块内的校验和之前（checksum_offset 为 0 表示
    // 这卷没写校验和，位图可以一直用到块尾）。
    let ck_raw = rd32(&buf, 164) as usize;
    let ck_sum_off = if ck_raw == 0 || ck_raw > BLKSIZE - 4 {
        BLKSIZE - 4
    } else {
        ck_raw
    };
    if CP_BITMAP_OFFSET + sit_bytes + nat_bytes > ck_sum_off {
        if cp_payload == 0 {
            crate::klog!(
                "[f2fs] ckpt@{}: 版本位图越界 (sit {} nat {})，忽略该份",
                cp_blk,
                sit_bytes,
                nat_bytes
            );
            return None;
        }
        // 有 payload 时位图会溢出到 payload 块里；本后端不追，退化为「位图不可用」。
        crate::klog!(
            "[f2fs] ckpt@{}: 版本位图跨到 cp_payload，按位图不可用处理",
            cp_blk
        );
        return Some(CkptInfo {
            ver,
            flags,
            nat_bitmap: Vec::new(),
        });
    }
    let start = CP_BITMAP_OFFSET + sit_bytes;
    let nat_bitmap = buf[start..start + nat_bytes].to_vec();
    Some(CkptInfo {
        ver,
        flags,
        nat_bitmap,
    })
}

/// 探测并解析 F2FS 卷；失败返回负 errno。
fn probe(blk: u32) -> Result<Box<FsData>, i32> {
    let mut buf = [0u8; BLKSIZE];
    let n = unsafe { wenkernel_blk_read(blk, 0, buf.as_mut_ptr(), BLKSIZE as u64) };
    if n != BLKSIZE as i64 {
        crate::klog!("[f2fs] probe: 读超级块所在块失败 (blk {}, rc {})", blk, n);
        return Err(EIO);
    }
    let info = match parse_sb(blk, &buf) {
        Ok(v) => v,
        // 首份超级块 magic 不对时，退到块 1 的备份再试一次。
        Err(ENODEV) => {
            let mut b1 = [0u8; BLKSIZE];
            let n1 =
                unsafe { wenkernel_blk_read(blk, BLKSIZE as u64, b1.as_mut_ptr(), BLKSIZE as u64) };
            let v = if n1 == BLKSIZE as i64 {
                parse_sb(blk, &b1)
            } else {
                Err(ENODEV)
            };
            match v {
                Ok(v) => {
                    crate::klog!("[f2fs] blk {}: 首份超级块不可用，使用块 1 备份", blk);
                    v
                }
                Err(_) => return Err(ENODEV),
            }
        }
        Err(e) => return Err(e),
    };

    // 两份 checkpoint 取 checkpoint_ver 较大的一份。
    let pack2 = info.cp_blkaddr + info.blocks_per_seg;
    let c1 = read_ckpt(blk, info.cp_blkaddr, info.cp_payload);
    let c2 = read_ckpt(blk, pack2, info.cp_payload);
    let ckpt = match (c1, c2) {
        (Some(a), Some(b)) => {
            if a.ver >= b.ver {
                a
            } else {
                b
            }
        }
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => {
            crate::klog!("[f2fs] blk {}: 两份 checkpoint 都不可用", blk);
            return Err(EINVAL);
        }
    };
    if ckpt.flags & CP_UMOUNT_FLAG == 0 {
        crate::klog!(
            "[f2fs] blk {}: 未干净卸载 (ckpt_flags {:#x})，只读浏览可能看到旧数据",
            blk,
            ckpt.flags
        );
    }

    let d = Box::new(FsData {
        blk,
        blocks_per_seg: info.blocks_per_seg,
        log_blocks_per_seg: info.log_blocks_per_seg,
        block_count: info.block_count,
        nat_blkaddr: info.nat_blkaddr,
        root_ino: info.root_ino,
        feature: info.feature,
        nat_bitmap: ckpt.nat_bitmap,
    });
    // 抽查根 inode：挂得上但读不到根，说明 NAT 布局或版本位图选错了。
    match load_inode(&d, d.root_ino) {
        Ok((_, ind)) => {
            if !ind.is_dir() {
                crate::klog!(
                    "[f2fs] blk {}: 根 inode {} 不是目录 (mode {:#06x})",
                    blk,
                    d.root_ino,
                    ind.mode
                );
                return Err(EINVAL);
            }
        }
        Err(e) => {
            crate::klog!("[f2fs] blk {}: 读根 inode {} 失败 ({})", blk, d.root_ino, e);
            return Err(e);
        }
    }
    Ok(d)
}

/* ---------------- 导出符号 ---------------- */

#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_f2fs_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut c_void {
    if !out_err.is_null() {
        unsafe { *out_err = 0 };
    }
    if rw != 0 {
        if !out_err.is_null() {
            unsafe { *out_err = EROFS };
        }
        crate::klog!("[f2fs] build_sb: 只读后端，拒绝 rw 挂载");
        return ptr::null_mut();
    }
    match probe(blk) {
        Ok(d) => make_sb(d) as *mut c_void,
        Err(e) => {
            if !out_err.is_null() {
                unsafe { *out_err = e };
            }
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_f2fs_mount_at(blk: u32, path: *const u8) -> i32 {
    if path.is_null() {
        return EINVAL;
    }
    match probe(blk) {
        Ok(d) => unsafe { wenkernel_vfs_mount(path, make_sb(d) as *mut c_void) },
        Err(e) => e,
    }
}

/// 1 = 是 F2FS；负数 = 不是 / 不可用（errno）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_f2fs_probe(blk: u32) -> i32 {
    match probe(blk) {
        Ok(_) => 1,
        Err(e) => e,
    }
}

/* ---------------- 自测：内存里构造最小 F2FS 镜像 ---------------- */

/// 测试镜像布局（1 MiB = 256 个 4 KiB 块，正好等于 `wenkernel_blk_testimage` 的池容量）：
///
/// ```text
/// blk 0/1      超级块（偏移 0x400，两份）
/// blk 16..47   checkpoint 包 1（16）/ 包 2（32），每段 16 块
/// blk 48..79   SIT（只占布局，读路径不查）
/// blk 80..111  NAT（nid 1..5 全在第 0 块）
/// blk 112..143 SSA（未使用）
/// blk 144..255 main：144 根 inode / 145 hello inode / 146 blk inode /
///                    147 普通数据块 / 148 根目录 dentry 块
/// ```
const IMG_BLKS: usize = 256;
const T_SEG0: u32 = 16;
const T_CP: u32 = 16;
const T_SIT: u32 = 48;
const T_NAT: u32 = 80;
const T_SSA: u32 = 112;
const T_MAIN: u32 = 144;
const T_LOG_BPS: u32 = 4;
const T_BPS: u32 = 1 << T_LOG_BPS;

const T_ROOT_INO: u32 = 3;
const T_FILE_INO: u32 = 4;
const T_BLKDATA_INO: u32 = 5;
const T_SUBDIR_INO: u32 = 6;
const T_INNER_INO: u32 = 7;
const T_LONG_INO: u32 = 8;
const T_ROOT_BLK: u32 = 144;
const T_FILE_BLK: u32 = 145;
const T_BLKDATA_BLK: u32 = 146;
const T_DATA_BLK: u32 = 147;
const T_DIR_BLK: u32 = 148;
const T_SUBDIR_BLK: u32 = 149;
const T_INNER_BLK: u32 = 150;
const T_LONG_BLK: u32 = 151;
const T_FILE_DATA: &[u8] = b"f2fs ok\n";
const T_BLKDATA: &[u8] = b"block data\n";
const T_INNER_DATA: &[u8] = b"sub ok\n";
const T_LONG_DATA: &[u8] = b"long\n";
/// 12 字节名字，必须占用两个 dentry slot（跨桶名字）。
const T_LONG_NAME: &[u8] = b"longname12ab";

fn blk_base(blk: u32) -> usize {
    blk as usize * BLKSIZE
}

/// 写 node footer（nid / ino / flag / cp_ver）。
fn put_node_footer(img: &mut [u8], blk: u32, nid: u32, ino: u32) {
    let b = blk_base(blk);
    wr32(img, b + BLKSIZE - 24, nid);
    wr32(img, b + BLKSIZE - 20, ino);
    wr32(img, b + BLKSIZE - 16, 0); // flag
    wr64(img, b + BLKSIZE - 12, 2); // cp_ver
}

/// 写一条 dentry：`dent_base` 是 `dentry[0]` 的地址，`name_base` 是
/// `filename[0][0]` 的地址，`slot` 是槽号。
fn put_dentry(
    img: &mut [u8],
    dent_base: usize,
    name_base: usize,
    slot: usize,
    name: &[u8],
    ino: u32,
    ft: u8,
) {
    let off = dent_base + DIR_ENTRY_SIZE * slot;
    wr32(img, off, 0); // hash_code
    wr32(img, off + 4, ino);
    wr16(img, off + 8, name.len() as u16);
    img[off + 10] = ft;
    let at = name_base + DENTRY_SLOT_LEN * slot;
    img[at..at + name.len()].copy_from_slice(name);
}

fn build_test_image() -> Vec<u8> {
    let mut img = vec![0u8; IMG_BLKS * BLKSIZE];

    // ---- 超级块：块 0 与块 1 各一份，都在块内偏移 0x400 ----
    for blk in [0u32, 1u32] {
        let b = blk_base(blk) + SUPER_OFFSET;
        wr32(&mut img, b, F2FS_MAGIC);
        wr16(&mut img, b + 4, 1); // major_ver
        wr16(&mut img, b + 6, 15); // minor_ver
        wr32(&mut img, b + 8, 9); // log_sectorsize
        wr32(&mut img, b + 12, 3); // log_sectors_per_block
        wr32(&mut img, b + 16, 12); // log_blocksize
        wr32(&mut img, b + 20, T_LOG_BPS);
        wr32(&mut img, b + 24, 1); // segs_per_sec
        wr32(&mut img, b + 28, 1); // secs_per_zone
        wr32(&mut img, b + 32, 0); // checksum_offset
        wr64(&mut img, b + 36, IMG_BLKS as u64); // block_count
        wr32(&mut img, b + 44, 16); // section_count
        wr32(&mut img, b + 48, 15); // segment_count
        wr32(&mut img, b + 52, 2); // segment_count_ckpt
        wr32(&mut img, b + 56, 2); // segment_count_sit
        wr32(&mut img, b + 60, 2); // segment_count_nat
        wr32(&mut img, b + 64, 2); // segment_count_ssa
        wr32(&mut img, b + 68, 7); // segment_count_main
        wr32(&mut img, b + 72, T_SEG0);
        wr32(&mut img, b + 76, T_CP);
        wr32(&mut img, b + 80, T_SIT);
        wr32(&mut img, b + 84, T_NAT);
        wr32(&mut img, b + 88, T_SSA);
        wr32(&mut img, b + 92, T_MAIN);
        wr32(&mut img, b + 96, T_ROOT_INO);
        wr32(&mut img, b + 100, 1); // node_ino
        wr32(&mut img, b + 104, 2); // meta_ino
        wr32(&mut img, b + 1152, 0); // cp_payload
        wr32(&mut img, b + 1668, 0); // feature
    }

    // ---- checkpoint：包 1 版本 2（会被选中），包 2 版本 1 ----
    for (pack_blk, ver) in [(T_CP, 2u64), (T_CP + T_BPS, 1u64)] {
        let b = blk_base(pack_blk);
        wr64(&mut img, b, ver);
        wr64(&mut img, b + 8, 12); // user_block_count
        wr64(&mut img, b + 16, 5); // valid_block_count
        wr32(&mut img, b + 132, CP_UMOUNT_FLAG);
        wr32(&mut img, b + 136, 8); // cp_pack_total_block_count
        wr32(&mut img, b + 144, 3); // valid_node_count
        wr32(&mut img, b + 148, 3); // valid_inode_count
        wr32(&mut img, b + 152, 6); // next_free_nid
        wr32(&mut img, b + 156, 2); // sit_ver_bitmap_bytesize
        wr32(&mut img, b + 160, 2); // nat_ver_bitmap_bytesize
        wr32(&mut img, b + 164, 4092); // checksum_offset
        // 版本位图全 0：所有 nid 都落在段对里的第一份镜像。
    }

    // ---- NAT 块：nid 1..8 ----
    let nat = blk_base(T_NAT);
    for (nid, node_blk) in [
        (1u32, 1u32),
        (2u32, 1u32),
        (T_ROOT_INO, T_ROOT_BLK),
        (T_FILE_INO, T_FILE_BLK),
        (T_BLKDATA_INO, T_BLKDATA_BLK),
        (T_SUBDIR_INO, T_SUBDIR_BLK),
        (T_INNER_INO, T_INNER_BLK),
        (T_LONG_INO, T_LONG_BLK),
    ] {
        let off = nat + (nid as usize) * NAT_ENTRY_SIZE;
        img[off] = 0; // version
        wr32(&mut img, off + 1, nid); // ino
        wr32(&mut img, off + 5, node_blk); // block_addr
    }

    // ---- 根 inode：非内联目录，数据块是 dentry 块 ----
    let b = blk_base(T_ROOT_BLK);
    wr16(&mut img, b, 0x41ED); // dir 0755
    img[b + I_OFF_INLINE] = 0;
    wr32(&mut img, b + I_OFF_LINKS, 2);
    wr64(&mut img, b + I_OFF_SIZE, BLKSIZE as u64);
    wr64(&mut img, b + I_OFF_BLOCKS, 1);
    wr64(&mut img, b + I_OFF_ATIME, 1_700_000_000);
    wr64(&mut img, b + I_OFF_CTIME, 1_700_000_000);
    wr64(&mut img, b + I_OFF_MTIME, 1_700_000_000);
    wr32(&mut img, b + I_OFF_PINO, T_ROOT_INO);
    wr32(&mut img, b + I_OFF_ADDR, T_DIR_BLK); // i_addr[0]
    put_node_footer(&mut img, T_ROOT_BLK, T_ROOT_INO, T_ROOT_INO);

    // ---- hello：内联数据 ----
    let b = blk_base(T_FILE_BLK);
    wr16(&mut img, b, 0x81A4); // reg 0644
    img[b + I_OFF_INLINE] = INLINE_DATA;
    wr32(&mut img, b + I_OFF_LINKS, 1);
    wr64(&mut img, b + I_OFF_SIZE, T_FILE_DATA.len() as u64);
    wr64(&mut img, b + I_OFF_ATIME, 1_700_000_100);
    wr64(&mut img, b + I_OFF_CTIME, 1_700_000_100);
    wr64(&mut img, b + I_OFF_MTIME, 1_700_000_100);
    wr32(&mut img, b + I_OFF_PINO, T_ROOT_INO);
    let at = b + I_OFF_ADDR;
    img[at..at + T_FILE_DATA.len()].copy_from_slice(T_FILE_DATA);
    put_node_footer(&mut img, T_FILE_BLK, T_FILE_INO, T_FILE_INO);

    // ---- blk：普通数据块（走 i_addr 直接映射）----
    let b = blk_base(T_BLKDATA_BLK);
    wr16(&mut img, b, 0x81A4);
    img[b + I_OFF_INLINE] = 0;
    wr32(&mut img, b + I_OFF_LINKS, 1);
    wr64(&mut img, b + I_OFF_SIZE, T_BLKDATA.len() as u64);
    wr64(&mut img, b + I_OFF_BLOCKS, 1);
    wr32(&mut img, b + I_OFF_PINO, T_ROOT_INO);
    wr32(&mut img, b + I_OFF_ADDR, T_DATA_BLK);
    put_node_footer(&mut img, T_BLKDATA_BLK, T_BLKDATA_INO, T_BLKDATA_INO);

    // ---- 数据块 ----
    let b = blk_base(T_DATA_BLK);
    img[b..b + T_BLKDATA.len()].copy_from_slice(T_BLKDATA);

    // ---- 根目录 dentry 块：`.` `..` `hello` `blk` `sub` `longname12ab` ----
    let b = blk_base(T_DIR_BLK);
    img[b] = 0x7F; // bitmap 位 0..6（longname12ab 占 slot 5、6 两槽）
    let ents: [(&[u8], u32, u8); 6] = [
        (b".", T_ROOT_INO, 2),
        (b"..", T_ROOT_INO, 2),
        (b"hello", T_FILE_INO, 1),
        (b"blk", T_BLKDATA_INO, 1),
        (b"sub", T_SUBDIR_INO, 2),
        (T_LONG_NAME, T_LONG_INO, 1),
    ];
    let dent_base = b + DENTRY_BLOCK_DENTRIES_OFF;
    let name_base = b + DENTRY_BLOCK_FILENAME_OFF;
    let mut i = 0usize;
    while i < ents.len() {
        let (name, ino, ft) = ents[i];
        put_dentry(&mut img, dent_base, name_base, i, name, ino, ft);
        i += 1;
    }

    // ---- sub：内联 dentry 目录（校验内联目录区的偏移计算）----
    let b = blk_base(T_SUBDIR_BLK);
    wr16(&mut img, b, 0x41ED); // dir 0755
    img[b + I_OFF_INLINE] = INLINE_DENTRY;
    wr32(&mut img, b + I_OFF_LINKS, 2);
    wr32(&mut img, b + I_OFF_PINO, T_ROOT_INO);
    wr64(&mut img, b + I_OFF_BLOCKS, 1);
    // 内联区布局：bitmap(bm) | reserved | dentry[n] | filename[n][8]
    let inline_max = (4 * (DEF_ADDRS_PER_INODE - DEFAULT_INLINE_XATTR_ADDRS
        - DEF_INLINE_RESERVED_SIZE)) as usize;
    let n_inline = inline_max * 8 / INLINE_DENTRY_DENOM;
    let bm_bytes = (n_inline + 7) / 8;
    let used = INLINE_ENTRY_COST * n_inline + bm_bytes;
    let id_base = b + I_OFF_ADDR;
    let id_dent = id_base + bm_bytes + (inline_max - used);
    let id_name = id_dent + DIR_ENTRY_SIZE * n_inline;
    img[id_base] = 0x07; // bitmap 位 0..2
    let sub_ents: [(&[u8], u32, u8); 3] = [
        (b".", T_SUBDIR_INO, 2),
        (b"..", T_ROOT_INO, 2),
        (b"inner", T_INNER_INO, 1),
    ];
    let mut i = 0usize;
    while i < sub_ents.len() {
        let (name, ino, ft) = sub_ents[i];
        put_dentry(&mut img, id_dent, id_name, i, name, ino, ft);
        i += 1;
    }
    wr64(&mut img, b + I_OFF_SIZE, inline_max as u64);
    put_node_footer(&mut img, T_SUBDIR_BLK, T_SUBDIR_INO, T_SUBDIR_INO);

    // ---- inner：内联数据文件（父目录是内联 dentry 的 sub）----
    let b = blk_base(T_INNER_BLK);
    wr16(&mut img, b, 0x81A4);
    img[b + I_OFF_INLINE] = INLINE_DATA;
    wr32(&mut img, b + I_OFF_LINKS, 1);
    wr64(&mut img, b + I_OFF_SIZE, T_INNER_DATA.len() as u64);
    wr32(&mut img, b + I_OFF_PINO, T_SUBDIR_INO);
    let at = b + I_OFF_ADDR;
    img[at..at + T_INNER_DATA.len()].copy_from_slice(T_INNER_DATA);
    put_node_footer(&mut img, T_INNER_BLK, T_INNER_INO, T_INNER_INO);

    // ---- longname12ab：内联数据文件（占用两个 dentry slot）----
    let b = blk_base(T_LONG_BLK);
    wr16(&mut img, b, 0x81A4);
    img[b + I_OFF_INLINE] = INLINE_DATA;
    wr32(&mut img, b + I_OFF_LINKS, 1);
    wr64(&mut img, b + I_OFF_SIZE, T_LONG_DATA.len() as u64);
    wr32(&mut img, b + I_OFF_PINO, T_ROOT_INO);
    let at = b + I_OFF_ADDR;
    img[at..at + T_LONG_DATA.len()].copy_from_slice(T_LONG_DATA);
    put_node_footer(&mut img, T_LONG_BLK, T_LONG_INO, T_LONG_INO);

    img
}

fn selftest_fail(reason: &str) -> i32 {
    crate::klog!("[f2fs] selftest: {}", reason);
    0
}

fn run_selftest(blk: u32) -> i32 {
    let path = b"/f2fs_t\0";
    let mut err: i32 = 0;
    let sb = wenkernel_f2fs_build_sb(blk, 0, &mut err as *mut i32) as *mut Superblock;
    if sb.is_null() {
        crate::klog!("[f2fs] selftest: build_sb 失败 ({})", err);
        return 0;
    }
    let rc = {
        /* 挂载点先建出来，已存在（-EEXIST）忽略。 */
        unsafe {
            wenkernel_vfs_mkdir(b"/f2fs_t\0".as_ptr());
        }
        wenkernel_f2fs_mount_at(blk, path.as_ptr())
    };
    if rc != 0 {
        return selftest_fail("mount_at /f2fs_t 失败");
    }

    let mut bad: Option<&'static str> = None;
    let root = T_ROOT_INO as u64;

    // lookup hello
    let mut ino: u64 = 0;
    let mut typ: u32 = 0;
    let r = unsafe { op_lookup(sb, root, b"hello\0".as_ptr(), &mut ino, &mut typ) };
    if r != 0 || ino != T_FILE_INO as u64 || typ != NODE_FILE {
        bad = Some("lookup hello");
    }

    // getattr hello
    if bad.is_none() {
        let mut attr: Attr = unsafe { core::mem::zeroed() };
        let r = unsafe { op_getattr(sb, ino, &mut attr) };
        if r != 0 || attr.size != T_FILE_DATA.len() as u64 || attr.typ != NODE_FILE {
            bad = Some("getattr hello");
        }
    }

    // 读内联数据
    if bad.is_none() {
        let mut buf = [0u8; 16];
        let n = unsafe { op_read(sb, ino, buf.as_mut_ptr(), 0, T_FILE_DATA.len() as u64) };
        if n != T_FILE_DATA.len() as i64 || &buf[..T_FILE_DATA.len()] != T_FILE_DATA {
            bad = Some("read hello（内联数据）");
        }
    }

    // 读普通数据块路径
    if bad.is_none() {
        let mut bino: u64 = 0;
        let mut btyp: u32 = 0;
        let r = unsafe { op_lookup(sb, root, b"blk\0".as_ptr(), &mut bino, &mut btyp) };
        if r != 0 || bino != T_BLKDATA_INO as u64 {
            bad = Some("lookup blk");
        } else {
            let mut buf = [0u8; 16];
            let n = unsafe { op_read(sb, bino, buf.as_mut_ptr(), 0, T_BLKDATA.len() as u64) };
            if n != T_BLKDATA.len() as i64 || &buf[..T_BLKDATA.len()] != T_BLKDATA {
                bad = Some("read blk（i_addr 直接映射）");
            }
        }
    }

    // readdir 应返回 hello/blk/sub/longname12ab，且不含 . / ..
    if bad.is_none() {
        let mut seen_hello = false;
        let mut seen_blk = false;
        let mut seen_sub = false;
        let mut seen_long = false;
        let mut nth = 0u64;
        loop {
            let mut name = [0u8; VFS_NAME_MAX];
            let mut out_ino: u64 = 0;
            let mut out_type: u32 = 0;
            let r = unsafe {
                op_readdir(sb, root, nth, name.as_mut_ptr(), &mut out_ino, &mut out_type)
            };
            if r == 1 {
                break;
            }
            if r != 0 {
                bad = Some("readdir 返回错误");
                break;
            }
            let len = match name.iter().position(|&c| c == 0) {
                Some(l) => l,
                None => VFS_NAME_MAX,
            };
            match &name[..len] {
                b"hello" => seen_hello = true,
                b"blk" => seen_blk = true,
                b"sub" => seen_sub = true,
                b"longname12ab" => seen_long = true,
                _ => {
                    bad = Some("readdir 出现意外的名字");
                    break;
                }
            }
            nth += 1;
            if nth > 8 {
                bad = Some("readdir 不收敛");
                break;
            }
        }
        if bad.is_none() && (!seen_hello || !seen_blk || !seen_sub || !seen_long) {
            bad = Some("readdir 缺少 hello/blk/sub/longname12ab");
        }
    }

    // 内联 dentry 目录：sub 里的 readdir 只应给出 inner
    if bad.is_none() {
        let mut sino: u64 = 0;
        let mut styp: u32 = 0;
        let r = unsafe { op_lookup(sb, root, b"sub\0".as_ptr(), &mut sino, &mut styp) };
        if r != 0 || sino != T_SUBDIR_INO as u64 || styp != NODE_DIR {
            bad = Some("lookup sub");
        } else {
            let mut name = [0u8; VFS_NAME_MAX];
            let mut iino: u64 = 0;
            let mut ityp: u32 = 0;
            let r = unsafe {
                op_readdir(sb, sino, 0, name.as_mut_ptr(), &mut iino, &mut ityp)
            };
            let len = name.iter().position(|&c| c == 0).unwrap_or(VFS_NAME_MAX);
            if r != 0 || &name[..len] != b"inner" || iino != T_INNER_INO as u64 {
                bad = Some("readdir sub（内联 dentry）");
            } else {
                let r = unsafe {
                    op_readdir(sb, sino, 1, name.as_mut_ptr(), &mut iino, &mut ityp)
                };
                if r != 1 {
                    bad = Some("readdir sub 未收敛");
                }
            }
        }
    }

    // 跨目录 lookup + 内联数据读
    if bad.is_none() {
        let mut sino: u64 = 0;
        let mut styp: u32 = 0;
        let _ = unsafe { op_lookup(sb, root, b"sub\0".as_ptr(), &mut sino, &mut styp) };
        let mut iino: u64 = 0;
        let mut ityp: u32 = 0;
        let r = unsafe { op_lookup(sb, sino, b"inner\0".as_ptr(), &mut iino, &mut ityp) };
        if r != 0 || iino != T_INNER_INO as u64 || ityp != NODE_FILE {
            bad = Some("lookup sub/inner");
        } else {
            let mut buf = [0u8; 16];
            let n = unsafe { op_read(sb, iino, buf.as_mut_ptr(), 0, T_INNER_DATA.len() as u64) };
            if n != T_INNER_DATA.len() as i64 || &buf[..T_INNER_DATA.len()] != T_INNER_DATA {
                bad = Some("read sub/inner");
            }
        }
    }

    // 跨桶长名字（12 字节，占两个 slot）
    if bad.is_none() {
        let mut lino: u64 = 0;
        let mut ltyp: u32 = 0;
        let mut nm = [0u8; VFS_NAME_MAX];
        let mut n = T_LONG_NAME.len();
        nm[..n].copy_from_slice(T_LONG_NAME);
        nm[n] = 0;
        n += 1;
        let r = unsafe { op_lookup(sb, root, nm.as_ptr(), &mut lino, &mut ltyp) };
        if r != 0 || lino != T_LONG_INO as u64 || ltyp != NODE_FILE {
            bad = Some("lookup longname12ab（跨桶名字）");
        } else {
            let mut buf = [0u8; 16];
            let n = unsafe { op_read(sb, lino, buf.as_mut_ptr(), 0, T_LONG_DATA.len() as u64) };
            if n != T_LONG_DATA.len() as i64 || &buf[..T_LONG_DATA.len()] != T_LONG_DATA {
                bad = Some("read longname12ab");
            }
        }
    }

    unsafe { wenkernel_vfs_umount(path.as_ptr()) };
    match bad {
        None => {
            crate::klog!("[f2fs] selftest: PASS");
            1
        }
        Some(m) => selftest_fail(m),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_f2fs_selftest() -> i32 {
    let img = build_test_image();
    let idx = unsafe { wenkernel_blk_testimage_register(img.as_ptr(), img.len() as u64) };
    if idx < 0 {
        crate::klog!("[f2fs] selftest: 无测试镜像池 ({}), SKIP", idx);
        return -1;
    }
    let rc = run_selftest(idx as u32);
    unsafe { wenkernel_blk_testimage_release(idx as u32) };
    rc
}
