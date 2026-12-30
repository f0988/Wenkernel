// SPDX-License-Identifier: GPL-3.0-or-later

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
    fn wenkernel_blk_read(index: u32, offset: u64, buf: *mut u8, len: u64) -> i64;
    /* 自测用的 VFS 桥（见 `kernel/fs/vfs.h`）。 */
    fn wenkernel_vfs_umount(path: *const u8) -> i32;
    fn wenkernel_vfs_mkdir(path: *const u8) -> i32;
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
    /* 自测用的内存镜像块设备（见 `kernel/blk/blkdev.h`）。 */
    fn wenkernel_blk_testimage_register(data: *const u8, len: u64) -> i32;
    fn wenkernel_blk_testimage_release(index: u32);
}

/* ---------------- 常量 ---------------- */

/// `xfs_dsb` 264 字节，但 crc 覆盖整扇区；先读一扇区足够拿全头部字段。
const SB_READ_SIZE: usize = 512;
/// 超级块 magic（大端读取后的值），即 ASCII "XFSB"。
const SB_MAGIC: u32 = 0x5846_5342;
/// 后端标识（VFS 只当魔术数记，不参与分派）。
const XFS_SB_MAGIC: u64 = 0x5846_5300_0000_0007;
/// inode magic（大端读取后的值），即 ASCII "IN"。
const INODE_MAGIC: u16 = 0x494e;

/* `struct xfs_dsb` 字段偏移。 */
const SB_OFF_BLOCKSIZE: usize = 0x04;
const SB_OFF_DBLOCKS: usize = 0x08;
const SB_OFF_RBLOCKS: usize = 0x10;
const SB_OFF_ROOTINO: usize = 0x38;
const SB_OFF_AGBLOCKS: usize = 0x54;
const SB_OFF_AGCOUNT: usize = 0x58;
const SB_OFF_LOGBLOCKS: usize = 0x60;
const SB_OFF_VERSIONNUM: usize = 0x64;
const SB_OFF_SECTSIZE: usize = 0x66;
const SB_OFF_INODESIZE: usize = 0x68;
const SB_OFF_INOPBLOCK: usize = 0x6a;
const SB_OFF_BLOCKLOG: usize = 0x78;
const SB_OFF_SECTLOG: usize = 0x79;
const SB_OFF_INODELOG: usize = 0x7a;
const SB_OFF_INOPBLOG: usize = 0x7b;
const SB_OFF_AGBLKLOG: usize = 0x7c;
const SB_OFF_INPROGRESS: usize = 0x7e;
const SB_OFF_DIRBLKLOG: usize = 0xc0;
const SB_OFF_FEATURES2: usize = 0xc8;
const SB_OFF_BAD_FEATURES2: usize = 0xcc;
const SB_OFF_FEATURES_COMPAT: usize = 0xd0;
const SB_OFF_FEATURES_RO_COMPAT: usize = 0xd4;
const SB_OFF_FEATURES_INCOMPAT: usize = 0xd8;
const SB_OFF_FEATURES_LOG_INCOMPAT: usize = 0xdc;
const SB_OFF_CRC: usize = 0xe0;

/* `sb_versionnum` 位。 */
const VERSION_NUMBITS: u16 = 0x000f;
const VERSION_EXTFLGBIT: u16 = 0x1000;
const VERSION_DIRV2BIT: u16 = 0x2000;

/* v4 `sb_features2`（= `sb_bad_features2` 的镜像）与 v5 `features_incompat`。 */
const FEATURES2_FTYPE: u32 = 0x0000_0200;
const INCOMPAT_FTYPE: u32 = 1 << 0;
const INCOMPAT_SPINODES: u32 = 1 << 1;
const INCOMPAT_META_UUID: u32 = 1 << 2;
const INCOMPAT_BIGTIME: u32 = 1 << 3;
const INCOMPAT_NEEDSREPAIR: u32 = 1 << 4;
const INCOMPAT_NREXT64: u32 = 1 << 5;
/// 读路径能容忍的 `features_incompat`：ftype 只影响目录项多一个类型字节；
/// 稀疏 inode 只影响分配器记账（inode 定位不变）；meta_uuid 只影响元数据 uuid。
const INCOMPAT_SUPPORTED: u32 = INCOMPAT_FTYPE | INCOMPAT_SPINODES | INCOMPAT_META_UUID;

/* `di_format`（xfs_format.h 权威值）。 */
const FMT_DEV: u8 = 0;
const FMT_LOCAL: u8 = 1;
const FMT_EXTENTS: u8 = 2;
const FMT_BTREE: u8 = 3;

/* `struct xfs_dinode` 字段偏移。 */
const DI_OFF_MAGIC: usize = 0x00;
const DI_OFF_MODE: usize = 0x02;
const DI_OFF_VERSION: usize = 0x04;
const DI_OFF_FORMAT: usize = 0x05;
const DI_OFF_UID: usize = 0x08;
const DI_OFF_GID: usize = 0x0c;
const DI_OFF_NLINK: usize = 0x10;
const DI_OFF_ATIME: usize = 0x20;
const DI_OFF_MTIME: usize = 0x28;
const DI_OFF_CTIME: usize = 0x30;
const DI_OFF_SIZE: usize = 0x38;
const DI_OFF_NBLOCKS: usize = 0x40;
const DI_OFF_NEXTENTS: usize = 0x4c;
const DI_OFF_ANEXTENTS: usize = 0x50;
const DI_OFF_FORKOFF: usize = 0x52;
const DI_OFF_FLAGS: usize = 0x5a;
/// `di_flags` 的实时位：实时文件的数据 fork 落在 rtdev 上，本后端只认单设备。
const DIFLAG_REALTIME: u16 = 0x0001;
/// v2 核心 100 字节、v3 核心 176 字节。
const INODE_CORE_V2: usize = 100;
const INODE_CORE_V3: usize = 176;
/// inode 缓冲上限（超过它的 inode 尺寸在挂载时就被拒了）。
const MAX_INODE: usize = 1024;

/// 单条 `xfs_bmbt_rec`：两个大端 u64，128 位打包。
const BMBT_REC: usize = 16;

/* 目录块 magic（大端读取后的值）。 */
const DIR2_BLOCK_MAGIC: u32 = 0x5844_3242; /* "XD2B" 单块目录 v2 */
const DIR3_BLOCK_MAGIC: u32 = 0x5844_4233; /* "XDB3" 单块目录 v3 */
const DIR2_DATA_MAGIC: u32 = 0x5844_3244; /* "XD2D" 多块目录的数据块 */
const DIR3_DATA_MAGIC: u32 = 0x5844_4433; /* "XDD3" */
const DIR2_FREE_MAGIC: u32 = 0x5844_3246; /* "XD2F" 空闲块 */
const DIR3_FREE_MAGIC: u32 = 0x5844_4633; /* "XDF3" */
const DIR2_LEAF1_MAGIC: u32 = 0x0000_d2f1; /* leaf1 目录的叶块 */
const DIR3_LEAF1_MAGIC: u32 = 0x0000_3df1;
const DIR2_LEAFN_MAGIC: u32 = 0x0000_d2ff; /* leafn 目录的叶块 */
const DIR3_LEAFN_MAGIC: u32 = 0x0000_3dff;
const DIR2_NODE_MAGIC: u32 = 0x0000_d2fe; /* node 目录的索引块 */
const DIR3_NODE_MAGIC: u32 = 0x0000_3dfe;

/// `xfs_dir2_data_hdr` = magic(4) + best_free[3](12) + pad(4)。
const DIR2_DATA_HDR: usize = 20;
/// `xfs_dir3_data_hdr` = `xfs_dir3_blk_hdr`(48) + best_free[3](12) + pad(4)。
const DIR3_DATA_HDR: usize = 64;
/// 单块目录尾部 `{count, stale}` 各一个 be32。
const DIR_BLOCK_TAIL: usize = 8;
/// `xfs_dir2_leaf_entry` = hashval(4) + address(4)。
const DIR_LEAF_ENTRY: usize = 8;

/// 与 `kernel/fs/vfs.h` 的 `WENKERNEL_NAME_MAX` 一致（含结尾 NUL）。
const VFS_NAME_MAX: usize = 256;
/// `readdir` 写出缓冲上限（不含 NUL）。
const NAME_OUT_MAX: usize = 63;

const ENOENT: i32 = -2;
const EIO: i32 = -5;
const ENOTDIR: i32 = -20;
const EISDIR: i32 = -21;
const EINVAL: i32 = -22;
const EROFS: i32 = -30;
const ENAMETOOLONG: i32 = -36;
/// `-EOPNOTSUPP` 与 `-ENOTSUP` 在 Linux x86_64 上是同一个值。
const ENOTSUP: i32 = -95;

/* ---------------- 大端 / 小端读取 ---------------- */

fn rd_arr<const N: usize>(b: &[u8], off: usize) -> Option<[u8; N]> {
    let end = off.checked_add(N)?;
    let s = b.get(off..end)?;
    let mut out = [0u8; N];
    out.copy_from_slice(s);
    Some(out)
}

/// 越界返 0（调用点都已先做过长度校验，这里只兜「不 panic」）。
fn be16(b: &[u8], off: usize) -> u16 {
    match rd_arr::<2>(b, off) {
        Some(a) => u16::from_be_bytes(a),
        None => 0,
    }
}

fn be32(b: &[u8], off: usize) -> u32 {
    match rd_arr::<4>(b, off) {
        Some(a) => u32::from_be_bytes(a),
        None => 0,
    }
}

fn be64(b: &[u8], off: usize) -> u64 {
    match rd_arr::<8>(b, off) {
        Some(a) => u64::from_be_bytes(a),
        None => 0,
    }
}

/// XFS 里唯一的小端字段（`sb_crc`、`di_crc`）。
fn le32(b: &[u8], off: usize) -> u32 {
    match rd_arr::<4>(b, off) {
        Some(a) => u32::from_le_bytes(a),
        None => 0,
    }
}

fn byte_at(b: &[u8], off: usize) -> u8 {
    match b.get(off) {
        Some(&v) => v,
        None => 0,
    }
}

/// 读设备：`wenkernel_blk_read` 必须整段读完，否则视为 IO 错误。
fn read_dev(blk: u32, off: u64, buf: &mut [u8]) -> bool {
    if buf.is_empty() {
        return true;
    }
    let r = unsafe { wenkernel_blk_read(blk, off, buf.as_mut_ptr(), buf.len() as u64) };
    r == buf.len() as i64
}

/* ---------------- 超级块解析 ---------------- */

/// 挂载期固定下来的卷参数（只读，`Box::leak` 后随超级块一起长生）。
struct XfsData {
    blk: u32,
    version: u32,
    block_size: u64,
    inode_size: u64,
    inodes_per_block: u64,
    inopblog: u32,
    ag_blocks: u64,
    ag_count: u32,
    agblklog: u32,
    total_blocks: u64,
    root_ino: u64,
    /// 目录块字节数 = `blocksize << sb_dirblklog`。
    dir_block: u64,
    /// 目录项是否带 ftype 字节（v5 恒有，v4 看 `features2`）。
    ftype: bool,
}

impl XfsData {
    /// inode 号 → 物理字节偏移。
    fn inode_offset(&self, ino: u64) -> Option<u64> {
        let bits = self.agblklog + self.inopblog;
        if bits == 0 || bits >= 64 {
            return None;
        }
        let agno = ino >> bits;
        let agino = ino & ((1u64 << bits) - 1);
        if agno >= self.ag_count as u64 {
            return None;
        }
        let agbno = agino >> self.inopblog;
        if agbno >= self.ag_blocks {
            return None;
        }
        let slot = agino & ((1u64 << self.inopblog) - 1);
        if slot >= self.inodes_per_block {
            return None;
        }
        let fsb = agno * self.ag_blocks + agbno;
        Some(fsb * self.block_size + slot * self.inode_size)
    }

    fn read_inode(&self, ino: u64) -> Result<Inode, i32> {
        let off = match self.inode_offset(ino) {
            Some(o) => o,
            None => return Err(EIO),
        };
        let n = self.inode_size as usize;
        if n == 0 || n > MAX_INODE {
            return Err(ENOTSUP);
        }
        let mut raw = [0u8; MAX_INODE];
        if !read_dev(self.blk, off, &mut raw[..n]) {
            crate::klog!("[xfs] inode {} read failed @{}", ino, off);
            return Err(EIO);
        }
        Inode::parse(&raw[..n], ino)
    }

    /// 把 inode 的字节区间 `[off, off+dst.len())` 读进 `dst`，返回拷贝字节数。
    fn read_inode_data(&self, inode: &Inode, off: u64, dst: &mut [u8]) -> Result<usize, i32> {
        if dst.is_empty() {
            return Ok(0);
        }
        if off >= inode.size {
            return Ok(0);
        }
        let want = min(dst.len() as u64, inode.size - off) as usize;
        for b in dst[..want].iter_mut() {
            *b = 0;
        }
        if inode.flags & DIFLAG_REALTIME != 0 {
            crate::klog!(
                "[xfs] inode {}: realtime file unsupported (data on rtdev)",
                inode.ino
            );
            return Err(ENOTSUP);
        }
        match inode.format {
            FMT_LOCAL => {
                let df = inode.data_fork();
                let start = off as usize;
                if start >= df.len() {
                    return Ok(want);
                }
                let avail = min(df.len() - start, want);
                dst[..avail].copy_from_slice(&df[start..start + avail]);
                Ok(want)
            }
            FMT_EXTENTS => {
                let df = inode.data_fork();
                let nrec = inode.nextents as usize;
                if nrec.saturating_mul(BMBT_REC) > df.len() {
                    crate::klog!(
                        "[xfs] inode {} extents {} overflow data fork {}",
                        inode.ino,
                        nrec,
                        df.len()
                    );
                    return Err(EIO);
                }
                let end = off + want as u64;
                for i in 0..nrec {
                    let at = i * BMBT_REC;
                    let l0 = be64(df, at);
                    let l1 = be64(df, at + 8);
                    let unwritten = (l0 >> 63) != 0;
                    let startoff = (l0 & 0x7fff_ffff_ffff_ffff) >> 9;
                    let startblock = ((l0 & 0x01ff) << 43) | (l1 >> 21);
                    let nblocks = l1 & 0x1f_ffff;
                    if nblocks == 0 {
                        continue;
                    }
                    if startblock.saturating_add(nblocks) > self.total_blocks {
                        crate::klog!(
                            "[xfs] inode {} extent {} out of volume (blk {}, {} blocks)",
                            inode.ino,
                            i,
                            startblock,
                            nblocks
                        );
                        return Err(EIO);
                    }
                    let ext_off = startoff.saturating_mul(self.block_size);
                    let ext_end = ext_off.saturating_add(nblocks.saturating_mul(self.block_size));
                    let lo = core::cmp::max(off, ext_off);
                    let hi = min(end, ext_end);
                    if lo >= hi || unwritten {
                        /* 未写 extent 与空洞一样按 0 返回。 */
                        continue;
                    }
                    let at_dst = (lo - off) as usize;
                    let len = (hi - lo) as usize;
                    let dev_off = startblock
                        .saturating_mul(self.block_size)
                        .saturating_add(lo - ext_off);
                    if !read_dev(self.blk, dev_off, &mut dst[at_dst..at_dst + len]) {
                        crate::klog!("[xfs] inode {} extent read failed @{}", inode.ino, dev_off);
                        return Err(EIO);
                    }
                }
                Ok(want)
            }
            FMT_BTREE => {
                crate::klog!(
                    "[xfs] inode {}: btree data fork unsupported (di_format=3)",
                    inode.ino
                );
                Err(ENOTSUP)
            }
            _ => Err(ENOTSUP),
        }
    }
}

/// 解析超级块并校验特性门禁；成功即得到可用的 `XfsData`。
fn probe_impl(blk: u32) -> Result<Box<XfsData>, i32> {
    let mut sb = [0u8; SB_READ_SIZE];
    if !read_dev(blk, 0, &mut sb) {
        crate::klog!("[xfs] blk {}: cannot read superblock", blk);
        return Err(EIO);
    }
    let magic = be32(&sb, 0);
    if magic != SB_MAGIC {
        crate::klog!(
            "[xfs] blk {}: bad superblock magic 0x{:08x} (want 0x{:08x})",
            blk,
            magic,
            SB_MAGIC
        );
        return Err(EINVAL);
    }
    if byte_at(&sb, SB_OFF_INPROGRESS) != 0 {
        crate::klog!("[xfs] blk {}: filesystem creation in progress", blk);
        return Err(EIO);
    }

    let block_size = be32(&sb, SB_OFF_BLOCKSIZE) as u64;
    if !(512..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        crate::klog!("[xfs] blk {}: bad blocksize {}", blk, block_size);
        return Err(EINVAL);
    }
    let blocklog = byte_at(&sb, SB_OFF_BLOCKLOG) as u32;
    if blocklog > 20 || (1u64 << blocklog) != block_size {
        crate::klog!(
            "[xfs] blk {}: blocksize {} vs blocklog {}",
            blk,
            block_size,
            blocklog
        );
        return Err(EINVAL);
    }

    let versionnum = be16(&sb, SB_OFF_VERSIONNUM);
    let version = (versionnum & VERSION_NUMBITS) as u32;
    if version != 4 && version != 5 {
        crate::klog!("[xfs] blk {}: unsupported superblock version {}", blk, version);
        return Err(ENOTSUP);
    }
    if versionnum & VERSION_DIRV2BIT == 0 {
        crate::klog!(
            "[xfs] blk {}: directory v1 format unsupported (versionnum 0x{:04x})",
            blk,
            versionnum
        );
        return Err(ENOTSUP);
    }

    let sector_size = be16(&sb, SB_OFF_SECTSIZE) as usize;
    if !(512..=65536).contains(&sector_size) || !sector_size.is_power_of_two() {
        crate::klog!("[xfs] blk {}: bad sectsize {}", blk, sector_size);
        return Err(EINVAL);
    }
    let sectorlog = byte_at(&sb, SB_OFF_SECTLOG) as u32;
    if sectorlog > 20 || (1usize << sectorlog) != sector_size {
        crate::klog!(
            "[xfs] blk {}: sectsize {} vs sectlog {}",
            blk,
            sector_size,
            sectorlog
        );
        return Err(EINVAL);
    }

    let inode_size = be16(&sb, SB_OFF_INODESIZE) as u64;
    let inodes_per_block = be16(&sb, SB_OFF_INOPBLOCK) as u64;
    let inopblog = byte_at(&sb, SB_OFF_INOPBLOG) as u32;
    if inode_size < 256 || inode_size > block_size || !inode_size.is_power_of_two() {
        crate::klog!("[xfs] blk {}: bad inodesize {}", blk, inode_size);
        return Err(EINVAL);
    }
    if inode_size > MAX_INODE as u64 {
        crate::klog!(
            "[xfs] blk {}: inodesize {} > {} unsupported",
            blk,
            inode_size,
            MAX_INODE
        );
        return Err(ENOTSUP);
    }
    if block_size / inode_size != inodes_per_block {
        crate::klog!(
            "[xfs] blk {}: inopblock {} != blocksize/inodesize {}",
            blk,
            inodes_per_block,
            block_size / inode_size
        );
        return Err(EINVAL);
    }
    if inopblog > 20 || (1u64 << inopblog) != inodes_per_block {
        crate::klog!(
            "[xfs] blk {}: inopblock {} vs inopblog {}",
            blk,
            inodes_per_block,
            inopblog
        );
        return Err(EINVAL);
    }

    let ag_blocks = be32(&sb, SB_OFF_AGBLOCKS) as u64;
    let ag_count = be32(&sb, SB_OFF_AGCOUNT);
    let agblklog = byte_at(&sb, SB_OFF_AGBLKLOG) as u32;
    if ag_blocks == 0 || ag_count == 0 {
        crate::klog!(
            "[xfs] blk {}: agblocks {} agcount {}",
            blk,
            ag_blocks,
            ag_count
        );
        return Err(EINVAL);
    }
    if agblklog > 31 || (1u64 << agblklog) < ag_blocks {
        crate::klog!(
            "[xfs] blk {}: agblocks {} vs agblklog {}",
            blk,
            ag_blocks,
            agblklog
        );
        return Err(EINVAL);
    }

    let total_blocks = be64(&sb, SB_OFF_DBLOCKS);
    if total_blocks < ag_blocks * ag_count as u64 {
        crate::klog!(
            "[xfs] blk {}: dblocks {} < agblocks*agcount {}",
            blk,
            total_blocks,
            ag_blocks * ag_count as u64
        );
        return Err(EINVAL);
    }

    let root_ino = be64(&sb, SB_OFF_ROOTINO);
    if root_ino == 0 {
        crate::klog!("[xfs] blk {}: root inode is 0", blk);
        return Err(EINVAL);
    }

    let dirblklog = byte_at(&sb, SB_OFF_DIRBLKLOG) as u32;
    if dirblklog > 8 {
        crate::klog!("[xfs] blk {}: dirblklog {} unsupported", blk, dirblklog);
        return Err(ENOTSUP);
    }
    let dir_block = block_size << dirblklog;

    /* v4 的 ftype 在位在 `features2`；`features2` 只在 EXTFLGBIT 置位时可信。 */
    let features2 = if version == 4 && (versionnum & VERSION_EXTFLGBIT) != 0 {
        be32(&sb, SB_OFF_FEATURES2) | be32(&sb, SB_OFF_BAD_FEATURES2)
    } else {
        0
    };

    let mut ftype = version >= 5;

    if version >= 5 {
        let compat = be32(&sb, SB_OFF_FEATURES_COMPAT);
        let ro_compat = be32(&sb, SB_OFF_FEATURES_RO_COMPAT);
        let incompat = be32(&sb, SB_OFF_FEATURES_INCOMPAT);
        let log_incompat = be32(&sb, SB_OFF_FEATURES_LOG_INCOMPAT);

        let unsupported = incompat & !INCOMPAT_SUPPORTED;
        if unsupported != 0 {
            crate::klog!(
                "[xfs] blk {}: unsupported features_incompat 0x{:08x} (bigtime=0x{:x} needsrepair=0x{:x} nrext64=0x{:x})",
                blk,
                unsupported,
                INCOMPAT_BIGTIME,
                INCOMPAT_NEEDSREPAIR,
                INCOMPAT_NREXT64
            );
            return Err(ENOTSUP);
        }
        if log_incompat != 0 {
            crate::klog!(
                "[xfs] blk {}: features_log_incompat 0x{:08x} unsupported (no log replay)",
                blk,
                log_incompat
            );
            return Err(ENOTSUP);
        }
        if compat != 0 || ro_compat != 0 {
            crate::klog!(
                "[xfs] blk {}: features_compat 0x{:08x} ro_compat 0x{:08x} (read-only, tolerated)",
                blk,
                compat,
                ro_compat
            );
        }
        if incompat & INCOMPAT_FTYPE != 0 {
            ftype = true;
        }

        /* 超级块 crc：覆盖 sectsize 字节，crc 字段（0xE0，小端）先置 0。 */
        let mut buf = vec![0u8; sector_size];
        if !read_dev(blk, 0, &mut buf) {
            crate::klog!("[xfs] blk {}: cannot read {} bytes for crc", blk, sector_size);
            return Err(EIO);
        }
        let want = le32(&buf, SB_OFF_CRC);
        for i in 0..4 {
            buf[SB_OFF_CRC + i] = 0;
        }
        let got = crate::crypto::crc32c(&buf, 0);
        if got != want {
            crate::klog!(
                "[xfs] blk {}: superblock crc mismatch (stored 0x{:08x}, computed 0x{:08x})",
                blk,
                want,
                got
            );
            return Err(EIO);
        }
    } else {
        ftype = features2 & FEATURES2_FTYPE != 0;
    }

    let d = XfsData {
        blk,
        version,
        block_size,
        inode_size,
        inodes_per_block,
        inopblog,
        ag_blocks,
        ag_count,
        agblklog,
        total_blocks,
        root_ino,
        dir_block,
        ftype,
    };
    if d.inode_offset(root_ino).is_none() {
        crate::klog!(
            "[xfs] blk {}: root inode {} out of volume geometry",
            blk,
            root_ino
        );
        return Err(EIO);
    }
    crate::klog!(
        "[xfs] blk {}: v{} blocksize {} inodesize {} agcount {} ftype {}",
        blk,
        d.version,
        d.block_size,
        d.inode_size,
        d.ag_count,
        d.ftype as u32
    );
    Ok(Box::new(d))
}

/* ---------------- inode ---------------- */

struct Inode {
    ino: u64,
    mode: u16,
    format: u8,
    nlink: u32,
    uid: u32,
    gid: u32,
    size: u64,
    nextents: u32,
    flags: u16,
    atime: (i64, u32),
    mtime: (i64, u32),
    ctime: (i64, u32),
    core: usize,
    /// 数据 fork 长度（`di_forkoff << 3` 或 inode 尾）。
    fork_len: usize,
    raw: [u8; MAX_INODE],
    raw_len: usize,
}

impl Inode {
    fn parse(raw: &[u8], ino: u64) -> Result<Inode, i32> {
        if raw.len() < INODE_CORE_V2 {
            return Err(EIO);
        }
        if be16(raw, DI_OFF_MAGIC) != INODE_MAGIC {
            crate::klog!("[xfs] inode {}: bad magic 0x{:04x}", ino, be16(raw, DI_OFF_MAGIC));
            return Err(EIO);
        }
        let version = byte_at(raw, DI_OFF_VERSION);
        let core = match version {
            3 => INODE_CORE_V3,
            2 => INODE_CORE_V2,
            _ => {
                crate::klog!("[xfs] inode {}: unsupported di_version {}", ino, version);
                return Err(ENOTSUP);
            }
        };
        if raw.len() < core {
            return Err(EIO);
        }
        let forkoff = byte_at(raw, DI_OFF_FORKOFF) as usize;
        let mut fork_len = raw.len() - core;
        if forkoff != 0 {
            let sz = forkoff * 8;
            if sz > raw.len() - core {
                crate::klog!(
                    "[xfs] inode {}: forkoff {} beyond literal area {}",
                    ino,
                    forkoff,
                    raw.len() - core
                );
                return Err(EIO);
            }
            fork_len = sz;
        }
        let mut b = [0u8; MAX_INODE];
        b[..raw.len()].copy_from_slice(raw);
        let i = Inode {
            ino,
            mode: be16(&b, DI_OFF_MODE),
            format: byte_at(&b, DI_OFF_FORMAT),
            nlink: be32(&b, DI_OFF_NLINK),
            uid: be32(&b, DI_OFF_UID),
            gid: be32(&b, DI_OFF_GID),
            size: be64(&b, DI_OFF_SIZE),
            nextents: be32(&b, DI_OFF_NEXTENTS),
            flags: be16(&b, DI_OFF_FLAGS),
            atime: (be32(&b, DI_OFF_ATIME) as i32 as i64, be32(&b, DI_OFF_ATIME + 4)),
            mtime: (be32(&b, DI_OFF_MTIME) as i32 as i64, be32(&b, DI_OFF_MTIME + 4)),
            ctime: (be32(&b, DI_OFF_CTIME) as i32 as i64, be32(&b, DI_OFF_CTIME + 4)),
            core,
            fork_len,
            raw: b,
            raw_len: raw.len(),
        };
        Ok(i)
    }

    fn data_fork(&self) -> &[u8] {
        let start = self.core;
        let end = min(start + self.fork_len, self.raw_len);
        &self.raw[start..end]
    }

    /// `di_format == 1` 时内联内容（符号链接目标 / SF 目录体）。
    fn local_data(&self) -> &[u8] {
        self.data_fork()
    }
}

fn node_type(mode: u16) -> u32 {
    match mode & 0o170000 {
        0o040000 => NODE_DIR,
        0o100000 => NODE_FILE,
        0o120000 => NODE_SYMLINK,
        0o020000 => NODE_CHARDEV,
        0o060000 => NODE_BLOCKDEV,
        0o140000 => NODE_SOCKET,
        /* FIFO 在 VFS 里没有独立节点类型，按普通文件呈现（与 erofs/btrfs 一致）。 */
        _ => NODE_FILE,
    }
}

fn node_type_from_ftype(ft: u8) -> Option<u32> {
    match ft {
        1 => Some(NODE_FILE),
        2 => Some(NODE_DIR),
        3 => Some(NODE_CHARDEV),
        4 => Some(NODE_BLOCKDEV),
        5 => Some(NODE_FILE),
        6 => Some(NODE_SOCKET),
        7 => Some(NODE_SYMLINK),
        _ => None,
    }
}

/// XFS 的 `xfs_dev_t` 是「8 位主设备号 + 8 位次设备号」，转成 Linux 的 dev 编码。
fn decode_dev(v: u32) -> u64 {
    let major = ((v >> 8) & 0xff) as u64;
    let minor = (v & 0xff) as u64;
    ((major & 0xfff) << 8) | (minor & 0xff) | ((minor >> 8) << 12)
}

/* ---------------- 目录遍历 ---------------- */

fn is_dot(name: &[u8]) -> bool {
    name == b"." || name == b".."
}

impl XfsData {
    /// 枚举目录项：`f(name, child_ino, ftype)` 返 false 表示提前结束。
    fn scan_dir<F>(&self, inode: &Inode, f: &mut F) -> Result<(), i32>
    where
        F: FnMut(&[u8], u64, u8) -> bool,
    {
        match inode.format {
            FMT_LOCAL => self.scan_shortform(inode, f),
            FMT_EXTENTS => self.scan_block_dir(inode, f),
            FMT_BTREE => {
                crate::klog!(
                    "[xfs] dir inode {}: btree format unsupported (di_format=3)",
                    inode.ino
                );
                Err(ENOTSUP)
            }
            other => {
                crate::klog!("[xfs] dir inode {}: di_format {} unsupported", inode.ino, other);
                Err(ENOTSUP)
            }
        }
    }

    /// `xfs_dir2_sf`：`count:u8, i8count:u8, parent-ino(4|8)` 后紧跟条目数组。
    fn scan_shortform<F>(&self, inode: &Inode, f: &mut F) -> Result<(), i32>
    where
        F: FnMut(&[u8], u64, u8) -> bool,
    {
        let df = inode.local_data();
        let len = min(df.len(), inode.size as usize);
        if len < 3 {
            crate::klog!("[xfs] dir inode {}: shortform too small ({})", inode.ino, len);
            return Err(EIO);
        }
        let count = df[0] as usize;
        let i8count = df[1] as usize;
        let ino_size = if i8count > 0 { 8usize } else { 4usize };
        let ftype_size = if self.ftype { 1usize } else { 0usize };
        /* 跳过 ".." 的父 inode 号（"." / ".." 由 VFS 合成）。 */
        let mut off = 2 + ino_size;
        if off > len {
            crate::klog!("[xfs] dir inode {}: shortform header truncated", inode.ino);
            return Err(EIO);
        }
        /* `count` 到底含不含 "."/".." 在实现间有出入（mkfs 写的是含），
         * 所以只把它当迭代上限，真正边界用数据 fork 长度。 */
        let cap = count.saturating_add(2);
        let mut seen = 0usize;
        while off < len && seen <= cap {
            let namelen = df[off] as usize;
            if namelen == 0 {
                /* 尾部零填充：sf 体比 inode 尾短时到此为止。 */
                break;
            }
            let need = 3 + namelen + ftype_size + ino_size;
            if off + need > len {
                crate::klog!(
                    "[xfs] dir inode {}: sf entry overruns (off {} need {} len {})",
                    inode.ino,
                    off,
                    need,
                    len
                );
                return Err(EIO);
            }
            let name = &df[off + 3..off + 3 + namelen];
            let mut p = off + 3 + namelen;
            let mut ftype = 0u8;
            if self.ftype {
                ftype = df[p];
                p += 1;
            }
            let child = if ino_size == 8 {
                be64(df, p)
            } else {
                be32(df, p) as u64
            };
            if !f(name, child, ftype) {
                return Ok(());
            }
            off += need;
            seen += 1;
        }
        Ok(())
    }

    /// `xfs_dir2_block`：数据头 + 数据项 + leaf 条目数组 + 尾部 `{count, stale}`。
    /// 这里**只走 leaf 条目**——每个 leaf 条目的 `address` 直接指向数据项，
    /// 不必推断数据项的 8 字节对齐长度。
    fn scan_block_dir<F>(&self, inode: &Inode, f: &mut F) -> Result<(), i32>
    where
        F: FnMut(&[u8], u64, u8) -> bool,
    {
        let blk_bytes = min(self.dir_block, inode.size) as usize;
        if blk_bytes < DIR2_DATA_HDR + DIR_BLOCK_TAIL + DIR_LEAF_ENTRY {
            crate::klog!(
                "[xfs] dir inode {}: block dir size {} too small",
                inode.ino,
                blk_bytes
            );
            return Err(EIO);
        }
        let mut buf = vec![0u8; blk_bytes];
        let n = match self.read_inode_data(inode, 0, &mut buf) {
            Ok(n) => n,
            Err(e) => return Err(e),
        };
        if n != blk_bytes {
            crate::klog!(
                "[xfs] dir inode {}: short read {} != {}",
                inode.ino,
                n,
                blk_bytes
            );
            return Err(EIO);
        }
        let magic = be32(&buf, 0);
        let hdr = match magic {
            DIR2_BLOCK_MAGIC => DIR2_DATA_HDR,
            DIR3_BLOCK_MAGIC => DIR3_DATA_HDR,
            DIR2_DATA_MAGIC | DIR3_DATA_MAGIC | DIR2_FREE_MAGIC | DIR3_FREE_MAGIC
            | DIR2_LEAF1_MAGIC | DIR3_LEAF1_MAGIC | DIR2_LEAFN_MAGIC | DIR3_LEAFN_MAGIC
            | DIR2_NODE_MAGIC | DIR3_NODE_MAGIC => {
                crate::klog!(
                    "[xfs] dir inode {}: multi-block (leaf/node/free) dir unsupported, magic 0x{:08x}",
                    inode.ino,
                    magic
                );
                return Err(ENOTSUP);
            }
            other => {
                crate::klog!(
                    "[xfs] dir inode {}: unknown dir block magic 0x{:08x}",
                    inode.ino,
                    other
                );
                return Err(EIO);
            }
        };
        let count = be32(&buf, blk_bytes - DIR_BLOCK_TAIL) as usize;
        let leaf_bytes = match count.checked_mul(DIR_LEAF_ENTRY) {
            Some(v) => v,
            None => return Err(EIO),
        };
        if hdr + leaf_bytes + DIR_BLOCK_TAIL > blk_bytes {
            crate::klog!(
                "[xfs] dir inode {}: leaf count {} does not fit block {}",
                inode.ino,
                count,
                blk_bytes
            );
            return Err(EIO);
        }
        let leaf_start = blk_bytes - DIR_BLOCK_TAIL - leaf_bytes;
        for i in 0..count {
            let ent = leaf_start + i * DIR_LEAF_ENTRY;
            let addr = be32(&buf, ent + 4) as usize;
            if addr < hdr || addr + 9 > leaf_start {
                crate::klog!(
                    "[xfs] dir inode {}: leaf {} address {} out of range (hdr {}, leaf {})",
                    inode.ino,
                    i,
                    addr,
                    hdr,
                    leaf_start
                );
                return Err(EIO);
            }
            let namelen = byte_at(&buf, addr + 8) as usize;
            if namelen == 0 || addr + 9 + namelen > leaf_start {
                crate::klog!(
                    "[xfs] dir inode {}: entry at {} namelen {} invalid",
                    inode.ino,
                    addr,
                    namelen
                );
                return Err(EIO);
            }
            let child = be64(&buf, addr);
            let name = &buf[addr + 9..addr + 9 + namelen];
            let mut ftype = 0u8;
            if self.ftype {
                let q = addr + 9 + namelen;
                if q >= leaf_start {
                    return Err(EIO);
                }
                ftype = buf[q];
            }
            if !f(name, child, ftype) {
                return Ok(());
            }
        }
        Ok(())
    }

    /// 目录项类型：ftype 字节缺省（0）时回退读子 inode 的 mode。
    fn entry_type(&self, child: u64, ftype: u8) -> Result<u32, i32> {
        if let Some(t) = node_type_from_ftype(ftype) {
            return Ok(t);
        }
        let ti = self.read_inode(child)?;
        Ok(node_type(ti.mode))
    }
}

/* ---------------- getattr ---------------- */

fn attr_of(d: &XfsData, ino: u64) -> Result<Attr, i32> {
    let i = d.read_inode(ino)?;
    let typ = node_type(i.mode);
    let mode = if typ == NODE_DIR {
        0o040000u32 | (i.mode as u32 & 0o7777)
    } else {
        i.mode as u32 & 0o7777
    };
    let rdev = if i.format == FMT_DEV && (typ == NODE_CHARDEV || typ == NODE_BLOCKDEV) {
        decode_dev(be32(i.data_fork(), 0))
    } else {
        0
    };
    Ok(Attr {
        ino,
        typ,
        mode,
        size: i.size,
        nlink: if i.nlink == 0 { 1 } else { i.nlink as u64 },
        uid: i.uid,
        gid: i.gid,
        rdev,
        atime_sec: i.atime.0,
        atime_nsec: i.atime.1 as u64,
        mtime_sec: i.mtime.0,
        mtime_nsec: i.mtime.1 as u64,
        ctime_sec: i.ctime.0,
        ctime_nsec: i.ctime.1 as u64,
    })
}

/* ---------------- C ABI 回调 ---------------- */

fn data_of(sb: *mut Superblock) -> Option<&'static XfsData> {
    if sb.is_null() {
        return None;
    }
    let sb = unsafe { &*sb };
    if sb.fs_data.is_null() {
        return None;
    }
    Some(unsafe { &*(sb.fs_data as *const XfsData) })
}

/// 取 C 字符串长度（上限 `VFS_NAME_MAX`）并借用成 `&[u8]`。
fn c_name<'a>(name: *const u8) -> Option<&'a [u8]> {
    if name.is_null() {
        return None;
    }
    let mut n = 0usize;
    while n < VFS_NAME_MAX {
        if unsafe { ptr::read(name.add(n)) } == 0 {
            break;
        }
        n += 1;
    }
    if n == 0 || n >= VFS_NAME_MAX {
        return None;
    }
    Some(unsafe { core::slice::from_raw_parts(name, n) })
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
    if out_ino.is_null() || out_type.is_null() {
        return EINVAL;
    }
    let want = match c_name(name) {
        Some(n) => n,
        None => return if name.is_null() { EINVAL } else { ENAMETOOLONG },
    };
    let dir = match d.read_inode(dir_ino) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if node_type(dir.mode) != NODE_DIR {
        return ENOTDIR;
    }
    let mut hit_ino = 0u64;
    let mut hit_ft = 0u8;
    let mut found = false;
    {
        let mut cb = |en: &[u8], child: u64, ft: u8| -> bool {
            if en.len() == want.len() && en == want {
                hit_ino = child;
                hit_ft = ft;
                found = true;
                false
            } else {
                true
            }
        };
        if let Err(e) = d.scan_dir(&dir, &mut cb) {
            return e;
        }
    }
    if !found {
        return ENOENT;
    }
    let typ = match d.entry_type(hit_ino, hit_ft) {
        Ok(t) => t,
        Err(e) => return e,
    };
    unsafe {
        *out_ino = hit_ino;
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
    let i = match d.read_inode(ino) {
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
    if i.format == FMT_DEV {
        return EINVAL as i64;
    }
    let cap = min(len, 1 << 20) as usize;
    let dst = unsafe { core::slice::from_raw_parts_mut(buf, cap) };
    match d.read_inode_data(&i, off, dst) {
        Ok(n) => n as i64,
        Err(e) => e as i64,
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
    let dir = match d.read_inode(ino) {
        Ok(i) => i,
        Err(e) => return e,
    };
    if node_type(dir.mode) != NODE_DIR {
        return ENOTDIR;
    }
    let mut nth: u64 = 0;
    let mut hit: Option<(u64, [u8; NAME_OUT_MAX], usize, u8)> = None;
    {
        let mut cb = |name: &[u8], child: u64, ft: u8| -> bool {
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
                hit = Some((child, nm, name.len(), ft));
                false
            } else {
                nth += 1;
                true
            }
        };
        if let Err(e) = d.scan_dir(&dir, &mut cb) {
            return e;
        }
    }
    let (child, nm, nlen, ft) = match hit {
        Some(v) => v,
        None => return 1,
    };
    let typ = match d.entry_type(child, ft) {
        Ok(t) => t,
        Err(e) => return e,
    };
    unsafe {
        ptr::copy_nonoverlapping(nm.as_ptr(), name_out, nlen);
        *name_out.add(nlen) = 0;
        *out_ino = child;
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

/* ---------------- 导出入口 ---------------- */

fn make_sb(d: Box<XfsData>) -> *mut Superblock {
    let root_ino = d.root_ino;
    let data = Box::leak(d);
    let sb = Box::leak(Box::new(Superblock {
        magic: XFS_SB_MAGIC,
        fs_data: data as *mut XfsData as *mut c_void,
        ops: &OPS,
        root_ino,
    }));
    sb as *mut Superblock
}

/// 探测 + 校验根 inode（`build_sb`/`mount_at` 共用）。
fn open_volume(blk: u32) -> Result<Box<XfsData>, i32> {
    let d = probe_impl(blk)?;
    let root = match d.read_inode(d.root_ino) {
        Ok(i) => i,
        Err(e) => {
            crate::klog!("[xfs] blk {}: root inode unreadable ({})", blk, e);
            return Err(e);
        }
    };
    if node_type(root.mode) != NODE_DIR {
        crate::klog!(
            "[xfs] blk {}: root inode {} is not a directory (mode 0o{:o})",
            blk,
            d.root_ino,
            root.mode
        );
        return Err(EINVAL);
    }
    Ok(d)
}

/// C ABI：探测 `blk` 上是不是能挂的 XFS 卷。0 = 识别成功，负 errno = 拒绝原因。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_xfs_probe(blk: u32) -> i32 {
    match open_volume(blk) {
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
pub extern "C" fn wenkernel_xfs_build_sb(blk: u32, rw: u32, out_err: *mut i32) -> *mut c_void {
    let err_slot = if out_err.is_null() {
        ptr::null_mut()
    } else {
        unsafe {
            *out_err = 0;
        }
        out_err
    };
    if rw != 0 {
        if !err_slot.is_null() {
            unsafe {
                *err_slot = EROFS;
            }
        }
        return ptr::null_mut();
    }
    match open_volume(blk) {
        Ok(d) => make_sb(d) as *mut c_void,
        Err(e) => {
            if !err_slot.is_null() {
                unsafe {
                    *err_slot = e;
                }
            }
            ptr::null_mut()
        }
    }
}

/// C ABI：把 `blk` 上的 XFS 卷挂到 `path`（必须是已存在的目录）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_xfs_mount_at(blk: u32, path: *const u8) -> i32 {
    if path.is_null() {
        return EINVAL;
    }
    match open_volume(blk) {
        Err(e) => e,
        Ok(d) => unsafe { wenkernel_vfs_mount(path, make_sb(d) as *mut c_void) },
    }
}

/* ------------------------------------------------------------------ *
 * 自测：内存里造最小合法镜像
 * ------------------------------------------------------------------ */

const T_BLOCK: usize = 4096;
const T_BLOCKS: usize = 256; /* 1 MiB，正好是 testimage 池上限 */
const T_INODESIZE: usize = 512;
const T_INOPBLOCK: u64 = 8;
const T_INOPBLOG: u32 = 3;
const T_AGBLOCKS: u64 = 256;
const T_AGBLKLOG: u32 = 8;
const T_BLOCKLOG: u32 = 12;
const T_SECTSIZE: usize = 512;
/// inode chunk 落在 AG 内 2 号块，槽位 0..7 → inode 号 16..23。
const T_INODE_BLK: u64 = 2;
const T_INO_ROOT: u64 = 16;
const T_INO_HELLO: u64 = 17;
const T_INO_SPARSE: u64 = 18;
const T_INO_LINK: u64 = 19;
const T_INO_BTREE: u64 = 20;
const T_INO_BD: u64 = 21;
const T_INO_SF8: u64 = 22;
const T_INO_LEAFDIR: u64 = 23;

const T_BLK_BD: u64 = 3;
const T_BLK_HELLO: u64 = 4;
const T_BLK_SPARSE0: u64 = 5;
const T_BLK_SPARSE2: u64 = 6;
const T_BLK_LEAFDATA: u64 = 7;

const T_TIME: u32 = 1_700_000_000;
const T_HELLO: &[u8] = b"xfs ok\n";
const T_LINK: &[u8] = b"hello";
/// 稀疏文件：块 0 有数据、块 1 是空洞、块 2 有数据。
const T_SPARSE_SIZE: usize = 3 * T_BLOCK;

fn t_put(b: &mut [u8], at: usize, src: &[u8]) {
    if let Some(s) = b.get_mut(at..at + src.len()) {
        s.copy_from_slice(src);
    }
}

fn t_u16(b: &mut [u8], at: usize, v: u16) {
    t_put(b, at, &v.to_be_bytes());
}

fn t_u32(b: &mut [u8], at: usize, v: u32) {
    t_put(b, at, &v.to_be_bytes());
}

fn t_u64(b: &mut [u8], at: usize, v: u64) {
    t_put(b, at, &v.to_be_bytes());
}

fn t_inode_off(ino: u64) -> usize {
    /* agno = 0，agbno = T_INODE_BLK，slot = ino - T_INO_ROOT。 */
    let fsb = T_INODE_BLK;
    (fsb as usize) * T_BLOCK + (ino - T_INO_ROOT) as usize * T_INODESIZE
}

/// 按 `flag:1 | startoff:54 | startblock:52 | blockcount:21` 打包一条 bmbt 记录。
fn t_bmbt_rec(startoff: u64, startblock: u64, nblocks: u64, unwritten: bool) -> [u8; 16] {
    let mut l0 = (startoff & 0x003f_ffff_ffff_ffff) << 9;
    l0 |= (startblock >> 43) & 0x01ff;
    if unwritten {
        l0 |= 1u64 << 63;
    }
    let l1 = ((startblock & 0x0000_07ff_ffff_ffff) << 21) | (nblocks & 0x001f_ffff);
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&l0.to_be_bytes());
    out[8..].copy_from_slice(&l1.to_be_bytes());
    out
}

fn t_write_inode(
    img: &mut [u8],
    v5: bool,
    ino: u64,
    mode: u16,
    format: u8,
    nlink: u32,
    size: u64,
    nextents: u32,
    fork: &[u8],
) {
    let at = t_inode_off(ino);
    let core = if v5 { INODE_CORE_V3 } else { INODE_CORE_V2 };
    if at + T_INODESIZE > img.len() || core + fork.len() > T_INODESIZE {
        return;
    }
    t_u16(img, at + DI_OFF_MAGIC, INODE_MAGIC);
    t_u16(img, at + DI_OFF_MODE, mode);
    img[at + DI_OFF_VERSION] = if v5 { 3 } else { 2 };
    img[at + DI_OFF_FORMAT] = format;
    /* di_onlink（v1 遗留）留 0，v2/v3 用 di_nlink。 */
    t_u32(img, at + DI_OFF_NLINK, nlink);
    t_u32(img, at + DI_OFF_ATIME, T_TIME);
    t_u32(img, at + DI_OFF_MTIME, T_TIME);
    t_u32(img, at + DI_OFF_CTIME, T_TIME);
    t_u64(img, at + DI_OFF_SIZE, size);
    t_u64(img, at + DI_OFF_NBLOCKS, 0);
    t_u32(img, at + DI_OFF_NEXTENTS, nextents);
    t_u16(img, at + DI_OFF_ANEXTENTS, 0);
    img[at + DI_OFF_FORKOFF] = 0;
    img[at + DI_OFF_FLAGS..at + DI_OFF_FLAGS + 2].copy_from_slice(&0u16.to_be_bytes());
    t_u32(img, at + 0x5c, 1); /* di_gen */
    t_u32(img, at + 0x60, 0xffff_ffff); /* di_next_unlinked = NULLAGINO */
    if v5 {
        /* di_crc 留 0（本后端不校验 inode crc），di_ino 与 di_uuid 按规范填。 */
        t_u64(img, at + 0x98, ino);
        t_put(img, at + 0xa0, &t_uuid());
    }
    t_put(img, at + core, fork);
}

/// 短格式目录体：`count:u8, i8count:u8, parent-ino(4|8)` + 条目数组。
fn t_shortform_dir(entries: &[(&[u8], u64, u8)], parent: u64, i8count: usize) -> Vec<u8> {
    let ino_size = if i8count > 0 { 8usize } else { 4usize };
    let mut out = Vec::new();
    /* count 按「含 . 与 ..」写（mkfs 的口径）；解析侧不依赖它。 */
    out.push((entries.len() + 2) as u8);
    out.push(i8count as u8);
    if ino_size == 8 {
        out.extend_from_slice(&parent.to_be_bytes());
    } else {
        out.extend_from_slice(&(parent as u32).to_be_bytes());
    }
    let mut off: u16 = 0;
    for (name, child, ftype) in entries {
        out.push(name.len() as u8);
        out.extend_from_slice(&off.to_be_bytes());
        out.extend_from_slice(name);
        out.push(*ftype);
        if ino_size == 8 {
            out.extend_from_slice(&child.to_be_bytes());
        } else {
            out.extend_from_slice(&(*child as u32).to_be_bytes());
        }
        off = off.wrapping_add(8);
    }
    out
}

/// 单块目录块：数据头（v2 20 字节 / v3 64 字节）+ 数据项 + leaf 数组 + 尾部。
fn t_block_dir(v5: bool, entries: &[(&[u8], u64, u8)]) -> Vec<u8> {
    let mut out = vec![0u8; T_BLOCK];
    let hdr = if v5 { DIR3_DATA_HDR } else { DIR2_DATA_HDR };
    t_u32(&mut out, 0, if v5 { DIR3_BLOCK_MAGIC } else { DIR2_BLOCK_MAGIC });
    if v5 {
        /* xfs_dir3_blk_hdr: blkno / lsn / uuid / owner 都是 v5 校验域，本后端不校验。 */
        t_u64(&mut out, 8, T_BLK_BD);
        t_put(&mut out, 0x18, &t_uuid());
        t_u64(&mut out, 0x28, T_INO_BD);
    }
    let mut addr = hdr;
    let mut addrs: Vec<usize> = Vec::new();
    for (name, child, ftype) in entries {
        addrs.push(addr);
        t_u64(&mut out, addr, *child);
        out[addr + 8] = name.len() as u8;
        t_put(&mut out, addr + 9, name);
        out[addr + 9 + name.len()] = *ftype;
        let ent = 9 + name.len() + 1;
        addr += (ent + 7) & !7; /* 数据项按 8 字节对齐 */
    }
    let count = entries.len();
    let leaf_bytes = count * DIR_LEAF_ENTRY;
    let leaf_start = T_BLOCK - DIR_BLOCK_TAIL - leaf_bytes;
    if leaf_start < addr {
        return out; /* 装不下：让自测在目录遍历阶段暴露 */
    }
    for (i, a) in addrs.iter().enumerate() {
        let at = leaf_start + i * DIR_LEAF_ENTRY;
        /* hashval 故意填垃圾：证明遍历只用 address，不看 hash。 */
        t_u32(&mut out, at, 0x1000_0000 + i as u32);
        t_u32(&mut out, at + 4, *a as u32);
    }
    t_u32(&mut out, T_BLOCK - DIR_BLOCK_TAIL, count as u32);
    t_u32(&mut out, T_BLOCK - DIR_BLOCK_TAIL + 4, 0);
    out
}

fn t_uuid() -> [u8; 16] {
    [
        0x57, 0x65, 0x6e, 0x4f, 0x53, 0x78, 0x66, 0x73, 0x74, 0x65, 0x73, 0x74, 0x00, 0x00,
        0x00, 0x01,
    ]
}

fn t_write_sb(img: &mut [u8], v5: bool) {
    t_u32(img, 0, SB_MAGIC);
    t_u32(img, SB_OFF_BLOCKSIZE, T_BLOCK as u32);
    t_u64(img, SB_OFF_DBLOCKS, T_BLOCKS as u64);
    t_u64(img, SB_OFF_RBLOCKS, 0);
    t_put(img, 0x20, &t_uuid());
    t_u64(img, 0x30, 8); /* sb_logstart（非零 = 内部日志） */
    t_u64(img, SB_OFF_ROOTINO, T_INO_ROOT);
    t_u64(img, 0x40, 0); /* sb_rbmino */
    t_u64(img, 0x48, 0); /* sb_rsumino */
    t_u32(img, 0x50, 1); /* sb_rextsize */
    t_u32(img, SB_OFF_AGBLOCKS, T_AGBLOCKS as u32);
    t_u32(img, SB_OFF_AGCOUNT, 1);
    t_u32(img, 0x5c, 0); /* sb_rbmblocks */
    t_u32(img, SB_OFF_LOGBLOCKS, 8);
    let versionnum: u16 = if v5 {
        VERSION_DIRV2BIT | VERSION_EXTFLGBIT | 0x0005
    } else {
        VERSION_DIRV2BIT | VERSION_EXTFLGBIT | 0x0004
    };
    t_u16(img, SB_OFF_VERSIONNUM, versionnum);
    t_u16(img, SB_OFF_SECTSIZE, T_SECTSIZE as u16);
    t_u16(img, SB_OFF_INODESIZE, T_INODESIZE as u16);
    t_u16(img, SB_OFF_INOPBLOCK, T_INOPBLOCK as u16);
    t_put(img, 0x6c, b"wenkernelxfs"); /* sb_fname[12] */
    img[SB_OFF_BLOCKLOG] = T_BLOCKLOG as u8;
    img[SB_OFF_SECTLOG] = 9;
    img[SB_OFF_INODELOG] = 9;
    img[SB_OFF_INOPBLOG] = T_INOPBLOG as u8;
    img[SB_OFF_AGBLKLOG] = T_AGBLKLOG as u8;
    img[SB_OFF_INPROGRESS] = 0;
    img[0x7f] = 5; /* sb_imax_pct */
    t_u64(img, 0x80, 8); /* sb_icount */
    t_u64(img, 0x88, 0); /* sb_ifree */
    t_u64(img, 0x90, 200); /* sb_fdblocks */
    t_u64(img, 0x98, 0); /* sb_frextents */
    t_u64(img, 0xa0, 0xffff_ffff_ffff_ffff);
    t_u64(img, 0xa8, 0xffff_ffff_ffff_ffff);
    img[SB_OFF_DIRBLKLOG] = 0; /* 目录块 = 1 个 fs 块 */
    if v5 {
        t_u32(img, SB_OFF_FEATURES2, 0);
        t_u32(img, SB_OFF_BAD_FEATURES2, 0);
        t_u32(img, SB_OFF_FEATURES_COMPAT, 0);
        t_u32(img, SB_OFF_FEATURES_RO_COMPAT, 1); /* FINOBT，只读容忍 */
        t_u32(img, SB_OFF_FEATURES_INCOMPAT, INCOMPAT_FTYPE);
        t_u32(img, SB_OFF_FEATURES_LOG_INCOMPAT, 0);
        t_u32(img, 0xe4, 8); /* sb_spino_align */
        t_u64(img, 0xe8, 0xffff_ffff_ffff_ffff);
        t_u64(img, 0xf0, 0); /* sb_lsn */
        t_put(img, 0xf8, &t_uuid()); /* sb_meta_uuid */
        /* crc32c 覆盖整扇区，crc 字段先置 0；结果按小端回写。 */
        t_u32(img, SB_OFF_CRC, 0);
        let crc = crate::crypto::crc32c(&img[..T_SECTSIZE], 0);
        t_put(img, SB_OFF_CRC, &crc.to_le_bytes());
    } else {
        t_u32(img, SB_OFF_FEATURES2, FEATURES2_FTYPE);
        t_u32(img, SB_OFF_BAD_FEATURES2, FEATURES2_FTYPE);
    }
}

fn build_test_image(v5: bool) -> Vec<u8> {
    let mut img = vec![0u8; T_BLOCKS * T_BLOCK];
    t_write_sb(&mut img, v5);

    /* 根目录：SF 格式，含一个单块目录、一个 SF(8 字节 ino) 子目录、
     * 一个普通文件、一个稀疏文件、一个符号链接、一个 btree 数据 fork、
     * 一个多块（leaf）目录。 */
    let root_entries: [(&[u8], u64, u8); 7] = [
        (b"bd", T_INO_BD, 2),
        (b"btree", T_INO_BTREE, 1),
        (b"hello", T_INO_HELLO, 1),
        (b"leafdir", T_INO_LEAFDIR, 2),
        (b"link", T_INO_LINK, 7),
        (b"sf8", T_INO_SF8, 2),
        (b"sparse", T_INO_SPARSE, 1),
    ];
    let root_sf = t_shortform_dir(&root_entries, T_INO_ROOT, 0);
    t_write_inode(&mut img, v5, T_INO_ROOT, 0o040755, FMT_LOCAL, 3, root_sf.len() as u64, 0, &root_sf);

    /* hello：单 extent 普通文件。 */
    let hello_rec = t_bmbt_rec(0, T_BLK_HELLO, 1, false);
    t_write_inode(
        &mut img,
        v5,
        T_INO_HELLO,
        0o100644,
        FMT_EXTENTS,
        1,
        T_HELLO.len() as u64,
        1,
        &hello_rec,
    );

    /* sparse：块 0 → 块 5，块 2 → 块 6，中间块 1 是空洞。 */
    let mut sparse_recs = Vec::new();
    sparse_recs.extend_from_slice(&t_bmbt_rec(0, T_BLK_SPARSE0, 1, false));
    sparse_recs.extend_from_slice(&t_bmbt_rec(2, T_BLK_SPARSE2, 1, false));
    t_write_inode(
        &mut img,
        v5,
        T_INO_SPARSE,
        0o100644,
        FMT_EXTENTS,
        1,
        T_SPARSE_SIZE as u64,
        2,
        &sparse_recs,
    );

    /* link：local 格式符号链接，内容就是目标路径。 */
    t_write_inode(
        &mut img,
        v5,
        T_INO_LINK,
        0o120777,
        FMT_LOCAL,
        1,
        T_LINK.len() as u64,
        0,
        T_LINK,
    );

    /* btree：di_format=3，读必须 -EOPNOTSUPP。 */
    t_write_inode(&mut img, v5, T_INO_BTREE, 0o100644, FMT_BTREE, 1, 4096, 0, &[]);

    /* bd：单块目录，extent 指向 T_BLK_BD。 */
    let bd_entries: [(&[u8], u64, u8); 1] = [(b"inner", T_INO_HELLO, 1)];
    let bd_block = t_block_dir(v5, &bd_entries);
    t_put(&mut img, T_BLK_BD as usize * T_BLOCK, &bd_block);
    let bd_rec = t_bmbt_rec(0, T_BLK_BD, 1, false);
    t_write_inode(
        &mut img,
        v5,
        T_INO_BD,
        0o040755,
        FMT_EXTENTS,
        2,
        T_BLOCK as u64,
        1,
        &bd_rec,
    );

    /* sf8：SF 但 i8count>0（条目里的 inode 号 8 字节）。 */
    let sf8_entries: [(&[u8], u64, u8); 1] = [(b"eight", T_INO_HELLO, 1)];
    let sf8 = t_shortform_dir(&sf8_entries, T_INO_ROOT, 1);
    t_write_inode(
        &mut img,
        v5,
        T_INO_SF8,
        0o040755,
        FMT_LOCAL,
        2,
        sf8.len() as u64,
        0,
        &sf8,
    );

    /* leafdir：多块（leaf 格式）目录，首块放 "XD2D" magic → 遍历返 -EOPNOTSUPP。 */
    t_u32(&mut img, T_BLK_LEAFDATA as usize * T_BLOCK, DIR2_DATA_MAGIC);
    let leaf_rec = t_bmbt_rec(0, T_BLK_LEAFDATA, 2, false);
    t_write_inode(
        &mut img,
        v5,
        T_INO_LEAFDIR,
        0o040755,
        FMT_EXTENTS,
        2,
        (2 * T_BLOCK) as u64,
        1,
        &leaf_rec,
    );

    /* 文件数据块。 */
    t_put(&mut img, T_BLK_HELLO as usize * T_BLOCK, T_HELLO);
    for b in img[T_BLK_SPARSE0 as usize * T_BLOCK..][..T_BLOCK].iter_mut() {
        *b = 0x53;
    }
    t_put(&mut img, T_BLK_SPARSE2 as usize * T_BLOCK, &[0x54u8; 1024]);
    img
}

/* ---------------- 自测流程 ---------------- */

fn st_open(path: &[u8]) -> Result<i64, &'static str> {
    let fd = unsafe { wenkernel_vfs_open(path.as_ptr(), 0, 0) };
    if fd < 0 {
        crate::klog!("[xfs] selftest: open rc {}", fd);
        return Err("open failed");
    }
    Ok(fd)
}

fn st_read_exact(path: &[u8], want: &[u8]) -> Result<(), &'static str> {
    let fd = st_open(path)?;
    let mut buf = [0u8; 64];
    let cap = min(buf.len(), want.len());
    let n = unsafe { wenkernel_vfs_read(fd, buf.as_mut_ptr(), cap as u64) };
    unsafe {
        wenkernel_vfs_close(fd);
    }
    if n != want.len() as i64 || &buf[..cap] != want {
        crate::klog!(
            "[xfs] selftest: read got {} bytes (want {})",
            n,
            want.len()
        );
        return Err("content mismatch");
    }
    Ok(())
}

/// 在挂载点目录里按 index 枚举，找名字与 inode 号/类型都匹配的条目。
fn st_readdir_has(path: &[u8], want: &[u8], want_ino: u64, want_typ: u32) -> Result<(), &'static str> {
    let fd = st_open(path)?;
    let mut name = [0u8; VFS_NAME_MAX];
    let mut i = 0u64;
    let mut found = false;
    let mut total = 0u64;
    while i < 32 {
        let mut ino = 0u64;
        let mut typ = 0u32;
        let r = unsafe { wenkernel_vfs_getdents(fd, i, name.as_mut_ptr(), &mut ino, &mut typ) };
        if r != 0 {
            break;
        }
        total += 1;
        let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        if &name[..len] == want && ino == want_ino && typ == want_typ {
            found = true;
            break;
        }
        i += 1;
    }
    unsafe {
        wenkernel_vfs_close(fd);
    }
    if !found {
        crate::klog!("[xfs] selftest: readdir saw {} entries, missing target", total);
        return Err("readdir missing entry");
    }
    Ok(())
}

fn st_check_ops(sb: *mut Superblock) -> Result<(), &'static str> {
    /* 只读回调必须返 -EROFS。 */
    let mut out_ino = 0u64;
    if unsafe { op_create(sb, T_INO_ROOT, b"x\0".as_ptr(), 0o644, &mut out_ino) } != EROFS {
        return Err("create must be -EROFS");
    }
    if unsafe { op_unlink(sb, T_INO_ROOT, b"x\0".as_ptr()) } != EROFS {
        return Err("unlink must be -EROFS");
    }
    if unsafe { op_link(sb, T_INO_ROOT, b"x\0".as_ptr(), T_INO_HELLO) } != EROFS {
        return Err("link must be -EROFS");
    }
    if unsafe { op_rename(sb, T_INO_ROOT, b"a\0".as_ptr(), T_INO_ROOT, b"b\0".as_ptr(), 0) } != EROFS
    {
        return Err("rename must be -EROFS");
    }
    let mut buf = [0u8; 8];
    if unsafe { op_write(sb, T_INO_HELLO, buf.as_ptr(), 0, 8) } != EROFS as i64 {
        return Err("write must be -EROFS");
    }
    if OPS.setattr.is_some()
        || OPS.getxattr.is_some()
        || OPS.setxattr.is_some()
        || OPS.listxattr.is_some()
        || OPS.removexattr.is_some()
    {
        return Err("setattr/xattr must be NULL on a read-only backend");
    }

    /* btree 数据 fork → -EOPNOTSUPP。 */
    let r = unsafe { op_read(sb, T_INO_BTREE, buf.as_mut_ptr(), 0, 8) };
    if r != ENOTSUP as i64 {
        crate::klog!("[xfs] selftest: btree read -> {}", r);
        return Err("btree data fork must be -EOPNOTSUPP");
    }

    /* 多块目录 → -EOPNOTSUPP。 */
    let mut nm = [0u8; VFS_NAME_MAX];
    let mut ino = 0u64;
    let mut typ = 0u32;
    let r = unsafe { op_readdir(sb, T_INO_LEAFDIR, 0, nm.as_mut_ptr(), &mut ino, &mut typ) };
    if r != ENOTSUP {
        crate::klog!("[xfs] selftest: multi-block dir readdir -> {}", r);
        return Err("multi-block dir must be -EOPNOTSUPP");
    }

    /* 符号链接内容 = 目标串；目录 read → -EISDIR。 */
    let mut lnk = [0u8; 8];
    let r = unsafe { op_read(sb, T_INO_LINK, lnk.as_mut_ptr(), 0, T_LINK.len() as u64) };
    if r != T_LINK.len() as i64 || &lnk[..T_LINK.len()] != T_LINK {
        return Err("symlink content mismatch");
    }
    if unsafe { op_read(sb, T_INO_ROOT, buf.as_mut_ptr(), 0, 8) } != EISDIR as i64 {
        return Err("dir read must be -EISDIR");
    }

    /* getattr 字段。 */
    let mut a = Attr {
        ino: 0,
        typ: 0,
        mode: 0,
        size: 0,
        nlink: 0,
        uid: 0,
        gid: 0,
        rdev: 0,
        atime_sec: 0,
        atime_nsec: 0,
        mtime_sec: 0,
        mtime_nsec: 0,
        ctime_sec: 0,
        ctime_nsec: 0,
    };
    if unsafe { op_getattr(sb, T_INO_HELLO, &mut a) } != 0 {
        return Err("getattr hello failed");
    }
    if a.typ != NODE_FILE || a.size != T_HELLO.len() as u64 || a.mode & 0o777 != 0o644 {
        crate::klog!(
            "[xfs] selftest: hello attr typ {} size {} mode 0o{:o}",
            a.typ,
            a.size,
            a.mode
        );
        return Err("hello getattr mismatch");
    }
    if a.mtime_sec != T_TIME as i64 {
        return Err("hello mtime mismatch");
    }
    if unsafe { op_getattr(sb, T_INO_ROOT, &mut a) } != 0 {
        return Err("getattr root failed");
    }
    if a.typ != NODE_DIR || a.mode & 0o170000 != 0o040000 {
        return Err("root getattr mismatch");
    }
    Ok(())
}

/// 拼「挂载点 + 后缀」路径。`mp` 含结尾 NUL，`suffix` 不含（如 `b"/sparse"`）。
fn join_path(mp: &[u8], suffix: &[u8]) -> Option<[u8; 64]> {
    let n = mp.len().checked_sub(1)?;
    if n + suffix.len() + 1 > 64 {
        return None;
    }
    let mut out = [0u8; 64];
    out[..n].copy_from_slice(&mp[..n]);
    out[n..n + suffix.len()].copy_from_slice(suffix);
    out[n + suffix.len()] = 0;
    Some(out)
}

/// 稀疏文件：块 0 是 0x53、块 1 是空洞（0）、块 2 前 1 KiB 是 0x54。
fn st_check_sparse(mp: &[u8]) -> Result<(), &'static str> {
    let path = match join_path(mp, b"/sparse") {
        Some(p) => p,
        None => return Err("sparse path too long"),
    };
    let fd = st_open(&path)?;
    let mut buf = vec![0u8; T_SPARSE_SIZE];
    let mut got = 0usize;
    while got < buf.len() {
        let r = unsafe { wenkernel_vfs_read(fd, buf[got..].as_mut_ptr(), (buf.len() - got) as u64) };
        if r <= 0 {
            break;
        }
        got += r as usize;
    }
    unsafe {
        wenkernel_vfs_close(fd);
    }
    if got != T_SPARSE_SIZE {
        crate::klog!("[xfs] selftest: sparse read {} of {}", got, T_SPARSE_SIZE);
        return Err("sparse short read");
    }
    for b in buf[..T_BLOCK].iter() {
        if *b != 0x53 {
            return Err("sparse block 0 content mismatch");
        }
    }
    for b in buf[T_BLOCK..2 * T_BLOCK].iter() {
        if *b != 0 {
            return Err("sparse hole not zero-filled");
        }
    }
    for b in buf[2 * T_BLOCK..2 * T_BLOCK + 1024].iter() {
        if *b != 0x54 {
            return Err("sparse block 2 content mismatch");
        }
    }
    for b in buf[2 * T_BLOCK + 1024..].iter() {
        if *b != 0 {
            return Err("sparse tail not zero-filled");
        }
    }
    Ok(())
}

/// 单块目录与 SF(8 字节 ino) 子目录的嵌套查找。
fn st_check_nested(mp: &[u8]) -> Result<(), &'static str> {
    for suffix in [b"/bd/inner".as_ref(), b"/sf8/eight".as_ref()] {
        let path = match join_path(mp, suffix) {
            Some(p) => p,
            None => return Err("nested path too long"),
        };
        st_read_exact(&path, T_HELLO)?;
    }
    Ok(())
}

/// 一张镜像的完整验收：probe → build_sb → mount → 读/列 → umount。
fn st_run_image(img: &[u8], mp: &[u8], full: bool) -> Result<(), &'static str> {
    let slot = unsafe { wenkernel_blk_testimage_register(img.as_ptr(), img.len() as u64) };
    if slot < 0 {
        crate::klog!("[xfs] selftest: testimage_register rc {}", slot);
        return Err("testimage_register failed");
    }
    let res = st_run_slot(slot as u32, mp, full);
    unsafe {
        wenkernel_blk_testimage_release(slot as u32);
    }
    res
}

fn st_run_slot(slot: u32, mp: &[u8], full: bool) -> Result<(), &'static str> {
    let rc = wenkernel_xfs_probe(slot);
    if rc != 0 {
        crate::klog!("[xfs] selftest: probe rc {}", rc);
        return Err("probe rejected image");
    }
    let mut err: i32 = 0;
    let sb = wenkernel_xfs_build_sb(slot, 0, &mut err);
    if sb.is_null() {
        crate::klog!("[xfs] selftest: build_sb err {}", err);
        return Err("build_sb rejected image");
    }
    /* rw=1 必须被拒。 */
    let mut err2: i32 = 0;
    let sb_rw = wenkernel_xfs_build_sb(slot, 1, &mut err2);
    if !sb_rw.is_null() || err2 != EROFS {
        return Err("rw=1 must be rejected with -EROFS");
    }
    let mrc = wenkernel_xfs_mount_at(slot, mp.as_ptr());
    if mrc != 0 {
        crate::klog!("[xfs] selftest: mount_at rc {}", mrc);
        return Err("mount_at failed");
    }
    let mut res = Ok(());

    /* 根目录里读 hello 文件，并确认 readdir 能看到 hello / bd。 */
    match join_path(mp, b"/hello") {
        Some(p) => {
            if let Err(e) = st_read_exact(&p, T_HELLO) {
                res = Err(e);
            }
        }
        None => res = Err("hello path too long"),
    }
    if res.is_ok() {
        if let Err(e) = st_readdir_has(mp, b"hello", T_INO_HELLO, NODE_FILE) {
            res = Err(e);
        }
    }
    if res.is_ok() {
        if let Err(e) = st_readdir_has(mp, b"bd", T_INO_BD, NODE_DIR) {
            res = Err(e);
        }
    }
    if res.is_ok() {
        if let Err(e) = st_check_sparse(mp) {
            res = Err(e);
        }
    }
    if res.is_ok() {
        if let Err(e) = st_check_nested(mp) {
            res = Err(e);
        }
    }
    if res.is_ok() && full {
        if let Err(e) = st_check_ops(sb as *mut Superblock) {
            res = Err(e);
        }
    }
    let urc = unsafe { wenkernel_vfs_umount(mp.as_ptr()) };
    if res.is_ok() && urc != 0 {
        crate::klog!("[xfs] selftest: umount rc {}", urc);
        res = Err("umount failed");
    }
    res
}

/// v5 镜像但把超级块 crc 改坏：必须 `-EIO` 拒挂。
fn st_check_bad_crc(img: &[u8]) -> Result<(), &'static str> {
    let mut broken = img.to_vec();
    /* 改 sb_features_incompat 的保留位以外的一个字节：直接破坏 crc 字段本身。 */
    broken[SB_OFF_CRC] ^= 0xff;
    let slot = unsafe { wenkernel_blk_testimage_register(broken.as_ptr(), broken.len() as u64) };
    if slot < 0 {
        return Err("testimage_register failed (bad crc image)");
    }
    let mut res = Ok(());
    let prc = wenkernel_xfs_probe(slot as u32);
    if prc != EIO {
        crate::klog!("[xfs] selftest: probe(bad crc) -> {} (want {})", prc, EIO);
        res = Err("corrupt superblock crc must be rejected with -EIO");
    }
    if res.is_ok() {
        let mut err: i32 = 0;
        let sb = wenkernel_xfs_build_sb(slot as u32, 0, &mut err);
        if !sb.is_null() || err != EIO {
            crate::klog!("[xfs] selftest: build_sb(bad crc) err {}", err);
            res = Err("build_sb must fail with -EIO on corrupt crc");
        }
    }
    unsafe {
        wenkernel_blk_testimage_release(slot as u32);
    }
    res
}

/// C ABI：XFS 后端自测。1 = PASS，0 = FAIL，-1 = 不适用
/// （本后端没有 SKIP 分支：内存镜像块设备桥在编译期就存在，造不出镜像就是真失败）。
#[unsafe(no_mangle)]
pub extern "C" fn wenkernel_xfs_selftest() -> i32 {
    unsafe {
        wenkernel_vfs_mkdir(b"/xfs_t\0".as_ptr());
        wenkernel_vfs_mkdir(b"/xfs_t4\0".as_ptr());
    }
    /* 1) v5：crc 校验 + SF 目录 + 单块目录 + 稀疏 extent + 全部负例。 */
    let v5_img = build_test_image(true);
    if let Err(e) = st_run_image(&v5_img, b"/xfs_t\0", true) {
        crate::klog!("[xfs] selftest: v5 image {}", e);
        return 0;
    }
    /* 2) v4：无 crc，同一套布局（单块目录用 v2 的 20 字节头）。 */
    let v4_img = build_test_image(false);
    if let Err(e) = st_run_image(&v4_img, b"/xfs_t4\0", false) {
        crate::klog!("[xfs] selftest: v4 image {}", e);
        return 0;
    }
    /* 3) v5 但 crc 被改坏 → 必须拒挂。 */
    if let Err(e) = st_check_bad_crc(&v5_img) {
        crate::klog!("[xfs] selftest: {}", e);
        return 0;
    }
    crate::klog!("[xfs] self-test (v4/v5 inline images) -> PASS");
    1
}

